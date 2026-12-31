// SPDX-License-Identifier: GPL-2.0-only
//! Single shared production nl80211 registration and native runtime.
//!
//! The module owns this registration, not each PCI/platform device. Each
//! frontend transfers its qualified profile and its original logical owners
//! into the common runtime. Physical submissions and transport delivery are
//! outside the common mutex. Drivers join their original producers before
//! retiring a frontend or releasing the module.

use super::{
    genl,
    wireless_core::{self, Arena},
};
use core::{
    num::{NonZeroU32, NonZeroU64},
    ptr::NonNull,
};
use kernel::{
    alloc::{KBox, flags::GFP_KERNEL},
    prelude::*,
    sync::{Arc, CondVar, Mutex},
    time::{ClockSource, Monotonic, NSEC_PER_MSEC},
};
use wireless_cfg80211::{
    dispatch::{self, DiscoveryNetdev, Socket, replies},
    inventory::{Generations, Namespace, Phase, ProfileSource, Registry, Rename, WiphyId},
    runtime::production::{
        self as native, DeviceSlot, DispatchResult, DumpProgress, Frontend, GlobalControl,
        Response, WorkSlot,
    },
};

#[path = "native_wiphy.rs"]
pub(crate) mod native_wiphy;

// Physical projection only: all names, identities and logical phases are
// owned by the original inventory. Transient slots fence external calls.
enum Projection {
    Adding(WiphyId),
    Registered(Arc<native_wiphy::Registered>),
    Removing(WiphyId),
    Detached(WiphyId),
}
impl Projection {
    fn id(&self) -> WiphyId {
        match self {
            Self::Adding(id) | Self::Removing(id) | Self::Detached(id) => *id,
            Self::Registered(phy) => phy.id(),
        }
    }
}

type Router<F, G> = native::Router<F, G, Arena<DeviceSlot<F>>, Arena<WorkSlot>>;

/// Hardware execution receives an owned original reservation after the
/// shared mutex has been released. Its result retains original resources
/// and the actual firmware/driver submission evidence.
pub(crate) trait Execute {
    type Completion;
    fn execute(self, publisher: genl::Publisher) -> Self::Completion;
}

pub(crate) struct Capacities {
    pub inventory: (usize, usize, usize),
    pub devices: usize,
    pub work: usize,
    pub reply_bytes: usize,
}

struct State<P, F, G> {
    inventory: wireless_core::Inventory<P>,
    router: Router<F, G>,
    projections: Arena<Option<Projection>>,
}

type Shared<P, F, G> = Arc<Mutex<State<P, F, G>>>;

/// Borrowable handle to the one real registered family and shared state.
/// A driver keeps this handle together with its original module/device
/// lifetime guard. No independent per-device registration is permitted.
pub(crate) struct Core<P, F, G> {
    state: Shared<P, F, G>,
    commands_changed: Arc<CondVar>,
    class: Arc<native_wiphy::Class>,
    reply_bytes: usize,
}

impl<P, F, G> Clone for Core<P, F, G> {
    fn clone(&self) -> Self {
        Self {
            state: self.state.clone(),
            commands_changed: self.commands_changed.clone(),
            class: self.class.clone(),
            reply_bytes: self.reply_bytes,
        }
    }
}

/// Original device publication transaction. This is a linear platform
/// owner, not another logical inventory. The shared Core retains the
/// actual profile and frontend through both producer and physical drainage.
#[derive(Clone, Copy, Eq, PartialEq)]
enum DevicePhase {
    Reserved,
    Projected,
    Live,
    Quiescing(native::Pause),
    Paused(native::Pause),
    PrivateClosing,
    Closing,
    Retired,
}

pub(crate) struct DeviceRegistration<P: ProfileSource, F, G> {
    core: Core<P, F, G>,
    id: WiphyId,
    phase: DevicePhase,
}

impl<P: ProfileSource, F, G> DeviceRegistration<P, F, G> {
    /// Reserve the original shared identity before any Linux registration.
    /// On failure, return both original owners unchanged.
    #[inline(never)]
    pub(crate) fn reserve(
        core: &Core<P, F, G>,
        net: &genl::Net,
        profile: P,
        frontend: F,
    ) -> core::result::Result<Self, (dispatch::Error, P, F)> {
        let id = core.reserve(net, profile, frontend)?;
        Ok(Self {
            core: core.clone(),
            id,
            phase: DevicePhase::Reserved,
        })
    }

    pub(crate) const fn id(&self) -> WiphyId {
        self.id
    }

    /// Initialize callback routing with this original ID while hidden.
    pub(crate) fn preparing<T>(&self, prepare: impl FnOnce(&mut F) -> T) -> dispatch::Result<T> {
        if self.phase != DevicePhase::Reserved {
            return Err(dispatch::Error::BUSY);
        }
        self.core.preparing(self.id, prepare)
    }

    /// Prepare against the current original global regulatory owner.
    pub(crate) fn preparing_with_global<T>(
        &self,
        prepare: impl FnOnce(&G, &mut F) -> T,
    ) -> dispatch::Result<T> {
        if self.phase != DevicePhase::Reserved {
            return Err(dispatch::Error::BUSY);
        }
        self.core.preparing_with_global(self.id, prepare)
    }

    /// Project the original device into Linux before logical publication.
    /// Retain the reservation on every failure, for explicit fenced
    /// rollback. A successful projection is not a second reservation.
    ///
    /// # Safety
    /// Parent is the original live physical device retained through removal.
    /// No RTNL, Port or shared Core lock is held across registration.
    pub(crate) unsafe fn attach(
        &mut self,
        net: &genl::Net,
        parent: NonNull<c_void>,
        name: Option<&[u8]>,
        addresses: native_wiphy::Addresses<'_>,
    ) -> dispatch::Result<()> {
        if self.phase != DevicePhase::Reserved {
            return Err(dispatch::Error::BUSY);
        }
        // SAFETY: the original platform owner supplies and retains parent.
        unsafe {
            self.core
                .attach_wiphy(self.id, net, parent, name, addresses)
        }?;
        self.phase = DevicePhase::Projected;
        Ok(())
    }

    /// Expose the exact registered profile. All callback routes and private
    /// owners must already exist; no physical operation is executed here.
    pub(crate) fn publish(&mut self) -> dispatch::Result<()> {
        if self.phase != DevicePhase::Projected {
            return Err(dispatch::Error::BUSY);
        }
        self.core.publish(self.id)?;
        self.phase = DevicePhase::Live;
        Ok(())
    }
}

impl<P: ProfileSource, F: Frontend<P, genl::RequestBuffer>, G> DeviceRegistration<P, F, G> {
    /// Reversibly close the original published registration to new work.
    /// No Port or hardware operations occur here. The physical caller must
    /// join the independently scheduled producers before suspending DMA.
    pub(crate) fn begin_pause(&mut self) -> dispatch::Result<()> {
        if self.phase != DevicePhase::Live {
            return Err(dispatch::Error::BUSY);
        }
        self.phase = DevicePhase::Quiescing(self.core.begin_pause(self.id)?);
        Ok(())
    }

    /// Close the remaining live gate after original producers join.
    pub(crate) fn finish_pause(&mut self) -> dispatch::Result<()> {
        let DevicePhase::Quiescing(pause) = self.phase else {
            return Err(dispatch::Error::BUSY);
        };
        self.core.finish_pause(pause)?;
        self.phase = DevicePhase::Paused(pause);
        Ok(())
    }

    /// Resume internal work, keeping new external operations excluded.
    pub(crate) fn resume_internal(&mut self) -> dispatch::Result<()> {
        let (DevicePhase::Quiescing(pause) | DevicePhase::Paused(pause)) = self.phase else {
            return Err(dispatch::Error::BUSY);
        };
        self.core.resume_internal(pause)?;
        self.phase = DevicePhase::Quiescing(pause);
        Ok(())
    }

    /// Reopen only this registration's retained pause, after the physical
    /// caller has completed resume (or a qualified suspend rollback).
    pub(crate) fn unpause(&mut self) -> dispatch::Result<()> {
        let DevicePhase::Quiescing(pause) = self.phase else {
            return Err(dispatch::Error::BUSY);
        };
        self.core.unpause(pause)?;
        self.phase = DevicePhase::Live;
        Ok(())
    }

    /// Close shared admission while retaining the actual frontend and
    /// physical projection. Private preparation stays hidden and cannot
    /// subsequently publish. The caller separately joins upper producers.
    pub(crate) fn close(&mut self) -> dispatch::Result<()> {
        match self.phase {
            DevicePhase::Live | DevicePhase::Quiescing(_) | DevicePhase::Paused(_) => {
                self.core.close(self.id)?;
                self.phase = DevicePhase::Closing;
            }
            DevicePhase::Reserved | DevicePhase::Projected => {
                self.core.close(self.id)?;
                self.phase = DevicePhase::PrivateClosing;
            }
            DevicePhase::PrivateClosing | DevicePhase::Closing | DevicePhase::Retired => {}
        }
        Ok(())
    }

    /// Join original accepted commands after logical closure and before
    /// the PCI owner begins the native graph's physical retirement.
    pub(crate) fn join_commands(&self) -> dispatch::Result<()> {
        match self.phase {
            DevicePhase::PrivateClosing | DevicePhase::Closing => self.core.join_commands(self.id),
            DevicePhase::Retired => Ok(()),
            _ => Err(dispatch::Error::BUSY),
        }
    }

    /// Join the original profile/frontend after the actual physical and
    /// upper drains. A failed operation retains the exact phase and ID;
    /// a subsequent call retries only this boundary. Never retire by Drop.
    ///
    /// # Safety
    /// All original upper producers and native hardware callbacks have
    /// joined, including partially prepared owners. No parent resources may
    /// be released until the original projection has been detached.
    #[inline(never)]
    pub(crate) unsafe fn finish(&mut self) -> dispatch::Result<Option<(P, F)>> {
        let owners = match self.phase {
            DevicePhase::PrivateClosing => self.core.cancel(self.id)?,
            DevicePhase::Closing => self.core.retire(self.id)?,
            DevicePhase::Retired => return Ok(None),
            _ => return Err(dispatch::Error::BUSY),
        };
        self.phase = DevicePhase::Retired;
        Ok(Some(owners))
    }
}

/// Failure before reservation, or a retained work receipt if the original
/// completion could not be rejoined. Never free native ownership on error.
pub(crate) struct NotificationError<R> {
    pub error: dispatch::Error,
    pub retained: Option<native::EventWork<R>>,
    pub delivery: Option<dispatch::Result<()>>,
}

fn errno(error: dispatch::Error) -> Error {
    Error::from_errno(error.linux())
}

fn now_ms() -> u64 {
    // ClockSource guarantees a nonnegative ktime. Process-context callers
    // use the same monotonic time base as the shared scan/cache owners.
    u64::try_from(Monotonic::ktime_get() / NSEC_PER_MSEC).unwrap_or_default()
}

fn fallback(net: &genl::Net, namespace: Namespace, ifindex: NonZeroU32) -> DiscoveryNetdev {
    if net.id() == namespace && net.netdev_exists(ifindex) {
        DiscoveryNetdev::Other
    } else {
        DiscoveryNetdev::Missing
    }
}

impl<P: ProfileSource, F, G> Core<P, F, G> {
    #[inline(never)]
    fn new(global: G, capacity: Capacities) -> Result<Self> {
        if capacity.reply_bytes < 512 {
            return Err(EINVAL);
        }
        let inventory = wireless_core::inventory(Generations::default(), capacity.inventory)?;
        // The C family bridge permits exactly one successful registration
        // per module lifetime, so this epoch cannot be reused in this module.
        let router = Router::new(
            NonZeroU64::MIN,
            global,
            Arena::allocate(capacity.devices, || DeviceSlot::EMPTY)?,
            Arena::allocate(capacity.work, || WorkSlot::EMPTY)?,
        )
        .map_err(|(e, _, _, _)| errno(e))?;
        let state = State {
            inventory,
            router,
            projections: Arena::allocate(capacity.inventory.0, || None)?,
        };
        Ok(Self {
            state: Arc::pin_init(
                kernel::new_mutex!(state, "wireless-production-core"),
                GFP_KERNEL,
            )?,
            commands_changed: Arc::pin_init(
                kernel::new_condvar!("wireless-command-join"),
                GFP_KERNEL,
            )?,
            class: native_wiphy::Class::register()?,
            reply_bytes: capacity.reply_bytes,
        })
    }

    fn output(&self) -> Result<Arena<u8>> {
        Arena::allocate(self.reply_bytes, || 0)
    }

    /// The actual frontend retains its own original Net reference for
    /// notifications and namespace moves. This binds its published profile
    /// to the matching namespace identity in the single inventory.
    pub(crate) fn reserve(
        &self,
        net: &genl::Net,
        profile: P,
        frontend: F,
    ) -> core::result::Result<WiphyId, (dispatch::Error, P, F)> {
        let mut state = self.state.lock();
        let State {
            inventory, router, ..
        } = &mut *state;
        router.reserve(&mut inventory.registry(), net.id(), profile, frontend)
    }

    pub(crate) fn preparing<T>(
        &self,
        id: WiphyId,
        operation: impl FnOnce(&mut F) -> T,
    ) -> dispatch::Result<T> {
        let mut state = self.state.lock();
        Ok(operation(state.router.preparing(id)?))
    }

    /// Inspect the original global policy while preparing the exact
    /// private frontend. Neither the global nor private owner can change
    /// until this callback returns. Do not execute hardware work here.
    pub(crate) fn preparing_with_global<T>(
        &self,
        id: WiphyId,
        prepare: impl FnOnce(&G, &mut F) -> T,
    ) -> dispatch::Result<T> {
        self.state.lock().router.preparing_with_global(id, prepare)
    }

    /// Lifecycle-only inspection also permits the original private owner.
    /// No dispatch, hardware operation or terminal receipt is admitted.
    pub(crate) fn inspect_retained<T>(
        &self,
        id: WiphyId,
        inspect: impl FnOnce(&mut F, native::Phase) -> T,
    ) -> dispatch::Result<T> {
        self.state.lock().router.inspect_retained(id, inspect)
    }

    pub(crate) fn publish(&self, id: WiphyId) -> dispatch::Result<()> {
        let phy = {
            let mut state = self.state.lock();
            let phy = state
                .projections
                .iter()
                .find_map(|slot| match slot {
                    Some(Projection::Registered(phy)) if phy.id() == id => Some(phy.clone()),
                    _ => None,
                })
                .ok_or(dispatch::Error::NO_DEVICE)?;
            let State {
                inventory, router, ..
            } = &mut *state;
            router.publish(&mut inventory.registry(), id)?;
            phy
        };
        // OpenWrt starts discovery from the actual ieee80211 add event.
        // Never send it for private preparation or hold the inventory
        // lock across the external device operation.
        phy.announce();
        Ok(())
    }

    /// Existing hardware ingress, netdev and control owners use this
    /// original frontend. The closure must not make a hardware callback or
    /// deliver netlink while holding the common serialization lock.
    pub(crate) fn live<T>(
        &self,
        id: WiphyId,
        operation: impl FnOnce(&mut F, &mut Registry<'_, P>) -> T,
    ) -> dispatch::Result<T> {
        let mut state = self.state.lock();
        let State {
            inventory, router, ..
        } = &mut *state;
        router.with_live(&mut inventory.registry(), id, operation)
    }

    /// Admit a new external administrative operation, not a joined
    /// internal callback. Quiescing forbids new external admission.
    pub(crate) fn admit<T>(
        &self,
        id: WiphyId,
        operation: impl FnOnce(&mut F, &mut Registry<'_, P>) -> T,
    ) -> dispatch::Result<T> {
        let mut state = self.state.lock();
        let State {
            inventory, router, ..
        } = &mut *state;
        router.with_admission(&mut inventory.registry(), id, operation)
    }

    /// Reject new packet ownership without consuming it on failed routing.
    pub(crate) fn live_owned<O, T>(
        &self,
        id: WiphyId,
        owner: O,
        operation: impl FnOnce(&mut F, &mut Registry<'_, P>, O) -> T,
    ) -> core::result::Result<T, (dispatch::Error, O)> {
        let mut state = self.state.lock();
        let State {
            inventory, router, ..
        } = &mut *state;
        router.with_live_owned(&mut inventory.registry(), id, owner, operation)
    }

    /// Completion ingress may join original closed owners; validate their
    /// actual native tickets before applying any completion.
    pub(crate) fn terminal<T>(
        &self,
        id: WiphyId,
        operation: impl FnOnce(&mut F, &mut Registry<'_, P>) -> T,
    ) -> dispatch::Result<T> {
        let mut state = self.state.lock();
        let State {
            inventory, router, ..
        } = &mut *state;
        router.with_terminal(&mut inventory.registry(), id, operation)
    }

    /// Terminal routing that preserves an original native owner even when
    /// the device lookup rejects it before invoking the callback.
    pub(crate) fn terminal_owned<O, T>(
        &self,
        id: WiphyId,
        owner: O,
        operation: impl FnOnce(&mut F, &mut Registry<'_, P>, O) -> T,
    ) -> core::result::Result<T, (dispatch::Error, O)> {
        let mut state = self.state.lock();
        let State {
            inventory, router, ..
        } = &mut *state;
        router.with_terminal_owned(&mut inventory.registry(), id, owner, operation)
    }

    /// Deliver an event from its original native owner. Allocation is before
    /// serialization; transport delivery is outside it. The exact frontend
    /// cannot retire before its native receipt is joined with the result.
    ///
    /// If rejoining fails, return the retained event work rather than
    /// discarding its receipt. A failed delivery is passed to the owner for
    /// retry/terminal disposition, not treated as an acknowledgement.
    pub(crate) fn notify<R, T>(
        &self,
        id: WiphyId,
        phase: native::EventPhase,
        publisher: genl::Publisher,
        net: Option<&genl::Net>,
        minimum_bytes: usize,
        prepare: impl FnOnce(
            &mut F,
            &mut Registry<'_, P>,
            replies::Encoding<'_>,
        ) -> dispatch::Result<(replies::Event, R)>,
        finish: impl FnOnce(&mut F, &mut Registry<'_, P>, R, dispatch::Result<()>) -> T,
    ) -> core::result::Result<T, NotificationError<R>> {
        let mut output =
            Arena::allocate(self.reply_bytes.max(minimum_bytes), || 0).map_err(|_| {
                NotificationError {
                    error: dispatch::Error::NO_MEMORY,
                    retained: None,
                    delivery: None,
                }
            })?;
        let work = {
            let mut state = self.state.lock();
            let State {
                inventory, router, ..
            } = &mut *state;
            router.reserve_event(
                &mut inventory.registry(),
                id,
                phase,
                genl::standalone_encoding(&mut output),
                prepare,
            )
        }
        .map_err(|error| NotificationError {
            error,
            retained: None,
            delivery: None,
        })?;
        let delivered = publisher.notify(net, work.event(), &output);
        let mut pending = Some(work);
        self.finish_notification(&mut pending, delivered, finish)
            .map_err(|error| NotificationError {
                error,
                retained: pending,
                delivery: Some(delivered),
            })
    }

    /// Rejoin an already delivered event without repeating publication.
    /// The caller retains the original event and transport result on error.
    pub(crate) fn finish_notification<R, T>(
        &self,
        pending: &mut Option<native::EventWork<R>>,
        delivered: dispatch::Result<()>,
        finish: impl FnOnce(&mut F, &mut Registry<'_, P>, R, dispatch::Result<()>) -> T,
    ) -> dispatch::Result<T> {
        let mut state = self.state.lock();
        let State {
            inventory, router, ..
        } = &mut *state;
        router.finish_event(
            &mut inventory.registry(),
            pending,
            |frontend, registry, receipt| finish(frontend, registry, receipt, delivered),
        )
    }

    pub(crate) fn close_registration(&self) {
        self.state.lock().router.close_registration();
    }

    pub(crate) fn empty(&self) -> bool {
        let state = self.state.lock();
        state.router.empty() && state.projections.iter().all(Option::is_none)
    }
}

impl<P: ProfileSource, F: Frontend<P, genl::RequestBuffer>, G> Core<P, F, G> {
    pub(crate) fn cancel(&self, id: WiphyId) -> dispatch::Result<(P, F)> {
        {
            let mut state = self.state.lock();
            let State {
                inventory, router, ..
            } = &mut *state;
            router.cancellation_ready::<P, genl::RequestBuffer>(&inventory.registry(), id)?;
        }
        self.detach_wiphy(id, Phase::Reserved)?;
        let mut state = self.state.lock();
        let State {
            inventory, router, ..
        } = &mut *state;
        let result = router.cancel::<P, genl::RequestBuffer>(&mut inventory.registry(), id)?;
        Self::clear_detached(&mut state.projections, id);
        Ok(result)
    }

    fn begin_pause(&self, id: WiphyId) -> dispatch::Result<native::Pause> {
        let mut state = self.state.lock();
        let State {
            inventory, router, ..
        } = &mut *state;
        router.begin_pause(&inventory.registry(), id)
    }

    fn finish_pause(&self, pause: native::Pause) -> dispatch::Result<()> {
        let mut state = self.state.lock();
        let State {
            inventory, router, ..
        } = &mut *state;
        router.finish_pause(&inventory.registry(), pause)
    }

    fn resume_internal(&self, pause: native::Pause) -> dispatch::Result<()> {
        let mut state = self.state.lock();
        let State {
            inventory, router, ..
        } = &mut *state;
        router.resume_internal(&inventory.registry(), pause)
    }

    fn unpause(&self, pause: native::Pause) -> dispatch::Result<()> {
        let mut state = self.state.lock();
        let State {
            inventory, router, ..
        } = &mut *state;
        router.unpause(&inventory.registry(), pause)
    }

    pub(crate) fn close(&self, id: WiphyId) -> dispatch::Result<()> {
        let mut state = self.state.lock();
        let State {
            inventory, router, ..
        } = &mut *state;
        router.close::<P, genl::RequestBuffer>(&mut inventory.registry(), id)
    }

    /// Join exactly the original accepted commands after frontend close.
    /// Call outside Port, RTNL, Core and hardware callback serialization.
    /// This wait releases Core so the actual completion can rejoin. It
    /// deliberately does not wait on terminal events before the native
    /// physical drain which may be responsible for producing them.
    pub(crate) fn join_commands(&self, id: WiphyId) -> dispatch::Result<()> {
        let mut state = self.state.lock();
        while state.router.commands_pending(id)? {
            self.commands_changed.wait(&mut state);
        }
        Ok(())
    }

    pub(crate) fn retire(&self, id: WiphyId) -> dispatch::Result<(P, F)> {
        {
            let mut state = self.state.lock();
            let State {
                inventory, router, ..
            } = &mut *state;
            router.retirement_ready::<P, genl::RequestBuffer>(&inventory.registry(), id)?;
        }
        self.detach_wiphy(id, Phase::Closing)?;
        let mut state = self.state.lock();
        let State {
            inventory, router, ..
        } = &mut *state;
        let result = router.retire::<P, genl::RequestBuffer>(&mut inventory.registry(), id)?;
        Self::clear_detached(&mut state.projections, id);
        Ok(result)
    }
}

/// An owned native multipart cursor retaining only a shared state reference
/// and exact IDs. No borrowed frontend, request or namespace pointer
/// survives the original callback. The kernel retains the request namespace.
struct Cursor<P, F, G> {
    core: Core<P, F, G>,
    position: native::Cursor,
    output: Arena<u8>,
}

impl<P, F, G> genl::Dump for Cursor<P, F, G>
where
    P: ProfileSource + Send + 'static,
    F: Frontend<P, genl::RequestBuffer> + Send + 'static,
    G: GlobalControl<P, genl::RequestBuffer, F> + Send + 'static,
{
    fn emit(&mut self, writer: &mut genl::Writer<'_>) -> dispatch::Result<genl::Progress> {
        let mut committed = false;
        loop {
            let result = {
                let mut state = self.core.state.lock();
                let State {
                    inventory, router, ..
                } = &mut *state;
                let registry = inventory.registry();
                let encoding = writer.encoding(&mut self.output);
                // Append copies into the already allocated original skb.
                // No netlink send or external frontend call occurs here.
                router.next_dump::<P, genl::RequestBuffer>(
                    &registry,
                    &mut self.position,
                    now_ms(),
                    encoding,
                    |payload| writer.append(payload),
                )
            };
            match result {
                Ok(DumpProgress::Record) => committed = true,
                Ok(DumpProgress::Complete) => return Ok(genl::Progress::Complete),
                Ok(DumpProgress::Interrupted) => {
                    writer.interrupt();
                    return Ok(genl::Progress::Complete);
                }
                Err(error) if error == dispatch::Error::MESSAGE_SIZE && committed => {
                    return Ok(genl::Progress::More);
                }
                Err(error) => return Err(error),
            }
        }
    }
}

struct Handler<P, F, G> {
    core: Core<P, F, G>,
}

impl<P, F, G> Handler<P, F, G>
where
    P: ProfileSource + Send + 'static,
    F: Frontend<P, genl::RequestBuffer> + Send + 'static,
    G: GlobalControl<P, genl::RequestBuffer, F> + Send + 'static,
{
    // Keep decode/reservation and unlocked hardware execution in separate
    // kernel stack frames. The native operation may contain a large
    // decoded command even if the driver retains only compact work.
    #[inline(never)]
    fn reserve_request(
        &self,
        net: &genl::Net,
        input: native::Input<'_, genl::RequestBuffer>,
        output: replies::Encoding<'_>,
    ) -> dispatch::Result<native::Dispatched<F::Work>> {
        let mut state = self.core.state.lock();
        let State {
            inventory, router, ..
        } = &mut *state;
        router.dispatch(
            &mut inventory.registry(),
            input,
            &|namespace, ifindex| fallback(net, namespace, ifindex),
            output,
        )
    }
}

impl<P, F, G> Handler<P, F, G>
where
    P: ProfileSource + Send + 'static,
    F: Frontend<P, genl::RequestBuffer> + Send + 'static,
    G: GlobalControl<P, genl::RequestBuffer, F> + Send + 'static,
{
    // Physical execution and completion may each hold substantial owned
    // state. Do not retain their stack temporaries in the netlink decode
    // and reservation frame.
    #[inline(never)]
    fn execute_reserved(
        &self,
        work: native::Work<F::Work>,
        publisher: genl::Publisher,
        output: &mut [u8],
    ) -> dispatch::Result<Response>
    where
        F::Work: Execute<Completion = F::Completion>,
    {
        let mut result = Some(work.owner.execute(publisher));
        let response = {
            let mut state = self.core.state.lock();
            let State {
                inventory, router, ..
            } = &mut *state;
            let response = router.complete::<P, genl::RequestBuffer>(
                &mut inventory.registry(),
                work.ticket,
                &mut result,
                genl::standalone_encoding(output),
            );
            // Wake after the exact flight is released, with the
            // same serialization used by join_commands.
            self.core.commands_changed.notify_all();
            response
        };
        drop(result);
        response
    }

    #[inline(never)]
    fn execute_rename(
        &self,
        ticket: Rename,
        request: &genl::Request<'_>,
        net: &genl::Net,
        input: native::Input<'_, genl::RequestBuffer>,
        output: replies::Encoding<'_>,
    ) -> dispatch::Result<native::Dispatched<F::Work>> {
        // Like Linux, notification allocation is best effort. The physical
        // name is committed only on successful device_rename.
        let mut event_buffer = self.core.output().ok();
        let result = self.core.wiphy(ticket.id()).and_then(|phy| {
            phy.rename(ticket)
                .map_err(|e| dispatch::Error::platform(e.to_errno()))
        });
        let (event, continuation) = {
            let mut state = self.core.state.lock();
            let State {
                inventory, router, ..
            } = &mut *state;
            let mut registry = inventory.registry();
            registry.finish_rename(ticket, result.is_ok())?;
            result?;
            let event = event_buffer.as_mut().and_then(|buffer| {
                router
                    .rename_event::<P, genl::RequestBuffer>(
                        &registry,
                        net.id(),
                        ticket.id(),
                        genl::standalone_encoding(buffer),
                    )
                    .ok()
            });
            let continuation = router.dispatch_after_rename(
                &mut registry,
                input,
                &|ns, ifindex| fallback(net, ns, ifindex),
                output,
                ticket,
            );
            (event, continuation)
        };
        // Name notification is delivered even if remaining driver parameters
        // fail, as in the pinned Linux SET_WIPHY handler.
        if let (Some(event), Some(buffer)) = (event, event_buffer) {
            let _ = request.publisher().notify(Some(net), event, &buffer);
        }
        self.core
            .state
            .lock()
            .inventory
            .registry()
            .complete_rename_notification(ticket)?;
        continuation
    }
}

impl<P, F, G> genl::Handler for Handler<P, F, G>
where
    P: ProfileSource + Send + 'static,
    F: Frontend<P, genl::RequestBuffer> + Send + 'static,
    G: GlobalControl<P, genl::RequestBuffer, F> + Send + 'static,
    F::Work: Execute<Completion = F::Completion>,
{
    type Cursor = Cursor<P, F, G>;

    fn request(
        &self,
        request: &genl::Request<'_>,
        scratch: &mut genl::Scratch,
    ) -> dispatch::Result<Option<NonZeroU64>> {
        // Retain original bytes and namespace once, before entering the
        // common state lock. No payload or credential copies in native
        // owner reservation. Retained storage is erased when retired.
        let (transport, buffer) = request.retain()?;
        let net = request.namespace();
        let mut retained = Some(buffer);
        let mut output = self.core.output().map_err(|_| dispatch::Error::NO_MEMORY)?;
        let mut accepted = self.reserve_request(
            &net,
            native::Input {
                transport,
                payload: request.payload(),
                retained: &mut retained,
                index: scratch.index_mut(),
            },
            genl::standalone_encoding(&mut output),
        )?;
        request.warning(accepted.warning);
        if let DispatchResult::Rename(ticket) = &accepted.result {
            accepted = self.execute_rename(
                *ticket,
                request,
                &net,
                native::Input {
                    transport,
                    payload: request.payload(),
                    retained: &mut retained,
                    index: scratch.index_mut(),
                },
                genl::standalone_encoding(&mut output),
            )?;
        }
        // Any still-unclaimed request storage retires outside the lock.
        drop(retained);
        let response = match accepted.result {
            DispatchResult::Rename(_) => return Err(dispatch::Error::PROTOCOL),
            DispatchResult::Respond(response) => response,
            DispatchResult::Execute(work) => {
                self.execute_reserved(work, request.publisher(), &mut output)?
            }
        };
        match response {
            Response::Ack => Ok(None),
            Response::Notify(event) => {
                // Global policy has already committed. As with Linux
                // regulatory multicast, absence of listeners or failure to
                // allocate the notification does not undo that change.
                let _ = request.publisher().notify(None, event, &output);
                Ok(None)
            }
            Response::Cookie(cookie) => Ok(Some(cookie)),
            Response::FrameCookie(cookie) => {
                let length = dispatch::replies::frame_cookie(
                    cookie,
                    genl::standalone_encoding(&mut output),
                )?;
                request.reply(output.get(..length).ok_or(dispatch::Error::MESSAGE_SIZE)?)?;
                Ok(None)
            }
            Response::Reply(length) => {
                request.reply(output.get(..length).ok_or(dispatch::Error::MESSAGE_SIZE)?)?;
                Ok(None)
            }
        }
    }

    fn start(
        &self,
        request: &genl::Request<'_>,
        scratch: &mut genl::Scratch,
    ) -> dispatch::Result<KBox<Self::Cursor>> {
        let net = request.namespace();
        let output = self.core.output().map_err(|_| dispatch::Error::NO_MEMORY)?;
        let (position, warning) = {
            let mut state = self.core.state.lock();
            let State {
                inventory, router, ..
            } = &mut *state;
            router.start_dump::<P, genl::RequestBuffer>(
                &inventory.registry(),
                request.transport(),
                request.payload(),
                scratch.index_mut(),
                &|namespace, ifindex| fallback(&net, namespace, ifindex),
            )?
        };
        request.warning(warning);
        KBox::new(
            Cursor {
                core: self.core.clone(),
                position,
                output,
            },
            GFP_KERNEL,
        )
        .map_err(|_| dispatch::Error::NO_MEMORY)
    }

    fn closed(&self, socket: Socket) {
        let mut state = self.core.state.lock();
        let State {
            inventory, router, ..
        } = &mut *state;
        router.socket_closed::<P, genl::RequestBuffer>(&mut inventory.registry(), socket);
    }
}

/// Sole family registration. Module initialization constructs this before
/// registering either bus driver. Module teardown closes both driver
/// registrations and joins all original frontends before dropping this.
/// Drivers must retain their module pins through every outstanding owner.
pub(crate) struct Registration<P, F, G>
where
    P: ProfileSource + Send + 'static,
    F: Frontend<P, genl::RequestBuffer> + Send + 'static,
    G: GlobalControl<P, genl::RequestBuffer, F> + Send + 'static,
    F::Work: Execute<Completion = F::Completion>,
{
    family: genl::Registered<Handler<P, F, G>>,
}

impl<P, F, G> Registration<P, F, G>
where
    P: ProfileSource + Send + 'static,
    F: Frontend<P, genl::RequestBuffer> + Send + 'static,
    G: GlobalControl<P, genl::RequestBuffer, F> + Send + 'static,
    F::Work: Execute<Completion = F::Completion>,
{
    #[inline(never)]
    pub(crate) fn register(global: G, capacity: Capacities) -> Result<Self> {
        let core = Core::new(global, capacity)?;
        let family = genl::Registered::register(KBox::new(Handler { core }, GFP_KERNEL)?)?;
        Ok(Self { family })
    }

    pub(crate) fn core(&self) -> Core<P, F, G> {
        self.family.handler().core.clone()
    }
    pub(crate) fn publisher(&self) -> genl::Publisher {
        self.family.publisher()
    }
}

impl<P, F, G> Drop for Registration<P, F, G>
where
    P: ProfileSource + Send + 'static,
    F: Frontend<P, genl::RequestBuffer> + Send + 'static,
    G: GlobalControl<P, genl::RequestBuffer, F> + Send + 'static,
    F::Work: Execute<Completion = F::Completion>,
{
    fn drop(&mut self) {
        let core = &self.family.handler().core;
        core.close_registration();
        if !core.empty() {
            // The driver module pins and the required bus teardown order
            // must prevent this condition on production paths.
            pr_err!("wireless-redox: family teardown with retained device owners\n");
        }
        // Registered's destructor closes publication and joins the
        // generic-netlink and socket-release callbacks before releasing
        // its owner. Any cursor owns an independent Arc to closed state.
    }
}

impl<P: ProfileSource, F, G> Core<P, F, G> {
    /// Project the exact original private wiphy into the Linux device class.
    /// No kernel device operation executes with the inventory lock held.
    ///
    /// SAFETY: parent is the actual live Linux physical device, retained
    /// through registration. All calls execute outside RTNL and HIF locks.
    pub(crate) unsafe fn attach_wiphy(
        &self,
        id: WiphyId,
        net: &genl::Net,
        parent: NonNull<c_void>,
        name: Option<&[u8]>,
        addresses: native_wiphy::Addresses<'_>,
    ) -> dispatch::Result<()> {
        let (slot, name) = {
            let mut state = self.state.lock();
            let State {
                inventory,
                router,
                projections,
                ..
            } = &mut *state;
            // Private rollback closes the actual frontend before the
            // inventory reservation is released. Do not start a late attach.
            router.preparing(id)?;
            let mut registry = inventory.registry();
            registry.reserved_wiphy_name(net.id(), id)?;
            if projections.iter().flatten().any(|p| p.id() == id) {
                return Err(dispatch::Error::BUSY);
            }
            let slot = projections
                .iter()
                .position(Option::is_none)
                .ok_or(dispatch::Error::NO_SPACE)?;
            if let Some(name) = name {
                registry.name_reserved_wiphy(id, name)?;
            }
            let name = registry.reserved_wiphy_name(net.id(), id)?;
            projections[slot] = Some(Projection::Adding(id));
            (slot, name)
        };
        // SAFETY: parent is the original live device and the pending
        // slot holds the exact name/identity until this call returns.
        let result = unsafe {
            native_wiphy::Registered::register(self.class.clone(), net, parent, id, name, addresses)
        };
        let mut state = self.state.lock();
        // Only this operation can replace the Adding slot. Cancel/retire
        // refuse to remove a transition that has not joined.
        match result {
            Ok(phy) => {
                state.projections[slot] = Some(Projection::Registered(phy));
                Ok(())
            }
            Err(error) => {
                state.projections[slot] = None;
                Err(dispatch::Error::platform(error.to_errno()))
            }
        }
    }

    /// Retain the actual registered wiphy for a native netdev child.
    /// A closed or retired inventory cannot admit a new child.
    pub(crate) fn wiphy(&self, id: WiphyId) -> dispatch::Result<Arc<native_wiphy::Registered>> {
        let mut state = self.state.lock();
        if !state.inventory.registry().wiphy_live(id) {
            return Err(dispatch::Error::NO_DEVICE);
        }
        state
            .projections
            .iter()
            .find_map(|p| match p {
                Some(Projection::Registered(phy)) if phy.id() == id => Some(phy.clone()),
                _ => None,
            })
            .ok_or(dispatch::Error::NO_DEVICE)
    }

    fn detach_wiphy(&self, id: WiphyId, phase: Phase) -> dispatch::Result<()> {
        let (slot, phy) = {
            let mut state = self.state.lock();
            let State {
                inventory,
                projections,
                ..
            } = &mut *state;
            inventory.registry().wiphy_detachable(id, phase)?;
            let Some(slot) = projections
                .iter()
                .position(|p| p.as_ref().is_some_and(|p| p.id() == id))
            else {
                let slot = projections
                    .iter()
                    .position(Option::is_none)
                    .ok_or(dispatch::Error::NO_SPACE)?;
                projections[slot] = Some(Projection::Detached(id));
                return Ok(());
            };
            let phy = match &projections[slot] {
                Some(Projection::Registered(phy)) => phy.clone(),
                Some(Projection::Detached(_)) => return Ok(()),
                _ => return Err(dispatch::Error::BUSY),
            };
            projections[slot] = Some(Projection::Removing(id));
            (slot, phy)
        };
        let result = phy.unregister();
        let mut state = self.state.lock();
        match result {
            Ok(()) => {
                // Keep both the canonical name and tombstone reserved until
                // the original logical registration has joined retirement.
                state.projections[slot] = Some(Projection::Detached(id));
                Ok(())
            }
            Err(error) => {
                state.projections[slot] = Some(Projection::Registered(phy));
                Err(dispatch::Error::platform(error.to_errno()))
            }
        }
    }

    fn clear_detached(projections: &mut [Option<Projection>], id: WiphyId) {
        if let Some(slot) = projections
            .iter_mut()
            .find(|p| matches!(p, Some(Projection::Detached(owner)) if *owner == id))
        {
            *slot = None;
        }
    }
}
