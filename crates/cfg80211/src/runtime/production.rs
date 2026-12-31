// SPDX-License-Identifier: GPL-2.0-only
//! Shared native production registration, routing and work ownership.
//!
//! The platform serializes this authority with the one native inventory.
//! Hardware operations execute only after unlocking. Frontends own their
//! actual MLME, scan, key, AP, RF and packet state; the router owns neither
//! shadow connection state nor a second inventory.

mod discovery;
mod route;

use crate::{
    dispatch::{
        self, ApState, Command, DiscoveryNetdev, Error, InterfaceState, Limits, LinkTarget,
        Operation, Policy, Result, ScanChannel, Socket, Target, replies,
    },
    inventory::{InterfaceId, InterfaceView, Namespace, ProfileSource, Registry, Rename, WiphyId},
    nl80211::decoder::{Diagnostic, INDEX_LEN},
    runtime::connection::Transport,
};
use core::{
    num::{NonZeroU32, NonZeroU64},
    ops::DerefMut,
};
use route::{Destination, destination};

pub use discovery::{Cursor, DumpProgress};

/// A synchronous netlink result. Reply bytes already reside in the caller's
/// private output allocation; cookie means actual accepted ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Response {
    /// Successful command with no payload.
    Ack,
    /// Length of one complete encoded native netlink payload.
    Reply(usize),
    /// Accepted original control-port TX cookie, returned in the ACK.
    Cookie(NonZeroU64),
    /// Accepted original management TX cookie, returned in a FRAME reply.
    FrameCookie(NonZeroU64),
    /// Committed global regulatory change. The encoded notification in
    /// the original output buffer is delivered outside shared Core.
    Notify(replies::Event),
}

/// Exact original borrowed request and its optional retained allocation.
/// The retained bytes, when supplied, must equal the original input.
pub struct Input<'a, B> {
    /// Trusted sender and original flags/features.
    pub transport: Transport,
    /// Original borrowed payload.
    pub payload: &'a [u8],
    /// Original retained allocation; a frontend transfers it only on
    /// accepted ownership. No variable-sized request fields escape by borrow.
    pub retained: &'a mut Option<B>,
    /// Original decoder scratch.
    pub index: &'a mut [u32; INDEX_LEN],
}
impl<B> core::fmt::Debug for Input<'_, B> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Input")
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

/// Reserve result from an actual native owner.
#[derive(Debug)]
pub enum Accepted<W> {
    /// Completed synchronously by the native owner.
    Respond(Response),
    /// Reserved work to execute outside the common serialization lock.
    Execute(W),
}

/// A checked command passed to its single original native owner.
pub struct Reservation<'a, 'b, B> {
    /// Exact checked command; all borrowed fields expire on return.
    command: &'b Command<'a>,
    payload: &'a [u8],
    /// Original transport facts for retaining an asynchronous request.
    transport: Transport,
    /// Original immutable owned buffer, if needed by the actual owner.
    retained: &'b mut Option<B>,
    /// Decoder scratch for the existing runtime connection/scan owners.
    pub index: &'b mut [u32; INDEX_LEN],
    /// Private response buffer, encoded with the actual transport alignment.
    pub output: replies::Encoding<'b>,
}
impl<'a, B> Reservation<'a, '_, B> {
    /// Borrow the exact decoded operation.
    #[must_use = "dispatch the original qualified operation"]
    pub const fn command(&self) -> &Command<'a> {
        self.command
    }

    /// Trusted sender context and transport facts.
    #[must_use = "retain the original sender and namespace"]
    pub const fn transport(&self) -> Transport {
        self.transport
    }

    /// Transfer the exact immutable original request allocation, if retained.
    /// Only call after successfully reserving its receiving owner.
    #[must_use = "join the original accepted request with its terminal owner"]
    pub const fn take_buffer(&mut self) -> Option<B> {
        self.retained.take()
    }
}

impl<B: AsRef<[u8]>> Reservation<'_, '_, B> {
    /// Return the original request after a downstream native owner refused
    /// admission. Retire the unused allocation outside shared serialization.
    /// # Errors
    /// The slot is occupied or the supplied bytes are not the original.
    pub fn restore_buffer(&mut self, buffer: B) -> core::result::Result<(), (Error, B)> {
        if self.retained.is_some() || buffer.as_ref() != self.payload {
            return Err((Error::INVALID, buffer));
        }
        *self.retained = Some(buffer);
        Ok(())
    }

    /// Move the original checked connection request into the existing MLME
    /// request owner without repeating dispatch or copying credentials.
    /// # Errors
    /// Wrong command or no retained allocation.
    pub fn connection_request(&mut self) -> Result<super::connection::Request<B>> {
        super::connection::Request::from_checked(self.retained, self.transport, self.command)
    }

    /// Move the original checked AP start, update or stop request into the
    /// physical work owner without copying beacon or credential storage.
    ///
    /// # Errors
    /// Wrong command or no matching retained allocation.
    pub fn ap_request(&mut self) -> Result<super::ap::Request<B>> {
        super::ap::Request::from_checked(self.retained, self.payload, self.transport, self.command)
    }

    /// Transfer the exact original checked control-port request after native
    /// station qualification. The owner can allocate its skb outside Core.
    ///
    /// # Errors
    /// Wrong command, missing retained allocation or inconsistent selection.
    pub fn control_port_request<L: Copy>(
        &mut self,
        qualified: super::control_port::Transmit<'_, L>,
    ) -> Result<super::control_port::Request<B, L>> {
        super::control_port::Request::retain(self.retained, self.payload, self.command, qualified)
    }

    /// Move the original checked scan request and caller-owned frequency
    /// storage into the existing scan plan. On rejection neither moves.
    /// # Errors
    /// Wrong command, missing resources or insufficient qualified channels.
    pub fn scan_plan<F: AsRef<[u32]> + AsMut<[u32]>>(
        &mut self,
        frequencies: &mut Option<F>,
        policy: &impl Policy,
    ) -> Result<super::scan::Plan<B, F>> {
        super::scan::Plan::from_checked(
            self.retained,
            frequencies,
            self.transport,
            self.command,
            policy,
        )
    }
}

impl<B> core::fmt::Debug for Reservation<'_, '_, B> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Reservation")
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

/// Global or per-device native control owner.
///
/// Reservation runs under shared serialization and may reserve only real
/// native owners. Execute outside that lock; complete consumes the actual
/// execution result, not a synthetic firmware acknowledgement. Asynchronous
/// physical operations retain their existing typed tickets in the frontend.
pub trait Control<P: ProfileSource, B>: Policy {
    /// Owned hardware submission or other work to perform outside the lock.
    type Work;
    /// Original result/resources from that work.
    type Completion;

    /// Reserve against original native state, transferring any retained
    /// request only on success.
    /// # Errors
    /// Existing inventory, resource or native operation rejection.
    fn reserve(
        &mut self,
        registry: &mut Registry<'_, P>,
        request: Reservation<'_, '_, B>,
    ) -> Result<Accepted<Self::Work>>;

    /// Complete the exact original submission. Hardware ACK/terminal events
    /// still advance the actual MLME/scan/key/AP and packet owner separately.
    /// # Errors
    /// Actual execution failure or owner rejection.
    fn complete(
        &mut self,
        registry: &mut Registry<'_, P>,
        completion: Self::Completion,
        output: replies::Encoding<'_>,
    ) -> Result<Response>;

    /// Close only resources of this exact socket incarnation using the actual
    /// native owners. Any resulting physical work must remain owned by the
    /// original frontend's work queue. No blocking driver call under the lock.
    fn socket_closed(&mut self, registry: &mut Registry<'_, P>, socket: Socket);
}

/// Module-wide command capability, independent of any physical radio.
pub trait GlobalPolicy {
    /// Whether this global owner implements the command.
    fn supports_global(&self, command: u8) -> bool;
}

/// No global mutation or regulatory domain implemented by this module.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoGlobal;

impl GlobalPolicy for NoGlobal {
    fn supports_global(&self, _: u8) -> bool {
        false
    }
}

impl<P: ProfileSource, B, F: Frontend<P, B>> GlobalControl<P, B, F> for NoGlobal {
    fn reserve(
        &mut self,
        _: &mut Registry<'_, P>,
        _: GlobalDevices<'_, F>,
        _: Reservation<'_, '_, B>,
    ) -> Result<Accepted<F::Work>> {
        Err(Error::UNSUPPORTED)
    }

    fn complete(
        &mut self,
        _: &mut Registry<'_, P>,
        _: GlobalDevices<'_, F>,
        _: F::Completion,
        _: replies::Encoding<'_>,
    ) -> Result<Response> {
        Err(Error::STALE)
    }

    fn socket_closed(&mut self, _: &mut Registry<'_, P>, _: GlobalDevices<'_, F>, _: Socket) {}
}

/// The original module-wide owner.
///
/// Unlike per-device control, global regulation may affect every physical frontend, across namespaces.
/// Borrow the actual router slots under the same serialization as the
/// inventory. No second registration list is maintained.
///
/// A global work item may prepare module-wide data outside the lock.
/// It must not retain an individual device's hardware work outside its
/// original per-device lifetime gate. Re-enter the actual frontend at
/// completion; enqueue device-specific work on that frontend's own
/// joined queue. This permits add/remove while global preparation runs.
pub trait GlobalControl<P: ProfileSource, B, F: Frontend<P, B>>: GlobalPolicy {
    /// Reserve an original global request.
    /// # Errors
    /// Global request rejection or insufficient resources.
    fn reserve(
        &mut self,
        registry: &mut Registry<'_, P>,
        devices: GlobalDevices<'_, F>,
        request: Reservation<'_, '_, B>,
    ) -> Result<Accepted<F::Work>>;

    /// Complete global work against the CURRENT original frontend set.
    /// Before publishing a changed regulatory snapshot, revoke obsolete
    /// grants and queue the actual affected radio owners.
    /// # Errors
    /// Failed execution or global owner rejection.
    fn complete(
        &mut self,
        registry: &mut Registry<'_, P>,
        devices: GlobalDevices<'_, F>,
        completion: F::Completion,
        output: replies::Encoding<'_>,
    ) -> Result<Response>;

    /// Full non-reused revision of the actual global regulatory owner.
    /// None means this owner does not implement regulatory queries.
    fn regulatory_revision(&self) -> Option<u64> {
        None
    }

    /// Actual global domain, borrowed from the global regulatory owner.
    /// Domain changes must advance the global regulatory revision.
    /// # Errors
    /// Stale or unavailable regulatory state.
    fn regulatory_domain(&self) -> Result<Option<replies::RegDomain<'_>>> {
        Ok(None)
    }

    /// Release global state owned by the exact original socket, including
    /// environment hints. Device-specific releases have already run.
    fn socket_closed(
        &mut self,
        registry: &mut Registry<'_, P>,
        devices: GlobalDevices<'_, F>,
        socket: Socket,
    );
}

/// Borrow of the actual retained frontend slots, not a copied inventory.
/// Reserved frontends may need the new policy before publication; closing
/// ones may revoke state but must never acquire new admission.
#[derive(Debug)]
pub struct GlobalDevices<'a, F>(&'a mut [DeviceSlot<F>]);

impl<F> GlobalDevices<'_, F> {
    /// Inspect every original frontend regardless of namespace or phase.
    pub fn iter(&self) -> impl Iterator<Item = (WiphyId, Phase, &F)> {
        self.0
            .iter()
            .filter_map(|slot| slot.0.as_ref().map(|d| (d.id, d.phase, &d.frontend)))
    }

    /// Revoke or install policy on the actual original owners. The shared
    /// inventory and all device slots remain serialized during this borrow.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (WiphyId, Phase, &mut F)> {
        self.0
            .iter_mut()
            .filter_map(|slot| slot.0.as_mut().map(|d| (d.id, d.phase, &mut d.frontend)))
    }
}

/// Actual device-owned discovery metadata.
#[derive(Clone, Copy, Debug)]
pub struct WiphyReport<'a> {
    /// Qualified band/channel/rate/capability data.
    pub bands: &'a [replies::Band<'a>],
}

/// Device-specific frontend for the shared native runtime.
///
/// Both hardware families implement this contract over their original
/// owners; no C cfg80211 object or duplicate logical association is needed.
/// The common router owns selection and discovery encoding.
pub trait Frontend<P: ProfileSource, B>: Control<P, B> {
    /// Borrow actual published metadata for the exact registered wiphy.
    /// The callback cannot retain views: frontends may assemble nested
    /// borrowed band/PHY slices from their original owned storage locally.
    /// No hardware access or sleepable registration under shared Core.
    /// # Errors
    /// Invalid or unavailable report, or the consumer's original error.
    fn with_wiphy_report<R>(&self, consume: impl FnOnce(WiphyReport<'_>) -> Result<R>)
    -> Result<R>;
    /// Actual interface report, using the provided canonical inventory view.
    /// # Errors
    /// Missing original interface or inconsistent frontend state.
    fn interface_report(
        &self,
        view: InterfaceView,
        generation: u32,
    ) -> Result<replies::Interface<'_>>;
    /// Generation of the original BSS cache, if supported.
    fn scan_generation(&self) -> Option<u32>;
    /// Select the next real BSS cache record for this exact interface.
    /// # Errors
    /// Unavailable cache or foreign interface.
    fn next_bss(
        &self,
        view: InterfaceView,
        after: Option<dispatch::bss::Id>,
        now_ms: u64,
    ) -> Result<Option<replies::ScanResult<'_>>>;

    /// Actual private regulatory state of this frontend. A device without
    /// a private domain inherits the global owner, unless self-managed.
    /// Changes must advance `registry.discovery_changed()`.
    /// # Errors
    /// Stale or unavailable regulatory state.
    fn private_regulatory_domain(&self) -> Result<PrivateRegulatory<'_>> {
        Ok(PrivateRegulatory::Inherited)
    }

    /// Full non-reused membership revision of the original peer owner.
    /// None means no station snapshot source. Statistics updates do not change
    /// membership; peer creation, removal and replacement must advance it.
    fn station_revision(&self, _view: InterfaceView) -> Option<u64> {
        None
    }

    /// Borrow the requested original peer or the next peer after the
    /// stable incarnation cursor. The callback may borrow locally assembled
    /// rate fields without retaining them or allocating a shadow inventory.
    ///
    /// # Errors
    /// Unsupported query, stale original owner, or the consumer's error.
    fn with_station<R>(
        &self,
        _view: InterfaceView,
        _selection: StationSelection,
        _consume: impl FnOnce(Option<StationRecord<'_>>) -> Result<R>,
    ) -> Result<R> {
        Err(Error::UNSUPPORTED)
    }

    /// Close all frontend producers to new work. Native ownership and
    /// pending completions remain retained until actual drainage.
    fn close(&mut self, registry: &mut Registry<'_, P>, id: WiphyId);
    /// All original frontend work, callbacks, interfaces, BSS holds and
    /// hardware operations have actually drained; never infer from timeout.
    fn drained(&self) -> bool;
}

/// Regulatory ownership of one live frontend.
#[derive(Clone, Copy, Debug)]
pub enum PrivateRegulatory<'a> {
    /// This device uses the original global domain.
    Inherited,
    /// This device owns a private domain.
    Private(replies::RegDomain<'a>),
    /// Self-managed device has not yet supplied its required private domain.
    SelfManagedUnavailable,
}

/// Selection within the original interface's peer inventory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StationSelection {
    /// Exact peer MAC address.
    Address([u8; 6]),
    /// Next peer after an original incarnation; None starts enumeration.
    Next(Option<NonZeroU64>),
}

impl StationSelection {
    /// Whether an original peer matches the requested address or cursor.
    #[must_use = "Filter the exact original peer before encoding its station report"]
    pub fn matches(self, incarnation: NonZeroU64, address: [u8; 6]) -> bool {
        match self {
            Self::Address(peer) => address == peer,
            Self::Next(after) => after.is_none_or(|id| incarnation > id),
        }
    }
}

/// Original peer-incarnation and its current measurements.
#[derive(Clone, Copy, Debug)]
pub struct StationRecord<'a> {
    /// Non-reused identity from the actual peer owner.
    pub incarnation: NonZeroU64,
    /// Current qualified station report.
    pub report: replies::Station<'a>,
}

/// Distinct physical frontend admission state (not interface activity).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// Private preparation; no dispatch or terminal event admission.
    Reserved,
    /// Failed private preparation is closing; no publication is possible.
    PrivateClosing,
    /// The original frontend is published and accepting live work.
    Live,
    /// External admission is closed, but original internal producers
    /// can still finish while the platform joins them.
    Quiescing(Pause),
    /// Temporarily closed to new live work; the original frontend,
    /// inventory and terminal receipts remain published and retained.
    Paused(Pause),
    /// New admission is closed; original terminal work remains.
    Closing,
}

impl Phase {
    /// Neither the initial preparation nor its rollback may publish an
    /// event or accept a userspace request.
    #[must_use = "prevent publication or request admission before commit"]
    pub const fn is_private(self) -> bool {
        matches!(self, Self::Reserved | Self::PrivateClosing)
    }

    const fn published(self) -> bool {
        matches!(self, Self::Live | Self::Quiescing(_) | Self::Paused(_))
    }
}

/// Exact reversible admission closure, independent of physical suspension.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "retain the original pause receipt through resume or teardown"]
pub struct Pause {
    epoch: NonZeroU64,
    serial: NonZeroU64,
    id: WiphyId,
}

impl Pause {
    /// Original retained wiphy.
    #[must_use = "retain the original wiphy identity"]
    pub const fn id(self) -> WiphyId {
        self.id
    }
}

#[derive(Debug)]
struct Device<F> {
    id: WiphyId,
    frontend: F,
    phase: Phase,
}

/// Caller-allocated slot retaining the original frontend until drainage.
#[derive(Debug)]
pub struct DeviceSlot<F>(Option<Device<F>>);

impl<F> DeviceSlot<F> {
    /// Empty frontend slot.
    pub const EMPTY: Self = Self(None);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Purpose {
    Dispatch,
    Event,
}

/// Whether a notification arises from live admission or joins a closing
/// producer. Terminal notifications remain possible after ingress closes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventPhase {
    /// Newly admitted event from a live registration.
    Live,
    /// Original retained terminal event, including while closing.
    Terminal,
}

/// An encoded event and its exact original owner receipt. The caller
/// keeps the output allocation until physical delivery has returned.
#[derive(Debug)]
#[must_use = "deliver or cancel this event and join its original receipt"]
pub struct EventWork<R> {
    ticket: Ticket,
    event: replies::Event,
    receipt: R,
}

impl<R> EventWork<R> {
    /// Original encoded payload extent and qualified destination.
    #[must_use = "publish only the original encoded event"]
    pub const fn event(&self) -> replies::Event {
        self.event
    }
}

/// Exact command execution identity. The actual firmware/packet receipts
/// belong to the frontend; this ticket fences dispatch work and teardown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    epoch: NonZeroU64,
    serial: NonZeroU64,
    slot: usize,
    destination: Destination,
    purpose: Purpose,
}

impl Ticket {
    /// Original frontend or global owner.
    #[must_use = "route completion to the original owner"]
    pub const fn wiphy(self) -> Option<WiphyId> {
        match self.destination {
            Destination::Frontend(id) => Some(id),
            _ => None,
        }
    }
}

/// Caller-allocated in-flight dispatch work slot.
#[derive(Debug)]
pub struct WorkSlot(Option<Ticket>);

impl WorkSlot {
    /// Empty execution slot.
    pub const EMPTY: Self = Self(None);
}

/// Owned execution work and exact receipt.
#[derive(Debug)]
#[must_use = "execute or definitively cancel the original reserved work and complete its ticket"]
pub struct Work<W> {
    /// Exact dispatch work identity.
    pub ticket: Ticket,
    /// Original reserved physical work.
    pub owner: W,
}

/// Common router dispatch, including physical name projection work.
#[derive(Debug)]
pub enum DispatchResult<W> {
    /// A synchronous native response.
    Respond(Response),
    /// Exact original driver work.
    Execute(Work<W>),
    /// Original common wiphy rename to execute outside serialization.
    Rename(Rename),
}

/// Common dispatch result with original decoder diagnostic.
#[derive(Debug)]
pub struct Dispatched<W> {
    /// Warning to preserve on the original extack.
    pub warning: Option<Diagnostic>,
    /// Accepted synchronous result or owned execution.
    pub result: DispatchResult<W>,
}

/// One global router, with no allocation or hardware-specific state copy.
#[derive(Debug)]
pub struct Router<F, G, S, Q> {
    devices: S,
    flights: Q,
    global: G,
    epoch: NonZeroU64,
    serial: u64,
    closed: bool,
    kind: core::marker::PhantomData<F>,
}

impl<F, G, S, Q> Router<F, G, S, Q>
where
    S: DerefMut<Target = [DeviceSlot<F>]>,
    Q: DerefMut<Target = [WorkSlot]>,
{
    /// Initialize from empty caller-owned bounded storage and a non-reused
    /// family owner incarnation.
    /// # Errors
    /// Empty or occupied allocation.
    pub fn new(
        epoch: NonZeroU64,
        global: G,
        devices: S,
        flights: Q,
    ) -> core::result::Result<Self, (Error, G, S, Q)> {
        if devices.is_empty()
            || flights.is_empty()
            || devices.iter().any(|d| d.0.is_some())
            || flights.iter().any(|w| w.0.is_some())
        {
            return Err((Error::INVALID, global, devices, flights));
        }
        Ok(Self {
            devices,
            flights,
            global,
            epoch,
            serial: 0,
            closed: false,
            kind: core::marker::PhantomData,
        })
    }

    const fn open(&self) -> Result<()> {
        if self.closed {
            Err(Error::NO_DEVICE)
        } else {
            Ok(())
        }
    }

    fn find(&self, id: WiphyId) -> Result<usize> {
        self.devices
            .iter()
            .position(|s| s.0.as_ref().is_some_and(|d| d.id == id))
            .ok_or(Error::STALE)
    }

    fn device_mut(&mut self, id: WiphyId) -> Result<&mut Device<F>> {
        let index = self.find(id)?;
        self.devices[index].0.as_mut().ok_or(Error::STALE)
    }

    fn published(&self, id: WiphyId) -> Option<&F> {
        self.devices
            .iter()
            .filter_map(|s| s.0.as_ref())
            .find(|d| d.id == id && d.phase.published())
            .map(|d| &d.frontend)
    }

    /// Reserve the original frontend and actual profile before external
    /// publication. The driver may then register its physical endpoints.
    /// # Errors
    /// Returns both original owners unchanged on rejection.
    pub fn reserve<P: ProfileSource>(
        &mut self,
        registry: &mut Registry<'_, P>,
        namespace: Namespace,
        profile: P,
        frontend: F,
    ) -> core::result::Result<WiphyId, (Error, P, F)> {
        if let Err(e) = self.open() {
            return Err((e, profile, frontend));
        }
        let Some(slot) = self.devices.iter_mut().find(|d| d.0.is_none()) else {
            return Err((Error::NO_SPACE, profile, frontend));
        };
        let id = registry
            .reserve_wiphy(namespace, profile)
            .map_err(|(e, p)| (Error::from(e), p));
        let id = match id {
            Ok(id) => id,
            Err((e, p)) => return Err((e, p, frontend)),
        };
        slot.0 = Some(Device {
            id,
            frontend,
            phase: Phase::Reserved,
        });
        Ok(id)
    }

    /// Read the original global owner under shared serialization, for
    /// example when preparing a newly registered frontend's policy.
    pub const fn global(&self) -> &G {
        &self.global
    }

    /// Access the reserved frontend for preparation, not request dispatch.
    /// # Errors
    /// Foreign or already published device.
    pub fn preparing(&mut self, id: WiphyId) -> Result<&mut F> {
        let device = self.device_mut(id)?;
        if device.phase != Phase::Reserved {
            return Err(Error::BUSY);
        }
        Ok(&mut device.frontend)
    }

    /// Inspect the current global state and the original reserved
    /// frontend in the same serialization. A new frontend can never
    /// become live from a stale independently captured global snapshot.
    /// # Errors
    /// Foreign or already published device.
    pub fn preparing_with_global<T>(
        &mut self,
        id: WiphyId,
        prepare: impl FnOnce(&G, &mut F) -> T,
    ) -> Result<T> {
        let index = self.find(id)?;
        let device = self.devices[index].0.as_mut().ok_or(Error::STALE)?;
        if device.phase != Phase::Reserved {
            return Err(Error::BUSY);
        }
        Ok(prepare(&self.global, &mut device.frontend))
    }

    /// Inspect the retained original frontend for lifecycle joins, including
    /// private rollback. Does not grant live or terminal admission.
    /// Do not publish hardware work or reserve event receipts here.
    /// # Errors
    /// Foreign or already retired frontend.
    pub fn inspect_retained<T>(
        &mut self,
        id: WiphyId,
        inspect: impl FnOnce(&mut F, Phase) -> T,
    ) -> Result<T> {
        let device = self.device_mut(id)?;
        Ok(inspect(&mut device.frontend, device.phase))
    }

    /// Commit only after the external device publication succeeds.
    /// # Errors
    /// Stale or non-reserved frontend.
    pub fn publish<P: ProfileSource>(
        &mut self,
        registry: &mut Registry<'_, P>,
        id: WiphyId,
    ) -> Result<()> {
        self.open()?;
        let device = self.device_mut(id)?;
        if device.phase != Phase::Reserved {
            return Err(Error::BUSY);
        }
        registry.publish_wiphy(id)?;
        device.phase = Phase::Live;
        Ok(())
    }

    /// Check that a closed private frontend has actually joined its
    /// preparation owners before removing the external projection.
    ///
    /// # Errors
    /// Foreign, still preparing, or undrained frontend.
    pub fn cancellation_ready<P: ProfileSource, B>(
        &self,
        registry: &Registry<'_, P>,
        id: WiphyId,
    ) -> Result<()>
    where
        F: Frontend<P, B>,
    {
        let index = self.find(id)?;
        if self.devices[index]
            .0
            .as_ref()
            .is_none_or(|d| d.phase != Phase::PrivateClosing || !d.frontend.drained())
            || self
                .flights
                .iter()
                .any(|w| w.0.is_some_and(|t| t.wiphy() == Some(id)))
        {
            return Err(Error::BUSY);
        }
        registry.wiphy_detachable(id, crate::inventory::Phase::Reserved)?;
        Ok(())
    }

    /// Cancel private preparation only after external rollback and join.
    /// # Errors
    /// Foreign, still preparing, or undrained frontend.
    pub fn cancel<P: ProfileSource, B>(
        &mut self,
        registry: &mut Registry<'_, P>,
        id: WiphyId,
    ) -> Result<(P, F)>
    where
        F: Frontend<P, B>,
    {
        self.cancellation_ready::<P, B>(registry, id)?;
        let index = self.find(id)?;
        let profile = registry.cancel_wiphy(id)?;
        let device = self.devices[index].0.take().ok_or(Error::STALE)?;
        Ok((profile, device.frontend))
    }

    /// Close new family requests; driver retirement and old completions
    /// remain legal. Do this before unregistering the actual family.
    pub const fn close_registration(&mut self) {
        self.closed = true;
    }

    /// Is the registration still accepting new requests?
    #[must_use = "do not admit new work after family closure"]
    pub const fn accepting(&self) -> bool {
        !self.closed
    }

    /// Close new external commands and administrative admission. Keep
    /// internal live callbacks available until their original producers join.
    ///
    /// The caller must retain this exact receipt and join all independent
    /// upper workers and hardware-access producers outside serialization.
    ///
    /// # Errors
    /// Closed family, stale owner, outstanding operation or unstable inventory.
    pub fn begin_pause<P: ProfileSource>(
        &mut self,
        registry: &Registry<'_, P>,
        id: WiphyId,
    ) -> Result<Pause> {
        self.open()?;
        let index = self.find(id)?;
        if self.devices[index]
            .0
            .as_ref()
            .is_none_or(|device| device.phase != Phase::Live)
        {
            return Err(Error::BUSY);
        }
        self.check_pause_stable(registry, id)?;
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::NO_SPACE)?;
        let pause = Pause {
            epoch: self.epoch,
            serial,
            id,
        };
        self.devices[index].0.as_mut().ok_or(Error::STALE)?.phase = Phase::Quiescing(pause);
        self.serial = serial.get();
        Ok(pause)
    }

    fn check_pause_stable<P: ProfileSource>(
        &self,
        registry: &Registry<'_, P>,
        id: WiphyId,
    ) -> Result<()> {
        if self.flights.iter().any(|slot| {
            slot.0.is_some_and(|ticket| {
                ticket.purpose == Purpose::Dispatch
                    && (ticket.destination == Destination::Global || ticket.wiphy() == Some(id))
            })
        }) {
            return Err(Error::BUSY);
        }
        registry.check_wiphy_stable(id)?;
        Ok(())
    }

    /// Close the remaining live admission only after the actual platform
    /// producer joins. Revalidate inventory: terminal administrative work
    /// may have raced the quiescing phase.
    ///
    /// # Errors
    /// Stale receipt, closed family or outstanding inventory/dispatch work.
    pub fn finish_pause<P: ProfileSource>(
        &mut self,
        registry: &Registry<'_, P>,
        pause: Pause,
    ) -> Result<()> {
        self.open()?;
        let index = self.find(pause.id)?;
        if self.devices[index]
            .0
            .as_ref()
            .is_none_or(|device| device.phase != Phase::Quiescing(pause))
        {
            return Err(Error::STALE);
        }
        self.check_pause_stable(registry, pause.id)?;
        self.devices[index].0.as_mut().ok_or(Error::STALE)?.phase = Phase::Paused(pause);
        Ok(())
    }

    /// Reopen internal callbacks after the native transport is awake,
    /// while keeping new external operations excluded. Rollback before
    /// the final pause is already in this phase.
    ///
    /// # Errors
    /// Stale receipt, closed family or no longer published registration.
    pub fn resume_internal<P: ProfileSource>(
        &mut self,
        registry: &Registry<'_, P>,
        pause: Pause,
    ) -> Result<()> {
        self.open()?;
        let device = self.device_mut(pause.id)?;
        if !matches!(device.phase, Phase::Quiescing(current) | Phase::Paused(current) if current == pause)
            || !registry.wiphy_live(pause.id)
        {
            return Err(Error::STALE);
        }
        device.phase = Phase::Quiescing(pause);
        Ok(())
    }

    /// Reopen only the exact original admission closure after the platform
    /// has completed the physical transition or rolled it back.
    ///
    /// # Errors
    /// Closed family, stale receipt or no longer published registration.
    pub fn unpause<P: ProfileSource>(
        &mut self,
        registry: &Registry<'_, P>,
        pause: Pause,
    ) -> Result<()> {
        self.open()?;
        let device = self.device_mut(pause.id)?;
        if device.phase != Phase::Quiescing(pause) || !registry.wiphy_live(pause.id) {
            return Err(Error::STALE);
        }
        device.phase = Phase::Live;
        Ok(())
    }

    /// Close the original frontend, including partially prepared owners.
    /// A private rollback never publishes the reserved native inventory.
    /// # Errors
    /// Foreign frontend or a conflicting inventory transition.
    pub fn close<P: ProfileSource, B>(
        &mut self,
        registry: &mut Registry<'_, P>,
        id: WiphyId,
    ) -> Result<()>
    where
        F: Frontend<P, B>,
    {
        let device = self.device_mut(id)?;
        device.phase = match device.phase {
            Phase::Closing | Phase::PrivateClosing => return Ok(()),
            Phase::Reserved => Phase::PrivateClosing,
            Phase::Live | Phase::Quiescing(_) | Phase::Paused(_) => {
                if !registry.wiphy_closing(id) {
                    registry.close_wiphy(id)?;
                }
                Phase::Closing
            }
        };
        device.frontend.close(registry, id);
        Ok(())
    }

    /// Whether the original closed device still owns an accepted command.
    /// Terminal event receipts are intentionally excluded: the physical
    /// drain may itself produce the terminal events that retire them.
    ///
    /// # Errors
    /// Foreign frontend or one whose preparation/admission is still open.
    pub fn commands_pending(&self, id: WiphyId) -> Result<bool> {
        let device = self.devices[self.find(id)?]
            .0
            .as_ref()
            .ok_or(Error::STALE)?;
        if matches!(device.phase, Phase::Live | Phase::Reserved) {
            return Err(Error::BUSY);
        }
        Ok(self.flights.iter().any(|slot| {
            slot.0.is_some_and(|ticket| {
                ticket.purpose == Purpose::Dispatch && ticket.wiphy() == Some(id)
            })
        }))
    }

    /// Check the exact closed original owner before external device removal.
    ///
    /// # Errors
    /// Retained frontend, flight or child ownership.
    pub fn retirement_ready<P: ProfileSource, B>(
        &self,
        registry: &Registry<'_, P>,
        id: WiphyId,
    ) -> Result<()>
    where
        F: Frontend<P, B>,
    {
        let index = self.find(id)?;
        if self
            .flights
            .iter()
            .any(|w| w.0.is_some_and(|t| t.wiphy() == Some(id)))
            || self.devices[index]
                .0
                .as_ref()
                .is_none_or(|d| d.phase != Phase::Closing || !d.frontend.drained())
        {
            return Err(Error::BUSY);
        }
        registry.wiphy_detachable(id, crate::inventory::Phase::Closing)?;
        Ok(())
    }

    /// Join the original frontend only after dispatch executions and all
    /// native/physical owners have drained. A retained request prevents reuse.
    /// # Errors
    /// Foreign or not fully drained frontend.
    pub fn retire<P: ProfileSource, B>(
        &mut self,
        registry: &mut Registry<'_, P>,
        id: WiphyId,
    ) -> Result<(P, F)>
    where
        F: Frontend<P, B>,
    {
        self.retirement_ready::<P, B>(registry, id)?;
        let index = self.find(id)?;
        let profile = registry.retire_wiphy_drained(id)?;
        let device = self.devices[index].0.take().ok_or(Error::STALE)?;
        Ok((profile, device.frontend))
    }

    /// Borrow the exact original frontend for a live hardware event or
    /// packet admission. The callback may mutate native state, not publish
    /// hardware work under this lock. Return owned work to execute outside.
    /// # Errors
    /// Foreign/closing frontend or closed family.
    pub fn with_live<P: ProfileSource, T>(
        &mut self,
        registry: &mut Registry<'_, P>,
        id: WiphyId,
        operation: impl FnOnce(&mut F, &mut Registry<'_, P>) -> T,
    ) -> Result<T> {
        self.with_live_owned(registry, id, (), |frontend, registry, ()| {
            operation(frontend, registry)
        })
        .map_err(|(reason, ())| reason)
    }

    fn check_dispatch_admission(&mut self, destination: Destination) -> Result<()> {
        match destination {
            Destination::Frontend(id) => {
                if matches!(
                    self.device_mut(id)?.phase,
                    Phase::Quiescing(_) | Phase::Paused(_)
                ) {
                    return Err(Error::BUSY);
                }
            }
            Destination::Global => {
                if self
                    .devices
                    .iter()
                    .filter_map(|slot| slot.0.as_ref())
                    .any(|device| matches!(device.phase, Phase::Quiescing(_) | Phase::Paused(_)))
                {
                    return Err(Error::BUSY);
                }
            }
            Destination::Core => {}
        }
        Ok(())
    }

    /// Admit a new external operation that does not arrive through
    /// netlink dispatch (e.g. administrative netdev activation).
    ///
    /// # Errors
    /// Foreign or closed frontend, closed family or temporary quiescence.
    pub fn with_admission<P: ProfileSource, T>(
        &mut self,
        registry: &mut Registry<'_, P>,
        id: WiphyId,
        operation: impl FnOnce(&mut F, &mut Registry<'_, P>) -> T,
    ) -> Result<T> {
        self.check_dispatch_admission(Destination::Frontend(id))?;
        self.with_live(registry, id, operation)
    }

    /// Transfer an original owner only after checking live admission.
    /// On any routing or closure rejection the exact owner is returned
    /// without invoking the operation.
    ///
    /// # Errors
    /// Foreign or closing frontend, or closed family.
    pub fn with_live_owned<P: ProfileSource, O, T>(
        &mut self,
        registry: &mut Registry<'_, P>,
        id: WiphyId,
        owner: O,
        operation: impl FnOnce(&mut F, &mut Registry<'_, P>, O) -> T,
    ) -> core::result::Result<T, (Error, O)> {
        if let Err(error) = self.open() {
            return Err((error, owner));
        }
        let device = match self.device_mut(id) {
            Ok(device) => device,
            Err(error) => return Err((error, owner)),
        };
        if matches!(device.phase, Phase::Paused(_)) {
            return Err((Error::BUSY, owner));
        }
        if !matches!(device.phase, Phase::Live | Phase::Quiescing(_)) || !registry.wiphy_live(id) {
            return Err((Error::NO_DEVICE, owner));
        }
        Ok(operation(&mut device.frontend, registry, owner))
    }

    /// Borrow a retained frontend exclusively for original terminal/drain
    /// callbacks. The original owner must still validate its actual tickets.
    /// # Errors
    /// Foreign or unprepared frontend.
    pub fn with_terminal<P: ProfileSource, T>(
        &mut self,
        registry: &mut Registry<'_, P>,
        id: WiphyId,
        operation: impl FnOnce(&mut F, &mut Registry<'_, P>) -> T,
    ) -> Result<T> {
        self.with_terminal_owned(registry, id, (), |frontend, registry, ()| {
            operation(frontend, registry)
        })
        .map_err(|(reason, ())| reason)
    }

    /// Transfer an original terminal owner only after locating its exact
    /// frontend. A rejected route returns the owner intact, including
    /// after a slot has been reused by a different device.
    ///
    /// The operation itself is responsible for preserving ownership if
    /// its own validation fails.
    ///
    /// # Errors
    /// Foreign or unprepared frontend; the operation was not invoked.
    pub fn with_terminal_owned<P: ProfileSource, O, T>(
        &mut self,
        registry: &mut Registry<'_, P>,
        id: WiphyId,
        owner: O,
        operation: impl FnOnce(&mut F, &mut Registry<'_, P>, O) -> T,
    ) -> core::result::Result<T, (Error, O)> {
        let device = match self.device_mut(id) {
            Ok(device) => device,
            Err(error) => return Err((error, owner)),
        };
        if device.phase.is_private() {
            return Err((Error::NO_DEVICE, owner));
        }
        Ok(operation(&mut device.frontend, registry, owner))
    }

    fn next_ticket(&mut self, destination: Destination, purpose: Purpose) -> Result<Ticket> {
        let slot = self
            .flights
            .iter()
            .position(|w| w.0.is_none())
            .ok_or(Error::BUSY)?;
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::NO_SPACE)?;
        self.serial = serial.get();
        Ok(Ticket {
            epoch: self.epoch,
            serial,
            slot,
            destination,
            purpose,
        })
    }

    /// Encode from the original frontend and retain its lifetime through
    /// out-of-lock transport publication. The frontend reserves the exact
    /// native event receipt (e.g. scan terminal or management TX status),
    /// preventing duplicate publication of that receipt.
    /// # Errors
    /// Closed or stale frontend, no work capacity or encoder rejection.
    pub fn reserve_event<P: ProfileSource, R>(
        &mut self,
        registry: &mut Registry<'_, P>,
        id: WiphyId,
        phase: EventPhase,
        output: replies::Encoding<'_>,
        prepare: impl FnOnce(
            &mut F,
            &mut Registry<'_, P>,
            replies::Encoding<'_>,
        ) -> Result<(replies::Event, R)>,
    ) -> Result<EventWork<R>> {
        let ticket = self.next_ticket(Destination::Frontend(id), Purpose::Event)?;
        let (event, receipt) = match phase {
            EventPhase::Live => self.with_live(registry, id, |frontend, registry| {
                prepare(frontend, registry, output)
            })??,
            EventPhase::Terminal => self.with_terminal(registry, id, |frontend, registry| {
                prepare(frontend, registry, output)
            })??,
        };
        self.flights[ticket.slot].0 = Some(ticket);
        Ok(EventWork {
            ticket,
            event,
            receipt,
        })
    }

    /// Join delivery (including actual transport failure) to the original
    /// native owner. The callback decides whether the event is definitive
    /// or the original receipt must remain pending for retry.
    /// # Errors
    /// Foreign or already consumed work. Its original receipt stays owned.
    pub fn finish_event<P: ProfileSource, R, T>(
        &mut self,
        registry: &mut Registry<'_, P>,
        pending: &mut Option<EventWork<R>>,
        finish: impl FnOnce(&mut F, &mut Registry<'_, P>, R) -> T,
    ) -> Result<T> {
        let ticket = pending.as_ref().ok_or(Error::INVALID)?.ticket;
        if ticket.purpose != Purpose::Event
            || self.flights.get(ticket.slot).and_then(|w| w.0) != Some(ticket)
        {
            return Err(Error::STALE);
        }
        let id = ticket.wiphy().ok_or(Error::STALE)?;
        let result = self.with_terminal(registry, id, |frontend, registry| {
            let work = pending.take().ok_or(Error::STALE)?;
            Ok::<T, Error>(finish(frontend, registry, work.receipt))
        })??;
        self.flights[ticket.slot].0 = None;
        Ok(result)
    }

    /// Whether all per-device and dispatch owners have drained; the global
    /// owner must additionally join its own producers before module teardown.
    #[must_use = "do not destroy the registration while original owners remain"]
    pub fn empty(&self) -> bool {
        self.devices.iter().all(|d| d.0.is_none()) && self.flights.iter().all(|w| w.0.is_none())
    }
}

struct Routes<'a, F, G> {
    devices: &'a [DeviceSlot<F>],
    global: &'a G,
    fallback: &'a dyn Fn(Namespace, NonZeroU32) -> DiscoveryNetdev,
}

impl<F, G> Routes<'_, F, G> {
    fn frontend(&self, id: WiphyId) -> Option<&F> {
        self.devices
            .iter()
            .filter_map(|s| s.0.as_ref())
            .find(|d| d.id == id && d.phase.published())
            .map(|d| &d.frontend)
    }
}

impl<F: Policy, G: GlobalPolicy> Policy for Routes<'_, F, G> {
    fn discovery_netdev(&self, namespace: Namespace, ifindex: NonZeroU32) -> DiscoveryNetdev {
        // A closing physical netdev may still be discoverable even though
        // its wireless registration is already hidden from userspace.
        self.devices
            .iter()
            .filter_map(|s| s.0.as_ref())
            .find_map(|d| match d.frontend.discovery_netdev(namespace, ifindex) {
                DiscoveryNetdev::Wireless(index) if index == d.id.index() => {
                    Some(DiscoveryNetdev::Wireless(index))
                }
                _ => None,
            })
            .unwrap_or_else(|| (self.fallback)(namespace, ifindex))
    }
    fn supports(&self, wiphy: Option<WiphyId>, command: u8) -> bool {
        wiphy.map_or_else(
            || self.global.supports_global(command),
            |id| {
                self.frontend(id).is_some_and(|f| {
                    command == crate::nl80211::uapi::NL80211_CMD_SET_WIPHY
                        || f.supports(Some(id), command)
                })
            },
        )
    }
    fn limits(&self, id: WiphyId) -> Limits<'_> {
        self.frontend(id)
            .map_or_else(Limits::default, |f| f.limits(id))
    }
    fn self_managed_regulatory(&self, id: WiphyId) -> bool {
        self.frontend(id)
            .is_some_and(|frontend| frontend.self_managed_regulatory(id))
    }
    fn management_types(
        &self,
        id: WiphyId,
        role: crate::inventory::capability::Role,
    ) -> Option<dispatch::management::Types> {
        self.frontend(id)?.management_types(id, role)
    }
    fn interface_state(&self, id: InterfaceId) -> InterfaceState {
        self.frontend(id.wiphy())
            .map_or_else(InterfaceState::default, |f| f.interface_state(id))
    }
    fn ap_state(&self, t: Target, l: LinkTarget) -> ApState {
        self.frontend(t.id().wiphy())
            .map_or(ApState::Idle, |f| f.ap_state(t, l))
    }
    fn scan_busy(&self, id: WiphyId) -> bool {
        self.frontend(id).is_none_or(|f| f.scan_busy(id))
    }
    fn scan_channel(&self, id: InterfaceId, frequency: u32) -> ScanChannel {
        self.frontend(id.wiphy())
            .map_or(ScanChannel::Disabled, |f| f.scan_channel(id, frequency))
    }
    fn scan_frequencies(&self, id: WiphyId) -> impl Iterator<Item = u32> + '_ {
        self.frontend(id)
            .into_iter()
            .flat_map(move |f| f.scan_frequencies(id))
    }
}

impl<F: Policy, G: GlobalPolicy, S, Q> Router<F, G, S, Q>
where
    S: DerefMut<Target = [DeviceSlot<F>]>,
    Q: DerefMut<Target = [WorkSlot]>,
{
    fn routes<'a>(
        &'a self,
        fallback: &'a dyn Fn(Namespace, NonZeroU32) -> DiscoveryNetdev,
    ) -> Routes<'a, F, G> {
        Routes {
            devices: &self.devices,
            global: &self.global,
            fallback,
        }
    }

    /// Decode and reserve one exact native operation under common
    /// serialization. The retained allocation is optional for synchronous
    /// operations and mandatory wherever the original frontend retains it.
    /// # Errors
    /// Original decoder/owner errors, closed family or bounded work capacity.
    pub fn dispatch<P: ProfileSource, B: AsRef<[u8]>>(
        &mut self,
        registry: &mut Registry<'_, P>,
        input: Input<'_, B>,
        fallback: &dyn Fn(Namespace, NonZeroU32) -> DiscoveryNetdev,
        output: replies::Encoding<'_>,
    ) -> Result<Dispatched<F::Work>>
    where
        F: Frontend<P, B>,
        G: GlobalControl<P, B, F>,
    {
        self.dispatch_inner(registry, input, fallback, output, None)
    }

    /// Continue the original `SET_WIPHY` after a successful physical rename.
    /// The caller commits the exact receipt and invokes this under the same
    /// serialization, so a mixed name/parameter request executes the name first.
    ///
    /// # Errors
    /// Original request differs, stale name or a driver parameter rejection.
    pub fn dispatch_after_rename<P: ProfileSource, B: AsRef<[u8]>>(
        &mut self,
        registry: &mut Registry<'_, P>,
        input: Input<'_, B>,
        fallback: &dyn Fn(Namespace, NonZeroU32) -> DiscoveryNetdev,
        output: replies::Encoding<'_>,
        receipt: Rename,
    ) -> Result<Dispatched<F::Work>>
    where
        F: Frontend<P, B>,
        G: GlobalControl<P, B, F>,
    {
        self.dispatch_inner(registry, input, fallback, output, Some(receipt))
    }

    fn dispatch_inner<P: ProfileSource, B: AsRef<[u8]>>(
        &mut self,
        registry: &mut Registry<'_, P>,
        input: Input<'_, B>,
        fallback: &dyn Fn(Namespace, NonZeroU32) -> DiscoveryNetdev,
        output: replies::Encoding<'_>,
        completed: Option<Rename>,
    ) -> Result<Dispatched<F::Work>>
    where
        F: Frontend<P, B>,
        G: GlobalControl<P, B, F>,
    {
        self.open()?;
        let Input {
            transport,
            payload,
            retained,
            index,
        } = input;
        if retained.as_ref().is_some_and(|b| b.as_ref() != payload) {
            return Err(Error::INVALID);
        }
        let mut command = dispatch::prepare(
            transport.context,
            transport.features,
            payload,
            transport.flags,
            index,
            registry,
            &self.routes(fallback),
        )?;
        let warning = command.warning;
        // The rename path can reserve inventory work before normal
        // dispatch allocation; check the same pause before that path.
        let destination = destination(&command.operation);
        self.check_dispatch_admission(destination)?;
        if let Operation::SetWiphy(id, _, config) = &mut command.operation {
            if let Some(name) = config.name.take() {
                if let Some(receipt) = completed {
                    if receipt.id() != *id
                        || receipt.target().bytes() != name
                        || !registry.rename_committed(receipt)
                    {
                        return Err(Error::STALE);
                    }
                } else if let Some(ticket) = registry.begin_rename(*id, name)? {
                    return Ok(Dispatched {
                        warning,
                        result: DispatchResult::Rename(ticket),
                    });
                }
                if !config.has_parameters() {
                    return Ok(Dispatched {
                        warning,
                        result: DispatchResult::Respond(Response::Ack),
                    });
                }
            } else if completed.is_some() {
                return Err(Error::STALE);
            }
            if config.unsupported_parameters {
                return Err(Error::UNSUPPORTED);
            }
            if !self
                .published(*id)
                .is_some_and(|f| f.supports(Some(*id), crate::nl80211::uapi::NL80211_CMD_SET_WIPHY))
            {
                return Err(Error::UNSUPPORTED);
            }
        } else if completed.is_some() {
            return Err(Error::STALE);
        }
        if destination == Destination::Core {
            let response = self.discovery::<P, B>(registry, &command, output)?;
            return Ok(Dispatched {
                warning,
                result: DispatchResult::Respond(response),
            });
        }
        let request = Reservation {
            command: &command,
            payload,
            transport,
            retained,
            index,
            output,
        };
        self.reserve_dispatch(registry, destination, request)
    }

    // Keep the decoded request in its caller's frame. Only this phase
    // needs storage for the actual asynchronous native work receipt.
    #[inline(never)]
    fn reserve_dispatch<P: ProfileSource, B: AsRef<[u8]>>(
        &mut self,
        registry: &mut Registry<'_, P>,
        destination: Destination,
        request: Reservation<'_, '_, B>,
    ) -> Result<Dispatched<F::Work>>
    where
        F: Frontend<P, B>,
        G: GlobalControl<P, B, F>,
    {
        let warning = request.command.warning;
        let ticket = self.next_ticket(destination, Purpose::Dispatch)?;
        let result = match destination {
            Destination::Frontend(id) => {
                let device = self.device_mut(id)?;
                if matches!(device.phase, Phase::Quiescing(_) | Phase::Paused(_)) {
                    return Err(Error::BUSY);
                }
                if device.phase != Phase::Live {
                    return Err(Error::NO_DEVICE);
                }
                device.frontend.reserve(registry, request)
            }
            Destination::Global => {
                self.global
                    .reserve(registry, GlobalDevices(&mut self.devices), request)
            }
            Destination::Core => Err(Error::INVALID),
        };
        // Preserve the original decoder warning on native reservation failure.
        let result = result.map_err(|mut error| {
            if error.diagnostic.is_none() {
                error.diagnostic = warning;
            }
            error
        })?;
        let result = match result {
            Accepted::Respond(response) => DispatchResult::Respond(response),
            Accepted::Execute(owner) => {
                self.flights[ticket.slot].0 = Some(ticket);
                DispatchResult::Execute(Work { ticket, owner })
            }
        };
        Ok(Dispatched { warning, result })
    }

    /// Consume an exact original execution result, including after device
    /// close. Foreign or duplicate receipts leave the incoming owner intact.
    /// # Errors
    /// Stale execution identity or actual frontend completion failure.
    pub fn complete<P: ProfileSource, B>(
        &mut self,
        registry: &mut Registry<'_, P>,
        ticket: Ticket,
        completion: &mut Option<F::Completion>,
        output: replies::Encoding<'_>,
    ) -> Result<Response>
    where
        F: Frontend<P, B>,
        G: GlobalControl<P, B, F>,
    {
        if ticket.purpose != Purpose::Dispatch
            || self.flights.get(ticket.slot).and_then(|w| w.0) != Some(ticket)
        {
            return Err(Error::STALE);
        }
        let result = match ticket.destination {
            Destination::Frontend(id) => {
                let device = self.device_mut(id)?;
                device
                    .frontend
                    .complete(registry, completion.take().ok_or(Error::INVALID)?, output)
            }
            Destination::Global => self.global.complete(
                registry,
                GlobalDevices(&mut self.devices),
                completion.take().ok_or(Error::INVALID)?,
                output,
            ),
            Destination::Core => return Err(Error::STALE),
        };
        self.flights[ticket.slot].0 = None;
        result
    }

    /// Deliver actual socket release to every retained original owner,
    /// including devices already closing. No reused port-only identity.
    pub fn socket_closed<P: ProfileSource, B>(
        &mut self,
        registry: &mut Registry<'_, P>,
        socket: Socket,
    ) where
        F: Frontend<P, B>,
        G: GlobalControl<P, B, F>,
    {
        for device in self
            .devices
            .iter_mut()
            .filter_map(|s| s.0.as_mut())
            .filter(|d| !d.phase.is_private())
        {
            device.frontend.socket_closed(registry, socket);
        }
        self.global
            .socket_closed(registry, GlobalDevices(&mut self.devices), socket);
    }

    fn discovery<P: ProfileSource, B>(
        &self,
        registry: &Registry<'_, P>,
        command: &Command<'_>,
        output: replies::Encoding<'_>,
    ) -> Result<Response>
    where
        F: Frontend<P, B>,
        G: GlobalControl<P, B, F>,
    {
        let namespace = command.context.socket.namespace;
        let length = match command.operation {
            Operation::ProtocolFeatures => replies::protocol_features(output)?,
            Operation::GetWiphy(id) => {
                self.encode_wiphy::<P, B>(registry, namespace, id, None, output)?
            }
            Operation::GetInterface(t) => {
                self.encode_interface::<P, B>(registry, t.interface, output)?
            }
            Operation::GetStation(target, peer) => {
                self.encode_station::<P, B>(target.interface, peer, output)?
            }
            Operation::GetReg(id) => self.encode_regulatory::<P, B>(id, output)?,
            _ => return Err(Error::INVALID),
        };
        Ok(Response::Reply(length))
    }
}
