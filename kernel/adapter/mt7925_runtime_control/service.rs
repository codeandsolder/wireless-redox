// SPDX-License-Identifier: GPL-2.0-only
//! Bind the existing deferred management RX worker to its actual physical
//! Port and shared Core. The native callback only enqueues the detached
//! owner; the same worker authenticates it and joins the original MLME.
//! Physical effects execute after all native and shared gates are released.

use core::num::NonZeroUsize;
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
};
use wireless_cfg80211::{
    dispatch,
    inventory::{ProfileSource, WiphyId},
    regulatory::PolicyProvider,
};
use wireless_mac80211::mlme::topology::Scratch;
use wireless_mt7925::session::Epoch;

use crate::{
    genl::Publisher,
    mt7925_driver::{Frontend, Port},
    mt7925_rx::{ControlPacket, ManagementPacket},
    production_core::Core,
    production_station::Datapath,
};

use super::{
    DeferredRx, Receive, ba,
    ingress::{Ingress, Notices, Rejection, Routed},
};

/// The original module's control effect executor. Invoked outside Port,
/// association, Core and the service mutex. Own the accepted original
/// frame until its effect has been executed or definitively retired.
/// A failed effect must not retry authentication or synthesize success.
pub(crate) trait Effects: Send + Sync + 'static {
    fn admitting(&self) -> bool;
    fn accepted(&self, routed: Routed);
    fn rejected(&self, reason: Rejection, notification: dispatch::Result<bool>);
    /// A definitive local BA timeout result, outside all service gates.
    fn expired(&self, event: ba::Inactive, action: dispatch::Result<Option<ba::ActionTx>>);
    /// Process retained control effects from the terminal/deadline owner
    /// in the same serialized worker as original RX frames.
    fn wake(&self);
}

type Project<F, R> = fn(&mut F) -> dispatch::Result<&mut Datapath<R>>;

struct Bound<P: Frontend, I, F, G, R> {
    port: Arc<Port<P>>,
    core: Core<I, F, G>,
    wiphy: WiphyId,
    project: Project<F, R>,
    multi_link: KVVec<u8>,
    profile: KVVec<u8>,
    notices: Notices,
}

enum Outcome {
    Accepted(Routed),
    Rejected(Rejection, dispatch::Result<bool>),
}

impl<P: Frontend, I: ProfileSource, F, G, R: PolicyProvider> Bound<P, I, F, G, R> {
    #[inline(never)]
    fn receive(&mut self, packet: ManagementPacket, now: u64) -> Outcome {
        let Self {
            port,
            core,
            wiphy,
            project,
            multi_link,
            profile,
            notices,
        } = self;
        let ingress = Ingress {
            core,
            wiphy: *wiphy,
            project: *project,
        };
        // Complete any fallible linearization before acquiring Port,
        // replay state or the shared MLME. Retain the same allocation
        // through admitted effects and rejected-frame notices.
        let packet = match packet.prepare() {
            Ok(packet) => packet,
            Err((error, _original)) => {
                return Outcome::Rejected(Rejection::Packet(error), Ok(false));
            }
        };
        // Linear ownership even if the Port closes before entry.
        let mut original = Some(packet);
        let mut scratch = Scratch {
            multi_link: multi_link.as_mut_slice(),
            profile: profile.as_mut_slice(),
        };
        let routed = port.with_live(|live| {
            let packet = original.take().ok_or(EIO)?;
            Ok(ingress.route(live.association, packet, &mut scratch))
        });
        // The Port is no longer held. A notification never waits on or
        // enters the hardware, and an effect may acquire Port afresh.
        match routed {
            Ok(Ok(Ok(routed))) => Outcome::Accepted(routed),
            Ok(Ok(Err(rejected))) => {
                let reason = rejected.error;
                let delivery = ingress.report_rejection(notices, rejected, now);
                Outcome::Rejected(reason, delivery)
            }
            Ok(Err(error)) | Err(error) => Outcome::Rejected(Rejection::Packet(error), Ok(false)),
        }
    }

    fn inactive(&self, event: ba::Inactive) -> dispatch::Result<Option<ba::ActionTx>> {
        Ingress {
            core: &self.core,
            wiphy: self.wiphy,
            project: self.project,
        }
        .expire_rx_ba(&self.port, event)
    }

    fn join(&mut self) -> dispatch::Result<()> {
        Ingress {
            core: &self.core,
            wiphy: self.wiphy,
            project: self.project,
        }
        .join_notices(&mut self.notices)
    }
}

enum Phase<P: Frontend, I, F, G, R> {
    Unbound,
    Bound(KBox<Bound<P, I, F, G, R>>),
    Closed,
}

#[pin_data]
struct Worker<P: Frontend, I, F, G, R, Executor> {
    epoch: Epoch,
    effects: Executor,
    #[pin]
    phase: Mutex<Phase<P, I, F, G, R>>,
}

impl<P, I, F, G, R, Executor> Receive for Arc<Worker<P, I, F, G, R, Executor>>
where
    P: Frontend,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    R: PolicyProvider + 'static,
    Executor: Effects,
{
    fn receive(&self, packet: ControlPacket) {
        if !self.effects.admitting() {
            return;
        }
        let packet = match packet {
            ControlPacket::Management(packet) => packet,
            ControlPacket::Early(packet) => {
                let port = match &*self.phase.lock() {
                    Phase::Bound(bound) => bound.port.clone(),
                    Phase::Unbound | Phase::Closed => return,
                };
                // Leave both the service mutex and Port before normal RX
                // delivery. The association gate checks lifetime again.
                let result = port
                    .with_live(|live| live.association.clone())
                    .and_then(|mut owner| packet.resume(&mut owner));
                if let Err(error) = result {
                    self.effects.rejected(Rejection::Packet(error), Ok(false));
                }
                return;
            }
        };
        let result = {
            let mut phase = self.phase.lock();
            match &mut *phase {
                Phase::Bound(bound) => bound.receive(packet, crate::mt7925::monotonic_ms()),
                Phase::Unbound | Phase::Closed => {
                    Outcome::Rejected(Rejection::Route(dispatch::Error::STALE), Ok(false))
                }
            }
        };
        match result {
            Outcome::Accepted(routed) => self.effects.accepted(routed),
            Outcome::Rejected(reason, result) => self.effects.rejected(reason, result),
        }
    }

    fn inactive(&self, event: ba::Inactive) {
        if !self.effects.admitting() {
            return;
        }
        let result = {
            let phase = self.phase.lock();
            match &*phase {
                Phase::Bound(bound) => bound.inactive(event),
                Phase::Unbound | Phase::Closed => Ok(None),
            }
        };
        self.effects.expired(event, result);
    }
    fn wake(&self) {
        // Do not retain the phase lock across physical work.
        let bound = matches!(*self.phase.lock(), Phase::Bound(_));
        if bound {
            self.effects.wake();
        }
    }
}

/// Exactly one bounded inbox and worker. The frontend and physical Host
/// can hold clones of this original handle; there is no second queue.
/// Explicit close_join breaks the temporary Port -> native RX -> service
/// -> Port ownership cycle before native retirement.
pub(crate) struct Service<P, I, F, G, R, Executor>
where
    P: Frontend,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    R: PolicyProvider + 'static,
    Executor: Effects,
{
    inbox: Arc<DeferredRx<Arc<Worker<P, I, F, G, R, Executor>>>>,
}

impl<P, I, F, G, R, Executor> Clone for Service<P, I, F, G, R, Executor>
where
    P: Frontend,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    R: PolicyProvider + 'static,
    Executor: Effects,
{
    fn clone(&self) -> Self {
        Self {
            inbox: self.inbox.clone(),
        }
    }
}

fn buffer(extent: NonZeroUsize) -> Result<KVVec<u8>> {
    let mut bytes = KVVec::with_capacity(extent.get(), GFP_KERNEL)?;
    bytes.resize(extent.get(), 0, GFP_KERNEL)?;
    Ok(bytes)
}

impl<P, I, F, G, R, Executor> Service<P, I, F, G, R, Executor>
where
    P: Frontend,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    R: PolicyProvider + 'static,
    Executor: Effects,
{
    pub(crate) fn allocate(epoch: Epoch, effects: Executor, queue: NonZeroUsize) -> Result<Self> {
        let worker = Arc::pin_init(
            pin_init!(Worker {
                epoch, effects,
                phase <- kernel::new_mutex!(Phase::Unbound, "mt7925-control-service"),
            }),
            GFP_KERNEL,
        )?;
        Ok(Self {
            inbox: DeferredRx::allocate(worker, queue)?,
        })
    }

    /// The Host binds the original private wiphy before publication.
    /// Preallocate both independent topology defragmentation spans to
    /// the actual accepted management-frame extent, not on the RX stack.
    #[inline(never)]
    pub(crate) fn bind(
        &self,
        port: Arc<Port<P>>,
        core: Core<I, F, G>,
        wiphy: WiphyId,
        project: Project<F, R>,
        publisher: Publisher,
        scratch_extent: NonZeroUsize,
    ) -> dispatch::Result<()> {
        let worker = &self.inbox.sink;
        let epoch =
            core.preparing(wiphy, |frontend| project(frontend).map(|data| data.epoch()))??;
        if port.epoch() != worker.epoch || epoch != worker.epoch {
            return Err(dispatch::Error::STALE);
        }
        let bound = KBox::new(
            Bound {
                port,
                core,
                wiphy,
                project,
                multi_link: buffer(scratch_extent).map_err(|_| dispatch::Error::NO_MEMORY)?,
                profile: buffer(scratch_extent).map_err(|_| dispatch::Error::NO_MEMORY)?,
                notices: Notices::new(publisher),
            },
            GFP_KERNEL,
        )
        .map_err(|_| dispatch::Error::NO_MEMORY)?;
        let mut phase = worker.phase.lock();
        if !matches!(*phase, Phase::Unbound) {
            return Err(dispatch::Error::BUSY);
        }
        *phase = Phase::Bound(bound);
        Ok(())
    }

    /// Called by the original native RX callback. Does not enter Port,
    /// association, Core, or the worker's service mutex.
    pub(crate) fn enqueue(&self, packet: ControlPacket) -> core::result::Result<(), ControlPacket> {
        DeferredRx::enqueue(&self.inbox, packet)
    }

    /// Join the original timer callback to the same sleepable control
    /// worker. No Port entry, firmware wait or Core access in the callback.
    pub(crate) fn enqueue_inactive(
        &self,
        event: ba::Inactive,
    ) -> core::result::Result<(), ba::Inactive> {
        DeferredRx::enqueue_inactive(&self.inbox, event)
    }

    /// Stop management consumption but retain the exact ingress FIFO and
    /// pending notification owners. Native producers may still finish.
    pub(crate) fn pause_join(&self) -> dispatch::Result<()> {
        DeferredRx::pause_join(&self.inbox)
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        let mut phase = self.inbox.sink.phase.lock();
        let Phase::Bound(bound) = &mut *phase else {
            return Err(dispatch::Error::STALE);
        };
        bound.join()
    }

    /// Resume the original management FIFO after physical wake.
    pub(crate) fn resume(&self) -> dispatch::Result<()> {
        DeferredRx::resume(&self.inbox).map_err(|error| dispatch::Error::platform(error.to_errno()))
    }

    /// The original Host closes producer admission and joins the worker
    /// outside Port, Core, RTNL and native locks. Retry only a retained
    /// event join, never an already attempted multicast or RX transition.
    pub(crate) fn close_join(&self) -> dispatch::Result<()> {
        DeferredRx::seal_join(&self.inbox);
        let mut phase = self.inbox.sink.phase.lock();
        if let Phase::Bound(bound) = &mut *phase {
            bound.join()?;
        }
        let original = core::mem::replace(&mut *phase, Phase::Closed);
        drop(phase);
        drop(original);
        Ok(())
    }
}

impl<P, I, F, G, R, Executor> crate::mt7925_production::Wake for Service<P, I, F, G, R, Executor>
where
    P: Frontend,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    R: PolicyProvider + 'static,
    Executor: Effects,
{
    fn kick(&self) {
        DeferredRx::kick(&self.inbox);
    }
}
