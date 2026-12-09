// SPDX-License-Identifier: GPL-2.0-only
//! Actual shared terminal ingress and notification transport.
//!
//! The native callback only queues its original Pending into Deferred.
//! This sink is late-bound to the original shared PHY during private preparation;
//! its worker joins scheduler ownership, then sends status outside Core.

use core::num::NonZeroU64;
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
};
use wireless_cfg80211::{
    dispatch,
    inventory::{ProfileSource, WiphyId},
    regulatory::PolicyProvider,
    runtime::production::{EventPhase, EventWork, Phase},
};
use wireless_mt7925::{session::Epoch, status, txfree};

use super::{
    genl::{self, Publisher},
    mt7925_netdev::scheduled::{
        Pending,
        pump::Clock,
        terminal::{FinishFailure, Sink, StatusPass},
    },
    production_core::Core,
    production_station::{Datapath, DrainPass, Joined},
};

/// Actual device/pump signals. Native callbacks must not enter Core or
/// Port; wake/lost are worker-context notifications outside those locks.
pub(crate) trait Signals: Send + Sync + 'static {
    /// Wake the original host lifecycle/effect owner after a terminal join.
    /// The data runtime separately kicks the actual scheduler pump.
    fn wake(&self);
    /// Wake the actual management effect/deadline worker after native TX retirement.
    fn management(&self, interface: wireless_cfg80211::inventory::InterfaceId);
    fn record(&self, epoch: Epoch, record: txfree::Record);
    fn fault(&self, error: status::Error);
    fn lost(&self, error: dispatch::Error);
}

type Project<F, R> = fn(&mut F) -> dispatch::Result<&mut Datapath<R>>;

struct Destination<I, F, G, R> {
    core: Core<I, F, G>,
    id: WiphyId,
    epoch: Epoch,
    publisher: Publisher,
    project: Project<F, R>,
    wake_data: fn(&Core<I, F, G>, WiphyId, Epoch),
}

impl<I, F, G, R> Clone for Destination<I, F, G, R> {
    fn clone(&self) -> Self {
        Self {
            core: self.core.clone(),
            id: self.id,
            epoch: self.epoch,
            publisher: self.publisher,
            project: self.project,
            wake_data: self.wake_data,
        }
    }
}

impl<I: ProfileSource, F, G, R: PolicyProvider> Destination<I, F, G, R> {
    fn owner<'a>(&self, frontend: &'a mut F) -> dispatch::Result<&'a mut Datapath<R>> {
        let data = (self.project)(frontend)?;
        if data.epoch() != self.epoch {
            return Err(dispatch::Error::STALE);
        }
        Ok(data)
    }
}

struct InFlight {
    work: Option<EventWork<NonZeroU64>>,
    delivery: Option<dispatch::Result<()>>,
}

struct StatusPublisher {
    pending: Option<InFlight>,
}

enum Progress {
    Idle,
    Sent,
    Drained,
    Lost(dispatch::Error),
}

impl StatusPublisher {
    const fn new() -> Self {
        Self { pending: None }
    }

    fn joined<T>(
        owners: dispatch::Result<T>,
        delivered: dispatch::Result<()>,
    ) -> dispatch::Result<Progress> {
        // The original CPU frame and namespace leave Core as returned
        // owners. skb destruction and put_net run outside the owner lock.
        drop(owners?);
        Ok(match delivered {
            Ok(()) => Progress::Sent,
            Err(error) => Progress::Lost(error),
        })
    }

    // Keep the original packet retirement scratch separate from the
    // notification encoder/transport frame on the kernel stack.
    #[inline(never)]
    fn drain<I: ProfileSource, F, G, R: PolicyProvider>(
        target: &Destination<I, F, G, R>,
    ) -> dispatch::Result<Progress> {
        let drained = target
            .core
            .inspect_retained(target.id, |frontend, phase| {
                if phase == Phase::Reserved {
                    return Ok(DrainPass::Idle);
                }
                target.owner(frontend)?.drain_next()
            })??;
        match drained {
            DrainPass::Idle => Ok(Progress::Idle),
            DrainPass::Packet(Joined::Release(completed)) => {
                drop(completed);
                Ok(Progress::Drained)
            }
            DrainPass::Drained | DrainPass::Packet(Joined::Status) => Ok(Progress::Drained),
            DrainPass::Packet(Joined::Management(..) | Joined::Requeued | Joined::Fault) => {
                Err(dispatch::Error::PROTOCOL)
            }
        }
    }

    #[inline(never)]
    fn step<I: ProfileSource, F, G, R: PolicyProvider>(
        &mut self,
        target: &Destination<I, F, G, R>,
    ) -> dispatch::Result<Progress> {
        if let Some(pending) = self.pending.as_mut() {
            let (owners, delivered) = target.core.finish_notification(
                &mut pending.work,
                pending.delivery.ok_or(dispatch::Error::PROTOCOL)?,
                |frontend, _, cookie, result| {
                    (
                        target
                            .owner(frontend)
                            .and_then(|data| data.finish_status(cookie)),
                        result,
                    )
                },
            )?;
            self.pending = None;
            return Self::joined(owners, delivered);
        }
        let ready = target
            .core
            .inspect_retained(target.id, |frontend, phase| {
                let data = target.owner(frontend)?;
                if phase == Phase::Reserved {
                    return if data.status_empty() {
                        Ok(None)
                    } else {
                        Err(dispatch::Error::PROTOCOL)
                    };
                }
                if data.faulted() {
                    return Err(dispatch::Error::PROTOCOL);
                }
                Ok(data.ready_status())
            })??;
        let Some((cookie, net, bytes)) = ready else {
            return Self::drain(target);
        };
        let delivery = target.core.notify(
            target.id,
            EventPhase::Terminal,
            target.publisher,
            Some(&net),
            bytes,
            |frontend, registry, output| {
                let event = target
                    .owner(frontend)?
                    .prepare_status(registry, cookie, output)?;
                Ok((event, cookie))
            },
            |frontend, _, original, result| {
                (
                    target
                        .owner(frontend)
                        .and_then(|data| data.finish_status(original)),
                    result,
                )
            },
        );
        match delivery {
            Ok((owners, result)) => Self::joined(owners, result),
            Err(error) => {
                if let Some(work) = error.retained {
                    self.pending = Some(InFlight {
                        work: Some(work),
                        delivery: error.delivery,
                    });
                    return Err(error.error);
                }
                // A stale original destination may have been definitively
                // lost, e.g. namespace removal. Never discard on mere
                // temporary work-credit or encoder allocation failure.
                if matches!(
                    error.error,
                    dispatch::Error::STALE | dispatch::Error::NO_DEVICE
                ) {
                    let lost = target.core.terminal(target.id, |frontend, registry| {
                        target
                            .owner(frontend)?
                            .discard_lost_status(registry, cookie)
                    })?;
                    if let Ok(owners) = lost {
                        drop(owners);
                        return Ok(Progress::Lost(error.error));
                    }
                }
                Err(error.error)
            }
        }
    }
}

enum Binding<I, F, G, R> {
    Unbound,
    Bound(Destination<I, F, G, R>),
    Detached,
}

/// Late-bound original terminal sink. Allocate before native status
/// service creation; bind while the actual PHY is still private. There
/// is no borrowed pointer into the shared Core or physical Port.
#[pin_data]
pub(crate) struct CoreSink<I, F, G, R, H> {
    epoch: Epoch,
    signals: H,
    #[pin]
    target: Mutex<Binding<I, F, G, R>>,
    #[pin]
    status: Mutex<StatusPublisher>,
}

impl<I: ProfileSource, F, G, R: PolicyProvider, H: Signals> CoreSink<I, F, G, R, H> {
    pub(crate) fn allocate(epoch: Epoch, signals: H) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                epoch, signals,
                target <- kernel::new_mutex!(Binding::Unbound, "mt7925-terminal-route"),
                status <- kernel::new_mutex!(StatusPublisher::new(), "mt7925-terminal-notification"),
            }),
            GFP_KERNEL,
        )
    }

    /// Bind exactly once while the original frontend is still private.
    /// The first external wiphy event may immediately admit TX work.
    pub(crate) fn bind(
        &self,
        core: Core<I, F, G>,
        id: WiphyId,
        publisher: genl::Publisher,
        project: Project<F, R>,
        wake_data: fn(&Core<I, F, G>, WiphyId, Epoch),
    ) -> dispatch::Result<()> {
        if core.preparing(id, |frontend| project(frontend).map(|data| data.epoch()))?? != self.epoch
        {
            return Err(dispatch::Error::STALE);
        }
        let mut target = self.target.lock();
        if !matches!(*target, Binding::Unbound) {
            return Err(dispatch::Error::BUSY);
        }
        *target = Binding::Bound(Destination {
            core,
            id,
            epoch: self.epoch,
            publisher,
            project,
            wake_data,
        });
        Ok(())
    }

    fn target(&self) -> Option<Destination<I, F, G, R>> {
        match &*self.target.lock() {
            Binding::Bound(target) => Some(target.clone()),
            Binding::Unbound | Binding::Detached => None,
        }
    }

    /// Break the Core/physical owner reference graph after Deferred's
    /// actual seal/join and before original frontend retirement. No new
    /// terminal producer may be admitted after this boundary.
    pub(crate) fn detach(&self) -> dispatch::Result<()> {
        if self.status.lock().pending.is_some() {
            return Err(dispatch::Error::BUSY);
        }
        if let Some(target) = self.target() {
            let credit = target.core.inspect_retained(target.id, |frontend, _| {
                let owner = target.owner(frontend)?;
                if !owner.status_empty() {
                    return Err(dispatch::Error::BUSY);
                }
                Ok(owner.take_credit_wake())
            })??;
            // Break the original capacity producer/Core cycle outside Core.
            drop(credit);
        }
        let original = core::mem::replace(&mut *self.target.lock(), Binding::Detached);
        drop(original);
        Ok(())
    }
}

impl<I, F, G, R, H> Sink for Arc<CoreSink<I, F, G, R, H>>
where
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    R: PolicyProvider + Send + 'static,
    H: Signals,
{
    #[inline(never)]
    fn finish(&self, pending: Pending) -> core::result::Result<(), FinishFailure> {
        let Some(target) = self.target() else {
            return Err(FinishFailure::Retain(pending));
        };
        if pending.epoch() != self.epoch {
            return Err(FinishFailure::Retain(pending));
        }
        let result = target
            .core
            .terminal_owned(target.id, pending, |frontend, _, pending| {
                match target.owner(frontend) {
                    Ok(data) => data.retire_pending(pending, Clock::now()),
                    Err(_) => Err(pending),
                }
            })
            .unwrap_or_else(|(_, pending)| Err(pending));
        match result {
            Ok(Joined::Release(completed)) => {
                drop(completed);
                Ok(())
            }
            Ok(Joined::Management(interface, packet)) => {
                drop(packet);
                self.signals.management(interface);
                Ok(())
            }
            Ok(Joined::Status | Joined::Requeued) => Ok(()),
            Ok(Joined::Fault) => Err(FinishFailure::Stored),
            Err(pending) => Err(FinishFailure::Retain(pending)),
        }
    }

    fn status(&self) -> StatusPass {
        let Some(target) = self.target() else {
            return StatusPass::Idle;
        };
        let result = self.status.lock().step(&target);
        match result {
            Ok(Progress::Idle) => StatusPass::Idle,
            Ok(Progress::Sent | Progress::Drained) => StatusPass::Progress,
            Ok(Progress::Lost(error)) => {
                self.signals.lost(error);
                StatusPass::Progress
            }
            Err(dispatch::Error::NO_MEMORY | dispatch::Error::BUSY) => StatusPass::Retry,
            Err(_) => StatusPass::Fault,
        }
    }

    fn drained(&self) -> bool {
        if self.status.lock().pending.is_some() {
            return false;
        }
        self.target().is_none_or(|target| {
            target
                .core
                .inspect_retained(target.id, |frontend, _| {
                    target.owner(frontend).is_ok_and(|data| data.status_empty())
                })
                .unwrap_or(false)
        })
    }

    fn wake(&self, joined_terminal: bool) {
        if let Some(target) = self.target() {
            (target.wake_data)(&target.core, target.id, target.epoch);
        }
        if joined_terminal {
            self.signals.wake();
        }
    }
    fn record(&self, epoch: Epoch, record: txfree::Record) {
        self.signals.record(epoch, record);
    }
    fn fault(&self, error: status::Error) {
        self.signals.fault(error);
    }
}
