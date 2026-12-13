// SPDX-License-Identifier: GPL-2.0-only
//! Route original Wave7 terminal owners to the retained native frontend.
//! No physical callback enters Core; transport runs outside its owner lock.

use core::num::NonZeroU64;
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
    time::{ClockSource, Monotonic, NSEC_PER_USEC},
};
use wireless_ath12k::transport::BootIdentity;
use wireless_cfg80211::{
    dispatch,
    inventory::{ProfileSource, WiphyId},
    runtime::production::{EventPhase, EventWork, Phase},
};

use super::{
    super::{genl, host_skb::HostSkb, production_core::Core, tx_skb, wireless_core},
    DataCharge, Failure, Terminal, mac, status,
    terminal::{FinishFailure, Sink, StatusPass},
};

pub(crate) struct Projection<'a> {
    pub(crate) boot: BootIdentity,
    pub(crate) radio: &'a mut wireless_core::Radio<HostSkb>,
    pub(crate) statuses: &'a mut status::Queue,
    pub(crate) accounting: &'a dyn status::Accounting,
}

type Project<F> = for<'a> fn(&'a mut F) -> dispatch::Result<Projection<'a>>;

/// Process-context signals to the original physical producer. Neither
/// these calls nor the notification transport runs with Core locked.
pub(crate) trait Signals: Send + Sync + 'static {
    fn fault(&self, failure: Failure);
    fn lost(&self, error: dispatch::Error);
}

struct Target<I, F, G> {
    core: Core<I, F, G>,
    id: WiphyId,
    boot: BootIdentity,
    publisher: genl::Publisher,
    project: Project<F>,
    credit: fn(&mut F),
    can_detach: fn(&F) -> bool,
}

impl<I, F, G> Clone for Target<I, F, G> {
    fn clone(&self) -> Self {
        Self {
            core: self.core.clone(),
            id: self.id,
            boot: self.boot,
            publisher: self.publisher,
            project: self.project,
            credit: self.credit,
            can_detach: self.can_detach,
        }
    }
}

impl<I, F, G> Target<I, F, G> {
    fn owner<'a>(&self, frontend: &'a mut F) -> dispatch::Result<Projection<'a>> {
        let data = (self.project)(frontend)?;
        if data.boot != self.boot {
            return Err(dispatch::Error::STALE);
        }
        Ok(data)
    }
}

struct InFlight {
    work: Option<EventWork<NonZeroU64>>,
    delivered: Option<dispatch::Result<()>>,
}

struct StatusPublisher {
    pending: Option<InFlight>,
}

enum Progress {
    Idle,
    Sent,
    Lost(dispatch::Error),
}

impl StatusPublisher {
    fn joined<T>(
        owners: dispatch::Result<T>,
        delivered: dispatch::Result<()>,
    ) -> dispatch::Result<Progress> {
        // Release the original skb and namespace reference outside Core.
        drop(owners?);
        Ok(match delivered {
            Ok(()) => Progress::Sent,
            Err(error) => Progress::Lost(error),
        })
    }

    #[inline(never)]
    fn step<I: ProfileSource, F, G>(
        &mut self,
        target: &Target<I, F, G>,
    ) -> dispatch::Result<Progress> {
        if let Some(pending) = self.pending.as_mut() {
            let (owners, delivered) = target.core.finish_notification(
                &mut pending.work,
                pending.delivered.ok_or(dispatch::Error::PROTOCOL)?,
                |frontend, _, cookie, result| {
                    (
                        target
                            .owner(frontend)
                            .and_then(|data| data.statuses.finish(cookie)),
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
                if phase == Phase::Reserved && !data.statuses.empty() {
                    return Err(dispatch::Error::PROTOCOL);
                }
                let Some((cookie, net)) = data.statuses.ready() else {
                    return Ok(None);
                };
                let packet = data
                    .statuses
                    .ready_packet(cookie)
                    .ok_or(dispatch::Error::PROTOCOL)?;
                let bytes = packet
                    .bytes()
                    .len()
                    .checked_add(128)
                    .ok_or(dispatch::Error::PROTOCOL)?;
                Ok(Some((cookie, net.clone(), bytes)))
            })??;
        let Some((cookie, net, bytes)) = ready else {
            return Ok(Progress::Idle);
        };
        let delivery = target.core.notify(
            target.id,
            EventPhase::Terminal,
            target.publisher,
            Some(&net),
            bytes,
            |frontend, registry, output| {
                let event =
                    status::prepare(target.owner(frontend)?.statuses, registry, cookie, output)?;
                Ok((event, cookie))
            },
            |frontend, _, cookie, result| {
                (
                    target
                        .owner(frontend)
                        .and_then(|data| data.statuses.finish(cookie)),
                    result,
                )
            },
        );
        match delivery {
            Ok((owners, result)) => Self::joined(owners, result),
            Err(error) => {
                if let Some(work) = error.retained {
                    // A transport attempt has already occurred. Retry only
                    // its retained Core receipt, never send a second event.
                    self.pending = Some(InFlight {
                        work: Some(work),
                        delivered: error.delivery,
                    });
                    return Err(error.error);
                }
                if matches!(
                    error.error,
                    dispatch::Error::STALE | dispatch::Error::NO_DEVICE
                ) {
                    let lost = target.core.terminal(target.id, |frontend, registry| {
                        target
                            .owner(frontend)?
                            .statuses
                            .discard_lost(registry, cookie)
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

enum Binding<I, F, G> {
    Unbound,
    Bound(Target<I, F, G>),
    Detached,
}

/// Created before the physical callback owner, bound to the exact original
/// hidden frontend before publication. Detach after the fenced worker join
/// to break the retained Core/physical owner reference graph.
#[pin_data]
pub(crate) struct CoreSink<I, F, G, H> {
    boot: BootIdentity,
    signals: H,
    #[pin]
    target: Mutex<Binding<I, F, G>>,
    #[pin]
    status: Mutex<StatusPublisher>,
    #[pin]
    joined: Mutex<Option<(HostSkb, mac::Terminal, bool)>>,
}

impl<I: ProfileSource, F, G, H: Signals> CoreSink<I, F, G, H> {
    pub(crate) fn allocate(boot: BootIdentity, signals: H) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                boot, signals,
                target <- kernel::new_mutex!(Binding::Unbound, "wave7-terminal-route"),
                status <- kernel::new_mutex!(StatusPublisher { pending: None }, "wave7-terminal-status"),
                joined <- kernel::new_mutex!(None, "wave7-terminal-joined"),
            }),
            GFP_KERNEL,
        )
    }

    pub(crate) fn bind(
        &self,
        core: Core<I, F, G>,
        id: WiphyId,
        publisher: genl::Publisher,
        project: Project<F>,
        credit: fn(&mut F),
        can_detach: fn(&F) -> bool,
    ) -> dispatch::Result<()> {
        if core.preparing(id, |frontend| project(frontend).map(|data| data.boot))?? != self.boot {
            return Err(dispatch::Error::STALE);
        }
        let mut target = self.target.lock();
        if !matches!(*target, Binding::Unbound) {
            return Err(dispatch::Error::BUSY);
        }
        *target = Binding::Bound(Target {
            core,
            id,
            boot: self.boot,
            publisher,
            project,
            credit,
            can_detach,
        });
        Ok(())
    }

    fn target(&self) -> Option<Target<I, F, G>> {
        match &*self.target.lock() {
            Binding::Bound(target) => Some(target.clone()),
            Binding::Unbound | Binding::Detached => None,
        }
    }

    /// Route ordered control completion without requiring live admission.
    /// The callback must not reenter HIF or the shared Core.
    pub(crate) fn with_terminal_owner<T>(
        &self,
        operation: impl FnOnce(&mut F) -> T,
    ) -> dispatch::Result<T> {
        let target = self.target().ok_or(dispatch::Error::STALE)?;
        target.core.terminal(target.id, |frontend, _| {
            target.owner(frontend)?;
            Ok(operation(frontend))
        })?
    }

    pub(crate) fn with_retained_owner<T>(
        &self,
        operation: impl FnOnce(&mut F) -> T,
    ) -> dispatch::Result<Option<T>> {
        let Some(target) = self.target() else {
            return Ok(None);
        };
        target.core.inspect_retained(target.id, |frontend, _| {
            target.owner(frontend)?;
            Ok(Some(operation(frontend)))
        })?
    }

    /// Caller has sealed and joined all physical and software producers.
    pub(crate) fn detach(&self) -> dispatch::Result<()> {
        if !self.empty() {
            return Err(dispatch::Error::BUSY);
        }
        if let Some(target) = self.target()
            && !target
                .core
                .inspect_retained(target.id, |frontend, _| (target.can_detach)(frontend))?
        {
            return Err(dispatch::Error::BUSY);
        }
        let original = core::mem::replace(&mut *self.target.lock(), Binding::Detached);
        drop(original);
        Ok(())
    }

    fn empty(&self) -> bool {
        if self.joined.lock().is_some() || self.status.lock().pending.is_some() {
            return false;
        }
        self.target().is_none_or(|target| {
            target
                .core
                .inspect_retained(target.id, |frontend, _| {
                    target
                        .owner(frontend)
                        .is_ok_and(|data| data.statuses.empty())
                })
                .unwrap_or(false)
        })
    }
}

impl<I, F, G, H> Sink<DataCharge> for Arc<CoreSink<I, F, G, H>>
where
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    H: Signals,
{
    #[inline(never)]
    fn finish(
        &self,
        packet: tx_skb::Completed<DataCharge>,
    ) -> core::result::Result<(), FinishFailure<DataCharge>> {
        let Some(target) = self.target() else {
            return Err(FinishFailure::Unjoined(packet));
        };
        let mut joined = self.joined.lock();
        if joined.is_some() {
            return Err(FinishFailure::Unjoined(packet));
        }
        let mut terminal = Terminal::from_completed(packet, |charge| {
            (charge.boot() == self.boot).then_some(charge)
        })
        .map_err(FinishFailure::Unjoined)?;
        let now = u64::try_from(Monotonic::ktime_get() / NSEC_PER_USEC).unwrap_or_default();
        let result = target.core.terminal(target.id, |frontend, _| {
            let data = target.owner(frontend)?;
            let (skb, receipt, acked) = terminal.join(data.radio, data.statuses, now)?;
            match status::complete(data.statuses, data.accounting, skb, receipt, acked) {
                Ok(packet) => Ok(packet),
                Err(retained) => {
                    *joined = Some(retained);
                    Err(Failure::Ownership)
                }
            }
        });
        drop(joined);
        match result {
            Ok(Ok(packet)) => {
                drop(packet);
                Ok(())
            }
            _ => Err(terminal
                .into_unjoined()
                .map_or(FinishFailure::Stored, FinishFailure::Unjoined)),
        }
    }

    fn status(&self) -> StatusPass {
        let Some(target) = self.target() else {
            return StatusPass::Idle;
        };
        // The shared MAC receipt may already have retired when the
        // notification credit join failed. Retry only the retained CPU owner.
        {
            let mut joined = self.joined.lock();
            if joined.is_some() {
                let result = target.core.terminal(target.id, |frontend, _| {
                    let data = target.owner(frontend)?;
                    let (skb, receipt, acked) = joined.take().ok_or(Failure::Ownership)?;
                    match status::complete(data.statuses, data.accounting, skb, receipt, acked) {
                        Ok(packet) => Ok(packet),
                        Err(retained) => {
                            *joined = Some(retained);
                            Err(Failure::Ownership)
                        }
                    }
                });
                drop(joined);
                match result {
                    Ok(Ok(packet)) => drop(packet),
                    Ok(Err(failure)) => return StatusPass::Fault(failure),
                    Err(error) => return StatusPass::Fault(error.into()),
                }
            }
        }
        let result = self.status.lock().step(&target);
        match result {
            Ok(Progress::Idle) => StatusPass::Idle,
            Ok(Progress::Sent) => StatusPass::Progress,
            Ok(Progress::Lost(error)) => {
                self.signals.lost(error);
                StatusPass::Progress
            }
            Err(dispatch::Error::NO_MEMORY | dispatch::Error::BUSY) => StatusPass::Retry,
            Err(error) => StatusPass::Fault(Failure::Shared(error)),
        }
    }

    fn drained(&self) -> bool {
        self.empty()
    }

    fn recovery_joined(&self) -> Result<bool> {
        if self.joined.lock().is_some() {
            return Ok(false);
        }
        let target = self.target().ok_or(ENODEV)?;
        target
            .core
            .inspect_retained(target.id, |frontend, _| {
                target
                    .owner(frontend)
                    .map(|data| data.radio.recovery_joined())
            })
            .map_err(|error| Error::from_errno(error.linux()))?
            .map_err(|error| Error::from_errno(error.linux()))
    }

    fn wake(&self) {
        if let Some(target) = self.target() {
            let _ = target.core.live(target.id, |frontend, _| {
                // Check the original boot, even when another device now
                // occupies the same physical bus slot. Only enqueue work.
                if target.owner(frontend).is_ok() {
                    (target.credit)(frontend);
                }
            });
        }
    }

    fn fault(&self) {
        self.signals.fault(Failure::Ownership);
    }

    fn status_fault(&self, reason: Failure) {
        self.signals.fault(reason);
    }
}
