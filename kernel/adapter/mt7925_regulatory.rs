// SPDX-License-Identifier: GPL-2.0-only
//! Deferred shared regulatory notification and native firmware policy owner.
//! The short snapshot lock never nests with the original Port/MCU mutex.
//! New callbacks revoke the gate before copying or allocating anything.

use core::num::NonZeroU64;
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
    time::msecs_to_jiffies,
    workqueue::{self, DelayedWork, WorkItem},
};
use wireless_ieee80211::channel::Channel;
use wireless_mt7925::{
    host_regulatory::{self, BoardLimit, ChannelSnapshot, Domain, Snapshot},
    offchannel::Progress,
    profile::Profile,
    regulatory::{self, Generation},
    regulatory_gate::{Gate, Latest, Ticket, Update},
};

use super::mt7925_wiphy::Channels;
use super::{
    irq_lock,
    mt7925::monotonic_ms,
    mt7925_driver::{Frontend, Live, Port},
    mt7925_offchannel, mt7925_setup,
};

#[derive(Debug)]
pub(crate) enum Failure {
    Snapshot(Error),
    Host(host_regulatory::Error),
    Native(mt7925_setup::Failure),
    Offchannel(mt7925_offchannel::Failure),
    Drain(Error),
    Timeout,
}

/// Completion is tied to the exact host revision; a newer notification
/// may already have revoked it by the time the upper owner observes it.
pub(crate) enum Outcome {
    Applied(Generation, Channels),
    Rejected(Failure),
    Recovery(Failure),
}

/// Actual upper MLME, scan and board policy. The worker supplies the
/// native policy transaction and checks the original lane/data owners.
/// # Safety
/// Callback-side methods never wait for the Port, firmware or worker.
/// drain() runs inside the original Port with new RF admission revoked;
/// it must stop all autonomous BSS/offload transmissions, return any
/// staged packet ownership, and provide actual RF/event-drain evidence
/// for upper-owned ROC and scheduled operations before releasing them.
/// Immediate scan retirement belongs to the original shared scan work owner.
/// Returning true means no old autonomous producer or upper RF route
/// can transmit; the worker independently checks native lane/data idle.
/// No upper callback may acquire RTNL or reenter the Port. Domain and
/// board limits are real qualified constraints, not guessed defaults.
/// result() is a notification, never an RF permit. join() stops/joins
/// remaining upper producers outside the Port and shared Core locks.
pub(crate) unsafe trait Upper<P: Frontend>: Send + Sync + 'static {
    fn revoked(&self);
    fn drain(&self, live: &mut Live<'_, P>) -> Result<bool>;
    fn board(&self, channel: Channel) -> Option<BoardLimit<'_>>;
    fn result(&self, gate: &Gate, ticket: Ticket, outcome: Outcome);
    fn join(&self);
}

/// Owned exact shared regulatory snapshot, not a Linux wiphy callback
/// or an independent host policy. Allocation/read failures are retained
/// as failed work for the same revoked revision.
pub(crate) struct Change {
    domain: Domain,
    country: Option<[u8; 2]>,
    country_ie_environment: u8,
    channels: KVVec<ChannelSnapshot>,
}

impl Change {
    pub(crate) fn capture(domain: Domain, snapshot: Snapshot<'_>) -> Result<Self> {
        let mut channels = KVVec::with_capacity(snapshot.channels.len(), GFP_KERNEL)?;
        channels.extend_from_slice(snapshot.channels, GFP_KERNEL)?;
        Ok(Self {
            domain,
            country: snapshot.country,
            country_ie_environment: snapshot.country_ie_environment,
            channels,
        })
    }
}

struct Pending {
    change: Result<Change>,
    deadline_ms: u64,
}

enum Pass {
    Superseded,
    Retry,
    Done(Outcome),
}

/// The original Port also retains its module and PCI reservation for
/// every queued callback and worker invocation.
#[pin_data]
pub(crate) struct Worker<P: Frontend, U: Upper<P>> {
    port: Arc<Port<P>>,
    gate: Arc<Gate>,
    profile: Profile,
    upper: U,
    drain_ms: NonZeroU64,
    #[pin]
    pending: Mutex<Latest<Pending>>,
    #[pin]
    work: DelayedWork<Self>,
}

kernel::impl_has_delayed_work! {
    impl{P: Frontend, U: Upper<P>} HasDelayedWork<Worker<P,U>> for Worker<P,U> { self.work }
}

impl<P: Frontend, U: Upper<P>> Worker<P, U> {
    pub(crate) fn allocate(
        port: Arc<Port<P>>,
        gate: Arc<Gate>,
        profile: Profile,
        upper: U,
        drain_ms: NonZeroU64,
    ) -> Result<Arc<Self>> {
        if port.epoch() != gate.epoch() {
            return Err(EINVAL);
        }
        Arc::pin_init(
            pin_init!(Self {
                port, gate, profile, upper, drain_ms,
                pending <- kernel::new_mutex!(Latest::new(), "mt7925-regulatory-snapshot"),
                work <- DelayedWork::new(kernel::c_str!("mt7925-regulatory-worker"),
                    kernel::static_lock_class!(), kernel::c_str!("mt7925-regulatory-retry"),
                    kernel::static_lock_class!()),
            }),
            GFP_KERNEL,
        )
    }

    /// Revoke before snapshot construction, while the original shared
    /// owner still serializes its policy transition.
    pub(crate) fn revoke(&self) -> Option<Ticket> {
        let ticket = self.pending.lock().revoke(&self.gate);
        self.upper.revoked();
        ticket
    }

    /// Queue the exact original revision. A stale copy must not replace
    /// a newer policy; failed copies are still processed after RF drain.
    pub(crate) fn submit(this: &Arc<Self>, ticket: Ticket, change: Result<Change>) -> Result {
        let mut pending = this.pending.lock();
        if !pending.submit(
            &this.gate,
            ticket,
            Pending {
                change,
                deadline_ms: monotonic_ms().saturating_add(this.drain_ms.get()),
            },
        ) {
            return Err(EAGAIN);
        }
        irq_lock::reschedule::<_, 0>(this.clone(), 0);
        Ok(())
    }

    /// Close all producers before joining outside both owner locks.
    pub(crate) fn close_join(&self) {
        self.pending.lock().close(&self.gate);
        irq_lock::flush(&self.work);
        self.upper.join();
    }

    fn fail(live: &mut Live<'_, P>, failure: Failure, error: Error) -> Pass {
        live.regulatory_fault(error);
        Pass::Done(Outcome::Recovery(failure))
    }

    fn retry(live: &mut Live<'_, P>, pending: &Pending) -> Pass {
        if monotonic_ms() >= pending.deadline_ms {
            Self::fail(live, Failure::Timeout, ETIMEDOUT)
        } else {
            Pass::Retry
        }
    }

    /// Resolve the copied shared policy only after the old native owners have
    /// drained. Allocate the two inventories in heap storage.
    #[inline(never)]
    fn apply(&self, live: &mut Live<'_, P>, update: &Update<Pending>) -> Pass {
        let change = match &update.value.change {
            Ok(change) => change,
            Err(error) => return Pass::Done(Outcome::Rejected(Failure::Snapshot(*error))),
        };
        let snapshots = change.channels.as_slice();
        let mut channels = match KVVec::with_capacity(snapshots.len(), GFP_KERNEL) {
            Ok(channels) => channels,
            Err(_) => return Pass::Done(Outcome::Rejected(Failure::Snapshot(ENOMEM))),
        };
        for _ in snapshots {
            if channels.push(host_regulatory::empty(), GFP_KERNEL).is_err() {
                return Pass::Done(Outcome::Rejected(Failure::Snapshot(ENOMEM)));
            }
        }
        let policy = match host_regulatory::resolve(
            self.profile,
            change.domain,
            Snapshot {
                country: change.country,
                country_ie_environment: change.country_ie_environment,
                channels: snapshots,
            },
            |channel| self.upper.board(channel),
            channels.as_mut_slice(),
        ) {
            Ok(policy) => policy,
            Err(error) => return Pass::Done(Outcome::Rejected(Failure::Host(error))),
        };
        match live
            .context
            .apply_regulatory(live.engine, update.ticket, policy)
        {
            Ok(generation) => {
                match Channels::capture(live.context, self.profile, update.ticket, snapshots) {
                    Ok(channels) => Pass::Done(Outcome::Applied(generation, channels)),
                    Err(error) if error == EAGAIN => Pass::Superseded,
                    Err(error) => Self::fail(live, Failure::Snapshot(error), error),
                }
            }
            Err(mt7925_setup::Failure::Kernel(error)) if error == EAGAIN => Pass::Superseded,
            Err(mt7925_setup::Failure::Kernel(error)) if error == EBUSY => {
                Self::retry(live, &update.value)
            }
            Err(error) if live.context.regulatory().state() == regulatory::State::Faulted => {
                Self::fail(live, Failure::Native(error), EIO)
            }
            Err(error @ mt7925_setup::Failure::Regulatory(regulatory::Failure::Policy(_))) => {
                Pass::Done(Outcome::Rejected(Failure::Native(error)))
            }
            Err(error) => Self::fail(live, Failure::Native(error), EIO),
        }
    }

    #[inline(never)]
    fn pass(&self, live: &mut Live<'_, P>, update: &Update<Pending>) -> Pass {
        if live.context.begin_regulatory(update.ticket).is_err() {
            return Pass::Superseded;
        }
        // Revocation closes the old native generation. Drive the real
        // stop command, but leave terminal event fencing and retirement to
        // the native immediate-scan worker or original upper ROC owner. A stop ACK is not a fence.
        let progress = live.context.offchannel.progress(live.context.regulatory());
        if let Progress::Faulted(_) = progress {
            return Self::fail(live, Failure::Drain(EIO), EIO);
        }
        if let Progress::StopRequired(ticket) = progress
            && live.context.ready_for(self.port.epoch())
            && let Err(error) =
                mt7925_offchannel::Controller::stop(&live.context.offchannel, live.engine, ticket)
        {
            match live.context.offchannel.progress(live.context.regulatory()) {
                Progress::StopRequired(current) if current == ticket => {
                    return Self::retry(live, &update.value);
                }
                Progress::Draining(current) if current == ticket => {}
                _ => return Self::fail(live, Failure::Offchannel(error), EIO),
            }
        }
        let ready = match self.upper.drain(live) {
            Ok(ready) => ready,
            Err(error) => return Self::fail(live, Failure::Drain(error), error),
        };
        if !self.gate.pending(update.ticket) {
            return Pass::Superseded;
        }
        if !ready || !live.context.offchannel_idle() || !live.context.ready_for(self.port.epoch()) {
            return Self::retry(live, &update.value);
        }
        match live.engine.check_data_idle() {
            Ok(()) => self.apply(live, update),
            Err(error) if error == EBUSY => Self::retry(live, &update.value),
            Err(error) => Self::fail(live, Failure::Drain(error), error),
        }
    }
}

impl<P: Frontend, U: Upper<P>> WorkItem for Worker<P, U> {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        let Some(update) = this.pending.lock().take(&this.gate) else {
            return;
        };
        let pass = this
            .port
            .with_live(|mut live| this.pass(&mut live, &update));
        match pass {
            Ok(Pass::Retry) => {
                let mut pending = this.pending.lock();
                if pending.retry(&this.gate, update) {
                    // A concurrent notifier already queued immediate work.
                    // Do not move an earlier pending wake to the retry delay.
                    let _ = workqueue::system()
                        .enqueue_delayed::<_, 0>(this.clone(), msecs_to_jiffies(20));
                }
            }
            Ok(Pass::Done(outcome)) => this.upper.result(&this.gate, update.ticket, outcome),
            Ok(Pass::Superseded) | Err(_) => {}
        }
    }
}
