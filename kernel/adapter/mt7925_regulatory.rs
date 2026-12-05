// SPDX-License-Identifier: GPL-2.0-only
//! Deferred Linux regulatory notification and native firmware policy owner.
//! The short snapshot lock never nests with the original Port/MCU mutex.
//! New callbacks revoke the gate before copying or allocating anything.

use core::num::NonZeroU64;
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
    time::msecs_to_jiffies,
    workqueue::{self, DelayedWork, WorkItem},
};
use wireless_cfg80211::scan::Ticket as ScanTicket;
use wireless_ieee80211::channel::Channel;
use wireless_mt7925::{
    host_regulatory::{self, BoardLimit, ChannelSnapshot, Domain, Snapshot},
    offchannel::Progress,
    profile::Profile,
    regulatory::{self, Generation},
    regulatory_gate::{Gate, Latest, Ticket, Update},
};

use super::{
    irq_lock,
    mt7925::monotonic_ms,
    mt7925_driver::{Frontend, Live, Port},
    mt7925_interface::Interfaces,
    mt7925_offchannel,
    mt7925_scan::{Routes, Wake},
    mt7925_scan_worker::{self, Reporter, Service as ScanService},
    mt7925_setup,
    wiphy::{self, RegulatoryChange},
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
    Applied(Generation),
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
/// Immediate scan retirement belongs exclusively to the native scan worker.
/// Returning true means no old autonomous producer or upper RF route
/// can transmit; the worker independently checks native lane/data idle.
/// No upper callback may acquire RTNL/wiphy under the Port. Domain and
/// board limits are real qualified constraints, not guessed defaults.
/// result() is a notification, never an RF permit. join() stops/joins
/// remaining upper producers outside the Port and wiphy locks.
pub(crate) unsafe trait Upper<P: Frontend>:
    mt7925_scan_worker::Policy<P> + Send + Sync + 'static
{
    fn revoked(&self);
    fn drain(&self, live: &mut Live<'_, P>) -> Result<bool>;
    fn domain(&self, live: &Live<'_, P>, change: &RegulatoryChange) -> Result<Domain>;
    fn board(&self, channel: Channel) -> Option<BoardLimit<'_>>;
    fn result(&self, gate: &Gate, ticket: Ticket, outcome: Outcome);
    fn join(&self);
}

struct Pending {
    change: RegulatoryChange,
    deadline_ms: u64,
}

enum Pass {
    Superseded,
    Retry,
    Done(Outcome),
}

/// The original Port also retains its module and PCI reservation for
/// every queued callback, worker invocation and wiphy Controller clone.
#[pin_data]
pub(crate) struct Worker<P: Frontend, U: Upper<P>> {
    port: Arc<Port<P>>,
    gate: Arc<Gate>,
    profile: Profile,
    upper: U,
    drain_ms: NonZeroU64,
    scan: Arc<ScanService>,
    #[pin]
    scan_work: DelayedWork<Self, 1>,
    #[pin]
    pending: Mutex<Latest<Pending>>,
    #[pin]
    work: DelayedWork<Self>,
}

kernel::impl_has_delayed_work! {
    impl{P: Frontend, U: Upper<P>} HasDelayedWork<Worker<P,U>> for Worker<P,U> { self.work }
    impl{P: Frontend, U: Upper<P>} HasDelayedWork<Worker<P,U>, 1> for Worker<P,U> { self.scan_work }
}

impl<P: Frontend, U: Upper<P>> Worker<P, U> {
    pub(super) fn allocate(
        port: Arc<Port<P>>,
        gate: Arc<Gate>,
        profile: Profile,
        upper: U,
        drain_ms: NonZeroU64,
        scan_ms: NonZeroU64,
        routes: Arc<Routes>,
        interfaces: Arc<Interfaces>,
    ) -> Result<Arc<Self>> {
        if port.epoch() != gate.epoch() {
            return Err(EINVAL);
        }
        let scan = ScanService::allocate(
            gate.clone(),
            routes,
            interfaces,
            profile.antenna_mask(),
            scan_ms,
            drain_ms,
        )?;
        Arc::pin_init(
            pin_init!(Self {
                port, gate, profile, upper, drain_ms, scan,
                scan_work <- DelayedWork::new(kernel::c_str!("mt7925-scan-worker"),
                    kernel::static_lock_class!(), kernel::c_str!("mt7925-scan-retry"),
                    kernel::static_lock_class!()),
                pending <- kernel::new_mutex!(Latest::new(), "mt7925-regulatory-snapshot"),
                work <- DelayedWork::new(kernel::c_str!("mt7925-regulatory-worker"),
                    kernel::static_lock_class!(), kernel::c_str!("mt7925-regulatory-retry"),
                    kernel::static_lock_class!()),
            }),
            GFP_KERNEL,
        )
    }

    pub(super) fn attach_scan_reporter(this: &Arc<Self>, reporter: Arc<dyn Reporter>) -> Result {
        let wake: Arc<dyn Wake> = Arc::new(ScanWake(this.clone()), GFP_KERNEL)?;
        this.scan.attach(reporter, wake)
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

    /// Resolve the copied Linux ABI only after the old native owners have
    /// drained. Allocate the two inventories in heap storage.
    #[inline(never)]
    fn apply(&self, live: &mut Live<'_, P>, update: &Update<Pending>) -> Pass {
        let change = &update.value.change;
        let snapshots = match self.snapshot(change) {
            Ok(snapshots) => snapshots,
            Err(error) => return Pass::Done(Outcome::Rejected(Failure::Snapshot(error))),
        };
        let domain = match self.upper.domain(live, change) {
            Ok(domain) => domain,
            Err(error) => return Pass::Done(Outcome::Rejected(Failure::Snapshot(error))),
        };
        let mut channels = match KVVec::with_capacity(snapshots.len(), GFP_KERNEL) {
            Ok(channels) => channels,
            Err(_) => return Pass::Done(Outcome::Rejected(Failure::Snapshot(ENOMEM))),
        };
        for _ in &snapshots {
            if channels.push(host_regulatory::empty(), GFP_KERNEL).is_err() {
                return Pass::Done(Outcome::Rejected(Failure::Snapshot(ENOMEM)));
            }
        }
        let policy = match host_regulatory::resolve(
            self.profile,
            domain,
            Snapshot {
                country: change.country,
                country_ie_environment: change.environment,
                channels: snapshots.as_slice(),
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
            Ok(generation) => Pass::Done(Outcome::Applied(generation)),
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

    fn snapshot(&self, change: &RegulatoryChange) -> Result<KVVec<ChannelSnapshot>> {
        let channels = change.channels.as_ref().map_err(|error| *error)?;
        let mut rows = KVVec::with_capacity(channels.len(), GFP_KERNEL)?;
        for row in channels {
            rows.push(
                ChannelSnapshot {
                    channel: row.channel.channel()?,
                    flags: row.channel.flags,
                    power_dbm: row.channel.power,
                    reg_power_dbm: row.max_reg_power,
                    antenna_gain_dbi: row.antenna_gain,
                    dfs_state: row.dfs_state,
                    psd_dbm_mhz: row.psd,
                },
                GFP_KERNEL,
            )?;
        }
        Ok(rows)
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

// SAFETY: the native gate is revoked before snapshot allocation. All
// long-lived work uses the original Port, never from a cfg80211 callback.
// Upper's contract forbids lock inversion and supplies physical RF fences.
unsafe impl<P: Frontend, U: Upper<P>> wiphy::Operations for Arc<Worker<P, U>> {
    fn start(
        &self,
        ticket: ScanTicket,
        interface: wiphy::Interface,
        request: wiphy::ScanInput,
    ) -> Result {
        self.scan.submit(ticket, interface, request, || {
            irq_lock::reschedule::<_, 1>(self.clone(), 0)
        })
    }
    fn abort(&self, ticket: ScanTicket) {
        self.scan.abort(Some(ticket), || {
            irq_lock::reschedule::<_, 1>(self.clone(), 0)
        });
    }
    fn monitor_channel(&self, _: Option<wiphy::Interface>, _: wiphy::MonitorChannel) -> Result {
        Err(ENOTSUPP)
    }
    fn revoke(&self) {
        let ticket = self.gate.revoke();
        self.pending.lock().invalidate(&self.gate, ticket);
        self.scan
            .abort(None, || irq_lock::reschedule::<_, 1>(self.clone(), 0));
        self.upper.revoked();
    }
    fn regulatory(&self, change: RegulatoryChange) {
        let mut pending = self.pending.lock();
        if pending.submit(
            &self.gate,
            Pending {
                change,
                deadline_ms: monotonic_ms().saturating_add(self.drain_ms.get()),
            },
        ) {
            irq_lock::reschedule::<_, 0>(self.clone(), 0);
        }
    }
    fn join(&self) {
        self.pending.lock().close(&self.gate);
        self.scan.close();
        // No callback can enqueue after close, and a raced retry cannot
        // retain a stale revision. Join outside both wiphy and Port locks.
        irq_lock::flush(&self.work);
        irq_lock::flush(&self.scan_work);
        if self.scan.joined() {
            // If shutdown is invoked before Port close, require recovery
            // rather than leaving autonomous RF orphaned in a live graph.
            let _ = self.port.with_live(|mut live| live.scan_fault(EINTR));
        }
        self.upper.join();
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

impl<P: Frontend, U: Upper<P>> WorkItem<1> for Worker<P, U> {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        let pass = this
            .port
            .with_live(|mut live| this.scan.pass(&mut live, &this.upper))
            .unwrap_or_else(|_| this.scan.unavailable());
        this.scan.deliver(pass, || {
            // An already queued abort wake must retain its earlier time.
            let _ = workqueue::system().enqueue_delayed::<_, 1>(this.clone(), msecs_to_jiffies(20));
        });
    }
}

/// Route-held wakeup owns the original Port/module pin. Shutdown removes
/// this reference before flushing work; a raced wake observes queue close.
struct ScanWake<P: Frontend, U: Upper<P>>(Arc<Worker<P, U>>);

impl<P: Frontend, U: Upper<P>> Wake for ScanWake<P, U> {
    fn wake(&self) {
        self.0
            .scan
            .wake(|| irq_lock::reschedule::<_, 1>(self.0.clone(), 0));
    }
}
