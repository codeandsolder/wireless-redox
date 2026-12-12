// SPDX-License-Identifier: GPL-2.0-only
//! Event-driven station deadlines on the original physical frontend.
//!
//! The delayed work owns no timer tickets or duplicate MLME state. Core
//! supplies each exact deadline at execution; the retained connection
//! consumes it and retains the resulting effect for the management worker.

use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
    time::msecs_to_jiffies,
    workqueue::{DelayedWork, WorkItem},
};
use wireless_cfg80211::{
    dispatch,
    inventory::{ProfileSource, WiphyId},
    regulatory::PolicyProvider,
    runtime::work::{Gate as WorkGate, Schedule},
};
use wireless_mt7925::session::Epoch;

use super::Wake;
use crate::{
    irq_lock::{flush, reschedule},
    mt7925_netdev::scheduled::pump::Clock,
    production_core::Core,
    production_station::{Datapath, DeadlinePass},
};

type Project<F, R> = fn(&mut F) -> dispatch::Result<&mut Datapath<R>>;

struct Gate {
    bound: bool,
    work: WorkGate,
}

#[pin_data]
pub(crate) struct DeadlineService<
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    R: PolicyProvider + Send + 'static,
> {
    core: Core<I, F, G>,
    id: WiphyId,
    epoch: Epoch,
    project: Project<F, R>,
    effects: Arc<dyn Wake>,
    #[pin]
    gate: Mutex<Gate>,
    #[pin]
    work: DelayedWork<Self>,
}

kernel::impl_has_delayed_work! {
    impl{I: ProfileSource + Send + 'static, F: Send + 'static,
         G: Send + 'static, R: PolicyProvider + Send + 'static}
    HasDelayedWork<DeadlineService<I, F, G, R>> for DeadlineService<I, F, G, R> { self.work }
}

impl<I, F, G, R> DeadlineService<I, F, G, R>
where
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    R: PolicyProvider + Send + 'static,
{
    pub(crate) fn allocate(
        core: Core<I, F, G>,
        id: WiphyId,
        epoch: Epoch,
        project: Project<F, R>,
        effects: Arc<dyn Wake>,
    ) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                core, id, epoch, project, effects,
                gate <- kernel::new_mutex!(Gate {
                    bound: false, work: WorkGate::new(),
                }, "mt7925-deadline-wake"),
                work <- DelayedWork::new(
                    kernel::c_str!("mt7925-deadline-work"), kernel::static_lock_class!(),
                    kernel::c_str!("mt7925-deadline-timer"), kernel::static_lock_class!(),
                ),
            }),
            GFP_KERNEL,
        )
    }

    fn owner<'a>(&self, frontend: &'a mut F) -> dispatch::Result<&'a mut Datapath<R>> {
        let data = (self.project)(frontend)?;
        if data.epoch() != self.epoch {
            return Err(dispatch::Error::STALE);
        }
        Ok(data)
    }

    /// The physical owner binds exactly once during private preparation.
    pub(crate) fn bind(this: &Arc<Self>) -> Result {
        {
            let gate = this.gate.lock();
            if gate.bound || gate.work.sealed() {
                return Err(EBUSY);
            }
        }
        let wake: Arc<dyn Wake> = Arc::new(this.clone(), GFP_KERNEL)?;
        this.core
            .preparing(this.id, |frontend| {
                this.owner(frontend)?.install_deadline_wake(wake)
            })
            .and_then(core::convert::identity)
            .map_err(|error| Error::from_errno(error.linux()))?;
        this.gate.lock().bound = true;
        Ok(())
    }

    /// Reversibly join the original timer and callback. Retain the
    /// absolute station deadlines and wake binding across system sleep.
    pub(crate) fn pause_join(&self) -> dispatch::Result<()> {
        {
            let mut gate = self.gate.lock();
            if !gate.bound || !gate.work.pause() {
                return Err(dispatch::Error::BUSY);
            }
        }
        flush(&self.work);
        if !self.gate.lock().work.joined() {
            return Err(dispatch::Error::BUSY);
        }
        Ok(())
    }

    /// Reevaluate original deadlines against the current clock.
    pub(crate) fn resume(this: &Arc<Self>) -> dispatch::Result<()> {
        let mut gate = this.gate.lock();
        if !gate.bound {
            return Err(dispatch::Error::BUSY);
        }
        if gate.work.resume().map_err(|_| dispatch::Error::BUSY)? == Schedule::Immediate {
            reschedule(this.clone(), 0);
        }
        Ok(())
    }

    /// Stop the actual timer before the management worker joins. The
    /// existing retained effects remain in their original station slots.
    /// No Core/Port/RTNL or wake gate may be held by the caller.
    pub(crate) fn seal_join(&self) -> dispatch::Result<()> {
        self.gate.lock().work.seal();
        flush(&self.work);
        let bound = {
            let gate = self.gate.lock();
            if !gate.work.joined() {
                return Err(dispatch::Error::BUSY);
            }
            gate.bound
        };
        if bound {
            let wake = self.core.inspect_retained(self.id, |frontend, _| {
                Ok::<_, dispatch::Error>(self.owner(frontend)?.take_deadline_wake())
            })??;
            drop(wake);
            self.gate.lock().bound = false;
        }
        Ok(())
    }

    fn pass(&self) -> dispatch::Result<(u64, DeadlinePass)> {
        self.core.terminal(self.id, |frontend, _| {
            // Sample inside Core: a concurrent RF operation may have
            // advanced the monotonic authority while we waited for it.
            let now = Clock::now().ms;
            Ok((now, self.owner(frontend)?.deadline_pass(now)))
        })?
    }
}

impl<I, F, G, R> Wake for Arc<DeadlineService<I, F, G, R>>
where
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    R: PolicyProvider + Send + 'static,
{
    fn kick(&self) {
        let mut gate = self.gate.lock();
        // A new exact deadline may precede the currently queued one.
        if gate.bound && gate.work.request(true) == Schedule::Immediate {
            reschedule(self.clone(), 0);
        }
    }
}

impl<I, F, G, R> WorkItem for DeadlineService<I, F, G, R>
where
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    R: PolicyProvider + Send + 'static,
{
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        {
            let mut gate = this.gate.lock();
            if !gate.work.begin() {
                return;
            }
        }

        // Capture absolute expiry from the time of the pass, not after
        // arbitrary callback delay. Clock wrapping is handled by MLME.
        let next = match this.pass() {
            Ok((now, pass)) => {
                if pass.effects {
                    this.effects.kick();
                }
                if let Some(error) = pass.failure {
                    pr_err!(
                        "wireless-redox MT7925 deadline transition failed: {}\n",
                        error.linux()
                    );
                }
                pass.next_ms.map(|delay| now.wrapping_add(delay))
            }
            Err(error) => {
                pr_err!(
                    "wireless-redox MT7925 deadline owner unavailable: {}\n",
                    error.linux()
                );
                None
            }
        };

        let mut gate = this.gate.lock();
        match gate.work.finish(next.is_some()) {
            Schedule::None => {}
            Schedule::Immediate => reschedule(this.clone(), 0),
            Schedule::Delayed => {
                if let Some(deadline) = next {
                    let delay =
                        wireless_mac80211::mlme::policy::remaining_ms(Clock::now().ms, deadline);
                    reschedule(
                        this.clone(),
                        msecs_to_jiffies(u32::try_from(delay).unwrap_or(u32::MAX)),
                    );
                }
            }
        }
    }
}
