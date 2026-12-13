// SPDX-License-Identifier: GPL-2.0-only
//! Original shared radio producer. HIF serializes physical publication;
//! Core serializes shared admission and receipts. DMA preparation runs
//! between those Core transactions. All native callbacks defer to workers.

use super::{
    DataCharge, Failure, RecoveryPause, Staged,
    core_sink::Projection,
    producer::{Cursor, Step},
    terminal,
};
use crate::{
    genl::RequestBuffer,
    hif_start,
    host_skb::HostSkb,
    htc,
    irq_lock::{flush, reschedule},
    netdev::{Submission, Transmit},
    production_core::Core,
    wlfw_group::Group,
};
use core::num::{NonZeroU64, NonZeroUsize};
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
    time::{ClockSource, Monotonic, NSEC_PER_MSEC, NSEC_PER_USEC},
    workqueue::{DelayedWork, WorkItem},
};
use wireless_ath12k::{
    htt::umac_recovery::{Completed, StagePermit},
    transport::BootIdentity,
};
use wireless_cfg80211::{
    dispatch::{self, Operation, Target, operations::ControlFrame},
    endpoint::{Activation, RetryWhen},
    inventory::{self, ProfileSource, Registry, WiphyId},
    runtime::{
        control_port,
        production::{Reservation as CommandReservation, Response},
        station,
    },
};
use wireless_mac80211::tx_scheduler::{Ac, Cancel};

type Endpoint = Activation<inventory::Activation>;
type Rejected = station::Rejected<HostSkb>;
type Outcome<T> = core::result::Result<T, Failure>;

#[derive(Clone, Copy)]
pub(crate) struct Clock {
    pub ms: u64,
    pub us: u64,
}

impl Clock {
    fn now() -> Self {
        let now = Monotonic::ktime_get();
        Self {
            ms: u64::try_from(now / NSEC_PER_MSEC).unwrap_or_default(),
            us: u64::try_from(now / NSEC_PER_USEC).unwrap_or_default(),
        }
    }
}

/// Project the original owners, not another queue or peer table. All these
/// methods run inside Core; the implementation must not acquire HIF.
pub(crate) trait Owner<P: htc::Protocol, I: ProfileSource>: Send + 'static
where
    P::Metadata: From<DataCharge>,
{
    fn boot(&self) -> BootIdentity;
    fn tx_owners(&mut self) -> dispatch::Result<Projection<'_>>;
    fn enqueue(
        &mut self,
        registry: &mut Registry<'_, I>,
        activation: Endpoint,
        packet: HostSkb,
        clock: Clock,
    ) -> core::result::Result<(), Rejected>;
    fn qualify_control<'a>(
        &self,
        registry: &Registry<'_, I>,
        target: Target,
        frame: ControlFrame<'a>,
    ) -> dispatch::Result<control_port::Transmit<'a, super::mac::Source>>;
    fn enqueue_control(
        &mut self,
        registry: &mut Registry<'_, I>,
        target: Target,
        frame: ControlFrame<'_>,
        request: control_port::Transmit<'_, super::mac::Source>,
        packet: HostSkb,
        clock: Clock,
    ) -> core::result::Result<Option<NonZeroU64>, Rejected>;
    fn pick(
        &mut self,
        registry: &mut Registry<'_, I>,
        controller: &htc::Controller<P>,
        cursor: &mut Cursor,
        staged: &mut Staged<P>,
        ac: Ac,
        clock: Clock,
    ) -> Outcome<Step>;
    fn publish(
        &mut self,
        registry: &mut Registry<'_, I>,
        controller: &htc::Controller<P>,
        cursor: &mut Cursor,
        staged: &mut Staged<P>,
        ac: Ac,
        rings: &[u8],
        clock: Clock,
    ) -> Outcome<Step>;
}

struct Scratch<P: htc::Protocol> {
    cursor: Cursor,
    staged: KBox<Staged<P>>,
    next_ac: usize,
}

struct State<P: htc::Protocol> {
    scratch: Option<KBox<Scratch<P>>>,
    requested: bool,
    armed: bool,
    closed: bool,
    failed: bool,
    pause: Option<RecoveryPause>,
    pause_joined: bool,
    last_serial: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Pass {
    Idle,
    Continue,
    ResourceRetry,
}

#[pin_data]
pub(crate) struct Pump<
    P: htc::Protocol<Metadata: From<DataCharge>>,
    I: ProfileSource + Send + 'static,
    F: Owner<P, I>,
    G: Send + 'static,
    S: terminal::Sink<P::Metadata>,
> {
    core: Core<I, F, G>,
    id: WiphyId,
    hif: hif_start::Owner<P>,
    group: Group,
    terminal: Arc<terminal::Deferred<P::Metadata, S>>,
    budget: NonZeroUsize,
    rings: KVec<u8>,
    #[pin]
    state: Mutex<State<P>>,
    #[pin]
    work: DelayedWork<Self>,
}

kernel::impl_has_delayed_work! {
    impl{P: htc::Protocol<Metadata: From<DataCharge>>, I: ProfileSource + Send + 'static,
         F: Owner<P, I>, G: Send + 'static, S: terminal::Sink<P::Metadata>}
    HasDelayedWork<Pump<P, I, F, G, S>> for Pump<P, I, F, G, S> { self.work }
}

impl<P, I, F, G, S> Pump<P, I, F, G, S>
where
    P: htc::Protocol,
    P::Metadata: From<DataCharge>,
    I: ProfileSource + Send + 'static,
    F: Owner<P, I>,
    G: Send + 'static,
    S: terminal::Sink<P::Metadata>,
{
    pub(crate) fn allocate(
        core: Core<I, F, G>,
        id: WiphyId,
        hif: hif_start::Owner<P>,
        group: Group,
        terminal: Arc<terminal::Deferred<P::Metadata, S>>,
        budget: NonZeroUsize,
        rings: &[u8],
    ) -> Result<Arc<Self>> {
        let boot = core
            .preparing(id, |owner| owner.boot())
            .map_err(|error| Error::from_errno(error.linux()))?;
        if boot != hif.boot()
            || boot != terminal.boot()
            || !group.inventory().contains(boot)
            || !hif.uses_group(&group)
            || rings.is_empty()
            || rings
                .iter()
                .enumerate()
                .any(|(i, ring)| rings[..i].contains(ring))
        {
            return Err(EINVAL);
        }
        let mut ring_set = KVec::with_capacity(rings.len(), GFP_KERNEL)?;
        ring_set.extend_from_slice(rings, GFP_KERNEL)?;
        let staged = hif.with_runtime(|runtime| Staged::new(runtime.radio.clone()))?;
        let scratch = KBox::new(
            Scratch {
                cursor: Cursor::new(),
                staged,
                next_ac: 0,
            },
            GFP_KERNEL,
        )?;
        Arc::pin_init(
            pin_init!(Self {
                core, id, hif, group, terminal, budget, rings: ring_set,
                state <- kernel::new_mutex!(State {
                    scratch: Some(scratch), requested: false, armed: false,
                    closed: false, failed: false, pause: None, pause_joined: false, last_serial: 0,
                }, "wave7-shared-tx"),
                work <- DelayedWork::new(kernel::c_str!("wave7-shared-tx-work"),
                    kernel::static_lock_class!(), kernel::c_str!("wave7-shared-tx-delay"),
                    kernel::static_lock_class!()),
            }),
            GFP_KERNEL,
        )
    }

    /// Enqueue-only wakeup; completion, RF, MLME and host admission all use
    /// the same original producer. No HIF/Core lock acquisition here.
    pub(crate) fn kick(this: &Arc<Self>) {
        let mut state = this.state.lock();
        if state.closed || state.failed || state.pause.is_some() {
            return;
        }
        state.requested = true;
        if !state.armed {
            state.armed = true;
            reschedule(this.clone(), 0);
        }
    }

    fn check(&self, owner: &F) -> Outcome<()> {
        if owner.boot() != self.hif.boot() {
            return Err(dispatch::Error::STALE.into());
        }
        Ok(())
    }

    #[inline(never)]
    fn cancel(&self, scratch: &mut Scratch<P>, ac: Ac, error: Failure) -> Outcome<Step> {
        if matches!(error, Failure::RecoveryRequired) {
            return Err(error);
        }
        scratch.staged.unmap_private()?;
        self.core.terminal(self.id, |owner, _| {
            self.check(owner)?;
            let radio = owner.tx_owners()?.radio;
            scratch
                .cursor
                .reject(&mut scratch.staged, radio, ac, error, Clock::now().us)
        })?
    }

    #[inline(never)]
    fn finish(&self, cursor: &mut Cursor) -> Outcome<()> {
        let released = self.core.terminal(self.id, |owner, _| {
            self.check(owner)?;
            let data = owner.tx_owners()?;
            cursor.finish_retired(data.statuses, data.accounting)
        })??;
        drop(released);
        terminal::Deferred::kick(&self.terminal);
        Ok(())
    }

    #[inline(never)]
    fn step(
        &self,
        controller: &htc::Controller<P>,
        scratch: &mut Scratch<P>,
        ac: Ac,
    ) -> Outcome<Step> {
        let selected = match self.core.live(self.id, |owner, registry| {
            self.check(owner)?;
            owner.pick(
                registry,
                controller,
                &mut scratch.cursor,
                &mut scratch.staged,
                ac,
                Clock::now(),
            )
        }) {
            Ok(result) => result?,
            Err(dispatch::Error::STALE | dispatch::Error::NO_DEVICE) => return Ok(Step::Idle),
            Err(error) => return Err(error.into()),
        };
        let step = if matches!(selected, Step::Ready) {
            match scratch.cursor.stage(&mut scratch.staged) {
                Ok(()) => match self.core.live(self.id, |owner, registry| {
                    self.check(owner)?;
                    owner.publish(
                        registry,
                        controller,
                        &mut scratch.cursor,
                        &mut scratch.staged,
                        ac,
                        &self.rings,
                        Clock::now(),
                    )
                }) {
                    Ok(Ok(result)) => result,
                    Ok(Err(error)) => self.cancel(scratch, ac, error)?,
                    Err(error) => self.cancel(scratch, ac, error.into())?,
                },
                Err(error) => self.cancel(scratch, ac, error)?,
            }
        } else {
            selected
        };
        if matches!(step, Step::Retired(_)) {
            self.finish(&mut scratch.cursor)?;
        }
        Ok(step)
    }

    /// A finite pass across the shared AC rounds. A blocked queue cannot
    /// cause polling; ring/completion and shared-state events kick it.
    #[inline(never)]
    fn pass(&self, controller: &htc::Controller<P>, scratch: &mut Scratch<P>) -> Outcome<Pass> {
        let mut active = [true; 4];
        let mut resource_retry = false;
        for _ in 0..self.budget.get() {
            let Some(index) = (0..4)
                .map(|offset| (scratch.next_ac + offset) % 4)
                .find(|index| active[Ac::ALL[*index].index()])
            else {
                return Ok(if resource_retry {
                    Pass::ResourceRetry
                } else {
                    Pass::Idle
                });
            };
            let ac = Ac::ALL[index];
            scratch.next_ac = (index + 1) % 4;
            match self.step(controller, scratch, ac)? {
                Step::Idle => active[ac.index()] = false,
                Step::Backpressure(error) => {
                    resource_retry |= matches!(
                        error,
                        Failure::Kernel(ENOMEM) | Failure::Shared(dispatch::Error::NO_MEMORY)
                    );
                    active[ac.index()] = false;
                }
                Step::Published(_) | Step::Retired(_) | Step::Retry | Step::Deferred(_) => (),
                Step::Ready => return Err(Failure::Ownership),
            }
        }
        Ok(Pass::Continue)
    }

    /// Serialize publication with the original paired runtime gate.
    /// CPU enqueue remains independent; a skipped pass is reawakened
    /// by the explicit upper pause/resume and the group's final ACK join.
    /// Never acquire this mutex while holding Core or the pump state.
    #[inline(never)]
    fn runtime_pass(&self, scratch: &mut Scratch<P>) -> Outcome<Pass> {
        let result = self.group.runtime(self.hif.boot(), || {
            // The original HIF and Core locks are nested in that order.
            // Report the inner producer failure through its existing sink.
            self.hif
                .with_runtime(|runtime| Ok(self.pass(runtime.controller, scratch)))
        });
        match result {
            Ok(Ok(Some(pass))) => pass,
            Ok(Ok(None)) | Ok(Err(ENODEV)) | Err(ENODEV)
                if scratch.cursor.idle() && scratch.staged.idle() =>
            {
                Ok(Pass::Idle)
            }
            Ok(Ok(None)) => Err(Failure::Ownership),
            Ok(Err(error)) | Err(error) => Err(error.into()),
        }
    }

    #[inline(never)]
    fn join_private(&self, scratch: &mut Scratch<P>, how: Cancel) -> Outcome<()> {
        self.finish(&mut scratch.cursor)?;
        scratch.staged.unmap_private()?;
        self.core.terminal(self.id, |owner, _| {
            self.check(owner)?;
            let radio = owner.tx_owners()?.radio;
            let Scratch { cursor, staged, .. } = scratch;
            cursor.join_private(staged, radio, how, Clock::now().us)
        })??;
        self.finish(&mut scratch.cursor)?;
        if !scratch.cursor.idle() || !scratch.staged.idle() {
            return Err(Failure::Ownership);
        }
        Ok(())
    }

    /// Pause the original process producer and return private reservations
    /// to their original scheduler in order. Never flush under the group
    /// runtime lock. Pending work wakes that exact paired worker on join.
    pub(crate) fn pause_recovery(
        this: &Arc<Self>,
        permit: &StagePermit,
        wake: &Arc<dyn crate::wlfw_group::Kick>,
    ) -> Outcome<bool> {
        let mut state = this.state.lock();
        if state.closed || state.failed {
            return Err(EBUSY.into());
        }
        if let Some(old) = &state.pause {
            if !old.matches(permit, wake) {
                return Err(EINVAL.into());
            }
        } else {
            let pause = RecoveryPause::new(this.hif.boot(), permit, state.last_serial, wake)?;
            state.last_serial = pause.serial.get();
            state.pause = Some(pause);
            state.pause_joined = false;
        }
        if !state.armed && !state.pause_joined {
            state.armed = true;
            reschedule(this.clone(), 0);
        }
        Ok(!state.armed && state.pause_joined)
    }

    /// Resume the same producer only after both final firmware ACKs and
    /// the original private-owner join. CPU queued frames remain owned.
    pub(crate) fn resume_recovery(this: &Arc<Self>, completed: Completed) -> Outcome<()> {
        let pause = {
            let mut state = this.state.lock();
            let old = state.pause.as_ref().ok_or(Failure::Ownership)?;
            if !old.completed(completed)
                || state.closed
                || state.failed
                || state.armed
                || !state.pause_joined
            {
                return Err(EBUSY.into());
            }
            state.pause_joined = false;
            state.pause.take()
        };
        drop(pause);
        Self::kick(this);
        Ok(())
    }

    /// Close only after host/control admission is closed. No HIF borrow
    /// survives the worker join; any failed private rollback is retained.
    pub(crate) fn close_join(this: &Arc<Self>) -> Outcome<()> {
        let pause = {
            let mut state = this.state.lock();
            state.closed = true;
            state.pause.take()
        };
        drop(pause);
        flush(&this.work);
        let mut scratch = {
            let mut state = this.state.lock();
            if state.armed {
                return Err(EBUSY.into());
            }
            state.scratch.take().ok_or(Failure::Ownership)?
        };
        let result = if scratch.cursor.idle() && scratch.staged.idle() {
            Ok(())
        } else {
            this.join_private(&mut scratch, Cancel::Return)
        };
        this.state.lock().scratch = Some(scratch);
        result
    }

    /// Retain the checked original netlink buffer. Allocation and final
    /// admission occur in execute, never inside this reservation callback.
    pub(crate) fn reserve_control(
        this: &Arc<Self>,
        owner: &F,
        registry: &Registry<'_, I>,
        mut request: CommandReservation<'_, '_, RequestBuffer>,
    ) -> dispatch::Result<ControlWork<P, I, F, G, S>> {
        let Operation::ControlPort(target, frame) = request.command().operation else {
            return Err(dispatch::Error::UNSUPPORTED);
        };
        if target.id().wiphy() != this.id || owner.boot() != this.hif.boot() {
            return Err(dispatch::Error::STALE);
        }
        let qualified = owner.qualify_control(registry, target, frame)?;
        Ok(ControlWork {
            pump: this.clone(),
            request: request.control_port_request(qualified)?,
        })
    }
}

impl<P, I, F, G, S> WorkItem for Pump<P, I, F, G, S>
where
    P: htc::Protocol,
    P::Metadata: From<DataCharge>,
    I: ProfileSource + Send + 'static,
    F: Owner<P, I>,
    G: Send + 'static,
    S: terminal::Sink<P::Metadata>,
{
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        let (scratch, paused) = {
            let mut state = this.state.lock();
            state.requested = false;
            if state.closed || state.failed {
                state.armed = false;
                (None, false)
            } else {
                (state.scratch.take(), state.pause.is_some())
            }
        };
        let Some(mut scratch) = scratch else { return };
        let outcome = if paused {
            this.join_private(&mut scratch, Cancel::Requeue)
                .map(|()| Pass::Idle)
        } else {
            this.runtime_pass(&mut scratch)
        };
        let outcome = if outcome.is_ok() && (!scratch.cursor.idle() || !scratch.staged.idle()) {
            Err(Failure::Ownership)
        } else {
            outcome
        };
        let wake = {
            let mut state = this.state.lock();
            state.failed = outcome.is_err();
            state.armed = false;
            state.scratch = Some(scratch);
            if state.pause.is_some() && !state.closed {
                if paused && outcome.is_ok() {
                    state.pause_joined = true;
                }
                if state.failed || state.pause_joined {
                    state.pause.as_ref().map(|pause| pause.wake.clone())
                } else {
                    // This pass started before the pause. Run the exact
                    // private-owner join next, without another HIF borrow.
                    state.armed = true;
                    reschedule(this.clone(), 0);
                    None
                }
            } else {
                if let Ok(pass) = &outcome {
                    if !state.closed && (state.requested || *pass != Pass::Idle) {
                        state.armed = true;
                        let delay = if !state.requested && *pass == Pass::ResourceRetry {
                            1
                        } else {
                            0
                        };
                        reschedule(this.clone(), delay);
                    }
                }
                None
            }
        };
        if let Some(wake) = wake {
            wake.kick();
        }
        if let Err(failure) = outcome {
            this.terminal.producer_fault(failure);
        }
    }
}

pub(crate) struct EndpointTx<P, I, F, G, S>(pub(crate) Arc<Pump<P, I, F, G, S>>)
where
    P: htc::Protocol,
    P::Metadata: From<DataCharge>,
    I: ProfileSource + Send + 'static,
    F: Owner<P, I>,
    G: Send + 'static,
    S: terminal::Sink<P::Metadata>;

// SAFETY: the endpoint transfers only normalized CPU ownership into Core;
// the physical producer later validates the original activation and route.
unsafe impl<P, I, F, G, S> Transmit for EndpointTx<P, I, F, G, S>
where
    P: htc::Protocol,
    P::Metadata: From<DataCharge>,
    I: ProfileSource + Send + 'static,
    F: Owner<P, I>,
    G: Send + 'static,
    S: terminal::Sink<P::Metadata>,
{
    type Route = inventory::Activation;

    fn submit(&self, activation: Endpoint, packet: HostSkb) -> Submission {
        let Ok(packet) = packet.prepare() else {
            return Submission::Dropped;
        };
        let pump = &self.0;
        let result = pump
            .core
            .live_owned(pump.id, packet, |owner, registry, packet| {
                if owner.boot() != pump.hif.boot() {
                    return Err(Rejected {
                        reason: dispatch::Error::STALE,
                        packet,
                    });
                }
                owner.enqueue(registry, activation, packet, Clock::now())
            })
            .unwrap_or_else(|(reason, packet)| Err(Rejected { reason, packet }));
        match result {
            Ok(()) => {
                Pump::kick(pump);
                Submission::Deferred
            }
            Err(rejected) if rejected.reason == dispatch::Error::NO_SPACE => {
                Submission::Retry(rejected.packet, RetryWhen::Credit)
            }
            Err(rejected) if rejected.reason == dispatch::Error::NO_MEMORY => {
                Submission::Retry(rejected.packet, RetryWhen::Ready)
            }
            Err(_) => Submission::Dropped,
        }
    }
}

pub(crate) struct ControlWork<P, I, F, G, S>
where
    P: htc::Protocol,
    P::Metadata: From<DataCharge>,
    I: ProfileSource + Send + 'static,
    F: Owner<P, I>,
    G: Send + 'static,
    S: terminal::Sink<P::Metadata>,
{
    pump: Arc<Pump<P, I, F, G, S>>,
    request: control_port::Request<RequestBuffer, super::mac::Source>,
}

impl<P, I, F, G, S> ControlWork<P, I, F, G, S>
where
    P: htc::Protocol,
    P::Metadata: From<DataCharge>,
    I: ProfileSource + Send + 'static,
    F: Owner<P, I>,
    G: Send + 'static,
    S: terminal::Sink<P::Metadata>,
{
    #[inline(never)]
    pub(crate) fn execute(self) -> dispatch::Result<Response> {
        let (target, frame, qualified) = self.request.view()?;
        let packet = HostSkb::control(&qualified)
            .and_then(HostSkb::prepare)
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        let pump = &self.pump;
        let result = pump
            .core
            .live_owned(pump.id, packet, |owner, registry, packet| {
                if owner.boot() != pump.hif.boot() {
                    return Err(Rejected {
                        reason: dispatch::Error::STALE,
                        packet,
                    });
                }
                owner.enqueue_control(registry, target, frame, qualified, packet, Clock::now())
            });
        let cookie = match result {
            Ok(Ok(cookie)) => cookie,
            Ok(Err(rejected)) => return Err(rejected.reason),
            Err((error, _packet)) => return Err(error),
        };
        Pump::kick(pump);
        Ok(cookie.map_or(Response::Ack, Response::Cookie))
    }
}
