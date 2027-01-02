// SPDX-License-Identifier: GPL-2.0-only
//! The one process-context producer of the shared MT7925 station TXQs.
//!
//! Host endpoints and netlink control-port requests enqueue in the original
//! shared Radio. The pump acquires Port before Core, releases Core for mapping,
//! then enters the station and association gates before Core for the actual
//! guarded WFDMA producer write. Native
//! completion callbacks use the deferred terminal inbox, never reverse locks.

use wireless_mac80211::runtime::tx::key::KeyAuthority;

use core::num::{NonZeroU64, NonZeroUsize};
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
    time::{ClockSource, Monotonic, NSEC_PER_MSEC, NSEC_PER_USEC},
    workqueue::{DelayedWork, WorkItem},
};
use wireless_cfg80211::{
    dispatch::{self, Operation, Target, operations::ControlFrame},
    endpoint::{Activation, RetryWhen},
    inventory::{ProfileSource, Registry, WiphyId},
    regulatory as rf,
    runtime::{
        control_port,
        production::{Reservation as CommandReservation, Response},
        station::{self, TxLink},
        work::{Gate as WorkGate, Schedule},
    },
};
use wireless_mac80211::{
    mlme,
    runtime::tx::{Peer, Reservation, Reserved, Route},
    tx_scheduler::{Ac, Selection},
};
use wireless_mt7925::{session::Epoch, tx, tx_admission::InterfaceRoute};

use super::{Account, Pending, Policy, Proofs, SharedBatch, StageFailure, terminal};
use crate::{
    genl::RequestBuffer,
    host_skb::HostSkb,
    irq_lock::{flush, reschedule},
    mt7925_driver::{Frontend, Live, Port},
    netdev::{Submission, Transmit},
    production_core::Core,
    streaming::CpuPacket,
    wireless_core::Radio,
};

type Private = Reserved<CpuPacket>;

/// Both shared clocks come from the same observation.
#[derive(Clone, Copy)]
pub(crate) struct Clock {
    pub(crate) ms: u64,
    pub(crate) us: u64,
}

impl Clock {
    pub(crate) fn now() -> Self {
        let ns = Monotonic::ktime_get();
        Self {
            ms: (ns / NSEC_PER_MSEC) as u64,
            us: (ns / NSEC_PER_USEC) as u64,
        }
    }
}

/// Actual live peer/MLME and acknowledged native descriptor configuration.
/// The resolver borrows the original frontend, never a parallel route table.
pub(crate) struct Link<'a, K> {
    pub(crate) shared: TxLink<'a, K>,
    pub(crate) native: InterfaceRoute,
    pub(crate) policy: Policy,
    pub(crate) proofs: Arc<Proofs>,
}

/// Admit one host skb using the actual original endpoint activation and
/// selected shared MAC route. The endpoint and physical route must match
/// before the portable gate checks exact MLME, queue and RF authority.
#[inline(never)]
pub(crate) fn enqueue<I: ProfileSource, R: rf::PolicyProvider, K: KeyAuthority>(
    registry: &Registry<'_, I>,
    rf: &mut rf::Owner<'_, R>,
    radio: &mut Radio<CpuPacket>,
    link: &TxLink<'_, K>,
    activation: (Activation<InterfaceRoute>, Activation<InterfaceRoute>),
    route: Route,
    packet: CpuPacket,
    clock: Clock,
) -> core::result::Result<(), station::Rejected<CpuPacket>> {
    let (observed, expected) = activation;
    if observed != expected || observed.endpoint() != link.binding.activation().interface().wire() {
        return Err(station::Rejected {
            reason: dispatch::Error::STALE,
            packet,
        });
    }
    station::Gate::new(registry, rf, radio, (clock.ms, clock.us)).enqueue(
        link,
        route,
        packet,
        CpuPacket::ethernet_header,
    )
}

pub(crate) struct Attempt {
    route: InterfaceRoute,
    publication: station::Publication,
    policy: Policy,
    proofs: Arc<Proofs>,
}

pub(crate) enum Pick {
    Blocked,
    Retry,
    /// Failed admission; if a reservation was made the slot retains it.
    Rejected(dispatch::Error),
    /// Inconsistent scheduler accounting, rather than ordinary RF/MLME rejection.
    Fault,
    Ready,
}

/// Original private CPU owner and its large immutable attempt. Allocate
/// this scratch once per radio, not on the target kernel stack.
pub(crate) struct Slot {
    private: Option<Private>,
    attempt: Option<Attempt>,
}

impl Slot {
    const fn new() -> Self {
        Self {
            private: None,
            attempt: None,
        }
    }

    fn empty(&self) -> bool {
        self.private.is_none() && self.attempt.is_none()
    }
}

type Gate<'a, 'i, 'r, I, R> = station::Gate<
    'a,
    'i,
    'r,
    I,
    R,
    CpuPacket,
    crate::wireless_core::Arena<wireless_mac80211::tx_scheduler::OwnerSlot>,
    crate::wireless_core::Arena<wireless_mac80211::tx_scheduler::QueueSlot>,
    crate::wireless_core::Arena<
        wireless_mac80211::tx_scheduler::PacketSlot<
            wireless_mac80211::runtime::tx::Packet<CpuPacket>,
        >,
    >,
>;

#[inline(never)]
fn prepare<I: ProfileSource, R: rf::PolicyProvider, K: KeyAuthority>(
    gate: &mut Gate<'_, '_, '_, I, R>,
    link: Link<'_, K>,
    reservation: Reservation,
    out: &mut Option<Attempt>,
) -> dispatch::Result<()> {
    let publication = gate.prepare(&link.shared, reservation)?;
    *out = Some(Attempt {
        route: link.native,
        publication,
        policy: link.policy,
        proofs: link.proofs,
    });
    Ok(())
}

#[inline(never)]
fn reserve<'a, I: ProfileSource, R: rf::PolicyProvider, K: KeyAuthority + 'a>(
    registry: &Registry<'_, I>,
    rf: &mut rf::Owner<'_, R>,
    radio: &mut Radio<CpuPacket>,
    queue: wireless_mac80211::tx_scheduler::QueueId,
    clock: Clock,
    slot: &mut Slot,
    resolve: impl FnOnce(Route) -> dispatch::Result<Link<'a, K>>,
    estimate: impl FnOnce(&CpuPacket) -> u32,
) -> dispatch::Result<()> {
    let route = radio.route(queue).map_err(|_| dispatch::Error::STALE)?;
    let link = resolve(route)?;
    let mut gate = station::Gate::new(registry, rf, radio, (clock.ms, clock.us));
    let reservation = gate.reserve(&link.shared, queue, estimate, &mut slot.private)?;
    prepare(&mut gate, link, reservation, &mut slot.attempt)
}

/// Select a queue using the actual airtime scheduler. Always release the
/// selected queue before returning; a subsequent reservation/prepare error
/// cannot strand a selected queue or lose the original private packet.
#[inline(never)]
pub(crate) fn select<'a, I: ProfileSource, R: rf::PolicyProvider, K: KeyAuthority + 'a>(
    registry: &Registry<'_, I>,
    rf: &mut rf::Owner<'_, R>,
    radio: &mut Radio<CpuPacket>,
    ac: Ac,
    clock: Clock,
    slot: &mut Slot,
    mut resolve: impl FnMut(Route) -> dispatch::Result<Link<'a, K>>,
    mut estimate: impl FnMut(&CpuPacket) -> u32,
) -> Pick {
    if !slot.empty() {
        return Pick::Fault;
    }
    if !radio.start_round(ac) {
        return Pick::Blocked;
    }
    // A revoked or blocked head must not strand unrelated peers on the
    // same AC. Each returned queue is marked for this round by the shared
    // scheduler, so traversal terminates after the bounded active set.
    loop {
        let queue = match radio.next_queue(ac) {
            Ok(Selection::Ready(queue)) => queue,
            Ok(Selection::Retry) => return Pick::Retry,
            Ok(Selection::Blocked) => return Pick::Blocked,
            Err(_) => return Pick::Fault,
        };
        let result = reserve(
            registry,
            rf,
            radio,
            queue,
            clock,
            slot,
            &mut resolve,
            &mut estimate,
        );
        if radio.return_queue(queue, clock.us).is_err() {
            return Pick::Fault;
        }
        match result {
            Ok(()) => return Pick::Ready,
            Err(error) if !slot.empty() => return Pick::Rejected(error),
            Err(_) => {}
        }
    }
}

/// The only physical producer operation given to the shared owner.
/// Its caller holds Port, station-operation, association and Core in that order.
pub(crate) type NativePublication<'a, P> = crate::mt7925_device::TxPublication<
    'a,
    <P as Frontend>::Account,
    <P as Frontend>::Status,
    <P as Frontend>::Receive,
>;
pub(crate) struct Doorbell<'a, 'p, P: Frontend<Account = Account>> {
    producer: NativePublication<'p, P>,
    receipts: &'a mut KVVec<station::Publication>,
    clock: Clock,
}

impl<P: Frontend<Account = Account>> Doorbell<'_, '_, P> {
    pub(crate) fn publish<'a, I: ProfileSource, R: rf::PolicyProvider, K: KeyAuthority + 'a>(
        self,
        registry: &Registry<'_, I>,
        rf: &mut rf::Owner<'_, R>,
        radio: &mut Radio<CpuPacket>,
        resolve: impl FnMut(Route) -> dispatch::Result<(&'a Peer<K>, &'a mlme::Station)>,
    ) -> core::result::Result<usize, tx::Error<Error>> {
        self.producer.publish(&mut SharedBatch::new(
            registry,
            rf,
            radio,
            self.receipts,
            self.clock.ms,
            resolve,
        ))
    }
}

/// The original device frontend supplies borrows of its actual station,
/// RF and scheduler. All methods run under the same shared Core lock;
/// no hardware call is allowed except through the qualified Doorbell.
///
/// In particular, admission checks the original endpoint activation,
/// MLME and RF binding. Rejection returns the original CPU skb. Private
/// cancellation consumes the exact reservation and retains any control-port
/// notification in the original frontend, never publishing under Core.
pub(crate) trait Owner<P: Frontend<Account = Account>, I: ProfileSource>:
    Send + 'static
{
    fn epoch(&self) -> Epoch;
    fn enqueue(
        &mut self,
        registry: &mut Registry<'_, I>,
        activation: Activation<InterfaceRoute>,
        packet: CpuPacket,
        clock: Clock,
    ) -> core::result::Result<(), station::Rejected<CpuPacket>>;
    fn qualify_control<'a>(
        &self,
        registry: &Registry<'_, I>,
        target: Target,
        frame: ControlFrame<'a>,
    ) -> dispatch::Result<control_port::Transmit<'a>>;
    fn enqueue_control(
        &mut self,
        registry: &Registry<'_, I>,
        target: Target,
        frame: ControlFrame<'_>,
        prepared: control_port::Transmit<'_>,
        packet: CpuPacket,
        clock: Clock,
    ) -> core::result::Result<Option<NonZeroU64>, station::Rejected<CpuPacket>>;
    fn select(
        &mut self,
        registry: &mut Registry<'_, I>,
        ac: Ac,
        clock: Clock,
        slot: &mut Slot,
    ) -> Pick;
    fn publish(
        &mut self,
        registry: &mut Registry<'_, I>,
        doorbell: Doorbell<'_, '_, P>,
    ) -> core::result::Result<usize, tx::Error<Error>>;
    fn cancel(
        &mut self,
        registry: &mut Registry<'_, I>,
        reserved: &mut Option<Private>,
        clock: Clock,
    ) -> Result<Option<CpuPacket>>;
}

struct Scratch {
    slot: Slot,
    receipts: KVVec<station::Publication>,
}

struct State {
    failed: bool,
    gate: WorkGate,
    // Move only the box through worker dispatch. The immutable attempt and
    // receipt arena retain their original allocations across every wake.
    scratch: Option<KBox<Scratch>>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Pass {
    Idle,
    Progress,
    Staged,
    Retry,
    Fault,
}

#[pin_data]
pub(crate) struct Pump<
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    O: Owner<P, I>,
    S: terminal::Sink,
> {
    core: Core<I, F, G>,
    project: fn(&mut F) -> dispatch::Result<&mut O>,
    id: WiphyId,
    port: Arc<Port<P>>,
    terminal: Arc<terminal::Deferred<S>>,
    budget: NonZeroUsize,
    #[pin]
    state: Mutex<State>,
    #[pin]
    work: DelayedWork<Self>,
}

kernel::impl_has_delayed_work! {
    impl{P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
         I: ProfileSource + Send + 'static, F: Send + 'static,
         G: Send + 'static, O: Owner<P, I>, S: terminal::Sink}
    HasDelayedWork<Pump<P, I, F, G, O, S>> for Pump<P, I, F, G, O, S> { self.work }
}

impl<P, I, F, G, O, S> Pump<P, I, F, G, O, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    O: Owner<P, I>,
    S: terminal::Sink,
{
    pub(crate) fn allocate(
        core: Core<I, F, G>,
        id: WiphyId,
        port: Arc<Port<P>>,
        terminal: Arc<terminal::Deferred<S>>,
        budget: NonZeroUsize,
        project: fn(&mut F) -> dispatch::Result<&mut O>,
    ) -> Result<Arc<Self>> {
        let epoch = core
            .preparing(id, |frontend| project(frontend).map(|owner| owner.epoch()))
            .and_then(core::convert::identity)
            .map_err(|error| Error::from_errno(error.linux()))?;
        if epoch != port.epoch() {
            return Err(ENODEV);
        }
        let scratch = KBox::new(
            Scratch {
                slot: Slot::new(),
                receipts: KVVec::with_capacity(budget.get(), GFP_KERNEL)?,
            },
            GFP_KERNEL,
        )?;
        Arc::pin_init(
            pin_init!(Self {
                core, project, id, port, terminal, budget,
                state <- kernel::new_mutex!(State {
                    failed: false, gate: WorkGate::new(), scratch: Some(scratch),
                }, "mt7925-shared-tx-pump"),
                work <- DelayedWork::new(
                    kernel::c_str!("mt7925-shared-tx-work"), kernel::static_lock_class!(),
                    kernel::c_str!("mt7925-shared-tx-delay"), kernel::static_lock_class!(),
                ),
            }),
            GFP_KERNEL,
        )
    }

    /// Reuse the original physical terminal ingress for management frames,
    /// including definite private rejection before the data-ring doorbell.
    pub(crate) fn terminal(&self) -> Arc<terminal::Deferred<S>> {
        self.terminal.clone()
    }

    pub(crate) const fn wiphy(&self) -> WiphyId {
        self.id
    }

    pub(crate) fn epoch(&self) -> Epoch {
        self.port.epoch()
    }

    /// Reserve only the exact live native association selection while the
    /// caller holds Core. Transfer the original immutable request allocation;
    /// do not allocate an skb or acquire Port under serialization.
    pub(crate) fn reserve_control(
        this: &Arc<Self>,
        owner: &O,
        registry: &Registry<'_, I>,
        mut request: CommandReservation<'_, '_, RequestBuffer>,
    ) -> dispatch::Result<ControlWork<P, I, F, G, O, S>> {
        let Operation::ControlPort(target, frame) = request.command().operation else {
            return Err(dispatch::Error::UNSUPPORTED);
        };
        if target.id().wiphy() != this.id || owner.epoch() != this.port.epoch() {
            return Err(dispatch::Error::STALE);
        }
        let qualified = owner.qualify_control(registry, target, frame)?;
        Ok(ControlWork {
            pump: this.clone(),
            request: request.control_port_request(qualified)?,
        })
    }

    /// Call after committing shared admission, a control-port enqueue, or
    /// an RF/MLME/credit wake. No Core or Port acquisition from this method.
    pub(crate) fn kick(this: &Arc<Self>) {
        let mut state = this.state.lock();
        if !state.failed && state.gate.request(false) == Schedule::Immediate {
            reschedule(this.clone(), 0);
        }
    }

    /// Join the original pump after the upper host queues stop admitting
    /// packets. Retain the scheduler and its queued CPU owners.
    pub(crate) fn pause_join(this: &Arc<Self>) -> Result {
        {
            let mut state = this.state.lock();
            if state.failed || !state.gate.pause() {
                return Err(EBUSY);
            }
        }
        flush(&this.work);
        let state = this.state.lock();
        if state.failed
            || !state.gate.joined()
            || state
                .scratch
                .as_ref()
                .is_none_or(|scratch| !scratch.slot.empty())
        {
            return Err(EBUSY);
        }
        Ok(())
    }

    /// Reevaluate retained scheduler work after native TX is ready.
    pub(crate) fn resume(this: &Arc<Self>) -> Result {
        let mut state = this.state.lock();
        if state.failed {
            return Err(EBUSY);
        }
        if state.gate.resume().map_err(|_| EBUSY)? == Schedule::Immediate {
            reschedule(this.clone(), 0);
        }
        Ok(())
    }

    /// Close after shared admission and host endpoint producers have joined.
    /// Called outside Port/Core and never from the pump itself. Any original
    /// private reservation stays retained across a failed cancellation.
    pub(crate) fn close_join(this: &Arc<Self>) -> Result {
        {
            let mut state = this.state.lock();
            state.gate.seal();
        }
        flush(&this.work);
        let mut scratch = {
            let mut state = this.state.lock();
            if !state.gate.joined() {
                return Err(EBUSY);
            }
            state.scratch.take().ok_or(EBUSY)?
        };
        let result = this.cancel_slot(&mut scratch.slot);
        this.state.lock().scratch = Some(scratch);
        result
    }

    fn cancel_slot(&self, slot: &mut Slot) -> Result {
        slot.attempt = None;
        if slot.private.is_none() {
            return Ok(());
        }
        let release = self
            .core
            .terminal(self.id, |frontend, registry| {
                let owner =
                    (self.project)(frontend).map_err(|error| Error::from_errno(error.linux()))?;
                if owner.epoch() != self.port.epoch() {
                    return Err(ENODEV);
                }
                owner.cancel(registry, &mut slot.private, Clock::now())
            })
            .map_err(|error| Error::from_errno(error.linux()))??;
        // Untracked original skb destruction is outside Core.
        if release.is_none() {
            terminal::Deferred::request_status(&self.terminal);
        }
        drop(release);
        if slot.private.is_some() {
            return Err(EIO);
        }
        Ok(())
    }

    /// Select and stage one packet under Port ownership. No Core lock
    /// spans mapping, and the original private reservation is retained on
    /// failure until its scheduler cancellation succeeds.
    #[inline(never)]
    fn step(
        &self,
        live: &Live<'_, P>,
        categories: &mut impl Iterator<Item = Ac>,
        slot: &mut Slot,
    ) -> Pass {
        let pick = self.core.live(self.id, |frontend, registry| {
            let Ok(owner) = (self.project)(frontend) else {
                return Pick::Fault;
            };
            if owner.epoch() != self.port.epoch() {
                return Pick::Fault;
            }
            // Check each category at most once under the same Core guard.
            // A successful pick advances the cursor, so a busy queue does
            // not push later categories behind the rest of the batch.
            let now = Clock::now();
            let mut empty = Pick::Blocked;
            for ac in categories.take(Ac::ALL.len()) {
                match owner.select(registry, ac, now, slot) {
                    Pick::Blocked => {}
                    Pick::Retry => empty = Pick::Retry,
                    selected => return selected,
                }
            }
            empty
        });
        match pick {
            Ok(Pick::Ready) => {}
            Ok(Pick::Blocked) | Err(_) => return Pass::Idle,
            Ok(Pick::Retry) => return Pass::Retry,
            Ok(Pick::Rejected(_)) => {
                let owned = slot.private.is_some();
                return if self.cancel_slot(slot).is_err() {
                    Pass::Fault
                } else if owned {
                    Pass::Progress
                } else {
                    Pass::Idle
                };
            }
            Ok(Pick::Fault) => return Pass::Fault,
        };
        let result = {
            let Some(attempt) = slot.attempt.as_ref() else {
                return Pass::Fault;
            };
            super::stage(
                live,
                attempt.route,
                &mut slot.private,
                attempt.publication,
                attempt.policy,
                attempt.proofs.clone(),
            )
        };
        slot.attempt = None;
        match result {
            Ok(_) => Pass::Staged,
            Err(StageFailure::Private(_)) => {
                if self.cancel_slot(slot).is_ok() {
                    Pass::Progress
                } else {
                    Pass::Fault
                }
            }
            Err(StageFailure::Native(failure)) => {
                if let Some(packet) = failure.packet {
                    terminal::Deferred::enqueue(&self.terminal, Pending::never_visible(packet));
                    Pass::Progress
                } else {
                    Pass::Fault
                }
            }
        }
    }

    /// The original shared batch is armed once under Core through the
    /// actual producer update. Definite failure cancels exactly the staged
    /// suffix; ambiguous publication leaves every native owner fenced.
    #[inline(never)]
    fn publish(
        &self,
        live: &Live<'_, P>,
        staged: usize,
        receipts: &mut KVVec<station::Publication>,
    ) -> Pass {
        let result = live.with_tx_publication(|producer| {
            self.core.live(self.id, |frontend, registry| {
                let owner = (self.project)(frontend)
                    .map_err(|error| tx::Error::Publication(Error::from_errno(error.linux())))?;
                if owner.epoch() != self.port.epoch() {
                    return Err(tx::Error::Publication(ENODEV));
                }
                owner.publish(
                    registry,
                    Doorbell {
                        producer,
                        receipts,
                        clock: Clock::now(),
                    },
                )
            })
        });
        match result {
            Ok(Ok(n)) if n == staged => Pass::Progress,
            Ok(Ok(n)) if n != 0 => Pass::Fault,
            _ => {
                for _ in 0..staged {
                    match live.cancel_tx() {
                        Ok(Some(packet)) => terminal::Deferred::enqueue(
                            &self.terminal,
                            Pending::never_visible(packet),
                        ),
                        // Failed or ambiguous cancellation retains the
                        // native suffix until its original physical fence.
                        _ => return Pass::Fault,
                    }
                }
                Pass::Progress
            }
        }
    }

    /// Bounded original WFDMA batch. The Port stays exclusive until its
    /// one producer write or the complete definite cancellation. The
    /// receipt arena was allocated at construction, not under TX locks.
    #[inline(never)]
    fn batch(
        &self,
        live: &Live<'_, P>,
        slot: &mut Slot,
        receipts: &mut KVVec<station::Publication>,
    ) -> Pass {
        let capacity = match live.netdev_capacity() {
            // Physical capacity returns through the original descriptor/
            // token reclaim callback. A concurrent credit wake records
            // requested under state even if this pass is still running.
            Ok(0) => return Pass::Idle,
            Ok(capacity) => capacity,
            Err(error) if error == EIO => return Pass::Fault,
            Err(_) => return Pass::Idle,
        };
        let limit = capacity.min(self.budget.get());
        let mut staged = 0;
        let mut attempts = 0;
        let mut categories = Ac::ALL.into_iter().cycle();
        let mut retry = false;
        while attempts < self.budget.get() && staged < limit {
            match self.step(live, &mut categories, slot) {
                Pass::Fault => return Pass::Fault,
                Pass::Staged => staged += 1,
                Pass::Progress => {}
                Pass::Retry => {
                    retry = true;
                    break;
                }
                Pass::Idle => break,
            }
            attempts += 1;
        }
        if staged != 0 {
            return self.publish(live, staged, receipts);
        }
        if attempts == self.budget.get() {
            Pass::Progress
        } else if retry {
            Pass::Retry
        } else {
            Pass::Idle
        }
    }

    #[inline(never)]
    fn pump(&self, slot: &mut Slot, receipts: &mut KVVec<station::Publication>) -> Pass {
        self.port
            .with_live(|live| {
                let result = self.batch(&live, slot, receipts);
                if result == Pass::Fault {
                    live.netdev_fault();
                }
                result
            })
            .unwrap_or(Pass::Idle)
    }
}

/// Original netlink work receipt. The router retains its work credit until
/// this actual unlocked execution result rejoins command completion.
pub(crate) struct ControlWork<P, I, F, G, O, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    O: Owner<P, I>,
    S: terminal::Sink,
{
    pump: Arc<Pump<P, I, F, G, O, S>>,
    request: control_port::Request<RequestBuffer>,
}

impl<P, I, F, G, O, S> ControlWork<P, I, F, G, O, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    O: Owner<P, I>,
    S: terminal::Sink,
{
    /// Allocate the one original skb outside Core, then revalidate the
    /// original prepared route against current MLME and RF authority.
    /// No cookie or success response exists before actual scheduler admission.
    #[inline(never)]
    pub(crate) fn execute(self) -> dispatch::Result<Response> {
        let (target, frame, prepared) = self.request.view()?;
        let packet = HostSkb::control(&prepared)
            .and_then(CpuPacket::from_host)
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        let pump = &self.pump;
        let result = pump
            .core
            .live_owned(pump.id, packet, |frontend, registry, packet| {
                let owner = match (pump.project)(frontend) {
                    Ok(owner) if owner.epoch() == pump.port.epoch() => owner,
                    _ => {
                        return Err(station::Rejected {
                            reason: dispatch::Error::STALE,
                            packet,
                        });
                    }
                };
                owner.enqueue_control(registry, target, frame, prepared, packet, Clock::now())
            });
        // Rejected skb and retained request are released outside Core;
        // the successful packet and its status credit remain in the Radio.
        let cookie = match result {
            Ok(Ok(cookie)) => cookie,
            Ok(Err(rejected)) => return Err(rejected.reason),
            Err((error, _packet)) => return Err(error),
        };
        Pump::kick(pump);
        Ok(cookie.map_or(Response::Ack, Response::Cookie))
    }
}

impl<P, I, F, G, O, S> WorkItem for Pump<P, I, F, G, O, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    O: Owner<P, I>,
    S: terminal::Sink,
{
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        let Some(mut scratch) = ({
            let mut state = this.state.lock();
            if !state.gate.begin() {
                None
            } else if let Some(scratch) = state.scratch.take() {
                Some(scratch)
            } else {
                state.failed = true;
                state.gate.seal();
                let _ = state.gate.finish(false);
                None
            }
        }) else {
            return;
        };
        let Scratch { slot, receipts } = &mut *scratch;
        let result = this.pump(slot, receipts);
        let mut state = this.state.lock();
        state.failed = result == Pass::Fault || !scratch.slot.empty();
        state.scratch = Some(scratch);
        if state.failed {
            state.gate.seal();
        }
        match state.gate.finish(result != Pass::Idle) {
            Schedule::None => {}
            Schedule::Immediate => reschedule(this.clone(), 0),
            Schedule::Delayed => {
                let delay = if result == Pass::Retry { 1 } else { 0 };
                reschedule(this.clone(), delay);
            }
        }
    }
}

/// The Linux FIFO hands the original skb to the shared Radio, rather than
/// independently selecting a WCID or publishing a descriptor.
pub(crate) struct EndpointTx<P, I, F, G, O, S>(pub(crate) Arc<Pump<P, I, F, G, O, S>>)
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    O: Owner<P, I>,
    S: terminal::Sink;

// SAFETY: admission is purely shared Core state. The original host activation
// is checked by Owner, and the sole pump checks the actual native route and
// guarded RF/MLME receipts at the physical producer update.
unsafe impl<P, I, F, G, O, S> Transmit for EndpointTx<P, I, F, G, O, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    O: Owner<P, I>,
    S: terminal::Sink,
{
    type Route = InterfaceRoute;

    fn submit(&self, activation: Activation<InterfaceRoute>, packet: HostSkb) -> Submission {
        let Ok(packet) = CpuPacket::from_host(packet) else {
            return Submission::Dropped;
        };
        let pump = &self.0;
        let result = pump
            .core
            .live_owned(pump.id, packet, |frontend, registry, packet| {
                let owner = match (pump.project)(frontend) {
                    Ok(owner) if owner.epoch() == pump.port.epoch() => owner,
                    _ => {
                        return Err(station::Rejected {
                            reason: dispatch::Error::STALE,
                            packet,
                        });
                    }
                };
                owner.enqueue(registry, activation, packet, Clock::now())
            })
            .unwrap_or_else(|(reason, packet)| Err(station::Rejected { reason, packet }));
        match result {
            Ok(()) => {
                Pump::kick(pump);
                Submission::Deferred
            }
            Err(rejected) if rejected.reason == dispatch::Error::NO_SPACE => {
                // Retry the exact CPU allocation, not an already-mapped frame.
                Submission::Retry(rejected.packet.into_host(), RetryWhen::Credit)
            }
            Err(_) => Submission::Dropped,
        }
    }
}
