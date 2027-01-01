// SPDX-License-Identifier: GPL-2.0-only
//! Concrete group and radio ownership behind the native NAPI scheduler.
//!
//! Ring owners are moved out of short IRQ-save locks for each service pass.
//! Per-origin cookie locks protect only descriptor reservations and claims;
//! allocation, CPU DMA sync, delivery and process growth run outside them.
//! Every shared MLO origin has exactly one refill and coherent-link owner.

use super::{
    ce,
    completions::{
        self, Command, ExceptionRing, ReadFault, Routing, RxRing, Status, StatusFailure, TxAccess,
        TxResult, TxRing, TxSink,
    },
    exception::{self, LinkReturnRing},
    irq::IrqSave,
    monitor_dma, monitor_skb, napi,
    packets::{self, RxClaims, RxPacket},
    page_pool::ppe_provider::runtime as ppe_runtime,
    spt,
    tx_skb::{self, Tcl},
};
use kernel::{
    device::{Bound, Device as BoundDevice},
    prelude::*,
    sync::{Arc, lock::Lock},
};
use wireless_ath12k::dp_hw::observation::ReoCacheBlock;
use wireless_ath12k::{
    ce_hw::Chip,
    cookie, cookie_pool,
    dp_hw::Role,
    dp_irq,
    dp_service::{self, Group, Pending, Progress, Work, WorkError},
    platform_lifecycle::{
        Activity, Admission, AdmissionError, DevicesDrained, GroupDrained, MAX_DEVICES, Quiesced,
    },
    ppe_direct_switch, reo, ring_io, rx_compact, rx_exception, rx_fragment,
    rx_link::{self, ReturnRequest},
    rx_msdu, rx_owner,
    rx_poll::{self, Budget, Debt},
    rx_reinject,
    rx_route::{Origin, Resolved},
    srng,
    transport::BootIdentity,
    wbm,
};

#[path = "datapath/admission.rs"]
mod admission;
pub(crate) use admission::Gate as ProducerGate;
pub(crate) type ProducerActivity<'a> =
    wireless_ath12k::platform_lifecycle::NotifiedActivity<&'a ProducerGate>;

pub(super) fn recovery_access_error(
    error: wireless_ath12k::srng_hw::restore::Error<Error>,
) -> Error {
    pr_err!("Wave7 retained SRNG recovery: {:?}\n", error);
    match error {
        wireless_ath12k::srng_hw::restore::Error::Access(error) => error,
        wireless_ath12k::srng_hw::restore::Error::Deadline => ETIMEDOUT,
        _ => EIO,
    }
}

pub(super) fn recovery_restored(progress: wireless_ath12k::srng_hw::restore::Progress) -> Result {
    if progress.complete() {
        Ok(())
    } else {
        // The serialized pair already waited for the maximum disable
        // receipt. A further wait would indicate inconsistent ownership.
        Err(EIO)
    }
}

/// An exclusive, movable worker, not a spinlock held over its work.
/// A competing worker observes EBUSY and schedules a bounded retry.
/// Installation occurs once, after all fallible setup has succeeded.
type Slot<T> = Arc<Lock<Option<KBox<T>>, IrqSave>>;

/// Reserve storage before taking ownership of any armed resource.
#[inline(never)]
pub(super) fn boxed<T>(build: impl FnOnce() -> Result<T>) -> Result<KBox<T>> {
    let output = KBox::<T>::new_uninit(GFP_KERNEL)?;
    Ok(output.write(build()?))
}

fn slot<T>() -> Result<Slot<T>> {
    Ok(Arc::pin_init(
        Lock::new(
            None,
            kernel::c_str!("wireless-redox-dp-owner"),
            kernel::static_lock_class!(),
        ),
        GFP_KERNEL,
    )?)
}

fn with<T, R>(slot: &Slot<T>, action: impl FnOnce(&mut T) -> Result<R>) -> Result<R> {
    try_with(slot, action)?.ok_or(EBUSY)
}

fn try_with<T, R>(slot: &Slot<T>, action: impl FnOnce(&mut T) -> Result<R>) -> Result<Option<R>> {
    let Some(mut owner) = slot.lock().take() else {
        return Ok(None);
    };
    let result = action(&mut owner);
    // Kernel Rust does not unwind. The unique worker is restored on every
    // normal return, including errors; no allocation or callback ran locked.
    *slot.lock() = Some(owner);
    result.map(Some)
}

fn four<T>() -> Result<[Slot<T>; 4]> {
    Ok([slot()?, slot()?, slot()?, slot()?])
}

/// A serialized PPE service pass holds this exact group's admission
/// through completion claim, DMA cleanup and refill. No caller can reap
/// a shared page through a different group or outside this guard.
pub(super) struct PpeActivity<'a> {
    pools: &'a Pools,
    _activity: (ProducerActivity<'a>, Activity<'a>),
}

impl PpeActivity<'_> {
    pub(super) fn poll<B, T, S, P>(
        &self,
        owner: &mut ppe_direct_switch::Owner<B, T, S, P>,
    ) -> Result<bool>
    where
        B: ppe_direct_switch::Backend,
        S: cookie_pool::Storage<ppe_direct_switch::TxBuffer<T>>,
        P: ppe_direct_switch::PortStorage,
    {
        self.pools.poll_ppe(owner)
    }

    /// Repay the original shared RXDMA debt even when no ordinary
    /// WLAN completion interrupt is raised. The same per-origin worker
    /// leases serialize us with NAPI; no second allocator or debt ledger.
    pub(super) fn refill(&self, limit: u32) -> Result<Pending> {
        self.pools.refill_admitted(limit)
    }
}

/// Partial startup ownership lives in the group before any ring claim.
#[derive(Default)]
pub(crate) struct OriginOwners {
    pub rx: Option<KBox<packets::Rx>>,
    pub idle: Option<KBox<ce::IdleBanks>>,
    pub returns: Option<KBox<LinkReturnRing>>,
}

impl OriginOwners {
    pub(super) fn complete(&self) -> bool {
        self.rx.is_some() && self.idle.is_some() && self.returns.is_some()
    }

    pub(super) fn drain(&mut self, proof: &Quiesced) -> Result {
        if let Some(rx) = &mut self.rx {
            rx.drain(proof)?;
        }
        Ok(())
    }

    pub(super) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if let Some(rx) = &mut self.rx {
            rx.release(proof)?;
        }
        if let Some(returns) = &mut self.returns {
            returns.release(proof)?;
        }
        if let Some(idle) = &mut self.idle {
            idle.release(proof)?;
        }
        self.rx = None;
        self.returns = None;
        self.idle = None;
        Ok(())
    }
}

struct LinkOwners {
    idle: KBox<ce::IdleBanks>,
    returns: KBox<LinkReturnRing>,
}

struct Device {
    boot: BootIdentity,
    claims: RxClaims,
    refill: Slot<packets::Rx>,
    links: Slot<LinkOwners>,
}

/// Shared originating-device inventory. All radio NAPI sets use the
/// same allocation, so a partner's terminal RX record always finds the
/// original cookie pool, even when its refill worker is busy.
#[pin_data]
pub struct Pools {
    admission: Arc<Admission>,
    producer: ProducerGate,
    routing: Arc<Routing>,
    devices: KVec<Option<Device>>,
    #[pin]
    debt: Lock<Debt, IrqSave>,
}

impl Pools {
    /// Allocate every ownership lock before taking any armed resource.
    #[inline(never)]
    pub(crate) fn new(
        routing: Arc<Routing>,
        input: &mut [OriginOwners; MAX_DEVICES],
        admission: Arc<Admission>,
    ) -> Result<Arc<Self>> {
        let mut devices = KVec::with_capacity(MAX_DEVICES, GFP_KERNEL)?;
        for _ in 0..MAX_DEVICES {
            devices.push(None, GFP_KERNEL)?;
        }
        let mut debt = Debt::default();
        let mut link_boxes = [const { None }; MAX_DEVICES];
        for (index, (owner, device)) in input.iter().zip(&mut devices).enumerate() {
            let id = u8::try_from(index).map_err(|_| EINVAL)?;
            match (routing.member(id), &owner.rx, &owner.idle, &owner.returns) {
                (Some(member), Some(rx), Some(idle), Some(returns)) => {
                    let boot = member.directory.boot();
                    if rx.boot() != boot
                        || idle.initialized().boot() != boot
                        || returns.boot() != boot
                        || !rx.claims().matches(&member.directory)
                        || idle.initialized().manager() != id + 1
                    {
                        return Err(EINVAL);
                    }
                    debt.add(id, rx.capacity()?).map_err(|_| EOVERFLOW)?;
                    link_boxes[index] = Some(KBox::<LinkOwners>::new_uninit(GFP_KERNEL)?);
                    *device = Some(Device {
                        boot,
                        claims: rx.claims().clone(),
                        refill: slot()?,
                        links: slot()?,
                    });
                }
                (None, None, None, None) => {}
                _ => return Err(EINVAL),
            }
        }
        let producer = ProducerGate::new()?;
        let pools = Arc::pin_init(
            pin_init!(Self{
                admission, producer, routing,devices,
                debt <- Lock::new(debt,kernel::c_str!("wireless-redox-dp-refill-debt"),kernel::static_lock_class!()),
            }),
            GFP_KERNEL,
        )?;
        for ((device, owner), storage) in pools.devices.iter().zip(input).zip(link_boxes) {
            if let Some(device) = device {
                *device.refill.lock() = owner.rx.take();
                // Complete inventory was preflighted. No fallible work or
                // allocation remains after the first transfer.
                if let (Some(idle), Some(returns), Some(storage)) =
                    (owner.idle.take(), owner.returns.take(), storage)
                {
                    *device.links.lock() = Some(storage.write(LinkOwners { idle, returns }));
                }
            }
        }
        Ok(pools)
    }

    fn enter(
        &self,
    ) -> core::result::Result<
        (
            wireless_ath12k::platform_lifecycle::NotifiedActivity<&ProducerGate>,
            Activity<'_>,
        ),
        AdmissionError,
    > {
        let terminal = self.admission.enter()?;
        let producer = self.producer.enter()?;
        Ok((producer, terminal))
    }

    pub(super) fn routing(&self) -> &Arc<Routing> {
        &self.routing
    }

    /// The initial refill uses the same debt authority as runtime NAPI.
    pub(super) fn initial_ready(&self) -> bool {
        self.debt
            .lock()
            .outstanding()
            .iter()
            .all(|count| *count == 0)
    }

    fn device(&self, origin: Origin) -> Result<&Device> {
        let device = self
            .devices
            .get(usize::from(origin.device))
            .and_then(Option::as_ref)
            .ok_or(EINVAL)?;
        if device.boot != origin.boot {
            return Err(EINVAL);
        }
        Ok(device)
    }

    /// One process-context PPE pass shares the group's original callback
    /// admission. Recovery joins this guard before any physical fence.
    pub(super) fn enter_ppe(&self) -> Result<Option<PpeActivity<'_>>> {
        match self.enter() {
            Ok(activity) => Ok(Some(PpeActivity {
                pools: self,
                _activity: activity,
            })),
            Err(AdmissionError::Closed) => Ok(None),
            Err(_) => Err(EOVERFLOW),
        }
    }

    /// Reap one terminal EDMA record through the original radio's claim
    /// authority. Dropping the original concrete page owner retires both
    /// DMA maps before recycling; no host RX event is fabricated. Group admission
    /// covers the claim, recycling, and completion accounting together.
    fn poll_ppe<B, T, S, P>(&self, owner: &mut ppe_direct_switch::Owner<B, T, S, P>) -> Result<bool>
    where
        B: ppe_direct_switch::Backend,
        S: cookie_pool::Storage<ppe_direct_switch::TxBuffer<T>>,
        P: ppe_direct_switch::PortStorage,
    {
        // The entire enclosing PPE service pass holds enter_ppe().
        let reaped = owner
            .poll_rx(&*self.routing, |completion| {
                self.device(completion.origin())
                    .map_err(|_| rx_owner::Error::Pool(cookie_pool::Error::WrongBoot))?
                    .claims
                    .claim_ppe(completion)
            })
            .map_err(|_| EIO)?;
        let Some(reaped) = reaped else {
            return Ok(false);
        };
        let origin = reaped.origin();
        let mut receipt = Some(reaped.finish(drop));
        let debt = self.debt.lock().add(origin.device, 1);
        owner.finish_packet(&mut receipt).map_err(|_| EIO)?;
        debt.map_err(|_| EOVERFLOW)?;
        Ok(true)
    }

    fn merge(&self, local: &mut Debt) -> Result {
        self.debt.lock().merge(local).map_err(|_| EOVERFLOW)
    }

    /// The refill lease precedes the debt observation. A second worker
    /// cannot repay the same debt concurrently, while newly completed
    /// packets can increase debt throughout allocation and publication.
    pub(crate) fn refill(&self, limit: u32) -> Result<Pending> {
        let _activity = match self.enter() {
            Ok(activity) => activity,
            Err(AdmissionError::Closed) => return Ok(Pending::Idle),
            Err(_) => return Err(EOVERFLOW),
        };
        self.refill_admitted(limit)
    }

    fn refill_admitted(&self, limit: u32) -> Result<Pending> {
        let mut pending = Pending::Idle;
        for (index, device) in self.devices.iter().enumerate() {
            if self.debt.lock().outstanding()[index] == 0 {
                continue;
            }
            let device = device.as_ref().ok_or(EINVAL)?;
            let id = u8::try_from(index).map_err(|_| EINVAL)?;
            let result = with(&device.refill, |rx| {
                let count = self.debt.lock().outstanding()[index].min(limit);
                if count == 0 {
                    return Ok(Pending::Idle);
                }
                let result = rx.refill(count)?;
                let mut debt = self.debt.lock();
                debt.posted(id, result.posted).map_err(|_| EIO)?;
                if let Some(error) = result.blocked {
                    return if error == ENOMEM || error == EAGAIN {
                        Ok(Pending::Deferred)
                    } else {
                        Err(error)
                    };
                }
                Ok(if debt.outstanding()[index] == 0 {
                    Pending::Idle
                } else if result.posted == 0 {
                    Pending::Deferred
                } else {
                    Pending::Immediate
                })
            });
            match result {
                Ok(next) => pending = pending.max(next),
                Err(error) if error == EBUSY || error == ENOMEM || error == EAGAIN => {
                    pending = Pending::Deferred
                }
                Err(error) => return Err(error),
            }
        }
        Ok(pending)
    }

    pub(crate) fn admission_drained(&self) -> bool {
        self.admission.drained()
    }

    /// Shared RX claims outlive all radio-specific completion assemblers.
    /// Drain after every radio has retired its local owners.
    pub(crate) fn drain(&self, proof: &DevicesDrained<'_>) -> Result {
        if !self.routing.covers(proof.quiesced()) {
            return Err(EINVAL);
        }
        if !self.admission_drained() {
            return Err(EBUSY);
        }
        for device in self.devices.iter().flatten() {
            with(&device.refill, |rx| rx.drain(proof.quiesced()))?;
        }
        Ok(())
    }

    /// Release only after every shared packet consumer has drained.
    pub(crate) fn release(&self, proof: &GroupDrained<'_>) -> Result {
        if !self.routing.covers(proof.quiesced()) || !self.admission_drained() {
            return Err(EINVAL);
        }
        for device in self.devices.iter().flatten() {
            with(&device.refill, |rx| rx.release(proof))?;
            with(&device.links, |links| {
                links.returns.release(proof)?;
                links.idle.release(proof)
            })?;
        }
        Ok(())
    }

    pub(crate) fn inventory(&self) -> &wireless_ath12k::platform_lifecycle::Inventory {
        self.routing.inventory()
    }
}

/// Upper-layer delivery is distinct from ring and cookie ownership.
/// Callbacks may run concurrently on different NAPI groups. Eligibility
/// is a pure check under the short TX cookie lock; other callbacks are
/// outside that lock. Fault only schedules recovery and never joins it.
pub(crate) trait Sink<T>: Send + Sync + 'static {
    fn tx_eligible(&self, owner: &T) -> bool;
    /// A rejected terminal handoff returns the exact detached owner to
    /// the original completion ring; the rest of the batch is retained.
    fn tx_retired(
        &self,
        result: TxResult<T>,
    ) -> core::result::Result<(), wireless_ath12k::tx_owner::Retirement<T>>;
    fn tx_notification(&self, completion: wbm::Completion);
    fn tx_invalid(&self, completion: wbm::Completion, reason: cookie::Error);
    /// A rejected fenced handoff returns the owner to its original pool
    /// slot. A paired recovery returns only the original packet charge;
    /// it does not terminally retire the surrounding frontend.
    fn tx_aborted(
        &self,
        owner: T,
        scope: wireless_ath12k::tx_aggregate::Abort<'_>,
    ) -> core::result::Result<(), T>;
    /// Join the original process producer's private reservations before
    /// either physical member may reset. Called outside HIF and ring locks.
    fn tx_pause(
        &self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        wake: &Arc<dyn super::wlfw_group::Kick>,
    ) -> Result<bool>;
    /// Reopen the original producer only after both final firmware ACKs
    /// and the original group runtime gate has committed readmission.
    fn tx_resume(&self, completed: wireless_ath12k::htt::umac_recovery::Completed) -> Result;
    /// Join the original deferred TX terminal receipts after both native
    /// cookie inventories transfer. Preserve queued CPU packets.
    fn tx_recovery_joined(
        &self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        wake: &Arc<dyn super::wlfw_group::Kick>,
    ) -> Result<bool>;
    fn rx(&self, packet: rx_msdu::Packet<'_, RxPacket>, metadata: rx_compact::Metadata);
    fn rx_rejected(&self, failure: rx_poll::Failure<Error>);
    fn fragment(&self, input: rx_fragment::Input<RxPacket>) -> Option<ReturnRequest>;
    fn exception_invalid(&self);
    /// Process-context correlated REO join. Failure retains the original
    /// completion in its status worker until full physical retirement.
    fn reo(
        &self,
        result: core::result::Result<&reo::Completion<reo::Ticket>, StatusFailure>,
    ) -> Result;
    fn reo_aborted(&self, aborted: reo::Aborted<reo::Ticket>, proof: &Quiesced);
    /// Radio-local FCS and RSSI interpretation for monitor output.
    fn monitor_policy(&self) -> wireless_ath12k::monitor_output::Policy;
    /// Validated PPDU status and synchronized capture records in descriptor order.
    /// No borrowing of the original DMA pages escapes this callback.
    fn monitor(&self, delivery: wireless_ath12k::monitor_status::Delivery<'_>);
    fn process(&self, group: Group) -> napi::Process;
    fn ring_fault(&self, work: Work, fault: ReadFault);
    fn fault(&self, group: u8, reason: Fault);
    // Drain only device-local upper-layer fragment, command and monitor
    // ownership. Shared station/key/reorder owners drain at the group barrier.
    fn drain(&self, proof: &Quiesced) -> Result;
}

#[derive(Debug)]
pub(crate) enum Fault {
    Service(dp_service::Failure<Error>),
    Gate(Option<dp_irq::Error>),
    Process(Error),
}

struct Receive {
    ring: RxRing,
    debt: Debt,
}

impl Receive {
    fn new(ring: RxRing) -> Self {
        Self {
            ring,
            debt: Debt::default(),
        }
    }
}

pub(crate) struct Common {
    status: KBox<Status>,
    exception: KBox<ExceptionRing>,
    rx_release: KBox<Receive>,
    debt: Debt,
}

impl Common {
    fn new(
        status: KBox<Status>,
        exception: KBox<ExceptionRing>,
        rx_release: KBox<Receive>,
    ) -> Self {
        Self {
            status,
            exception,
            rx_release,
            debt: Debt::default(),
        }
    }
}

/// One original REO entrance cursor. It is not a second RX refill ring.
struct Reinject {
    boot: BootIdentity,
    ring: Option<srng::Source<ce::Source>>,
}

impl Reinject {
    fn bind(
        bindings: &mut ce::UmacBindings<'_>,
        allocation: &mut Option<ce::Armed>,
    ) -> Result<Self> {
        let boot = bindings.initialized().init().boot();
        let geometry = completions::geometry(bindings, Role::Reinject)?;
        let io = bindings.source(Role::Reinject, allocation)?;
        Ok(Self {
            boot,
            ring: Some(srng::Source::new(geometry, io)),
        })
    }

    fn disable_for_recovery(
        &mut self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        mapping: &ce::Mapping,
    ) -> Result<u64> {
        if permit.setup().boot() != self.boot {
            return Err(EINVAL);
        }
        self.ring
            .as_mut()
            .ok_or(EINVAL)?
            .disable_for_recovery(permit, mapping)
            .map_err(recovery_access_error)
    }

    /// Rebuild the original ring after both members' descriptor owners
    /// have reconciled and every original UMAC ring has settled.
    fn restore_for_recovery(
        &mut self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        group_ready_ns: u64,
        mapping: &ce::Mapping,
    ) -> Result {
        if permit.setup().boot() != self.boot {
            return Err(EINVAL);
        }
        let progress = self
            .ring
            .as_mut()
            .ok_or(EINVAL)?
            .restore_for_recovery(permit, group_ready_ns, mapping)
            .map_err(recovery_access_error)?;
        recovery_restored(progress)
    }

    fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if !proof.quiesced().contains(self.boot) {
            return Err(EINVAL);
        }
        if let Some(ring) = self.ring.take() {
            let (words, _) = ring.into_io().into_parts();
            words.into_storage().release(proof).map_err(|_| EINVAL)?;
        }
        Ok(())
    }
}

/// Partial device-local worker inventory. Every successful ring claim
/// is written here immediately; never assemble a fallible aggregate
/// whose earlier armed owners can disappear on error.
pub(crate) struct RadioOwners<T> {
    device: Option<Arc<tx_skb::Device>>,
    ppe: Option<KBox<ppe_runtime::Node>>,
    tx: Option<KBox<packets::Tx<T>>>,
    tcl: [Option<KBox<Tcl>>; 4],
    tx_rings: [Option<KBox<TxRing<T>>>; 4],
    reo_rings: [Option<KBox<Receive>>; 4],
    status: Option<KBox<Status>>,
    exception: Option<KBox<ExceptionRing>>,
    rx_release: Option<KBox<Receive>>,
    command: Option<KBox<Command>>,
    monitor: Option<KBox<monitor_dma::Owner>>,
    reinject: Option<KBox<Reinject>>,
}

impl<T> RadioOwners<T> {
    pub(super) fn new() -> Result<KBox<Self>> {
        Ok(KBox::new(
            Self {
                device: None,
                ppe: None,
                tx: None,
                tcl: [const { None }; 4],
                tx_rings: [const { None }; 4],
                reo_rings: [const { None }; 4],
                status: None,
                exception: None,
                rx_release: None,
                command: None,
                monitor: None,
                reinject: None,
            },
            GFP_KERNEL,
        )?)
    }

    /// # Safety
    /// The caller retains the original DMA device configuration and
    /// mapping until every worker has retired.
    #[inline(never)]
    pub(super) unsafe fn bind(
        &mut self,
        device: &BoundDevice<Bound>,
        umac: &mut ce::UmacBindings<'_>,
        lmac: &mut ce::LmacBindings,
        storage: &mut ce::DatapathStorage,
        cookies: &spt::ArmedGroup,
        pools: &Arc<Pools>,
    ) -> Result {
        if self.device.is_some() {
            return Err(EBUSY);
        }
        let boot = umac.initialized().init().boot();
        pools.routing.check_boot(boot).map_err(|_| EINVAL)?;
        let directory = cookies.directory(boot, false)?;
        // SAFETY: original platform binding retained by HIF.
        let banks = umac.tx_banks()?;
        self.device = Some(unsafe { tx_skb::Device::new(device, umac.initialized(), banks) }?);
        self.tx = Some(boxed(|| packets::Tx::new(cookies, umac.initialized()))?);
        for index in 0u8..4 {
            let slot = usize::from(index);
            self.tcl[slot] = Some(boxed(|| {
                Tcl::bind(umac, index, storage.umac_slot(Role::Tcl(index))?)
            })?);
            self.tx_rings[slot] = Some(boxed(|| {
                TxRing::bind(
                    umac,
                    Role::TxCompletion(index),
                    storage.umac_slot(Role::TxCompletion(index))?,
                    directory,
                )
            })?);
            self.reo_rings[slot] = Some(boxed(|| {
                Ok(Receive::new(RxRing::bind(
                    umac,
                    Role::ReoDestination(index),
                    storage.umac_slot(Role::ReoDestination(index))?,
                    pools.routing.clone(),
                )?))
            })?);
        }
        self.status = Some(boxed(|| {
            Status::bind(umac, storage.umac_slot(Role::ReoStatus)?)
        })?);
        self.exception = Some(boxed(|| {
            ExceptionRing::bind(
                umac,
                storage.umac_slot(Role::Exception)?,
                pools.routing.clone(),
            )
        })?);
        self.rx_release = Some(boxed(|| {
            Ok(Receive::new(RxRing::bind(
                umac,
                Role::RxRelease,
                storage.umac_slot(Role::RxRelease)?,
                pools.routing.clone(),
            )?))
        })?);
        self.command = Some(boxed(|| {
            Command::bind(umac, storage.umac_slot(Role::ReoCommand)?)
        })?);
        self.reinject = Some(boxed(|| {
            Reinject::bind(umac, storage.umac_slot(Role::Reinject)?)
        })?);
        // SAFETY: the retained device is also the original LMAC producer.
        self.monitor = Some(unsafe { monitor_dma::Owner::prepare(device, lmac) }?);
        self.monitor.as_mut().ok_or(EINVAL)?.bind(lmac, storage)?;
        if !umac.complete() || !lmac.complete() {
            return Err(EINVAL);
        }
        Ok(())
    }

    pub(super) fn prime(&mut self, limit: u32) -> Result<Pending> {
        self.monitor.as_mut().ok_or(EINVAL)?.refill(limit)
    }

    pub(super) fn primed(&self) -> bool {
        self.monitor
            .as_deref()
            .is_some_and(monitor_dma::Owner::primed)
    }

    fn matches(&self, boot: BootIdentity, routing: &Arc<Routing>) -> bool {
        self.device
            .as_ref()
            .is_some_and(|device| device.boot() == boot)
            && self.tx.as_ref().is_some_and(|tx| tx.boot() == boot)
            && (0u8..4).zip(&self.tcl).all(|(index, ring)| {
                ring.as_ref()
                    .is_some_and(|ring| ring.identity() == (boot, index))
            })
            && self
                .command
                .as_ref()
                .is_some_and(|command| command.boot() == boot)
            && self
                .status
                .as_ref()
                .is_some_and(|status| status.identity() == Some((boot, Role::ReoStatus)))
            && self.exception.as_ref().is_some_and(|ring| {
                ring.uses_routing(routing) && ring.identity() == Some((boot, Role::Exception))
            })
            && self.rx_release.as_ref().is_some_and(|ring| {
                ring.ring.uses_routing(routing)
                    && ring.ring.identity() == Some((boot, Role::RxRelease))
            })
            && (0u8..4).zip(&self.tx_rings).all(|(index, ring)| {
                ring.as_ref().is_some_and(|ring| {
                    ring.identity() == Some((boot, Role::TxCompletion(index)))
                        && self
                            .tx
                            .as_ref()
                            .is_some_and(|tx| tx.matches(ring.directory()))
                })
            })
            && (0u8..4).zip(&self.reo_rings).all(|(index, ring)| {
                ring.as_ref().is_some_and(|ring| {
                    ring.ring.identity() == Some((boot, Role::ReoDestination(index)))
                        && ring.ring.uses_routing(routing)
                })
            })
            && self.reinject.as_ref().is_some_and(|ring| ring.boot == boot)
            && self
                .monitor
                .as_ref()
                .is_some_and(|monitor| monitor.boot() == boot && monitor.primed())
    }

    /// Only unexposed startup owners remain here. No upper packet submitter
    /// or NAPI callback could have run before successful Radio installation.
    pub(super) fn drain(&mut self, proof: &Quiesced) -> Result {
        for ring in self.tx_rings.iter_mut().flatten() {
            ring.drain(proof, |owner| match owner {
                Ok(owner) => Err(owner),
                Err(_) => Ok(()),
            })?;
        }
        for ring in self.reo_rings.iter_mut().flatten() {
            ring.ring.drain(proof)?;
        }
        if let Some(ring) = &mut self.rx_release {
            ring.ring.drain(proof)?;
        }
        if let Some(ring) = &mut self.exception {
            ring.drain(proof)?;
        }
        if let Some(command) = &mut self.command {
            command.drain(proof, drop)?;
        }
        if let Some(tx) = &mut self.tx {
            tx.drain(proof, Err)?;
        }
        if let Some(monitor) = &mut self.monitor {
            monitor.drain(proof)?;
        }
        Ok(())
    }

    pub(super) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        for ring in self.tcl.iter_mut().flatten() {
            ring.release(proof)?;
        }
        for ring in self.tx_rings.iter_mut().flatten() {
            ring.release(proof)?;
        }
        for ring in self.reo_rings.iter_mut().flatten() {
            ring.ring.release(proof)?;
        }
        if let Some(ring) = &mut self.rx_release {
            ring.ring.release(proof)?;
        }
        if let Some(ring) = &mut self.exception {
            ring.release(proof)?;
        }
        if let Some(status) = &mut self.status {
            status.release(proof)?;
        }
        if let Some(command) = &mut self.command {
            command.release(proof)?;
        }
        if let Some(reinject) = &mut self.reinject {
            reinject.release(proof)?;
        }
        if let Some(monitor) = &mut self.monitor {
            monitor.release(proof)?;
        }
        Ok(())
    }
}

/// One physical radio's independent destination workers and shared
/// per-origin packet access. The caller retains an Arc for retirement
/// after the Linux IRQ/NAPI set has been closed and joined.
pub(crate) struct Radio<T, S> {
    admission: ProducerGate,
    boot: BootIdentity,
    chip: Chip,
    pools: Arc<Pools>,
    device: Arc<tx_skb::Device>,
    tx: Slot<packets::Tx<T>>,
    tcl: [Slot<Tcl>; 4],
    tx_rings: [Slot<TxRing<T>>; 4],
    reo_rings: [Slot<Receive>; 4],
    common: Slot<Common>,
    command: Slot<Command>,
    monitor: Slot<monitor_dma::Owner>,
    monitor_router: monitor_skb::Router,
    reinject: Slot<Reinject>,
    sink: S,
}

impl<T: Send + 'static, S: Sink<T>> Radio<T, S> {
    pub(crate) fn new(
        initialized: &wireless_ath12k::dp_hw::Initialized,
        pools: Arc<Pools>,
        input: &mut RadioOwners<T>,
        sink: S,
        monitor_authority: Arc<dyn monitor_skb::Authority>,
    ) -> Result<Arc<Self>> {
        let boot = initialized.init().boot();
        let chip = initialized.init().chip();
        pools.routing.check_boot(boot).map_err(|_| EINVAL)?;
        if !input.matches(boot, &pools.routing) {
            return Err(EINVAL);
        }
        let common = KBox::<Common>::new_uninit(GFP_KERNEL)?;
        let radio = Arc::new(
            Self {
                admission: ProducerGate::new()?,
                boot,
                chip,
                pools,
                device: input.device.as_ref().ok_or(EINVAL)?.clone(),
                tx: slot()?,
                tcl: four()?,
                tx_rings: four()?,
                reo_rings: four()?,
                common: slot()?,
                command: slot()?,
                monitor: slot()?,
                monitor_router: monitor_skb::Router::new(boot, monitor_authority)?,
                reinject: slot()?,
                sink,
            },
            GFP_KERNEL,
        )?;
        *radio.tx.lock() = input.tx.take();
        for (slot, ring) in radio.tcl.iter().zip(&mut input.tcl) {
            *slot.lock() = ring.take();
        }
        for (slot, ring) in radio.tx_rings.iter().zip(&mut input.tx_rings) {
            *slot.lock() = ring.take();
        }
        for (slot, ring) in radio.reo_rings.iter().zip(&mut input.reo_rings) {
            *slot.lock() = ring.take();
        }
        *radio.common.lock() = Some(common.write(Common::new(
            input.status.take().ok_or(EINVAL)?,
            input.exception.take().ok_or(EINVAL)?,
            input.rx_release.take().ok_or(EINVAL)?,
        )));
        *radio.command.lock() = input.command.take();
        *radio.monitor.lock() = input.monitor.take();
        *radio.reinject.lock() = input.reinject.take();
        input.device = None;
        Ok(radio)
    }

    // An already admitted poll retains its lease even if shutdown closes
    // new submissions while this completion batch is being processed.
    fn with_tx<R>(&self, action: impl FnOnce(&mut packets::Tx<T>) -> Result<R>) -> Result<R> {
        let mut tx = self.tx.lock();
        action(tx.as_mut().ok_or(EINVAL)?)
    }

    /// Borrow the exclusive original joined command/status lane. The
    /// HIF owner additionally proves the callback join and powered epoch.
    fn joined_cache<R>(
        &self,
        action: impl FnOnce(&mut Command, &mut Status) -> Result<R>,
    ) -> Result<R> {
        if !self.admission.drained() || !self.pools.admission.drained() {
            return Err(EBUSY);
        }
        with(&self.common, |common| {
            with(&self.command, |command| action(command, &mut common.status))
        })
    }

    #[inline(never)]
    pub(super) fn cache_prepare_step(&self, deadline_ns: u64) -> Result<bool> {
        self.joined_cache(|command, status| command.cache_prepare_step(status, deadline_ns))
    }

    #[inline(never)]
    pub(super) fn cache_flush_step(
        &self,
        original: ReoCacheBlock,
        address: u64,
        deadline_ns: u64,
        readback: impl FnOnce() -> Result<ReoCacheBlock>,
    ) -> Result<reo::CacheProgress> {
        self.joined_cache(|command, status| {
            command.cache_flush_step(status, original, address, deadline_ns, readback)
        })
    }

    #[inline(never)]
    pub(super) fn cache_revalidate(
        &self,
        readback: impl FnOnce() -> Result<ReoCacheBlock>,
    ) -> Result<reo::CacheRestore> {
        self.joined_cache(|command, status| command.cache_revalidate(status, readback))
    }

    #[inline(never)]
    pub(super) fn cache_unblock_step(
        &self,
        deadline_ns: u64,
        readback: impl FnOnce() -> Result<ReoCacheBlock>,
    ) -> Result<reo::RestoreProgress> {
        self.joined_cache(|command, status| {
            command.cache_unblock_step(status, deadline_ns, readback)
        })
    }

    /// Run control publication against the original REO command owner.
    /// With both admissions held, an absent owner is checked out by
    /// another worker. Leave admission and command failures intact.
    pub(crate) fn try_command<R>(
        &self,
        action: impl FnOnce(&mut Command) -> Result<R>,
    ) -> Result<Option<R>> {
        let _group = self.pools.enter().map_err(|_| EBUSY)?;
        let _activity = self.admission.enter().map_err(|_| EBUSY)?;
        try_with(&self.command, action)
    }

    /// Publish on the retained origin entrance, under the same coherent
    /// link lease and RX cookie authority as completion/refill. No
    /// unrelated ring or owner can be supplied by an upper-layer caller.
    pub(crate) fn reinject<Q, K>(
        &self,
        queue: &reo::Queue<Q>,
        live: &rx_fragment::Live<'_, '_, K>,
        pending: &mut Option<rx_reinject::Request<RxPacket>>,
    ) -> core::result::Result<rx_owner::RefillReport<ce::ReinjectWrite>, ce::ReinjectFailure> {
        use ce::ReinjectFailure;
        let _radio = self
            .admission
            .enter()
            .map_err(|_| ReinjectFailure::Resource(EBUSY))?;
        let _group = self
            .pools
            .enter()
            .map_err(|_| ReinjectFailure::Resource(EBUSY))?;
        let origin = pending
            .as_ref()
            .ok_or(ReinjectFailure::Resource(EINVAL))?
            .link()
            .origin();
        if origin.boot != self.boot {
            return Err(ReinjectFailure::Resource(EINVAL));
        }
        let device = self
            .pools
            .device(origin)
            .map_err(ReinjectFailure::Resource)?;
        with(&self.reinject, |entrance| {
            let ring = entrance.ring.as_mut().ok_or(EINVAL)?;
            with(&device.links, |links| {
                device
                    .claims
                    .with(|packets| links.idle.reinject(packets, queue, live, ring, pending))
            })
        })
        .map_err(ReinjectFailure::Resource)?
    }

    /// Bind the native capture activation to its registered radiotap
    /// netdev. Registration and stopping are serialized by the caller.
    ///
    /// # Safety
    /// Caller holds RTNL and the exact live original device, and closes
    /// and drains the binding before stopping/unregistering that device.
    pub(crate) unsafe fn bind_monitor(
        &self,
        route: wireless_ath12k::transport::CaptureRoute,
        device: core::ptr::NonNull<kernel::bindings::net_device>,
    ) -> Result<monitor_skb::Binding> {
        let _group = self.pools.enter().map_err(|_| EBUSY)?;
        let _radio = self.admission.enter().map_err(|_| EBUSY)?;
        // SAFETY: inherited registration and lifetime contract.
        unsafe { self.monitor_router.bind(route, device) }
    }

    pub(crate) fn close_monitor(&self, binding: monitor_skb::Binding) -> Result {
        self.monitor_router.close(binding)
    }

    pub(crate) fn unbind_monitor(&self, binding: monitor_skb::Binding) -> Result {
        self.monitor_router.unbind(binding)
    }

    pub(crate) fn close_admission(&self) {
        self.admission.close();
    }

    pub(crate) fn admission_drained(&self) -> bool {
        self.admission.drained()
    }

    pub(crate) const fn boot(&self) -> BootIdentity {
        self.boot
    }

    pub(crate) fn uses_pools(&self, pools: &Arc<Pools>) -> bool {
        Arc::ptr_eq(&self.pools, pools)
    }

    /// Full group fence plus actual Linux callback join are required.
    /// Drain packet/command owners without freeing coherent ring storage.
    pub(crate) fn drain(&self, proof: &Quiesced) -> Result {
        if !self.pools.routing.covers(proof) {
            return Err(EINVAL);
        }
        if !self.admission_drained() {
            return Err(EBUSY);
        }
        for slot in &self.tx_rings {
            with(slot, |ring| {
                ring.drain(proof, |result| self.sink.tx_retired(result))
            })?;
        }
        for slot in &self.reo_rings {
            with(slot, |receive| receive.ring.drain(proof))?;
        }
        with(&self.common, |common| {
            common.rx_release.ring.drain(proof)?;
            common.exception.drain(proof)?;
            common.status.drain(proof)
        })?;
        with(&self.command, |command| {
            command.drain(proof, |aborted| self.sink.reo_aborted(aborted, proof))
        })?;
        // The group fence and joined admission make this pool exclusive.
        // Move its original worker out of the IRQ-save lock before invoking
        // upper retirement; never unmap DMA or enter Core with it held.
        with(&self.tx, |tx| {
            tx.drain(proof, |owner| {
                self.sink
                    .tx_aborted(owner, wireless_ath12k::tx_aggregate::Abort::Terminal(proof))
            })
        })?;
        with(&self.monitor, |monitor| monitor.drain(proof))?;
        self.monitor_router.drain()?;
        self.sink.drain(proof)
    }

    /// All shared owners have drained; only now release coherent rings.
    pub(crate) fn release(&self, proof: &GroupDrained<'_>) -> Result {
        if !self.pools.routing.covers(proof.quiesced()) || !self.admission_drained() {
            return Err(EINVAL);
        }
        for slot in &self.tcl {
            with(slot, |ring| ring.release(proof))?;
        }
        for slot in &self.tx_rings {
            with(slot, |ring| ring.release(proof))?;
        }
        for slot in &self.reo_rings {
            with(slot, |receive| receive.ring.release(proof))?;
        }
        with(&self.common, |common| {
            common.rx_release.ring.release(proof)?;
            common.exception.release(proof)?;
            common.status.release(proof)
        })?;
        with(&self.command, |command| command.release(proof))?;
        with(&self.monitor, |monitor| monitor.release(proof))?;
        with(&self.reinject, |reinject| reinject.release(proof))
    }
}

/// Original shared and per-radio producer gates. Keep both local gates
/// paused while the shared gate remains paused, so no peer can publish
/// during partial admission restoration. This is software ownership only.
pub(crate) struct ProducerPause {
    group: admission::Pause,
    radios: [admission::Pause; 2],
}

impl ProducerPause {
    pub(crate) fn new<T: Send + 'static, S: Sink<T>>(
        radios: [&Radio<T, S>; 2],
        wake: Arc<dyn super::wlfw_group::Kick>,
    ) -> Result<Self> {
        let [a, b] = radios;
        if a.boot == b.boot || !Arc::ptr_eq(&a.pools, &b.pools) || !a.pools.admission.is_open() {
            return Err(EINVAL);
        }
        let group = a.pools.producer.pause(wake.clone())?;
        let first = a.admission.pause(wake.clone())?;
        let second = b.admission.pause(wake)?;
        Ok(Self {
            group,
            radios: [first, second],
        })
    }

    fn recovering_radio<'a, T: Send + 'static, S: Sink<T>>(
        &self,
        radios: [&'a Radio<T, S>; 2],
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
    ) -> Result<&'a Radio<T, S>> {
        use wireless_ath12k::htt::umac_recovery::Stage;
        if !self.matches(radios) || !self.drained() || permit.stage() != Stage::PostResetStart {
            return Err(EBUSY);
        }
        let index = radios
            .iter()
            .position(|radio| radio.boot == permit.setup().boot())
            .ok_or(EINVAL)?;
        if radios[1 - index].boot != permit.peer().boot() {
            return Err(EINVAL);
        }
        Ok(radios[index])
    }

    /// Join the selected member's original private producer while its
    /// physical admission is paused. Outstanding leases are expected;
    /// requiring drained() here would deadlock the staged owner.
    pub(crate) fn join_upper<T: Send + 'static, S: Sink<T>>(
        &self,
        radios: [&Radio<T, S>; 2],
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        wake: &Arc<dyn super::wlfw_group::Kick>,
    ) -> Result<bool> {
        use wireless_ath12k::htt::umac_recovery::Stage;
        if !self.matches(radios) || permit.stage() != Stage::PreReset {
            return Err(EINVAL);
        }
        let index = radios
            .iter()
            .position(|radio| radio.boot == permit.setup().boot())
            .ok_or(EINVAL)?;
        if radios[1 - index].boot != permit.peer().boot() {
            return Err(EINVAL);
        }
        radios[index].sink.tx_pause(permit, wake)
    }

    /// The original paired owner has validated the completed serial and
    /// committed group admission. Resume both exact retained producers.
    pub(crate) fn resume_upper<T: Send + 'static, S: Sink<T>>(
        &self,
        radios: [&Radio<T, S>; 2],
        completed: wireless_ath12k::htt::umac_recovery::Completed,
    ) -> Result {
        if !self.matches(radios) {
            return Err(EINVAL);
        }
        for radio in radios {
            radio.sink.tx_resume(completed)?;
        }
        Ok(())
    }

    /// Disable every original host-managed UMAC ring and WBM idle list.
    /// The supplied permit selects the radio; the other producer gate must
    /// remain paused as well. CE/LMAC rings are deliberately excluded.
    /// This does not reconcile or retire any packet or link allocation.
    #[inline(never)]
    pub(crate) fn disable_rings<T: Send + 'static, S: Sink<T>>(
        &self,
        radios: [&Radio<T, S>; 2],
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        mapping: &ce::Mapping,
        pointers: &ce::ReadPointers,
    ) -> Result<u64> {
        let radio = self.recovering_radio(radios, permit)?;
        let device = radio
            .pools
            .devices
            .iter()
            .flatten()
            .find(|device| device.boot == radio.boot)
            .ok_or(EINVAL)?;
        let mut ready = 0;
        for ring in &radio.tcl {
            ready = ready.max(with(ring, |ring| {
                ring.disable_for_recovery(permit, mapping)
            })?);
        }
        ready = ready.max(with(&radio.reinject, |ring| {
            ring.disable_for_recovery(permit, mapping)
        })?);
        ready = ready.max(with(&device.links, |links| {
            let returned = links.returns.disable_for_recovery(permit, mapping)?;
            let idle = links
                .idle
                .disable_for_recovery(permit, mapping, pointers)
                .map_err(recovery_access_error)?;
            Ok(returned.max(idle))
        })?);
        for ring in &radio.tx_rings {
            ready = ready.max(with(ring, |ring| {
                ring.disable_for_recovery(permit, mapping)
                    .map_err(recovery_access_error)
            })?);
        }
        for ring in &radio.reo_rings {
            ready = ready.max(with(ring, |ring| {
                ring.ring
                    .disable_for_recovery(permit, mapping)
                    .map_err(recovery_access_error)
            })?);
        }
        ready = ready.max(with(&radio.common, |common| {
            let exception = common
                .exception
                .disable_for_recovery(permit, mapping)
                .map_err(recovery_access_error)?;
            let release = common
                .rx_release
                .ring
                .disable_for_recovery(permit, mapping)
                .map_err(recovery_access_error)?;
            let command = with(&radio.command, |command| {
                command
                    .disable_for_recovery(&mut common.status, permit, mapping)
                    .map_err(recovery_access_error)
            })?;
            Ok(exception.max(release).max(command))
        })?);
        Ok(ready)
    }

    /// Deliver one already-detached terminal TX owner outside every ring
    /// lock, before the original shared packet pool is reconciled. This
    /// never fabricates a completion for a still-published packet.
    #[inline(never)]
    pub(crate) fn retire_detached_tx<T: Send + 'static, S: Sink<T>>(
        &self,
        radios: [&Radio<T, S>; 2],
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
    ) -> Result<bool> {
        let radio = self.recovering_radio(radios, permit)?;
        for ring in &radio.tx_rings {
            if with(ring, |ring| {
                ring.retire_recovery_next(permit, |retired| radio.sink.tx_retired(retired))
                    .map_err(recovery_access_error)
            })? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Reconcile the original still-published TCL owners. The fallible
    /// handoff is identical to terminal drain, but preserves this boot's
    /// cookie namespace and original upper terminal inbox.
    ///
    /// # Safety
    /// Both original producer domains have been physically excluded,
    /// both UMAC ring sets disabled and settled, and detached terminal
    /// owners already transferred. No stale wire completion may arrive.
    #[inline(never)]
    pub(crate) unsafe fn retire_published_tx<T: Send + 'static, S: Sink<T>>(
        &self,
        radios: [&Radio<T, S>; 2],
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
    ) -> Result<bool> {
        let radio = self.recovering_radio(radios, permit)?;
        with(&radio.tx, |tx| {
            tx.reconcile_recovery(permit, |owner| {
                radio.sink.tx_aborted(
                    owner,
                    wireless_ath12k::tx_aggregate::Abort::Recovery(permit),
                )
            })
        })
    }

    /// Both original native TX pools have transferred every old owner.
    /// Pending installs the exact pair's wake in its original inbox.
    pub(crate) fn join_recovery_tx<T: Send + 'static, S: Sink<T>>(
        &self,
        radios: [&Radio<T, S>; 2],
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        wake: &Arc<dyn super::wlfw_group::Kick>,
    ) -> Result<bool> {
        let radio = self.recovering_radio(radios, permit)?;
        radio.sink.tx_recovery_joined(permit, wake)
    }

    /// Reconcile local copied records, continuation pages and retained
    /// exception link claims in the original shared bank inventory.
    ///
    /// # Safety
    /// Both members' external producers are excluded and both original
    /// RX/TX packet pools and upper packet/link references are reconciled.
    /// No original ring or idle list has been reconstructed.
    #[inline(never)]
    pub(crate) unsafe fn reconcile_destinations<T: Send + 'static, S: Sink<T>>(
        &self,
        radios: [&Radio<T, S>; 2],
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
    ) -> Result {
        let radio = self.recovering_radio(radios, permit)?;
        for ring in &radio.tx_rings {
            // SAFETY: the pair holds both shared pool reconciliation receipts.
            with(ring, |ring| {
                unsafe { ring.reconcile_for_recovery(permit) }.map_err(recovery_access_error)
            })?;
        }
        for ring in &radio.reo_rings {
            // SAFETY: same paired packet reconciliation barrier.
            with(ring, |ring| {
                unsafe { ring.ring.reconcile_for_recovery(permit) }
                    .map_err(recovery_access_error)?;
                ring.debt = Debt::default();
                Ok(())
            })?;
        }
        with(&radio.common, |common| {
            // SAFETY: both original packet inventories are reconciled.
            unsafe { common.rx_release.ring.reconcile_for_recovery(permit) }
                .map_err(recovery_access_error)?;
            // Each claim can belong to the partner's original bank. The
            // actual origin inventory, never this radio's local index,
            // selects the coherent owner. No return ring publication.
            unsafe {
                common.exception.reconcile_for_recovery(permit, |claim| {
                    let origin = radio.pools.device(claim.origin())?;
                    with(&origin.links, |links| {
                        links.idle.reclaim_for_recovery(permit, claim)
                    })
                })
            }
            .map_err(recovery_access_error)?;
            common.rx_release.debt = Debt::default();
            common.debt = Debt::default();
            Ok(())
        })?;
        let device = radio
            .pools
            .devices
            .iter()
            .flatten()
            .find(|device| device.boot == radio.boot)
            .ok_or(EINVAL)?;
        // SAFETY: both original upper reconciliations completed; the
        // physical producer exclusion persists until paired readmission.
        with(&device.refill, |rx| unsafe { rx.reconcile_refill(permit) })
    }

    /// Reconstruct the original UMAC rings, idle list and common RXDMA refill.
    ///
    /// # Safety
    /// Both members' physical disable/idle and descriptor reconciliation
    /// are complete; the shared settle deadline has elapsed. No external
    /// producer may access any original ring until paired readmission.
    #[inline(never)]
    pub(crate) unsafe fn restore_rings<T: Send + 'static, S: Sink<T>>(
        &self,
        radios: [&Radio<T, S>; 2],
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        group_ready_ns: u64,
        mapping: &ce::Mapping,
        pointers: &ce::ReadPointers,
    ) -> Result {
        let radio = self.recovering_radio(radios, permit)?;
        let device = radio
            .pools
            .devices
            .iter()
            .flatten()
            .find(|device| device.boot == radio.boot)
            .ok_or(EINVAL)?;
        // Unlike UMAC, common RXDMA has no host-controlled enable register.
        // SAFETY: this operation inherits the paired firmware and external
        // producer exclusion and packet reconciliation contract.
        with(&device.refill, |rx| unsafe {
            rx.restore_for_recovery(permit, group_ready_ns, mapping)
        })?;
        with(&device.links, |links| {
            recovery_restored(
                links
                    .idle
                    .restore_for_recovery(permit, group_ready_ns, mapping, pointers)
                    .map_err(recovery_access_error)?,
            )?;
            links
                .returns
                .restore_for_recovery(permit, group_ready_ns, mapping)
        })?;
        for ring in &radio.tcl {
            with(ring, |ring| {
                ring.restore_for_recovery(permit, group_ready_ns, mapping)
            })?;
        }
        with(&radio.reinject, |ring| {
            ring.restore_for_recovery(permit, group_ready_ns, mapping)
        })?;
        for ring in &radio.tx_rings {
            with(ring, |ring| {
                recovery_restored(
                    ring.restore_for_recovery(permit, group_ready_ns, mapping)
                        .map_err(recovery_access_error)?,
                )
            })?;
        }
        for ring in &radio.reo_rings {
            with(ring, |ring| {
                recovery_restored(
                    ring.ring
                        .restore_for_recovery(permit, group_ready_ns, mapping)
                        .map_err(recovery_access_error)?,
                )
            })?;
        }
        with(&radio.common, |common| {
            recovery_restored(
                common
                    .exception
                    .restore_for_recovery(permit, group_ready_ns, mapping)
                    .map_err(recovery_access_error)?,
            )?;
            recovery_restored(
                common
                    .rx_release
                    .ring
                    .restore_for_recovery(permit, group_ready_ns, mapping)
                    .map_err(recovery_access_error)?,
            )?;
            with(&radio.command, |command| {
                recovery_restored(
                    command
                        .restore_for_recovery(&mut common.status, permit, group_ready_ns, mapping)
                        .map_err(recovery_access_error)?,
                )
            })
        })
    }

    /// Repost the exact retained common refill owners, restore the vendor
    /// minimum and rebase this origin's shared debt once.
    ///
    /// # Safety
    /// Both members' physical ring restores and all old packet/reference
    /// reconciliations are complete, with original producers excluded.
    #[inline(never)]
    pub(crate) unsafe fn repopulate_refill<T: Send + 'static, S: Sink<T>>(
        &self,
        radios: [&Radio<T, S>; 2],
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
    ) -> Result {
        let radio = self.recovering_radio(radios, permit)?;
        let (index, device) = radio
            .pools
            .devices
            .iter()
            .enumerate()
            .find_map(|(index, entry)| {
                entry
                    .as_ref()
                    .filter(|d| d.boot == radio.boot)
                    .map(|d| (index, d))
            })
            .ok_or(EINVAL)?;
        let id = u8::try_from(index).map_err(|_| EINVAL)?;
        with(&device.refill, |rx| {
            let capacity = rx.capacity()?;
            // SAFETY: the pair holds both restore and reconciliation receipts.
            let posted = unsafe { rx.repopulate_refill(permit) }?;
            radio
                .pools
                .debt
                .lock()
                .rebase_recovery(id, capacity, posted)
                .map_err(|_| EIO)
        })
    }

    pub(crate) fn reo_recovery<'a, T: Send + 'static, S: Sink<T>>(
        &self,
        radios: [&'a Radio<T, S>; 2],
        permit: &'a wireless_ath12k::htt::umac_recovery::StagePermit,
    ) -> Result<ReoRecovery<'a>> {
        if !self.matches(radios)
            || !self.drained()
            || permit.stage() != wireless_ath12k::htt::umac_recovery::Stage::PostResetStart
        {
            return Err(EBUSY);
        }
        let radio = radios
            .into_iter()
            .find(|r| r.boot == permit.setup().boot())
            .ok_or(EINVAL)?;
        Ok(ReoRecovery {
            command: &radio.command,
            permit,
        })
    }

    pub(crate) fn resume_reo<T: Send + 'static, S: Sink<T>>(
        &self,
        radios: [&Radio<T, S>; 2],
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
    ) -> Result {
        if !self.matches(radios)
            || !self.drained()
            || permit.stage() != wireless_ath12k::htt::umac_recovery::Stage::PostResetComplete
        {
            return Err(EBUSY);
        }
        let radio = radios
            .into_iter()
            .find(|r| r.boot == permit.setup().boot())
            .ok_or(EINVAL)?;
        with(&radio.command, |command| {
            command.resume_after_recovery(permit)
        })
    }

    pub(crate) fn matches<T: Send + 'static, S: Sink<T>>(&self, radios: [&Radio<T, S>; 2]) -> bool {
        let [a, b] = radios;
        Arc::ptr_eq(&a.pools, &b.pools)
            && self.group.matches(&a.pools.producer)
            && self.radios[0].matches(&a.admission)
            && self.radios[1].matches(&b.admission)
    }

    /// Qualify the exact original shared producer pause for scoped PPE
    /// recovery without acquiring an ordinary (currently closed) lease.
    pub(super) fn owns_ppe_pause(&self, pools: &Pools) -> bool {
        self.group.matches(&pools.producer) && self.drained() && pools.admission.is_open()
    }

    pub(crate) fn drained(&self) -> bool {
        self.group.drained() && self.radios.iter().all(admission::Pause::drained)
    }

    pub(crate) fn close(&mut self) {
        self.group.close();
        for radio in &mut self.radios {
            radio.close();
        }
    }

    /// # Safety
    /// The caller has joined and restored both original physical members
    /// and all external producers. Failure never reopens a partial group.
    pub(crate) unsafe fn resume<T: Send + 'static, S: Sink<T>>(
        &mut self,
        radios: [&Radio<T, S>; 2],
    ) -> Result {
        if !self.matches(radios) || !self.drained() || !radios[0].pools.admission.is_open() {
            return Err(EBUSY);
        }
        let result = (|| {
            self.radios[0].resume()?;
            self.radios[1].resume()?;
            self.group.resume()
        })();
        if result.is_err() {
            self.close();
        }
        result
    }
}

/// Borrowed original REO namespace during post-reset-start. A ticket is
/// copied out for its real upper owner; the command ring retains it until
/// the exact abort receipt returns. Upper callbacks never run under a slot.
pub(crate) struct ReoRecovery<'a> {
    command: &'a Slot<Command>,
    permit: &'a wireless_ath12k::htt::umac_recovery::StagePermit,
}

impl ReoRecovery<'_> {
    pub(crate) fn next(&mut self) -> Result<Option<reo::RecoveryAbort<reo::Ticket>>> {
        with(self.command, |command| {
            command.next_recovery_abort(self.permit)
        })
    }

    pub(crate) fn acknowledge(&mut self, receipt: &reo::RecoveryAbort<reo::Ticket>) -> Result {
        with(self.command, |command| {
            command.acknowledge_recovery_abort(self.permit, receipt)
        })
    }

    pub(super) fn reconciled(&mut self) -> Result<bool> {
        with(self.command, |command| {
            command.recovery_reconciled(self.permit)
        })
    }
}

pub(crate) type RadioOf<P> =
    Radio<tx_skb::Owner<<P as super::htc::Protocol>::Metadata>, <P as super::htc::Protocol>::Sink>;

/// Device-local runtime acquisition and retirement cursor. The HIF
/// retains this exact owner from the first ring claim until fenced release.
pub(super) struct Runtime<P: super::htc::Protocol> {
    pending: KBox<RadioOwners<tx_skb::Owner<P::Metadata>>>,
    radio: Option<Arc<RadioOf<P>>>,
    interrupts: Option<napi::Irqs<Arc<RadioOf<P>>>>,
    started: bool,
}

impl<P: super::htc::Protocol> Runtime<P> {
    pub(super) fn new() -> Result<Self> {
        Ok(Self {
            pending: RadioOwners::new()?,
            radio: None,
            interrupts: None,
            started: false,
        })
    }

    /// # Safety
    /// Original retained device and its coherent allocation inventory.
    pub(super) unsafe fn bind(
        &mut self,
        device: &BoundDevice<Bound>,
        umac: &mut ce::UmacBindings<'_>,
        lmac: &mut ce::LmacBindings,
        storage: &mut ce::DatapathStorage,
        cookies: &spt::ArmedGroup,
        pools: &Arc<Pools>,
    ) -> Result {
        // SAFETY: the HIF retains this original device and resources.
        unsafe {
            self.pending
                .bind(device, umac, lmac, storage, cookies, pools)
        }
    }

    /// Transfer the qualified node to the existing heap-retained HIF
    /// runtime before any PPE-specific fallible resource preparation.
    pub(super) fn issue_ppe(
        &mut self,
        group: &mut super::datapath_group::Group,
        boot: BootIdentity,
        instance: core::num::NonZeroU64,
    ) -> Result {
        if self.pending.ppe.is_some() || self.started {
            return Err(EBUSY);
        }
        self.pending.ppe = Some(ppe_runtime::Node::issue(group, boot, instance)?);
        Ok(())
    }

    /// Whether this actual runtime contains an external direct-switch owner.
    pub(super) fn has_ppe(&self) -> bool {
        self.pending.ppe.is_some()
    }

    /// Original PPE process-context runtime; all callers use the HIF's
    /// existing serialization and current powered mapping.
    pub(super) fn ppe(&mut self) -> Option<&mut ppe_runtime::Node> {
        self.pending.ppe.as_deref_mut()
    }

    /// Return the exact issued pair before releasing any ordinary HIF
    /// ring or original interrupt domain. On error the node is retained.
    pub(super) fn return_ppe(
        &mut self,
        group: &mut super::datapath_group::Group,
        service: Option<&mut ppe_runtime::Service<'_>>,
        proof: &GroupDrained<'_>,
    ) -> Result {
        if let Some(node) = self.pending.ppe.as_deref_mut() {
            node.return_group(group, service, proof)?;
            self.pending.ppe = None;
        }
        Ok(())
    }

    pub(super) fn prime(&mut self, limit: u32) -> Result<Pending> {
        self.pending.prime(limit)
    }

    pub(super) fn primed(&self) -> bool {
        self.pending.primed()
    }

    /// Install every local worker before requesting the masked NAPI IRQs.
    /// A registration failure retains the original radio for recovery.
    /// # Safety
    /// The caller retains the original exclusive interrupt domain.
    #[inline(never)]
    pub(super) unsafe fn register(
        &mut self,
        initialized: &wireless_ath12k::dp_hw::Initialized,
        pools: &Arc<Pools>,
        interrupts: &super::platform_irq::Armed,
        controller: &super::htc::Controller<P>,
    ) -> Result {
        if self.radio.is_some() || self.interrupts.is_some() {
            return Err(EBUSY);
        }
        let sink = controller.datapath_sink()?;
        self.radio = Some(Radio::new(
            initialized,
            pools.clone(),
            &mut self.pending,
            sink,
            Arc::new(controller.clone(), GFP_KERNEL)?,
        )?);
        // SAFETY: all original rings and domain remain with the HIF.
        self.interrupts = Some(unsafe {
            napi::Irqs::register(interrupts, self.radio.as_ref().ok_or(EINVAL)?.clone())
        }?);
        Ok(())
    }

    /// Called only after all physical members have published LMAC setup.
    /// Poll each active group once to discover completions accumulated
    /// before the IRQ gate opened, including a potentially lost edge.
    pub(super) fn start(&mut self) -> Result {
        if self.started {
            return Err(EBUSY);
        }
        let interrupts = self.interrupts.as_mut().ok_or(EINVAL)?;
        interrupts.start()?;
        self.started = true;
        Ok(())
    }

    pub(super) fn installed_radio(&self) -> Option<&Arc<RadioOf<P>>> {
        self.radio.as_ref()
    }

    pub(super) fn radio(&self) -> Option<&Arc<RadioOf<P>>> {
        self.radio.as_ref().filter(|_| self.started)
    }

    /// Reversibly mask the original registered NAPI service. The pair
    /// owns all producer admission tokens before either member is masked.
    pub(super) fn pause_napi(&mut self) -> Result {
        if !self.started {
            return Err(EBUSY);
        }
        self.interrupts.as_mut().ok_or(EINVAL)?.pause()
    }

    pub(super) fn join_pause_napi(&mut self) -> Result {
        self.interrupts.as_mut().ok_or(EINVAL)?.join_pause()
    }

    /// # Safety
    /// Original pair restored; producer admission reopened only after
    /// every retained resource and external producer is ready.
    pub(super) unsafe fn resume_pause_napi(&mut self) -> Result {
        unsafe { self.interrupts.as_mut().ok_or(EINVAL)?.resume_pause() }
    }

    pub(super) fn close(&self) {
        if let Some(radio) = &self.radio {
            radio.close_admission();
        }
    }

    pub(super) fn mask(&self) {
        if let Some(interrupts) = &self.interrupts {
            interrupts.close();
        }
    }

    pub(super) fn join(&mut self) -> Result {
        if let Some(interrupts) = &mut self.interrupts {
            interrupts.join()?;
        }
        if self
            .radio
            .as_ref()
            .is_some_and(|radio| !radio.admission_drained())
        {
            return Err(EBUSY);
        }
        Ok(())
    }

    pub(super) fn drain(&mut self, proof: &Quiesced) -> Result {
        if self.pending.ppe.as_ref().is_some_and(|node| !node.sealed()) {
            return Err(EBUSY);
        }
        if let Some(radio) = &self.radio {
            radio.drain(proof)?;
        }
        self.pending.drain(proof)
    }

    pub(super) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if self.pending.ppe.is_some() {
            return Err(EBUSY);
        }
        if let Some(radio) = &self.radio {
            radio.release(proof)?;
        }
        self.pending.release(proof)?;
        // Destroy NAPI registrations before the original IRQ allocation.
        drop(self.interrupts.take());
        drop(self.radio.take());
        Ok(())
    }
}

impl<M: Copy + Send + Sync + 'static, S: Sink<tx_skb::Owner<M>>> Radio<tx_skb::Owner<M>, S> {
    pub(crate) fn prepare(
        &self,
        input: &mut Option<tx_skb::Skb>,
        context: M,
        route: wireless_ath12k::tx_bank::Route,
        metadata: wireless_ath12k::tx_bank::Packet,
        dynamic: Option<wireless_ath12k::sawf::dynamic_owner::Selection>,
    ) -> Result<tx_skb::Prepared<M>> {
        let _group = self.pools.enter().map_err(|_| EBUSY)?;
        let activity = self.admission.enter_retained().map_err(|_| EBUSY)?;
        self.device
            .prepare(activity, input, context, route, metadata, dynamic)
    }

    /// The same group/local admission and physical cookie pool own the
    /// firmware-directed control exception, not an independent TX ring.
    pub(crate) fn prepare_clear_control(
        &self,
        input: &mut Option<tx_skb::Skb>,
        context: M,
        route: wireless_ath12k::tx_bank::Route,
        tid: Option<wireless_ieee80211::qos::Tid>,
        sequence: wireless_ieee80211::sequence::SequenceControl,
    ) -> Result<tx_skb::Prepared<M>> {
        let _group = self.pools.enter().map_err(|_| EBUSY)?;
        let activity = self.admission.enter_retained().map_err(|_| EBUSY)?;
        self.device
            .prepare_clear_control(activity, input, context, route, tid, sequence)
    }

    pub(crate) fn prepare_tso(
        &self,
        input: &mut Option<tx_skb::Skb>,
        context: M,
        route: wireless_ath12k::tx_bank::Route,
        metadata: wireless_ath12k::tx_bank::Packet,
        dynamic: Option<wireless_ath12k::sawf::dynamic_owner::Selection>,
    ) -> Result<tx_skb::PreparedTso<M>> {
        let _group = self.pools.enter().map_err(|_| EBUSY)?;
        let activity = self.admission.enter_retained().map_err(|_| EBUSY)?;
        self.device
            .prepare_tso(activity, input, context, route, metadata, dynamic)
    }

    /// Select a TCL ring only at publication. EBUSY leaves the exact
    /// original prepared packet available to retry another ring.
    #[inline(never)]
    pub(crate) fn submit(
        &self,
        index: u8,
        packet: &mut tx_skb::Prepared<M>,
        account: impl FnOnce(tx_skb::Charge<M>, wireless_ath12k::cookie_pool::Identity),
    ) -> Result<wireless_ath12k::cookie_pool::Identity> {
        let _group = self.pools.enter().map_err(|_| EBUSY)?;
        let _activity = self.admission.enter().map_err(|_| EBUSY)?;
        let ring = self.tcl.get(usize::from(index)).ok_or(EINVAL)?;
        with(ring, |ring| {
            self.with_tx(|owners| ring.submit(owners, packet, account))
        })
    }

    pub(crate) fn submit_tso(
        &self,
        index: u8,
        packet: &mut tx_skb::PreparedTso<M>,
        account: impl FnOnce(
            tx_skb::Charge<M>,
            &[wireless_ath12k::tx_owner::Submission<tx_skb::Owner<M>>],
        ),
    ) -> Result<u32> {
        let _group = self.pools.enter().map_err(|_| EBUSY)?;
        let _activity = self.admission.enter().map_err(|_| EBUSY)?;
        let ring = self.tcl.get(usize::from(index)).ok_or(EINVAL)?;
        with(ring, |ring| {
            self.with_tx(|owners| ring.submit_tso(owners, packet, account))
        })
    }
}

struct Access<'a, T, S>(&'a Radio<T, S>);

impl<T: Send + 'static, S: Sink<T>> rx_poll::Io for Access<'_, T, S> {
    type Packet = RxPacket;
    type Error = Error;

    fn claim(&mut self, resolved: Resolved) -> Result<rx_owner::Reaped<RxPacket>> {
        self.0
            .pools
            .device(resolved.origin())?
            .claims
            .claim(resolved)
            .map_err(|_| EIO)
    }

    fn synchronize(&mut self, packet: &mut RxPacket, mapping: rx_owner::Mapping) -> Result {
        packet.synchronize(mapping)
    }

    fn bytes(packet: &RxPacket) -> &[u8] {
        packet.bytes()
    }

    fn deliver(&mut self, packet: rx_msdu::Packet<'_, RxPacket>, metadata: rx_compact::Metadata) {
        self.0.sink.rx(packet, metadata);
    }

    fn rejected(&mut self, failure: rx_poll::Failure<Error>) {
        self.0.sink.rx_rejected(failure);
    }
}

impl<T, S: Sink<T>> exception::Sink for Access<'_, T, S> {
    fn fragment(&mut self, input: rx_fragment::Input<RxPacket>) -> Option<ReturnRequest> {
        self.0.sink.fragment(input)
    }
    fn invalid(&mut self) {
        self.0.sink.exception_invalid();
    }
}

impl<T, S: Sink<T>> exception::Io for Access<'_, T, S> {
    fn claims(&self, origin: Origin) -> Result<&RxClaims> {
        Ok(&self.0.pools.device(origin)?.claims)
    }

    fn with_idle<R>(
        &self,
        origin: Origin,
        action: impl FnOnce(&mut ce::IdleBanks) -> Result<R>,
    ) -> Result<R> {
        with(&self.0.pools.device(origin)?.links, |links| {
            action(&mut links.idle)
        })
    }

    fn publish(
        &self,
        run: &rx_exception::Run,
        requests: &mut [Option<ReturnRequest>],
    ) -> Result<rx_link::ReturnReport<ring_io::Error<Error>>> {
        with(&self.0.pools.device(run.origin)?.links, |links| {
            links
                .returns
                .publish(&mut links.idle, run.origin, run.bank, requests)
        })
    }
}

impl<T, S: Sink<T>> TxSink<T> for Access<'_, T, S> {
    fn retire(
        &mut self,
        result: TxResult<T>,
    ) -> core::result::Result<(), wireless_ath12k::tx_owner::Retirement<T>> {
        self.0.sink.tx_retired(result)
    }
    fn notification(&mut self, completion: wbm::Completion) {
        self.0.sink.tx_notification(completion);
    }
    fn invalid(&mut self, completion: wbm::Completion, reason: cookie::Error) {
        self.0.sink.tx_invalid(completion, reason);
    }
}

impl<T: Send + 'static, S: Sink<T>> TxAccess<T> for Access<'_, T, S> {
    fn boot(&self) -> BootIdentity {
        self.0.boot
    }
    fn claim_batch(
        &mut self,
        releases: &mut [Option<wbm::Terminal>],
        output: &mut [Option<TxResult<T>>],
    ) -> Result<usize> {
        self.0.with_tx(|tx| {
            tx.claim_batch(releases, output, |owner| self.0.sink.tx_eligible(owner))
                .map_err(|_| EIO)
        })
    }
}

type WorkResult = core::result::Result<Progress, WorkError<Error>>;

fn failure(reason: Error, packets: u32) -> WorkError<Error> {
    WorkError { reason, packets }
}

fn descriptor_limit(packets: u32) -> u32 {
    // At most the physical maximum MSDU continuation windows per packet,
    // with an independent bound even for invalid/continuation-only input.
    packets.saturating_mul(completions::RX_WINDOWS)
}

impl<T: Send + 'static, S: Sink<T>> Access<'_, T, S> {
    fn report(&self, work: Work, report: completions::Report) -> WorkResult {
        if let Some(fault) = report.fault {
            self.0.sink.ring_fault(work, fault);
            return Err(failure(EIO, report.packets));
        }
        Ok(Progress {
            packets: report.packets,
            pending: if report.more {
                Pending::Immediate
            } else {
                Pending::Idle
            },
        })
    }

    fn receive(&mut self, work: Work, receive: &mut Receive, limit: u32) -> WorkResult {
        let mut budget = Budget::new(limit, descriptor_limit(limit));
        let result = receive.ring.poll(&mut budget, &mut receive.debt, self);
        self.0
            .pools
            .merge(&mut receive.debt)
            .map_err(|error| failure(error, budget.completed()))?;
        self.report(
            work,
            result.map_err(|error| failure(error, budget.completed()))?,
        )
    }

    fn exception(&mut self, common: &mut Common, limit: u32) -> WorkResult {
        let mut budget = Budget::new(limit, descriptor_limit(limit));
        let result =
            common
                .exception
                .poll(&mut budget, &mut common.debt, self, descriptor_limit(limit));
        self.0
            .pools
            .merge(&mut common.debt)
            .map_err(|error| failure(error, budget.completed()))?;
        match result {
            Err(error) if error == EBUSY || error == EAGAIN => Ok(Progress {
                packets: budget.completed(),
                pending: Pending::Deferred,
            }),
            Err(error) => Err(failure(error, budget.completed())),
            Ok(report) => {
                let mut progress = self.report(Work::Exception, report)?;
                if common.exception.growth().is_some()
                    || (progress.pending != Pending::Idle && budget.consumed() == 0)
                {
                    progress.pending = Pending::Deferred;
                }
                Ok(progress)
            }
        }
    }

    // Flatten the lease result without dropping the actual completed
    // packet prefix returned by an inner ring worker.
    fn lane<R>(
        &mut self,
        slot: &Slot<R>,
        action: impl FnOnce(&mut Self, &mut R) -> WorkResult,
    ) -> WorkResult {
        match with(slot, |owner| Ok(action(self, owner))) {
            Ok(result) => result,
            Err(error) if error == EBUSY => Ok(Progress {
                packets: 0,
                pending: Pending::Deferred,
            }),
            Err(error) => Err(failure(error, 0)),
        }
    }
}

impl<T: Send + 'static, S: Sink<T>> dp_service::Io for Access<'_, T, S> {
    type Error = Error;
    fn service(&mut self, work: Work, limit: u32) -> WorkResult {
        let radio = self.0;
        match work {
            Work::Tx(index) => {
                let slot = radio
                    .tx_rings
                    .get(usize::from(index))
                    .ok_or_else(|| failure(EINVAL, 0))?;
                self.lane(slot, |access, ring| {
                    let report = ring
                        .poll(limit, access)
                        .map_err(|error| failure(error, 0))?;
                    access.report(work, report)
                })
            }
            Work::ReoDestination(index) => {
                let slot = radio
                    .reo_rings
                    .get(usize::from(index))
                    .ok_or_else(|| failure(EINVAL, 0))?;
                self.lane(slot, |access, receive| access.receive(work, receive, limit))
            }
            Work::RxRelease => self.lane(&radio.common, |access, common| {
                access.receive(work, &mut common.rx_release, limit)
            }),
            Work::Exception => self.lane(&radio.common, |access, common| {
                access.exception(common, limit)
            }),
            Work::ReoStatus => self.lane(&radio.common, |_, common| {
                let pending = common.status.pending().map_err(|error| failure(error, 0))?;
                Ok(Progress {
                    packets: 0,
                    pending: if pending {
                        Pending::Deferred
                    } else {
                        Pending::Idle
                    },
                })
            }),
            Work::Refill => Ok(Progress {
                packets: 0,
                pending: radio
                    .pools
                    .refill(limit)
                    .map_err(|error| failure(error, 0))?,
            }),
            Work::RxMonitor => self.lane(&radio.monitor, |_, monitor| {
                monitor.poll(
                    limit,
                    radio.sink.monitor_policy(),
                    &radio.monitor_router,
                    |delivery| radio.sink.monitor(delivery),
                )
            }),
        }
    }
}

impl<T: Send + 'static, S: Sink<T>> napi::Service for Arc<Radio<T, S>> {
    fn identity(&self) -> (BootIdentity, Chip) {
        (self.boot, self.chip)
    }

    fn close_admission(&self) {
        Radio::close_admission(self);
    }

    fn admission_drained(&self) -> bool {
        Radio::admission_drained(self)
    }

    fn poll(&self, group: Group, budget: u32) -> napi::Poll {
        let _group = match self.pools.enter() {
            Ok(activity) => activity,
            Err(error) => {
                return napi::Poll {
                    packets: 0,
                    disposition: if error == AdmissionError::Closed {
                        dp_irq::Disposition::Rearm
                    } else {
                        dp_irq::Disposition::Fault
                    },
                };
            }
        };
        let _activity = match self.admission.enter() {
            Ok(activity) => activity,
            Err(AdmissionError::Closed) => {
                return napi::Poll {
                    packets: 0,
                    disposition: dp_irq::Disposition::Rearm,
                };
            }
            Err(AdmissionError::Exhausted) => {
                return napi::Poll {
                    packets: 0,
                    disposition: dp_irq::Disposition::Fault,
                };
            }
        };
        let report = dp_service::poll(group, budget, &mut Access(self));
        let disposition = report.disposition();
        if let Some(reason) = report.fault {
            self.sink.fault(group.index(), Fault::Service(reason));
        }
        napi::Poll {
            packets: report.packets,
            disposition,
        }
    }

    fn process(&self, group: Group) -> napi::Process {
        let _group = match self.pools.enter() {
            Ok(activity) => activity,
            Err(AdmissionError::Closed) => return napi::Process::Ready,
            Err(AdmissionError::Exhausted) => return napi::Process::Fault,
        };
        let _activity = match self.admission.enter() {
            Ok(activity) => activity,
            Err(AdmissionError::Closed) => return napi::Process::Ready,
            Err(AdmissionError::Exhausted) => return napi::Process::Fault,
        };
        if group.index() == 3 {
            let status = with(&self.common, |common| {
                let report = with(&self.command, |command| {
                    common.status.poll(command, |result| self.sink.reo(result))
                })?;
                if let Some(fault) = report.fault {
                    self.sink.ring_fault(Work::ReoStatus, fault);
                    return Err(EIO);
                }
                if report.more {
                    return Err(EAGAIN);
                }
                common.exception.grow()
            });
            match status {
                Ok(()) => {}
                Err(error) if error == ENOMEM || error == EBUSY || error == EAGAIN => {
                    return napi::Process::Retry;
                }
                Err(error) => {
                    self.sink.fault(group.index(), Fault::Process(error));
                    return napi::Process::Fault;
                }
            }
        }
        if group.index() == 8 {
            match with(&self.monitor, |monitor| monitor.refill(128)) {
                Ok(Pending::Deferred) => return napi::Process::Retry,
                Ok(_) => {}
                Err(error) if error == EBUSY => return napi::Process::Retry,
                Err(error) => {
                    self.sink.fault(group.index(), Fault::Process(error));
                    return napi::Process::Fault;
                }
            }
        }
        self.sink.process(group)
    }

    fn fault(&self, group: u8, reason: Option<dp_irq::Error>) {
        self.sink.fault(group, Fault::Gate(reason));
    }
}
