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
    napi,
    packets::{self, RxClaims, RxPacket},
    tx_skb::{self, Tcl},
};
use kernel::{
    prelude::*,
    sync::{Arc, lock::Lock},
};
use wireless_ath12k::{
    ce_hw::Chip,
    cookie,
    dp_hw::Role,
    dp_irq,
    dp_service::{self, Group, Pending, Progress, Work, WorkError},
    platform_lifecycle::{
        Admission, AdmissionError, DevicesDrained, GroupDrained, MAX_DEVICES, Quiesced,
    },
    reo, ring_io, rx_compact, rx_exception, rx_fragment,
    rx_link::{self, ReturnRequest},
    rx_msdu, rx_owner,
    rx_poll::{self, Budget, Debt},
    rx_route::{Origin, Resolved},
    transport::BootIdentity,
    wbm,
};

/// An exclusive, movable worker, not a spinlock held over its work.
/// A competing worker observes EBUSY and schedules a bounded retry.
/// Installation occurs once, after all fallible setup has succeeded.
type Slot<T> = Arc<Lock<Option<T>, IrqSave>>;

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
    let owner = slot.lock().take();
    let mut owner = owner.ok_or(EBUSY)?;
    let result = action(&mut owner);
    // Kernel Rust does not unwind. The unique worker is restored on every
    // normal return, including errors; no allocation or callback ran locked.
    *slot.lock() = Some(owner);
    result
}

fn four<T>() -> Result<[Slot<T>; 4]> {
    Ok([slot()?, slot()?, slot()?, slot()?])
}

/// Partial startup ownership lives in the group before any ring claim.
#[derive(Default)]
pub(crate) struct OriginOwners {
    pub rx: Option<packets::Rx>,
    pub idle: Option<KBox<ce::IdleBanks>>,
    pub returns: Option<LinkReturnRing>,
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
    returns: LinkReturnRing,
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
    admission: Admission,
    routing: Arc<Routing>,
    devices: [Option<Device>; MAX_DEVICES],
    #[pin]
    debt: Lock<Debt, IrqSave>,
}

impl Pools {
    /// Allocate every ownership lock before taking any armed resource.
    pub(crate) fn new(
        routing: Arc<Routing>,
        input: &mut [OriginOwners; MAX_DEVICES],
    ) -> Result<Arc<Self>> {
        let mut devices = [const { None }; MAX_DEVICES];
        let mut debt = Debt::default();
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
        let pools = Arc::pin_init(
            pin_init!(Self{
                admission: Admission::new(), routing,devices,
                debt <- Lock::new(debt,kernel::c_str!("wireless-redox-dp-refill-debt"),kernel::static_lock_class!()),
            }),
            GFP_KERNEL,
        )?;
        for (device, owner) in pools.devices.iter().zip(input) {
            if let Some(device) = device {
                *device.refill.lock() = owner.rx.take();
                // Complete inventory was preflighted. No fallible work or
                // allocation remains after the first transfer.
                if let (Some(idle), Some(returns)) = (owner.idle.take(), owner.returns.take()) {
                    *device.links.lock() = Some(LinkOwners { idle, returns });
                }
            }
        }
        Ok(pools)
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

    fn merge(&self, local: &mut Debt) -> Result {
        self.debt.lock().merge(local).map_err(|_| EOVERFLOW)
    }

    /// The refill lease precedes the debt observation. A second worker
    /// cannot repay the same debt concurrently, while newly completed
    /// packets can increase debt throughout allocation and publication.
    pub(crate) fn refill(&self, limit: u32) -> Result<Pending> {
        let _activity = match self.admission.enter() {
            Ok(activity) => activity,
            Err(AdmissionError::Closed) => return Ok(Pending::Idle),
            Err(_) => return Err(EOVERFLOW),
        };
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

    pub(crate) fn close_admission(&self) {
        self.admission.close();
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
    fn tx_retired(&self, result: TxResult<T>);
    fn tx_notification(&self, completion: wbm::Completion);
    fn tx_invalid(&self, completion: wbm::Completion, reason: cookie::Error);
    fn tx_aborted(&self, owner: T, proof: &Quiesced);
    fn rx(&self, packet: rx_msdu::Packet<'_, RxPacket>, metadata: rx_compact::Metadata);
    fn rx_rejected(&self, failure: rx_poll::Failure<Error>);
    fn fragment(&self, input: rx_fragment::Input<RxPacket>) -> Option<ReturnRequest>;
    fn exception_invalid(&self);
    fn reo(&self, result: core::result::Result<reo::Completion<reo::Ticket>, StatusFailure>);
    fn reo_aborted(&self, aborted: reo::Aborted<reo::Ticket>);
    fn monitor(&self, work: Work, limit: u32) -> core::result::Result<Progress, WorkError<Error>>;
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
    status: Status,
    exception: ExceptionRing,
    rx_release: Receive,
    debt: Debt,
}

impl Common {
    pub(crate) fn new(status: Status, exception: ExceptionRing, rx_release: RxRing) -> Self {
        Self {
            status,
            exception,
            rx_release: Receive::new(rx_release),
            debt: Debt::default(),
        }
    }

    fn matches(&self, boot: BootIdentity, routing: &Arc<Routing>) -> bool {
        self.status.identity() == Some((boot, Role::ReoStatus))
            && self.exception.uses_routing(routing)
            && self.rx_release.ring.uses_routing(routing)
            && self.exception.identity() == Some((boot, Role::Exception))
            && self.rx_release.ring.identity() == Some((boot, Role::RxRelease))
    }
}

pub(crate) struct RadioOwners<T> {
    pub device: Arc<tx_skb::Device>,
    pub tx: packets::Tx<T>,
    pub tcl: [Tcl; 4],
    pub tx_rings: [TxRing<T>; 4],
    pub reo_rings: [RxRing; 4],
    pub common: Common,
    pub command: Command,
}

impl<T> RadioOwners<T> {
    fn matches(&self, boot: BootIdentity, routing: &Arc<Routing>) -> bool {
        self.device.boot() == boot
            && self.tx.boot() == boot
            && (0u8..4)
                .zip(&self.tcl)
                .all(|(index, ring)| ring.identity() == (boot, index))
            && self.command.boot() == boot
            && self.common.matches(boot, routing)
            && (0u8..4).zip(&self.tx_rings).all(|(index, ring)| {
                ring.identity() == Some((boot, Role::TxCompletion(index)))
                    && self.tx.matches(ring.directory())
            })
            && (0u8..4).zip(&self.reo_rings).all(|(index, ring)| {
                ring.identity() == Some((boot, Role::ReoDestination(index)))
                    && ring.uses_routing(routing)
            })
    }
}

/// One physical radio's independent destination workers and shared
/// per-origin packet access. The caller retains an Arc for retirement
/// after the Linux IRQ/NAPI set has been closed and joined.
pub(crate) struct Radio<T, S> {
    admission: Admission,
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
    sink: S,
}

impl<T: Send + 'static, S: Sink<T>> Radio<T, S> {
    pub(crate) fn new(
        initialized: &wireless_ath12k::dp_hw::Initialized,
        pools: Arc<Pools>,
        input: &mut Option<RadioOwners<T>>,
        sink: S,
    ) -> Result<Arc<Self>> {
        let boot = initialized.init().boot();
        let chip = initialized.init().chip();
        pools.routing.check_boot(boot).map_err(|_| EINVAL)?;
        if !input
            .as_ref()
            .is_some_and(|owners| owners.matches(boot, &pools.routing))
        {
            return Err(EINVAL);
        }
        let radio = Arc::new(
            Self {
                admission: Admission::new(),
                boot,
                chip,
                pools,
                device: input.as_ref().ok_or(EINVAL)?.device.clone(),
                tx: slot()?,
                tcl: four()?,
                tx_rings: four()?,
                reo_rings: four()?,
                common: slot()?,
                command: slot()?,
                sink,
            },
            GFP_KERNEL,
        )?;
        let owners = input.take().ok_or(EINVAL)?;
        *radio.tx.lock() = Some(owners.tx);
        for (slot, ring) in radio.tcl.iter().zip(owners.tcl) {
            *slot.lock() = Some(ring);
        }
        for (slot, ring) in radio.tx_rings.iter().zip(owners.tx_rings) {
            *slot.lock() = Some(ring);
        }
        for (slot, ring) in radio.reo_rings.iter().zip(owners.reo_rings) {
            *slot.lock() = Some(Receive::new(ring));
        }
        *radio.common.lock() = Some(owners.common);
        *radio.command.lock() = Some(owners.command);
        Ok(radio)
    }

    // An already admitted poll retains its lease even if shutdown closes
    // new submissions while this completion batch is being processed.
    fn with_tx<R>(&self, action: impl FnOnce(&mut packets::Tx<T>) -> Result<R>) -> Result<R> {
        let mut tx = self.tx.lock();
        action(tx.as_mut().ok_or(EINVAL)?)
    }

    /// Run control publication against the original REO command owner.
    pub(crate) fn command<R>(&self, action: impl FnOnce(&mut Command) -> Result<R>) -> Result<R> {
        let _activity = self.admission.enter().map_err(|_| EBUSY)?;
        with(&self.command, action)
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
            common.exception.drain(proof)
        })?;
        with(&self.command, |command| {
            command.drain(proof, |aborted| self.sink.reo_aborted(aborted))
        })?;
        with(&self.tx, |tx| {
            tx.drain(proof, |owner| self.sink.tx_aborted(owner, proof))
        })?;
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
        with(&self.command, |command| command.release(proof))
    }
}

impl<M: Copy + Send + Sync + 'static, S: Sink<tx_skb::Owner<M>>> Radio<tx_skb::Owner<M>, S> {
    pub(crate) fn prepare(
        &self,
        input: &mut Option<tx_skb::Skb>,
        context: M,
        policy: wireless_ath12k::tx_packet::Policy,
        mode: wireless_ath12k::tcl::ExtensionMode,
    ) -> Result<tx_skb::Prepared<'_, M>> {
        let activity = self.admission.enter().map_err(|_| EBUSY)?;
        self.device.prepare(activity, input, context, policy, mode)
    }

    pub(crate) fn prepare_tso(
        &self,
        input: &mut Option<tx_skb::Skb>,
        context: M,
        policy: wireless_ath12k::tx_packet::Policy,
    ) -> Result<tx_skb::PreparedTso<'_, M>> {
        let activity = self.admission.enter().map_err(|_| EBUSY)?;
        self.device.prepare_tso(activity, input, context, policy)
    }

    /// Select a TCL ring only at publication. EBUSY leaves the exact
    /// original prepared packet available to retry another ring.
    pub(crate) fn submit(
        &self,
        index: u8,
        packet: &mut tx_skb::Prepared<'_, M>,
        account: impl FnOnce(tx_skb::Charge<M>, wireless_ath12k::cookie_pool::Identity),
    ) -> Result<wireless_ath12k::cookie_pool::Identity> {
        let _activity = self.admission.enter().map_err(|_| EBUSY)?;
        let ring = self.tcl.get(usize::from(index)).ok_or(EINVAL)?;
        with(ring, |ring| {
            self.with_tx(|owners| ring.submit(owners, packet, account))
        })
    }

    pub(crate) fn submit_tso(
        &self,
        index: u8,
        packet: &mut tx_skb::PreparedTso<'_, M>,
        account: impl FnOnce(
            tx_skb::Charge<M>,
            &[wireless_ath12k::tx_owner::Submission<tx_skb::Owner<M>>],
        ),
    ) -> Result<u32> {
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
    fn retire(&mut self, result: TxResult<T>) {
        self.0.sink.tx_retired(result);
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
            Work::ReoStatus => self.lane(&radio.common, |access, common| {
                let report = match with(&radio.command, |command| {
                    common
                        .status
                        .poll(limit, command, |result| radio.sink.reo(result))
                }) {
                    Ok(report) => report,
                    Err(error) if error == EBUSY => {
                        return Ok(Progress {
                            packets: 0,
                            pending: Pending::Deferred,
                        });
                    }
                    Err(error) => return Err(failure(error, 0)),
                };
                access.report(work, report)
            }),
            Work::Refill => Ok(Progress {
                packets: 0,
                pending: radio
                    .pools
                    .refill(limit)
                    .map_err(|error| failure(error, 0))?,
            }),
            Work::RxMonitor(_) | Work::TxMonitor(_) => radio.sink.monitor(work, limit),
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
        let _activity = match self.admission.enter() {
            Ok(activity) => activity,
            Err(AdmissionError::Closed) => return napi::Process::Ready,
            Err(AdmissionError::Exhausted) => return napi::Process::Fault,
        };
        if group.index() == 3 {
            match with(&self.common, |common| common.exception.grow()) {
                Ok(()) => {}
                Err(error) if error == ENOMEM || error == EBUSY => return napi::Process::Retry,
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
