// SPDX-License-Identifier: GPL-2.0-only
//! Concrete owners of UMAC completion rings and the REO command/status lane.
//! The caller serializes each ring worker and uses the same group inventory
//! for packet claims, link processing and refill. Delivery and command
//! callbacks run after copied ring descriptors have been released.

use super::{
    ce,
    packets::{self, RxPacket},
    spt,
};
use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::{
    cookie_pool,
    dp_hw::{RINGS, Role},
    dp_poll::{self, Fault, RxRecord, TxRecord},
    platform_lifecycle::Quiesced,
    release_layout::WAVE7,
    reo, reo_wire, ring_io, rx_compact, rx_msdu, rx_owner, rx_poll, rx_route, srng,
    transport::BootIdentity,
    tx_owner, wbm,
};

const BATCH: usize = 32;
// 14-bit MSDU length, first window may lose up to three bytes of padding.
const RX_WINDOWS: usize = 1
    + (0x3fffusize - (2048 - rx_compact::DESCRIPTOR_BYTES - 3))
        .div_ceil(2048 - rx_compact::DESCRIPTOR_BYTES);

type Worker = dp_poll::Worker<ce::Destination>;
type ReadFault = Fault<ring_io::Error<Error>>;
pub(super) type Routing = rx_route::Group<spt::Pages>;

pub(super) fn geometry(bindings: &ce::UmacBindings<'_>, role: Role) -> Result<srng::Geometry> {
    let spec = RINGS.iter().find(|spec| spec.role == role).ok_or(EINVAL)?;
    srng::Geometry::new(
        spec.entries(bindings.initialized().init().profile()),
        u32::try_from(spec.descriptor_bytes).map_err(|_| EOVERFLOW)?,
    )
    .map_err(|_| EINVAL)
}

fn destination(
    bindings: &mut ce::UmacBindings<'_>,
    role: Role,
    allocation: &mut Option<ce::Armed>,
) -> Result<Worker> {
    let geometry = geometry(bindings, role)?;
    let boot = bindings.initialized().init().boot();
    let io = bindings.destination(role, allocation)?;
    let mut ring = Some(srng::Destination::new(geometry, io));
    match Worker::new(boot, role, &mut ring) {
        Ok(worker) => Ok(worker),
        Err(_) => {
            if let Some(ring) = ring.take() {
                let (words, _) = ring.into_io().into_parts();
                *allocation = Some(words.into_storage());
            }
            Err(EINVAL)
        }
    }
}

fn release(worker: &mut Option<Worker>, proof: &Quiesced) -> Result {
    if worker.is_none() {
        return Ok(());
    }
    let io = Worker::retire(worker, proof).map_err(|_| EINVAL)?;
    let (words, _) = io.into_parts();
    words.into_storage().release(proof).map_err(|_| EINVAL)
}

pub(super) fn vacant<T>(count: usize) -> Result<KVVec<Option<T>>> {
    let mut values = KVVec::with_capacity(count, GFP_KERNEL)?;
    for _ in 0..count {
        values.push(None, GFP_KERNEL)?;
    }
    Ok(values)
}

pub struct Slots<T>(pub(super) KVVec<Option<T>>);
impl<T> AsRef<[Option<T>]> for Slots<T> {
    fn as_ref(&self) -> &[Option<T>] {
        self.0.as_slice()
    }
}
impl<T> AsMut<[Option<T>]> for Slots<T> {
    fn as_mut(&mut self) -> &mut [Option<T>] {
        self.0.as_mut_slice()
    }
}

/// Poll report separates packet budget from physical descriptor work.
/// Any read fault leaves the failed ring entry pending for retry/recovery.
#[derive(Debug)]
pub struct Report {
    pub descriptors: u32,
    pub packets: u32,
    pub invalid: u32,
    pub more: bool,
    pub fault: Option<ReadFault>,
}

pub struct RxRing {
    worker: Option<Worker>,
    group: Arc<Routing>,
    assembler: rx_msdu::Assembler<RxPacket, Slots<rx_owner::CpuBuffer<RxPacket>>>,
    scratch: KVVec<Option<RxRecord>>,
}

impl RxRing {
    pub fn bind(
        bindings: &mut ce::UmacBindings<'_>,
        role: Role,
        allocation: &mut Option<ce::Armed>,
        group: Arc<Routing>,
    ) -> Result<Self> {
        if !matches!(role, Role::ReoDestination(_) | Role::RxRelease) {
            return Err(EINVAL);
        }
        group
            .check_boot(bindings.initialized().init().boot())
            .map_err(|_| EINVAL)?;
        let assembler = rx_msdu::Assembler::new(Slots(vacant(RX_WINDOWS)?)).map_err(|_| EINVAL)?;
        let scratch = vacant(BATCH)?;
        let worker = destination(bindings, role, allocation)?;
        Ok(Self {
            worker: Some(worker),
            group,
            assembler,
            scratch,
        })
    }

    pub fn poll<I: rx_poll::Io<Packet = RxPacket>>(
        &mut self,
        packets: u32,
        descriptor_limit: u32,
        debt: &mut rx_poll::Debt,
        io: &mut I,
    ) -> Result<Report> {
        if packets == 0 || descriptor_limit == 0 {
            return Ok(Report {
                descriptors: 0,
                packets: 0,
                invalid: 0,
                more: false,
                fault: None,
            });
        }
        let worker = self.worker.as_mut().ok_or(EINVAL)?;
        let mut budget = rx_poll::Budget::new(packets, descriptor_limit);
        let (remaining, fault) = {
            let mut poll = worker.snapshot().map_err(|_| EIO)?;
            let mut fault = None;
            while poll.remaining() != 0 && budget.can_consume() {
                let count = usize::try_from(budget.descriptor_remaining())
                    .map_err(|_| EOVERFLOW)?
                    .min(self.scratch.len());
                let report = poll
                    .rx(
                        &self.group,
                        WAVE7.rx(),
                        budget.remaining(),
                        &mut self.scratch.as_mut_slice()[..count],
                    )
                    .map_err(|_| EIO)?;
                let copied = usize::try_from(report.copied).map_err(|_| EOVERFLOW)?;
                let processed = rx_poll::process(
                    &mut budget,
                    &self.group,
                    &mut self.assembler,
                    &mut self.scratch.as_mut_slice()[..copied],
                    io,
                );
                // Even on an accounting failure, preserve already earned debt.
                debt.absorb(&mut budget).map_err(|_| EOVERFLOW)?;
                processed.map_err(|_| EIO)?;
                fault = report.fault;
                if fault.is_some() || copied == 0 {
                    break;
                }
            }
            (poll.remaining(), fault)
        };
        let mut more = remaining != 0;
        // A partial chain survives a quota boundary. Only a genuinely empty
        // ring after one bounded follow-up observation may purge it.
        if !more && fault.is_none() {
            more = worker.pending().map_err(|_| EIO)? != 0;
            if !more {
                let _ = self.assembler.purge_incomplete();
            }
        }
        Ok(Report {
            descriptors: budget.consumed(),
            packets: budget.completed(),
            invalid: budget.invalid(),
            more,
            fault,
        })
    }

    pub fn release(&mut self, proof: &Quiesced) -> Result {
        if !self.group.covers(proof) {
            return Err(EINVAL);
        }
        self.assembler.invalidate(Some(false));
        // Copied but unclaimed entries do not own DMA buffers; the cookie
        // pools retire those only after the group fence.
        self.scratch.as_mut_slice().fill_with(|| None);
        release(&mut self.worker, proof)
    }
}

/// Actual packet pools indexed by firmware device ID. This is an exclusive
/// group access view; the eventual NAPI adapter may implement the same
/// native Io trait using shorter per-device locks.
pub trait RxSink {
    fn deliver(&mut self, packet: rx_msdu::Packet<'_, RxPacket>, metadata: rx_compact::Metadata);
    fn rejected(&mut self, failure: rx_poll::Failure<Error>);
}

pub struct RxAccess<'a, S> {
    pub devices: &'a mut [Option<packets::Rx>; rx_route::LINKS],
    pub sink: &'a mut S,
}

impl<S: RxSink> rx_poll::Io for RxAccess<'_, S> {
    type Packet = RxPacket;
    type Error = Error;

    fn claim(&mut self, resolved: rx_route::Resolved) -> Result<rx_owner::Reaped<RxPacket>> {
        let origin = resolved.origin();
        let rx = self
            .devices
            .get_mut(usize::from(origin.device))
            .and_then(Option::as_mut)
            .ok_or(EINVAL)?;
        if rx.boot() != origin.boot {
            return Err(EINVAL);
        }
        rx.claim(resolved).map_err(|_| EIO)
    }

    fn synchronize(&mut self, packet: &mut RxPacket, mapping: rx_owner::Mapping) -> Result {
        packet.synchronize(mapping)
    }

    fn bytes(packet: &RxPacket) -> &[u8] {
        packet.bytes()
    }

    fn deliver(&mut self, packet: rx_msdu::Packet<'_, RxPacket>, metadata: rx_compact::Metadata) {
        self.sink.deliver(packet, metadata);
    }

    fn rejected(&mut self, failure: rx_poll::Failure<Error>) {
        self.sink.rejected(failure);
    }
}

/// Build initial refill debt from the actual original ring inventories,
/// rejecting mismatched or missing devices before any page allocation.
pub fn initial_debt(
    group: &Routing,
    devices: &[Option<packets::Rx>; rx_route::LINKS],
) -> Result<rx_poll::Debt> {
    let mut debt = rx_poll::Debt::default();
    for (index, rx) in devices.iter().enumerate() {
        let id = u8::try_from(index).map_err(|_| EINVAL)?;
        match (group.member(id), rx) {
            (Some(member), Some(rx)) if member.directory.boot() == rx.boot() => {
                debt.add(id, rx.capacity()?).map_err(|_| EOVERFLOW)?;
            }
            (None, None) => {}
            _ => return Err(EINVAL),
        }
    }
    Ok(debt)
}

/// Service originating-device refill obligations with a finite per-device
/// limit. Partial publication always repays debt before reporting failure.
/// A zero-budget NAPI poll must not call this page-pool path.
pub fn refill(
    debt: &mut rx_poll::Debt,
    devices: &mut [Option<packets::Rx>; rx_route::LINKS],
    limit: u32,
) -> Result<u32> {
    let mut posted = 0u32;
    let mut blocked = None;
    for (index, rx) in devices.iter_mut().enumerate() {
        let count = debt.outstanding()[index].min(limit);
        if count == 0 {
            continue;
        }
        let rx = rx.as_mut().ok_or(EINVAL)?;
        let result = match rx.refill(count) {
            Ok(progress) => progress,
            Err(error) => {
                blocked = Some(error);
                continue;
            }
        };
        debt.posted(u8::try_from(index).map_err(|_| EINVAL)?, result.posted)
            .map_err(|_| EIO)?;
        posted = posted.checked_add(result.posted).ok_or(EOVERFLOW)?;
        if result.blocked.is_some() {
            blocked = result.blocked;
        }
    }
    if let Some(error) = blocked {
        return Err(error);
    }
    Ok(posted)
}

type TxResult<T> = core::result::Result<tx_owner::Retirement<T>, cookie_pool::Error>;

pub trait TxSink<T> {
    fn eligible(&mut self, owner: &T) -> bool;
    fn retire(&mut self, outcome: TxResult<T>);
    fn notification(&mut self, completion: wbm::Completion);
    fn invalid(&mut self, completion: wbm::Completion, reason: wireless_ath12k::cookie::Error);
}

pub struct TxRing<T> {
    worker: Option<Worker>,
    directory: spt::OwnedDirectory,
    records: KVVec<Option<TxRecord>>,
    terminals: KVVec<Option<wbm::Terminal>>,
    retired: KVVec<Option<TxResult<T>>>,
}

impl<T> TxRing<T> {
    pub fn bind(
        bindings: &mut ce::UmacBindings<'_>,
        role: Role,
        allocation: &mut Option<ce::Armed>,
        directory: &spt::OwnedDirectory,
    ) -> Result<Self> {
        if !matches!(role, Role::TxCompletion(_))
            || directory.boot() != bindings.initialized().init().boot()
        {
            return Err(EINVAL);
        }
        let records = vacant(BATCH)?;
        let terminals = vacant(BATCH)?;
        let retired = vacant(BATCH)?;
        let worker = destination(bindings, role, allocation)?;
        Ok(Self {
            worker: Some(worker),
            directory: directory.clone(),
            records,
            terminals,
            retired,
        })
    }

    /// TX completion processing is independent of the RX/NAPI packet budget.
    pub fn poll(
        &mut self,
        limit: u32,
        owners: &mut packets::Tx<T>,
        sink: &mut impl TxSink<T>,
    ) -> Result<Report> {
        let worker = self.worker.as_mut().ok_or(EINVAL)?;
        if worker.boot() != owners.boot() {
            return Err(EINVAL);
        }
        let mut poll = worker.snapshot().map_err(|_| EIO)?;
        let mut descriptors = 0;
        let mut completed = 0;
        let mut invalid = 0;
        let mut fault = None;
        while poll.remaining() != 0 && descriptors < limit {
            let count = usize::try_from(limit - descriptors)
                .map_err(|_| EOVERFLOW)?
                .min(self.records.len());
            let report = poll
                .tx(&self.directory, &mut self.records.as_mut_slice()[..count])
                .map_err(|_| EIO)?;
            descriptors += report.copied;
            let copied = usize::try_from(report.copied).map_err(|_| EOVERFLOW)?;
            for (record, terminal) in self.records.as_mut_slice()[..copied]
                .iter_mut()
                .zip(self.terminals.as_mut_slice())
            {
                match record.take().ok_or(EIO)? {
                    TxRecord::Terminal(value) => *terminal = Some(value),
                    TxRecord::Notification(value) => sink.notification(value),
                    TxRecord::Invalid { completion, reason } => {
                        invalid += 1;
                        sink.invalid(completion, reason);
                    }
                }
            }
            let count = owners
                .claim_batch(
                    &mut self.terminals.as_mut_slice()[..copied],
                    &mut self.retired.as_mut_slice()[..copied],
                    |owner| sink.eligible(owner),
                )
                .map_err(|_| EIO)?;
            completed += u32::try_from(count).map_err(|_| EOVERFLOW)?;
            for result in self.retired.as_mut_slice()[..copied]
                .iter_mut()
                .filter_map(Option::take)
            {
                if result.is_err() {
                    invalid += 1;
                }
                sink.retire(result);
            }
            fault = report.fault;
            if fault.is_some() || copied == 0 {
                break;
            }
        }
        Ok(Report {
            descriptors,
            packets: completed,
            invalid,
            more: poll.remaining() != 0 || (limit != 0 && descriptors == limit),
            fault,
        })
    }

    pub fn release(&mut self, proof: &Quiesced) -> Result {
        release(&mut self.worker, proof)?;
        self.records.as_mut_slice().fill_with(|| None);
        self.terminals.as_mut_slice().fill_with(|| None);
        self.retired.as_mut_slice().fill_with(|| None);
        Ok(())
    }
}

pub type CommandRing = reo::CommandRing<ce::Source, reo::Ticket, Slots<reo::Pending<reo::Ticket>>>;

pub struct Command {
    boot: BootIdentity,
    ring: Option<CommandRing>,
}

impl Command {
    pub fn bind(
        bindings: &mut ce::UmacBindings<'_>,
        allocation: &mut Option<ce::Armed>,
    ) -> Result<Self> {
        let boot = bindings.initialized().init().boot();
        let geometry = geometry(bindings, Role::ReoCommand)?;
        let pending = Slots(vacant(
            usize::try_from(geometry.entries()).map_err(|_| EOVERFLOW)?,
        )?);
        let source = bindings.source(Role::ReoCommand, allocation)?;
        let mut input = Some((srng::Source::new(geometry, source), pending));
        match CommandRing::new(boot, &mut input) {
            Ok(ring) => Ok(Self {
                boot,
                ring: Some(ring),
            }),
            Err(_) => {
                if let Some((source, _)) = input.take() {
                    let (words, _) = source.into_io().into_parts();
                    *allocation = Some(words.into_storage());
                }
                Err(EINVAL)
            }
        }
    }

    pub fn ring(&mut self) -> Result<&mut CommandRing> {
        self.ring.as_mut().ok_or(EINVAL)
    }

    pub fn release(
        &mut self,
        proof: &Quiesced,
        retire: impl FnMut(reo::Aborted<reo::Ticket>),
    ) -> Result {
        if !proof.contains(self.boot) {
            return Err(EINVAL);
        }
        let Some(ring) = self.ring.take() else {
            return Ok(());
        };
        let io = match ring.drain_quiesced(proof, retire) {
            Ok(io) => io,
            Err(ring) => {
                self.ring = Some(ring);
                return Err(EINVAL);
            }
        };
        let (words, _) = io.into_parts();
        words.into_storage().release(proof).map_err(|_| EINVAL)
    }
}

pub enum StatusFailure {
    Wire(reo_wire::Error),
    Owner(reo::Error),
}

pub struct Status {
    worker: Option<Worker>,
    scratch: KVVec<Option<dp_poll::StatusRecord>>,
}

impl Status {
    pub fn bind(
        bindings: &mut ce::UmacBindings<'_>,
        allocation: &mut Option<ce::Armed>,
    ) -> Result<Self> {
        let scratch = vacant(BATCH)?;
        let worker = destination(bindings, Role::ReoStatus, allocation)?;
        Ok(Self {
            worker: Some(worker),
            scratch,
        })
    }

    /// Positive-budget NAPI services this finite status snapshot before
    /// ordinary RX/exception work, irrespective of the RX packet quota.
    pub fn poll(
        &mut self,
        budget: u32,
        command: &mut Command,
        mut complete: impl FnMut(core::result::Result<reo::Completion<reo::Ticket>, StatusFailure>),
    ) -> Result<Report> {
        if budget == 0 {
            return Ok(Report {
                descriptors: 0,
                packets: 0,
                invalid: 0,
                more: false,
                fault: None,
            });
        }
        let worker = self.worker.as_mut().ok_or(EINVAL)?;
        let boot = worker.boot();
        if boot != command.boot {
            return Err(EINVAL);
        }
        let ring = command.ring()?;
        let mut poll = worker.snapshot().map_err(|_| EIO)?;
        let mut descriptors = 0;
        let mut invalid = 0;
        let mut fault = None;
        while poll.remaining() != 0 {
            let report = poll.status(self.scratch.as_mut_slice()).map_err(|_| EIO)?;
            descriptors += report.copied;
            for status in self
                .scratch
                .as_mut_slice()
                .iter_mut()
                .filter_map(Option::take)
            {
                let result = match status {
                    Ok(status) => ring.complete(boot, status).map_err(StatusFailure::Owner),
                    Err(error) => Err(StatusFailure::Wire(error)),
                };
                if result.is_err() {
                    invalid += 1;
                }
                complete(result);
            }
            fault = report.fault;
            if fault.is_some() || report.copied == 0 {
                break;
            }
        }
        Ok(Report {
            descriptors,
            packets: 0,
            invalid,
            more: poll.remaining() != 0,
            fault,
        })
    }

    pub fn release(&mut self, proof: &Quiesced) -> Result {
        release(&mut self.worker, proof)
    }
}

/// Exception entries are delivered one at a time because a link chain may
/// consume several RX buffers. The caller retains the active chain, link
/// returns and any fragment state until it explicitly resolves the entry.
pub struct ExceptionRing {
    worker: Option<Worker>,
    group: Arc<Routing>,
    pending: Option<dp_poll::Exception>,
    active: bool,
    faulted: bool,
    handler: super::exception::Handler,
}

impl ExceptionRing {
    pub fn bind(
        bindings: &mut ce::UmacBindings<'_>,
        allocation: &mut Option<ce::Armed>,
        group: Arc<Routing>,
    ) -> Result<Self> {
        group
            .check_boot(bindings.initialized().init().boot())
            .map_err(|_| EINVAL)?;
        let handler = super::exception::Handler::new()?;
        let worker = destination(bindings, Role::Exception, allocation)?;
        Ok(Self {
            worker: Some(worker),
            group,
            pending: None,
            active: false,
            faulted: false,
            handler,
        })
    }

    /// A handler must either finish the entry and charge its actual buffer
    /// count or retain it (including any partially acquired link chain).
    /// Never read a second exception while ownership of the first is unclear.
    pub fn poll(
        &mut self,
        budget: &mut rx_poll::Budget,
        debt: &mut rx_poll::Debt,
        access: &mut super::exception::Access<'_, impl super::exception::Sink>,
        link_limit: u32,
    ) -> Result<Report> {
        if self.faulted {
            return Err(EIO);
        }
        if !budget.can_consume() {
            return Ok(Report {
                descriptors: 0,
                packets: 0,
                invalid: 0,
                more: self.active || self.handler.pending(),
                fault: None,
            });
        }
        let mut link_work = link_limit;
        let worker = self.worker.as_mut().ok_or(EINVAL)?;
        let start = budget.consumed();
        let packets = budget.completed();
        let invalid = budget.invalid();
        let mut poll = worker.snapshot().map_err(|_| EIO)?;
        let mut fault = None;
        while budget.can_consume() {
            // Finish already-accounted return requests before accepting a new
            // hardware entry. A blocked SW2WBM ring retains the original claims.
            if !self.handler.flush(access, &mut link_work)? {
                break;
            }
            if !self.active {
                let report = poll
                    .exception(&self.group, &mut self.pending)
                    .map_err(|_| EIO)?;
                fault = report.fault;
                if report.copied == 0 {
                    break;
                }
                self.active = true;
            }
            let before = budget.consumed();
            let result = self.handler.handle(
                &self.group,
                &mut self.pending,
                budget,
                access,
                &mut link_work,
            );
            debt.absorb(budget).map_err(|_| EOVERFLOW)?;
            match result {
                Ok(()) if self.pending.is_none() && budget.consumed() == before + 1 => {
                    self.active = false;
                }
                Ok(()) if budget.consumed() == before => break,
                Err(error) if budget.consumed() == before => return Err(error),
                _ => {
                    self.faulted = true;
                    return Err(EIO);
                }
            }
        }
        if fault.is_none() && !self.active && link_work != 0 {
            self.handler.flush(access, &mut link_work)?;
        }
        Ok(Report {
            descriptors: budget.consumed() - start,
            packets: budget.completed() - packets,
            invalid: budget.invalid() - invalid,
            more: self.active || self.handler.pending() || poll.remaining() != 0,
            fault,
        })
    }

    /// A process-context work item must service this request before
    /// rescheduling NAPI. Never grow KVVec storage from the softirq.
    pub fn growth(&self) -> Option<super::exception::Growth> {
        self.handler.growth()
    }

    pub fn grow(&mut self) -> Result {
        self.handler.grow()
    }

    pub fn release(&mut self, proof: &Quiesced) -> Result {
        if !self.group.covers(proof) {
            return Err(EINVAL);
        }
        release(&mut self.worker, proof)?;
        self.handler.retire();
        self.pending = None;
        self.active = false;
        self.faulted = false;
        Ok(())
    }
}
