// SPDX-License-Identifier: GPL-2.0-only
//! Concrete owners of UMAC completion rings and the REO command/status lane.
//! The caller serializes each ring worker and uses the same group inventory
//! for packet claims, link processing and refill. Delivery and command
//! callbacks run after copied ring descriptors have been released.

use super::{ce, packets::RxPacket, spt};
use core::num::NonZeroU64;
use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::{
    cookie_pool,
    dp_hw::{RINGS, Role, observation::ReoCacheBlock},
    dp_poll::{self, Fault, RxRecord, TxRecord},
    htt::umac_recovery::{Stage, StagePermit},
    platform_lifecycle::{GroupDrained, Quiesced},
    release_layout::WAVE7,
    reo, reo_wire, ring_io, rx_compact, rx_msdu, rx_owner, rx_poll, rx_route, srng,
    srng_hw::restore,
    transport::BootIdentity,
    tx_owner, wbm,
};

const BATCH: usize = 32;
// 14-bit MSDU length, first window may lose up to three bytes of padding.
const RX_WINDOW_PAYLOAD: u32 =
    wireless_ath12k::rx_wire::RX_DMA_BYTES as u32 - rx_compact::DESCRIPTOR_BYTES_U16 as u32;
pub(super) const RX_WINDOWS: u32 =
    1 + (0x3fff - (RX_WINDOW_PAYLOAD - 3)).div_ceil(RX_WINDOW_PAYLOAD);

type Worker = dp_poll::Worker<ce::Destination>;
pub(super) type ReadFault = Fault<ring_io::Error<Error>>;
pub(super) type Routing = rx_route::Group<spt::OwnedDirectory>;
type RecoveryResult<T = ()> = core::result::Result<T, restore::Error<Error>>;

/// Local completion ownership must be reconciled independently of the
/// physical ring disable and cursor reconstruction. The original paired
/// owner controls the global exclusion and reconstruction barriers.
#[derive(Default)]
struct PacketRecovery {
    serial: Option<NonZeroU64>,
    reconciled: bool,
}

impl PacketRecovery {
    fn disable(
        &mut self,
        worker: &mut Option<Worker>,
        permit: &StagePermit,
        mapping: &ce::Mapping,
    ) -> RecoveryResult<u64> {
        let ready = worker
            .as_mut()
            .ok_or(restore::Error::Ownership)?
            .disable_for_recovery(permit, mapping)?;
        if self.serial != Some(permit.serial()) {
            self.serial = Some(permit.serial());
            self.reconciled = false;
        }
        Ok(ready)
    }

    fn check(&self, worker: &Option<Worker>, permit: &StagePermit) -> RecoveryResult {
        if permit.stage() != Stage::PostResetStart
            || self.serial != Some(permit.serial())
            || worker
                .as_ref()
                .is_none_or(|worker| worker.boot() != permit.setup().boot())
        {
            return Err(restore::Error::Authority);
        }
        Ok(())
    }

    fn restore(
        &self,
        worker: &mut Option<Worker>,
        permit: &StagePermit,
        group_ready_ns: u64,
        mapping: &ce::Mapping,
    ) -> RecoveryResult<restore::Progress> {
        self.check(worker, permit)?;
        if !self.reconciled {
            return Err(restore::Error::Ownership);
        }
        worker
            .as_mut()
            .ok_or(restore::Error::Ownership)?
            .restore_for_recovery(permit, group_ready_ns, mapping)
    }
}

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

fn release(worker: &mut Option<Worker>, proof: &GroupDrained<'_>) -> Result {
    if worker.is_none() {
        return Ok(());
    }
    let io = Worker::retire(worker, proof.quiesced()).map_err(|_| EINVAL)?;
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

pub(crate) struct Slots<T>(pub(super) KVVec<Option<T>>);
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
pub(crate) struct Report {
    pub descriptors: u32,
    pub packets: u32,
    pub invalid: u32,
    pub more: bool,
    pub fault: Option<ReadFault>,
}

pub(crate) struct RxRing {
    worker: Option<Worker>,
    recovery: PacketRecovery,
    group: Arc<Routing>,
    assembler: rx_msdu::Assembler<RxPacket, Slots<rx_owner::CpuBuffer<RxPacket>>>,
    scratch: KVVec<Option<RxRecord>>,
}

impl RxRing {
    /// Disable the original packet destination, preserving all local
    /// completion ownership. The pair aggregates the returned settle time.
    pub(crate) fn disable_for_recovery(
        &mut self,
        permit: &StagePermit,
        mapping: &ce::Mapping,
    ) -> RecoveryResult<u64> {
        self.recovery.disable(&mut self.worker, permit, mapping)
    }

    /// Restore the original physical ring only after local reconciliation.
    pub(crate) fn restore_for_recovery(
        &mut self,
        permit: &StagePermit,
        group_ready_ns: u64,
        mapping: &ce::Mapping,
    ) -> RecoveryResult<restore::Progress> {
        self.recovery
            .restore(&mut self.worker, permit, group_ready_ns, mapping)
    }

    /// Join local CPU-owned continuation pages and old copied records.
    ///
    /// # Safety
    /// Both members' producers are excluded and all old packet references
    /// in the shared RX inventory have been reconciled.
    pub(crate) unsafe fn reconcile_for_recovery(&mut self, permit: &StagePermit) -> RecoveryResult {
        self.recovery.check(&self.worker, permit)?;
        if !self.recovery.reconciled {
            self.assembler.invalidate(Some(false));
            // Copied records do not themselves own DMA buffers.
            self.scratch.as_mut_slice().fill_with(|| None);
            self.recovery.reconciled = true;
        }
        Ok(())
    }

    pub(crate) fn identity(&self) -> Option<(BootIdentity, Role)> {
        self.worker
            .as_ref()
            .map(|worker| (worker.boot(), worker.role()))
    }

    pub(crate) fn uses_routing(&self, routing: &Arc<Routing>) -> bool {
        Arc::ptr_eq(&self.group, routing)
    }

    pub(crate) fn bind(
        bindings: &mut ce::UmacBindings<'_>,
        role: Role,
        allocation: &mut Option<ce::Armed>,
        group: Arc<Routing>,
    ) -> Result<Self> {
        let destination_index = match role {
            Role::ReoDestination(index) => Some(index),
            Role::RxRelease => None,
            _ => return Err(EINVAL),
        };
        group
            .check_boot(bindings.initialized().init().boot())
            .map_err(|_| EINVAL)?;
        let slots = Slots(vacant(usize::try_from(RX_WINDOWS).map_err(|_| EOVERFLOW)?)?);
        let assembler = match destination_index {
            Some(index) => rx_msdu::Assembler::new_reo(slots, index),
            None => rx_msdu::Assembler::new(slots),
        }
        .map_err(|_| EINVAL)?;
        let scratch = vacant(BATCH)?;
        let worker = destination(bindings, role, allocation)?;
        Ok(Self {
            worker: Some(worker),
            recovery: PacketRecovery::default(),
            group,
            assembler,
            scratch,
        })
    }

    pub(crate) fn poll<I: rx_poll::Io<Packet = RxPacket>>(
        &mut self,
        budget: &mut rx_poll::Budget,
        debt: &mut rx_poll::Debt,
        io: &mut I,
    ) -> Result<Report> {
        if !budget.can_consume() {
            return Ok(Report {
                descriptors: 0,
                packets: 0,
                invalid: 0,
                more: false,
                fault: None,
            });
        }
        let worker = self.worker.as_mut().ok_or(EINVAL)?;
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
                    budget,
                    &self.group,
                    &mut self.assembler,
                    &mut self.scratch.as_mut_slice()[..copied],
                    io,
                );
                // Even on an accounting failure, preserve already earned debt.
                debt.absorb(budget).map_err(|_| EOVERFLOW)?;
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

    pub(crate) fn drain(&mut self, proof: &Quiesced) -> Result {
        if !self.group.covers(proof) {
            return Err(EINVAL);
        }
        self.assembler.invalidate(Some(false));
        // Copied but unclaimed entries do not own DMA buffers.
        self.scratch.as_mut_slice().fill_with(|| None);
        Ok(())
    }

    pub(crate) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if !self.group.covers(proof.quiesced()) {
            return Err(EINVAL);
        }
        release(&mut self.worker, proof)
    }
}

pub(super) type TxResult<T> = core::result::Result<tx_owner::Retirement<T>, cookie_pool::Error>;

pub(crate) trait TxSink<T> {
    fn retire(&mut self, outcome: TxResult<T>)
    -> core::result::Result<(), tx_owner::Retirement<T>>;
    fn notification(&mut self, completion: wbm::Completion);
    fn invalid(&mut self, completion: wbm::Completion, reason: wireless_ath12k::cookie::Error);
}

/// Claims are performed under the TX pool's short exclusive access.
/// Retirement, notifications and DMA unmapping remain outside that lock.
pub(crate) trait TxAccess<T>: TxSink<T> {
    fn boot(&self) -> BootIdentity;

    fn claim_batch(
        &mut self,
        releases: &mut [Option<wbm::Terminal>],
        output: &mut [Option<TxResult<T>>],
    ) -> Result<usize>;
}

pub(crate) struct TxRing<T> {
    worker: Option<Worker>,
    recovery: PacketRecovery,
    directory: spt::OwnedDirectory,
    records: KVVec<Option<TxRecord>>,
    terminals: KVVec<Option<wbm::Terminal>>,
    retired: KVVec<Option<TxResult<T>>>,
}

impl<T> TxRing<T> {
    /// Disable the original packet destination, preserving all local
    /// completion ownership. The pair aggregates the returned settle time.
    pub(crate) fn disable_for_recovery(
        &mut self,
        permit: &StagePermit,
        mapping: &ce::Mapping,
    ) -> RecoveryResult<u64> {
        self.recovery.disable(&mut self.worker, permit, mapping)
    }

    /// Restore the original physical ring only after local reconciliation.
    pub(crate) fn restore_for_recovery(
        &mut self,
        permit: &StagePermit,
        group_ready_ns: u64,
        mapping: &ce::Mapping,
    ) -> RecoveryResult<restore::Progress> {
        self.recovery
            .restore(&mut self.worker, permit, group_ready_ns, mapping)
    }

    /// Transfer one already-detached terminal packet to its actual upper
    /// owner, outside the IRQ-save lock. A rejected transfer stays in the
    /// original ring slot, and an empty result is not global reconciliation.
    pub(crate) fn retire_recovery_next(
        &mut self,
        permit: &StagePermit,
        retire: impl FnOnce(TxResult<T>) -> core::result::Result<(), tx_owner::Retirement<T>>,
    ) -> RecoveryResult<bool> {
        self.recovery.check(&self.worker, permit)?;
        let Some(slot) = self.retired.iter_mut().find(|slot| slot.is_some()) else {
            return Ok(false);
        };
        tx_owner::handoff(slot, retire).map_err(|_| restore::Error::Ownership)?;
        Ok(true)
    }

    /// Join the local old completion namespace after all detached
    /// retirements have reached the original upper owner.
    ///
    /// # Safety
    /// Both members' producers are excluded and all still-published
    /// packet owners in the original TX pool are reconciled.
    pub(crate) unsafe fn reconcile_for_recovery(&mut self, permit: &StagePermit) -> RecoveryResult {
        self.recovery.check(&self.worker, permit)?;
        if self.retired.iter().any(Option::is_some) {
            return Err(restore::Error::Ownership);
        }
        if !self.recovery.reconciled {
            self.records.as_mut_slice().fill_with(|| None);
            self.terminals.as_mut_slice().fill_with(|| None);
            self.recovery.reconciled = true;
        }
        Ok(())
    }

    pub(crate) fn identity(&self) -> Option<(BootIdentity, Role)> {
        self.worker
            .as_ref()
            .map(|worker| (worker.boot(), worker.role()))
    }

    pub(crate) fn directory(&self) -> &spt::OwnedDirectory {
        &self.directory
    }

    pub(crate) fn bind(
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
            recovery: PacketRecovery::default(),
            directory: directory.clone(),
            records,
            terminals,
            retired,
        })
    }

    /// TX completion processing is independent of the RX/NAPI packet budget.
    pub(crate) fn poll(&mut self, limit: u32, sink: &mut impl TxAccess<T>) -> Result<Report> {
        // A previous failed handoff belongs to recovery. Do not overwrite
        // the retained original slots by accepting another hardware batch.
        if self.retired.iter().any(Option::is_some) {
            return Err(EIO);
        }
        let worker = self.worker.as_mut().ok_or(EINVAL)?;
        if worker.boot() != sink.boot() {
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
            let count = sink.claim_batch(
                &mut self.terminals.as_mut_slice()[..copied],
                &mut self.retired.as_mut_slice()[..copied],
            )?;
            completed += u32::try_from(count).map_err(|_| EOVERFLOW)?;
            for slot in &mut self.retired.as_mut_slice()[..copied] {
                if tx_owner::handoff(slot, |result| sink.retire(result)).map_err(|_| EIO)?
                    == tx_owner::Handoff::Invalid
                {
                    invalid += 1;
                }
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

    pub(crate) fn drain(
        &mut self,
        proof: &Quiesced,
        mut retire: impl FnMut(TxResult<T>) -> core::result::Result<(), tx_owner::Retirement<T>>,
    ) -> Result {
        if !proof.contains(self.directory.boot()) {
            return Err(EINVAL);
        }
        // A partial claim may have detached a packet before reporting an
        // error. Deliver every terminal owner exactly once.
        for slot in self.retired.iter_mut() {
            tx_owner::handoff(slot, &mut retire).map_err(|_| EIO)?;
        }
        self.records.as_mut_slice().fill_with(|| None);
        self.terminals.as_mut_slice().fill_with(|| None);
        Ok(())
    }

    pub(crate) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if self.retired.iter().any(Option::is_some) {
            return Err(EBUSY);
        }
        release(&mut self.worker, proof)
    }
}

pub(crate) type CommandRing =
    reo::CommandRing<ce::Source, reo::Ticket, Slots<reo::Pending<reo::Ticket>>>;

pub(crate) struct Command {
    boot: BootIdentity,
    ring: Option<CommandRing>,
    retired: Option<ce::Armed>,
}

impl Command {
    pub(crate) const fn boot(&self) -> BootIdentity {
        self.boot
    }

    pub(crate) fn bind(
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
                retired: None,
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

    /// Join and drain old descriptor/status publication before the
    /// paired baseline snapshot, retaining all original status owners.
    #[inline(never)]
    pub(crate) fn cache_prepare_step(
        &mut self,
        status: &mut Status,
        deadline_ns: u64,
    ) -> Result<bool> {
        let boot = self.boot;
        let ring = self.ring()?;
        ring.begin_cache_prepare(deadline_ns).map_err(cache_error)?;
        Self::poll_joined(boot, status, ring)?;
        ring.cache_prepare_progress(cache_now()?)
            .map_err(cache_error)
    }

    /// Advance the joined flush using the original baseline and a fresh
    /// powered readback immediately before any command publication.
    #[inline(never)]
    pub(crate) fn cache_flush_step(
        &mut self,
        status: &mut Status,
        original: ReoCacheBlock,
        address: u64,
        deadline_ns: u64,
        readback: impl FnOnce() -> Result<ReoCacheBlock>,
    ) -> Result<reo::CacheProgress> {
        let boot = self.boot;
        let ring = self.ring()?;
        ring.begin_cache_retirement(original, address, deadline_ns)
            .map_err(cache_error)?;
        Self::poll_joined(boot, status, ring)?;
        let progress = ring
            .cache_retirement_progress(cache_now()?)
            .map_err(cache_error)?;
        if matches!(progress, reo::CacheProgress::Complete(_)) {
            return Ok(progress);
        }
        let observed = readback()?;
        ring.advance_cache_retirement(cache_now()?, observed, |io, slot, bytes| {
            pr_info!(
                "Wave7 REO cache command: boot={:?} slot={:?} bytes={:02x?}\n",
                boot,
                slot,
                bytes
            );
            io.write(slot, 0, bytes)
        })
        .map_err(cache_advance_error)
    }

    /// The same joined lane issues the explicit whole-cache unblock.
    /// No normal queue operation, status owner or DMA allocation is moved.
    #[inline(never)]
    pub(crate) fn cache_unblock_step(
        &mut self,
        status: &mut Status,
        deadline_ns: u64,
        readback: impl FnOnce() -> Result<ReoCacheBlock>,
    ) -> Result<reo::RestoreProgress> {
        let boot = self.boot;
        let ring = self.ring()?;
        Self::poll_joined(boot, status, ring)?;
        let observed = readback()?;
        ring.advance_cache_unblock(cache_now()?, deadline_ns, observed, |io, slot, bytes| {
            io.write(slot, 0, bytes)
        })
        .map_err(cache_advance_error)
    }

    /// Reobserve the exact completed lane; no cache command can be issued.
    #[inline(never)]
    pub(crate) fn cache_revalidate(
        &mut self,
        status: &mut Status,
        readback: impl FnOnce() -> Result<ReoCacheBlock>,
    ) -> Result<reo::CacheRestore> {
        let boot = self.boot;
        let ring = self.ring()?;
        Self::poll_joined(boot, status, ring)?;
        let observed = match readback() {
            Ok(observed) => observed,
            Err(error) => {
                let _ = ring.fault_cache_retirement(reo::Error::WrongState);
                return Err(error);
            }
        };
        ring.revalidate_cache_restored(observed)
            .map_err(cache_error)
    }

    fn poll_joined(boot: BootIdentity, status: &mut Status, ring: &mut CommandRing) -> Result {
        if let Err(error) = status.poll_cache(boot, ring) {
            let _ = ring.fault_cache_retirement(reo::Error::WrongState);
            return Err(error);
        }
        Ok(())
    }

    /// Join the original command and status ring namespace during
    /// post-reset-start. The group has joined both radio service sets.
    #[inline(never)]
    pub(crate) fn disable_for_recovery(
        &mut self,
        status: &mut Status,
        permit: &StagePermit,
        mapping: &ce::Mapping,
    ) -> core::result::Result<u64, restore::Error<Error>> {
        let status = status.recovery_worker()?;
        self.ring()
            .map_err(restore::Error::Access)?
            .disable_for_recovery(status, permit, mapping)
    }

    /// Restore the same two ring allocations after the group-wide settle.
    /// No pending REO ticket is retired by physical reset alone.
    #[inline(never)]
    pub(crate) fn restore_for_recovery(
        &mut self,
        status: &mut Status,
        permit: &StagePermit,
        group_ready_ns: u64,
        mapping: &ce::Mapping,
    ) -> core::result::Result<restore::Progress, restore::Error<Error>> {
        let status = status.recovery_worker()?;
        self.ring()
            .map_err(restore::Error::Access)?
            .restore_for_recovery(status, permit, group_ready_ns, mapping)
    }

    // Copy one original ticket for upper reconciliation outside ring locks.
    // The corresponding pending status remains retained until exact ACK.
    pub(crate) fn next_recovery_abort(
        &mut self,
        permit: &StagePermit,
    ) -> Result<Option<reo::RecoveryAbort<reo::Ticket>>> {
        self.ring()?
            .next_recovery_abort(permit)
            .map_err(cache_error)
    }

    pub(crate) fn acknowledge_recovery_abort(
        &mut self,
        permit: &StagePermit,
        receipt: &reo::RecoveryAbort<reo::Ticket>,
    ) -> Result {
        self.ring()?
            .acknowledge_recovery_abort(permit, receipt)
            .map_err(cache_error)
    }

    pub(crate) fn recovery_reconciled(&mut self, permit: &StagePermit) -> Result<bool> {
        self.ring()?
            .recovery_reconciled(permit)
            .map_err(cache_error)
    }

    /// Ordinary submission is reopened only during post-reset-complete;
    /// the original group controls producer admission separately.
    pub(crate) fn resume_after_recovery(&mut self, permit: &StagePermit) -> Result {
        self.ring()?
            .resume_after_recovery(permit)
            .map_err(cache_error)
    }

    pub(crate) fn ring(&mut self) -> Result<&mut CommandRing> {
        self.ring.as_mut().ok_or(EINVAL)
    }

    pub(crate) fn drain(
        &mut self,
        proof: &Quiesced,
        retire: impl FnMut(reo::Aborted<reo::Ticket>),
    ) -> Result {
        if !proof.contains(self.boot) {
            return Err(EINVAL);
        }
        if self.ring.is_none() {
            return Ok(());
        }
        let io = CommandRing::drain_quiesced(&mut self.ring, proof, retire).map_err(cache_error)?;
        let (words, _) = io.into_parts();
        self.retired = Some(words.into_storage());
        Ok(())
    }

    pub(crate) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if self.ring.is_some() {
            return Err(EBUSY);
        }
        ce::release_slots(core::slice::from_mut(&mut self.retired), proof)
    }
}

fn cache_now() -> Result<u64> {
    use kernel::time::{ClockSource, Monotonic};
    u64::try_from(Monotonic::ktime_get()).map_err(|_| EIO)
}

fn cache_advance_error(reason: reo::CacheAdvanceError<ring_io::Error<Error>>) -> Error {
    match reason {
        reo::CacheAdvanceError::State(error) => cache_error(error),
        reo::CacheAdvanceError::Descriptor(error) => {
            pr_warn!("Wave7 REO cache command descriptor failed: {:?}\n", error);
            EIO
        }
    }
}

#[inline(never)]
fn log_cache_status(
    boot: BootIdentity,
    observed_ns: u64,
    attempt: Option<reo::CacheAttempt>,
    status: reo::Status,
) {
    pr_info!(
        "Wave7 REO cache status: boot={:?} attempt={:?} observed_ns={} status={:?}\n",
        boot,
        attempt,
        observed_ns,
        status
    );
}

fn cache_error(reason: reo::Error) -> Error {
    pr_warn!("Wave7 original REO cache retirement failed: {:?}\n", reason);
    if reason == reo::Error::RetirementTimeout {
        ETIMEDOUT
    } else {
        EIO
    }
}

pub(crate) enum StatusFailure {
    Wire(reo_wire::Error),
    Owner(reo::Error),
}

pub(crate) struct Status {
    worker: Option<Worker>,
    scratch: KVVec<Option<dp_poll::StatusRecord>>,
    rejected: Option<reo::Completion<reo::Ticket>>,
}

impl Status {
    pub(crate) fn identity(&self) -> Option<(BootIdentity, Role)> {
        self.worker
            .as_ref()
            .map(|worker| (worker.boot(), worker.role()))
    }

    pub(crate) fn bind(
        bindings: &mut ce::UmacBindings<'_>,
        allocation: &mut Option<ce::Armed>,
    ) -> Result<Self> {
        let scratch = vacant(BATCH)?;
        let worker = destination(bindings, Role::ReoStatus, allocation)?;
        Ok(Self {
            worker: Some(worker),
            scratch,
            rejected: None,
        })
    }

    fn recovery_worker(&mut self) -> core::result::Result<&mut Worker, restore::Error<Error>> {
        if self.rejected.is_some() || self.scratch.as_slice().iter().any(Option::is_some) {
            return Err(restore::Error::Ownership);
        }
        self.worker.as_mut().ok_or(restore::Error::Ownership)
    }

    /// NAPI observes pending status without taking the command owner or
    /// invoking process-context Core. The same group work ticket then
    /// services the original command and status workers.
    pub(crate) fn pending(&mut self) -> Result<bool> {
        if self.rejected.is_some() || self.scratch.as_slice().iter().any(Option::is_some) {
            return Err(EIO);
        }
        self.worker
            .as_mut()
            .ok_or(EINVAL)?
            .pending()
            .map(|count| count != 0)
            .map_err(|_| EIO)
    }

    /// Process one finite acquired status snapshot. No sleeping upper
    /// callback runs in NAPI. The original slot leases are not spinlocks.
    /// Retain a rejected correlated completion and its unprocessed suffix;
    /// a failed join requires real group recovery, not another application.
    pub(crate) fn poll(
        &mut self,
        command: &mut Command,
        mut complete: impl FnMut(
            core::result::Result<&reo::Completion<reo::Ticket>, StatusFailure>,
        ) -> Result,
    ) -> Result<Report> {
        if self.rejected.is_some() || self.scratch.as_slice().iter().any(Option::is_some) {
            return Err(EIO);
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
            for slot in self.scratch.as_mut_slice() {
                let Some(status) = slot.take() else { continue };
                let result = match status {
                    Ok(status) => ring.complete(boot, status).map_err(StatusFailure::Owner),
                    Err(error) => Err(StatusFailure::Wire(error)),
                };
                match result {
                    Ok(completion) => {
                        if let Err(error) = complete(Ok(&completion)) {
                            self.rejected = Some(completion);
                            return Err(error);
                        }
                    }
                    Err(error) => {
                        invalid += 1;
                        complete(Err(error))?;
                    }
                }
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

    /// Read and correlate the original finite status snapshot without
    /// delivering normal queue callbacks after the producer join.
    #[inline(never)]
    fn cache_records(
        boot: BootIdentity,
        ring: &mut CommandRing,
        scratch: &mut [Option<dp_poll::StatusRecord>],
    ) -> Result {
        let mut failure = None;
        for status in scratch.iter_mut().filter_map(Option::take) {
            // Preserve the original ring owner on an invalid status. No
            // normal upper callback or synthetic completion is issued.
            if failure.is_some() {
                continue;
            }
            let result = match status {
                Ok(status) => match cache_now() {
                    Ok(now) => {
                        let previous = ring.cache_status();
                        let result = ring.cache_retirement_status(boot, status, now);
                        if ring.cache_status() != previous {
                            log_cache_status(boot, now, ring.cache_attempt(), status);
                        }
                        result
                    }
                    Err(_) => ring.fault_cache_retirement(reo::Error::WrongState),
                },
                Err(reo_wire::Error::Status(reason)) => ring.fault_cache_retirement(reason),
                Err(_) => ring.fault_cache_retirement(reo::Error::TruncatedStatus),
            };
            if let Err(reason) = result {
                failure = Some(reason);
            }
        }
        failure.map_or(Ok(()), |reason| Err(cache_error(reason)))
    }

    #[inline(never)]
    fn poll_cache(&mut self, boot: BootIdentity, ring: &mut CommandRing) -> Result {
        let worker = self.worker.as_mut().ok_or(EINVAL)?;
        if worker.boot() != boot || worker.role() != Role::ReoStatus {
            return Err(EINVAL);
        }
        // A failed upper join may leave a copied suffix before the next
        // hardware status. Reconcile this prefix in original ring order.
        Self::cache_records(boot, ring, self.scratch.as_mut_slice())?;
        let mut poll = worker.snapshot().map_err(|_| EIO)?;
        while poll.remaining() != 0 {
            let report = poll.status(self.scratch.as_mut_slice()).map_err(|_| EIO)?;
            Self::cache_records(boot, ring, self.scratch.as_mut_slice())?;
            if report.fault.is_some() || report.copied == 0 {
                return Err(EIO);
            }
        }
        Ok(())
    }

    /// Only the complete physical fence makes a rejected logical receipt
    /// terminally irrelevant. Upper owners still retire at DevicesDrained.
    pub(crate) fn drain(&mut self, proof: &Quiesced) -> Result {
        if !self
            .identity()
            .is_some_and(|(boot, _)| proof.contains(boot))
        {
            return Err(EINVAL);
        }
        self.rejected = None;
        self.scratch.as_mut_slice().fill_with(|| None);
        Ok(())
    }

    pub(crate) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        release(&mut self.worker, proof)
    }
}

/// Exception entries are delivered one at a time because a link chain may
/// consume several RX buffers. The caller retains the active chain, link
/// returns and any fragment state until it explicitly resolves the entry.
pub(crate) struct ExceptionRing {
    worker: Option<Worker>,
    recovery: PacketRecovery,
    group: Arc<Routing>,
    pending: Option<dp_poll::Exception>,
    active: bool,
    faulted: bool,
    handler: super::exception::Handler,
}

impl ExceptionRing {
    /// Disable the original packet destination, preserving all local
    /// completion ownership. The pair aggregates the returned settle time.
    pub(crate) fn disable_for_recovery(
        &mut self,
        permit: &StagePermit,
        mapping: &ce::Mapping,
    ) -> RecoveryResult<u64> {
        self.recovery.disable(&mut self.worker, permit, mapping)
    }

    /// Restore the original physical ring only after local reconciliation.
    pub(crate) fn restore_for_recovery(
        &mut self,
        permit: &StagePermit,
        group_ready_ns: u64,
        mapping: &ce::Mapping,
    ) -> RecoveryResult<restore::Progress> {
        self.recovery
            .restore(&mut self.worker, permit, group_ready_ns, mapping)
    }

    /// Reconcile the original retained exception traversal and link
    /// returns, including partially read chains. Do not publish old
    /// SW2WBM descriptors into the ring being reconstructed.
    ///
    /// # Safety
    /// Both members' producers are excluded and all old packet references
    /// are reconciled. The callback reclaims each exact bank claim before
    /// either original idle-list rebuild starts.
    pub(crate) unsafe fn reconcile_for_recovery(
        &mut self,
        permit: &StagePermit,
        reclaim: impl FnMut(
            &wireless_ath12k::rx_link::Claim,
        ) -> Result<wireless_ath12k::rx_link::Reclaimed>,
    ) -> RecoveryResult {
        self.recovery.check(&self.worker, permit)?;
        if !self.recovery.reconciled {
            // SAFETY: original paired producer exclusion and packet
            // reconciliation are guaranteed by this method's caller.
            unsafe { self.handler.reconcile_for_recovery(reclaim) }
                .map_err(restore::Error::Access)?;
            self.pending = None;
            self.active = false;
            self.faulted = false;
            self.recovery.reconciled = true;
        }
        Ok(())
    }

    pub(crate) fn identity(&self) -> Option<(BootIdentity, Role)> {
        self.worker
            .as_ref()
            .map(|worker| (worker.boot(), worker.role()))
    }

    pub(crate) fn uses_routing(&self, routing: &Arc<Routing>) -> bool {
        Arc::ptr_eq(&self.group, routing)
    }

    pub(crate) fn bind(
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
            recovery: PacketRecovery::default(),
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
    pub(crate) fn poll(
        &mut self,
        budget: &mut rx_poll::Budget,
        debt: &mut rx_poll::Debt,
        access: &mut impl super::exception::Io,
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
    pub(crate) fn growth(&self) -> Option<super::exception::Growth> {
        self.handler.growth()
    }

    pub(crate) fn grow(&mut self) -> Result {
        self.handler.grow()
    }

    pub(crate) fn drain(&mut self, proof: &Quiesced) -> Result {
        if !self.group.covers(proof) {
            return Err(EINVAL);
        }
        self.handler.retire();
        self.pending = None;
        self.active = false;
        self.faulted = false;
        Ok(())
    }

    pub(crate) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if !self.group.covers(proof.quiesced()) {
            return Err(EINVAL);
        }
        release(&mut self.worker, proof)
    }
}
