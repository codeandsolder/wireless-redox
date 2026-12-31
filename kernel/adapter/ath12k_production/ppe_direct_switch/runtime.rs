// SPDX-License-Identifier: GPL-2.0-only
//! Process-context direct-switch owner and exact HIF/group handback.

use super::super::super::{
    ce,
    datapath::{Pools, ProducerPause},
    datapath_group, packets, spt,
};
use super::super::Page;
use super::GroupLease;
use core::{
    mem::ManuallyDrop,
    num::{NonZeroU16, NonZeroU64, NonZeroUsize},
};
use kernel::{
    device::{Bound, Device},
    prelude::*,
    sync::Arc,
    time::{ClockSource, Monotonic},
};
use wireless_ath12k::{
    dp_service::Pending,
    htt::umac_recovery::{Completed, Stage, StagePermit},
    peer::{LinkId, Registry},
    platform_lifecycle::{GroupDrained, Quiesced},
    ppe_direct_switch::{
        self, AstProgress, AstSelection, AstTicket, DrainMode, GroupFence, InitialIndices,
        OperationError, Owner, Phase, Port, PortSlot, Profile, RecoveryBackend, RefillEntry,
        RefillProgress, Rings, TxBinding, TxPoll, TxRecord, VP_COUNT,
        peer_route::{ClosingPorts, RoutePort},
        wlan_control::Halt,
    },
    transport::{BootIdentity, VifTarget},
    vdev::TxConfig,
};

/// Identity of one original runtime instance, not a hardware ring number.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(in super::super::super) struct NodeIdentity {
    pub wlan: BootIdentity,
    pub edma: BootIdentity,
    pub lease: usize,
    pub instance: NonZeroU64,
}

/// Original Linux/firmware route and physical fence authority. Its
/// implementation belongs to the live frontend and recovery backend.
/// # Safety
/// All methods must operate on the exact node identity; success is not
/// inferred from a WMI enqueue or local halt alone. Before startup all
/// steering is closed and the physical node assignment is qualified.
/// Port drain joins both ingress directions and route-specific DMA and
/// callbacks. The node fence joins all producers, fabric access and
/// callbacks; the proof remains valid until explicit restart. No method
/// may acquire the current HIF lock or reenter the portable owner.
pub(in super::super::super) unsafe trait RouteControl {
    fn identity(&self) -> NodeIdentity;
    fn prepare_start(&mut self) -> Result;
    fn close_port(&mut self, port: RoutePort<'_>) -> Result;
    fn port_drained(&mut self, port: Port) -> Result<bool>;
    /// Lend the actual original registry and committed VDEV under the
    /// original group then transport ingress locks, with upper route
    /// exclusion, for one synchronous MMIO-only update. Call update
    /// exactly once with both only if upper policy authorizes this exact
    /// port/link; otherwise call with None. The callback never sleeps
    /// or sends a protocol command.
    fn with_ast_registry(
        &mut self,
        port: Port,
        link: LinkId,
        update: &mut dyn FnMut(Option<(&Registry<'_>, TxConfig)>) -> Result,
    ) -> Result;
    fn close_all(&mut self, ports: ClosingPorts<'_>) -> Result;
    fn fenced(&mut self) -> Result<bool>;
}

/// A single serialized process-context service pass. The original
/// platform resources lend their mapping; the backend never stores it.
#[derive(Clone, Copy)]
enum Access<'a> {
    Live(&'a ce::Mapping),
    Reset(&'a Quiesced),
}

pub(in super::super::super) struct Service<'a> {
    access: Access<'a>,
    routes: &'a mut dyn RouteControl,
    recovery: Option<(&'a StagePermit, &'a ProducerPause)>,
}

impl<'a> Service<'a> {
    /// # Safety
    /// The caller holds the powered original mapping and the route
    /// authority's serialization through this entire service pass.
    pub(in super::super::super) unsafe fn new(
        mapping: &'a ce::Mapping,
        routes: &'a mut dyn RouteControl,
    ) -> Self {
        Self {
            access: Access::Live(mapping),
            routes,
            recovery: None,
        }
    }

    /// Lend the actual original group pause and exact pending recovery stage.
    ///
    /// # Safety
    /// Caller holds both original powered mappings and route serialization.
    /// Both physical members and external producers are excluded. The
    /// software pause alone does not establish that fact. For reconstruction
    /// and refill, all original shared RX/completion owners must also be
    /// reconciled; for post-reset-complete both physical ring and peer
    /// restorations must be joined. No ordinary ingress may reopen here.
    pub(in super::super::super) unsafe fn for_recovery(
        mapping: &'a ce::Mapping,
        routes: &'a mut dyn RouteControl,
        permit: &'a StagePermit,
        pause: &'a ProducerPause,
    ) -> Self {
        Self {
            access: Access::Live(mapping),
            routes,
            recovery: Some((permit, pause)),
        }
    }

    fn recovery_scope(&self, permit: &StagePermit, stage: Stage) -> Result<&ProducerPause> {
        let (original, pause) = self.recovery.ok_or(EINVAL)?;
        if !core::ptr::eq(original, permit) || permit.stage() != stage {
            return Err(EINVAL);
        }
        let now = u64::try_from(Monotonic::ktime_get()).map_err(|_| EIO)?;
        if now >= permit.deadline_ns() {
            return Err(ETIMEDOUT);
        }
        Ok(pause)
    }

    /// # Safety
    /// The original WLAN boot has been physically reset/invalidated,
    /// not merely halted, and its old MMIO cannot be accessed again.
    /// The independent EDMA supplier remains live. The route authority
    /// owns its actual closure and fence and is serialized by the caller.
    pub(in super::super::super) unsafe fn after_reset(
        proof: &'a Quiesced,
        routes: &'a mut dyn RouteControl,
    ) -> Self {
        Self {
            access: Access::Reset(proof),
            routes,
            recovery: None,
        }
    }
}

/// Concrete portable PPE backend. All DMA, MMIO and external VP operations
/// use the existing exclusively retained GroupLease. No fabricated
/// port or node fence is supplied by this adapter.
pub(in super::super::super) struct NodeBackend {
    lease: KBox<GroupLease>,
    identity: NodeIdentity,
    binding: TxBinding,
    reset: bool,
}

impl NodeBackend {
    /// Adopt the prepared original provider node only after the actual
    /// dedicated cookie directory and local WLAN ring claim are bound.
    /// Failure leaves the original lease with its caller.
    pub(in super::super::super) fn new(
        lease: &mut Option<GroupLease>,
        instance: NonZeroU64,
    ) -> Result<Self> {
        let owner = lease.as_ref().ok_or(EINVAL)?;
        owner.issued()?;
        let tx = owner.tx.as_ref().ok_or(EINVAL)?;
        if owner.faulted
            || owner.running
            || owner.initial.is_some()
            || owner.wlan_rings.is_none()
            || tx.pages.is_none()
        {
            return Err(EBUSY);
        }
        owner.rings.as_ref().ok_or(EINVAL)?;
        let binding = tx.binding;
        let identity = NodeIdentity {
            wlan: owner.wlan,
            edma: owner.domain.boot(),
            lease: owner.identity(),
            instance,
        };
        let storage = KBox::new_uninit(GFP_KERNEL)?;
        Ok(Self {
            lease: storage.write(lease.take().ok_or(EINVAL)?),
            identity,
            binding,
            reset: false,
        })
    }

    pub(in super::super::super) const fn identity(&self) -> NodeIdentity {
        self.identity
    }

    fn validate_identity(&self, service: &Service<'_>) -> Result {
        if self.identity != service.routes.identity() {
            return Err(EINVAL);
        }
        match service.access {
            Access::Reset(proof) if !proof.contains(self.identity.wlan) => Err(EINVAL),
            Access::Live(_) if self.reset => Err(EBUSY),
            _ => Ok(()),
        }
    }

    fn adopt_reset(&mut self, service: &Service<'_>) -> Result {
        self.validate_identity(service)?;
        self.reset |= matches!(service.access, Access::Reset(_));
        Ok(())
    }

    fn live_mapping<'a>(&self, service: &Service<'a>) -> Result<&'a ce::Mapping> {
        self.validate_identity(service)?;
        let Access::Live(mapping) = service.access else {
            return Err(EBUSY);
        };
        self.lease
            .wlan_rings
            .as_deref()
            .ok_or(EINVAL)?
            .check(mapping)?;
        Ok(mapping)
    }

    /// Return the original provider only after portable owner retirement.
    /// # Safety
    /// The caller has obtained this backend from Owner::retire, not from
    /// an active node. Both shared packet and ring ownership are joined.
    pub(in super::super::super) unsafe fn into_lease(self) -> GroupLease {
        KBox::into_inner(self.lease)
    }
}

impl wireless_ath12k::ppe_direct_switch::Backend for NodeBackend {
    type Error = Error;
    type Context<'a> = Service<'a>;

    fn boot(&self) -> BootIdentity {
        self.identity.wlan
    }

    fn edma_boot(&self) -> BootIdentity {
        self.identity.edma
    }

    fn rings(&self) -> Option<&Rings> {
        self.lease.rings.as_deref()
    }

    fn tx_binding(&self) -> TxBinding {
        self.binding
    }

    fn register(&mut self) -> Result<InitialIndices> {
        self.lease.register()
    }

    fn refill_space(&mut self, maximum: usize) -> Result<usize> {
        self.lease.refill_space(maximum)
    }

    fn stage_refill(&mut self, offset: usize, entry: RefillEntry) -> Result {
        self.lease.stage_refill(offset, entry)
    }

    fn publish_refill(&mut self, count: usize) -> Result {
        self.lease.publish_refill(count)
    }

    fn start(&mut self, service: &mut Service<'_>, tcl_head: u32, reo_tail: u32) -> Result {
        let mapping = self.live_mapping(service)?;
        let initial = self.lease.initial.ok_or(EINVAL)?;
        let rings = self.lease.rings.as_deref().ok_or(EINVAL)?;
        if rings.tcl().words(initial.tcl_head).map_err(|_| EINVAL)? != tcl_head
            || rings.reo().words(initial.reo_tail).map_err(|_| EINVAL)? != reo_tail
        {
            return Err(EINVAL);
        }
        service.routes.prepare_start()?;
        // SAFETY: the original qualified route controller has closed
        // all steering; Service retains the original powered mapping.
        unsafe { self.lease.start_edma(mapping) }
    }

    fn allocate_port(&mut self, service: &mut Service<'_>, vif: VifTarget) -> Result<Option<u8>> {
        self.live_mapping(service)?;
        self.lease.allocate_port(vif)
    }

    fn install_port(
        &mut self,
        service: &mut Service<'_>,
        port: RoutePort<'_>,
        word: u32,
    ) -> Result {
        let mapping = self.live_mapping(service)?;
        // The provider reservation and route authority are both closed.
        // SAFETY: the original route controller closes steering before
        // this local programming, including any previous VDEV route.
        service.routes.close_port(port)?;
        unsafe { self.lease.install_port(mapping, port.port(), word) }
    }

    fn disable_port(&mut self, service: &mut Service<'_>, port: RoutePort<'_>) -> Result {
        self.live_mapping(service)?;
        service.routes.close_port(port)
    }

    fn port_drained(&mut self, service: &mut Service<'_>, port: Port) -> Result<bool> {
        self.live_mapping(service)?;
        service.routes.port_drained(port)
    }

    fn apply_ast(
        &mut self,
        service: &mut Service<'_>,
        port: Port,
        selection: AstSelection,
    ) -> Result<bool> {
        let mapping = self.live_mapping(service)?;
        let AstSelection::Peer(peer) = selection else {
            // SAFETY: the retained bilateral port drain covers the
            // original search slot. Clearing requires no live peer.
            unsafe { self.lease.set_ast(mapping, port, None) }?;
            return Ok(true);
        };
        let mut outcome = None;
        service
            .routes
            .with_ast_registry(port, peer.link(), &mut |registry| {
                if outcome.is_some() {
                    outcome = Some(Err(EIO));
                    return Err(EIO);
                }
                let applied =
                    registry.is_some_and(|(registry, config)| peer.matches(registry, port, config));
                let value = if applied {
                    Some(peer.value().map_err(|_| EINVAL)?)
                } else {
                    None
                };
                // SAFETY: actual registry and upper route exclusion remain
                // held in this callback, through the MMIO write/readback.
                // No provider mutex, allocation or protocol callback here.
                let result = unsafe { self.lease.set_ast(mapping, port, value) };
                outcome = Some(result.map(|()| applied));
                result
            })?;
        outcome.ok_or(EIO)?
    }

    fn release_port(&mut self, service: &mut Service<'_>, port: Port) -> Result {
        let mapping = self.live_mapping(service)?;
        // SAFETY: Owner calls only after the exact route controller
        // established the retained port fence.
        unsafe { self.lease.release_port(mapping, port) }
    }

    fn exchange(&mut self, service: &mut Service<'_>) -> Result {
        let mapping = self.live_mapping(service)?;
        self.lease.poll_shared(mapping)
    }

    fn next_tx_record(&mut self, service: &mut Service<'_>) -> Result<TxRecord> {
        let mapping = self.live_mapping(service)?;
        self.lease.next_tx_record(mapping)
    }

    fn next_rx_completion(&mut self) -> Result<Option<[u8; 16]>> {
        self.lease.next_rx_completion()
    }

    fn stop(&mut self, service: &mut Service<'_>, ports: ClosingPorts<'_>) -> Result {
        self.adopt_reset(service)?;
        let routes = service.routes.close_all(ports);
        // Always attempt both independent local producer stops, even
        // if route closure failed. No fence can pass on a failed stop.
        let local = match service.access {
            Access::Live(mapping) => self.lease.stop(mapping),
            Access::Reset(_) => self.lease.stop_edma(),
        };
        routes.and(local)
    }

    fn fenced(&mut self, service: &mut Service<'_>) -> Result<bool> {
        self.adopt_reset(service)?;
        let stopped = match service.access {
            Access::Live(mapping) => {
                let local = self.lease.stop_observed(mapping)?;
                local.edma && local.wlan.is_none_or(|halt| halt == Halt::Acknowledged)
            }
            Access::Reset(_) => self.lease.edma_stop_observed()?,
        };
        if !stopped {
            return Ok(false);
        }
        // Local hardware stop observations are necessary, not sufficient.
        service.routes.fenced()
    }

    fn release_all(&mut self, service: &mut Service<'_>) -> Result {
        self.adopt_reset(service)?;
        // SAFETY: the portable Owner has joined the real node fence and
        // all original packet owners. Failed restore preserves its state.
        match service.access {
            Access::Live(mapping) => unsafe { self.lease.retire_rings(mapping) },
            Access::Reset(proof) => unsafe { self.lease.retire_rings_after_reset(proof) },
        }
    }
}

impl RecoveryBackend for NodeBackend {
    fn recover(
        &mut self,
        service: &mut Service<'_>,
        permit: &StagePermit,
    ) -> Result<InitialIndices> {
        service.recovery_scope(permit, Stage::PostResetStart)?;
        let mapping = self.live_mapping(service)?;
        if permit.setup().boot() != self.identity.wlan || !service.routes.fenced()? {
            return Err(EBUSY);
        }
        // SAFETY: the retained recovery service binds both original
        // physical exclusions and the shared RX reconciliation; the
        // portable owner joined its dedicated packet pool.
        let result = unsafe { self.lease.recover_edma(mapping, permit.serial()) }?;
        service.recovery_scope(permit, Stage::PostResetStart)?;
        Ok(result)
    }

    fn restart(&mut self, service: &mut Service<'_>, permit: &StagePermit) -> Result {
        service.recovery_scope(permit, Stage::PostResetComplete)?;
        let mapping = self.live_mapping(service)?;
        if permit.setup().boot() != self.identity.wlan || !service.routes.fenced()? {
            return Err(EBUSY);
        }
        // SAFETY: exact paired stage and complete original reconstruction.
        // The runtime has filled the original RXFILL ring and routes
        // remain excluded until the actual final paired readmission.
        unsafe { self.lease.restart_edma(mapping, permit.serial()) }?;
        service.recovery_scope(permit, Stage::PostResetComplete)?;
        Ok(())
    }
}

impl wireless_ath12k::ppe_direct_switch::RefillBackend<Page> for NodeBackend {
    fn allocate_tx(
        &mut self,
        offset: u16,
        length: NonZeroU16,
    ) -> Result<Option<packets::PpeBuffer>> {
        match self.lease.allocate_tx_buffer(offset, length) {
            Ok(buffer) => Ok(Some(buffer)),
            Err(error) if error == ENOMEM => Ok(None),
            Err(error) => Err(error),
        }
    }
}

struct PortSlots(KVVec<PortSlot>);

impl AsRef<[PortSlot]> for PortSlots {
    fn as_ref(&self) -> &[PortSlot] {
        &self.0
    }
}

impl AsMut<[PortSlot]> for PortSlots {
    fn as_mut(&mut self) -> &mut [PortSlot] {
        &mut self.0
    }
}

type NativeOwner = Owner<NodeBackend, Page, packets::Slots<packets::PpeBuffer>, PortSlots>;

fn operation_error(error: OperationError<Error>) -> Error {
    match error {
        OperationError::Backend(error) => error,
        OperationError::Local(ppe_direct_switch::Error::Full) => ENOSPC,
        OperationError::Local(ppe_direct_switch::Error::Phase) => EBUSY,
        OperationError::Local(_) => EINVAL,
        _ => EIO,
    }
}

/// Independently bounded TX and RX completion work, plus refill progress.
/// Poll-only scheduling must continue at the platform's qualified cadence
/// even after an idle pass; a shared pointer update may arrive without IRQ.
pub(in super::super::super) struct Poll {
    pub tx: usize,
    pub tx_records: usize,
    pub rx: usize,
    pub refill: usize,
    /// Progress of original WLAN RXDMA refill, independently of PPE RXFILL.
    pub wlan_refill: Pending,
    /// Completion backlog and dedicated PPE refill readiness.
    pub pending: Pending,
}

/// Concrete process-context PPE node. The exact group's original RX
/// claim/refill authority, dedicated TX pool, provider lease and local
/// VP storage travel together. No allocation or DMA cleanup under an
/// IRQ-save lock; caller serializes this runtime with its HIF worker.
pub(in super::super::super) struct Runtime {
    // An issued group pool cannot be silently discarded even if this
    // runtime never started. Only explicit handback releases ownership.
    owner: ManuallyDrop<Option<NativeOwner>>,
    directory: Option<spt::OwnedDirectory>,
    pools: Arc<Pools>,
    identity: NodeIdentity,
    scratch: KVVec<Option<packets::PpeBuffer>>,
    offset: u16,
    length: NonZeroU16,
    prefill: usize,
    target: usize,
}

impl Runtime {
    /// Adopt the exact issued lease and cookie pool after local ring
    /// preparation. All fallible allocation precedes ownership transfer;
    /// rejected inputs remain with their original caller.
    #[inline(never)]
    pub(in super::super::super) fn new(
        pools: &Arc<Pools>,
        lease: &mut Option<GroupLease>,
        tx: &mut Option<packets::PpeTx>,
        instance: NonZeroU64,
        batch: NonZeroUsize,
        offset: u16,
        length: NonZeroU16,
    ) -> Result<KBox<Self>> {
        let issued = lease.as_ref().ok_or(EINVAL)?;
        let original = issued.tx.as_ref().ok_or(EINVAL)?;
        let input = tx.as_ref().ok_or(EINVAL)?;
        let rings = issued.rings.as_deref().ok_or(EINVAL)?;
        let target =
            usize::try_from(rings.rxfill().geometry().entries() - 1).map_err(|_| EOVERFLOW)?;
        if offset > wireless_ath12k::rx_wire::RX_DMA_BYTES
            || length.get() > wireless_ath12k::rx_wire::RX_DMA_BYTES - offset
            || input.directory.boot() != issued.wlan
            || !input.directory.same(&original.directory)
            || input.pool.binding() != original.binding
            || input.pool.free() < target
            || pools.routing().inventory() != input.pool.inventory()
            || !input.pool.inventory().contains(issued.wlan)
        {
            return Err(EINVAL);
        }
        let count = batch.get().min(target);
        let mut scratch = KVVec::with_capacity(count, GFP_KERNEL)?;
        for _ in 0..count {
            scratch.push(None, GFP_KERNEL)?;
        }
        let mut ports = KVVec::with_capacity(VP_COUNT, GFP_KERNEL)?;
        for _ in 0..VP_COUNT {
            ports.push(PortSlot::vacant(), GFP_KERNEL)?;
        }
        let storage = KBox::new_uninit(GFP_KERNEL)?;
        let backend = NodeBackend::new(lease, instance)?;
        let mut runtime = storage.write(Self {
            owner: ManuallyDrop::new(None),
            directory: None,
            pools: pools.clone(),
            identity: backend.identity(),
            scratch,
            offset,
            length,
            prefill: 0,
            target,
        });
        runtime.adopt(backend, lease, tx, PortSlots(ports))?;
        Ok(runtime)
    }

    // Keep the large direct-switch owner out of the same kernel stack
    // frame as the runtime initializer. The private box is not published
    // until the original lease, directory and cookie pool all transfer.
    #[inline(never)]
    fn adopt(
        &mut self,
        backend: NodeBackend,
        lease: &mut Option<GroupLease>,
        tx: &mut Option<packets::PpeTx>,
        ports: PortSlots,
    ) -> Result {
        let Some(packets::PpeTx { directory, pool }) = tx.take() else {
            *lease = Some(KBox::into_inner(backend.lease));
            return Err(EINVAL);
        };
        let mut backend = Some(backend);
        let mut tx_pool = Some(pool);
        let mut ports = Some(ports);
        let owner = match Owner::new(
            self.identity.wlan,
            self.identity.instance,
            &mut backend,
            &mut tx_pool,
            &mut ports,
        ) {
            Ok(owner) => owner,
            Err(error) => {
                // Owner::new takes no input on error. Restore both
                // original owners without dropping any armed backing.
                if let Some(backend) = backend.take() {
                    *lease = Some(KBox::into_inner(backend.lease));
                }
                if let Some(pool) = tx_pool.take() {
                    *tx = Some(packets::PpeTx { directory, pool });
                }
                return Err(operation_error(OperationError::Local(error)));
            }
        };
        *self.owner = Some(owner);
        self.directory = Some(directory);
        Ok(())
    }

    pub(in super::super::super) const fn identity(&self) -> NodeIdentity {
        self.identity
    }

    fn replenish(
        owner: &mut NativeOwner,
        scratch: &mut [Option<packets::PpeBuffer>],
        offset: u16,
        length: NonZeroU16,
    ) -> Result<RefillProgress> {
        let result = owner.replenish(scratch, offset, length);
        // Every remaining input is private: consumed owners are already
        // in the retained cookie pool, including ambiguous publication.
        for slot in scratch {
            drop(slot.take());
        }
        result.map_err(operation_error)
    }

    /// Register once and prefill the actual original RXFILL ring in
    /// bounded prefixes. Memory pressure defers startup without enabling
    /// either producer. Ready means the entire usable ring was populated.
    pub(in super::super::super) fn prime(&mut self) -> Result<Pending> {
        let _activity = self.pools.enter_ppe()?.ok_or(EBUSY)?;
        let owner = self.owner.as_mut().ok_or(EINVAL)?;
        if owner.phase() == Phase::Private {
            owner
                .register(self.pools.routing())
                .map_err(operation_error)?;
        }
        if owner.phase() != Phase::Registered {
            return Err(EBUSY);
        }
        Self::prime_retained(
            owner,
            &mut self.scratch,
            self.offset,
            self.length,
            &mut self.prefill,
            self.target,
        )
    }

    fn prime_retained(
        owner: &mut NativeOwner,
        scratch: &mut [Option<packets::PpeBuffer>],
        offset: u16,
        length: NonZeroU16,
        prefill: &mut usize,
        target: usize,
    ) -> Result<Pending> {
        let remaining = target.checked_sub(*prefill).ok_or(EINVAL)?;
        if remaining == 0 {
            return Ok(Pending::Idle);
        }
        let count = remaining.min(scratch.len());
        let progress = Self::replenish(owner, &mut scratch[..count], offset, length)?;
        if progress.offered == 0 {
            // No producer is active yet; the registered ring should
            // have exactly the remaining usable capacity.
            return Err(EIO);
        }
        *prefill += progress.published;
        Ok(if *prefill == target {
            Pending::Idle
        } else if progress.shortage() {
            Pending::Deferred
        } else {
            Pending::Immediate
        })
    }

    pub(in super::super::super) fn start(&mut self, service: &mut Service<'_>) -> Result {
        let _activity = self.pools.enter_ppe()?.ok_or(EBUSY)?;
        if self.prefill != self.target {
            return Err(EBUSY);
        }
        self.owner
            .as_mut()
            .ok_or(EINVAL)?
            .start(service)
            .map_err(operation_error)
    }

    fn check_recovery(&self, service: &Service<'_>, permit: &StagePermit, stage: Stage) -> Result {
        let pause = service.recovery_scope(permit, stage)?;
        if service.routes.identity() != self.identity
            || permit.setup().boot() != self.identity.wlan
            || !self
                .pools
                .routing()
                .inventory()
                .contains(permit.peer().boot())
            || !pause.owns_ppe_pause(&self.pools)
        {
            return Err(EBUSY);
        }
        Ok(())
    }

    /// Reconcile the original dedicated TX cohort without rebasing rings.
    /// Both physical producer exclusions must be held; the shared RX
    /// owner is reconciled after this operation joins on both members.
    #[inline(never)]
    pub(in super::super::super) fn reconcile_recovery_tx(
        &mut self,
        service: &mut Service<'_>,
        permit: &StagePermit,
    ) -> Result<bool> {
        self.check_recovery(service, permit, Stage::PostResetStart)?;
        let owner = self.owner.as_mut().ok_or(EINVAL)?;
        let joined = owner
            .reconcile_recovery_tx(service, permit, self.scratch.len(), |packet| {
                drop(packet);
                Ok(())
            })
            .map_err(operation_error)?;
        service.recovery_scope(permit, Stage::PostResetStart)?;
        Ok(joined)
    }

    /// Rebuild the same node once both native RX and completion owners
    /// have reconciled. The paired stage retains the original fence.
    pub(in super::super::super) fn restore_recovery(
        &mut self,
        service: &mut Service<'_>,
        permit: &StagePermit,
    ) -> Result {
        self.check_recovery(service, permit, Stage::PostResetStart)?;
        self.owner
            .as_mut()
            .ok_or(EINVAL)?
            .restore_recovery(service, permit)
            .map_err(operation_error)?;
        service.recovery_scope(permit, Stage::PostResetStart)?;
        self.prefill = 0;
        Ok(())
    }

    /// Prime bounded prefixes under the original joined pause rather
    /// than attempting to reacquire ordinary producer admission.
    pub(in super::super::super) fn prime_recovery(
        &mut self,
        service: &Service<'_>,
        permit: &StagePermit,
    ) -> Result<Pending> {
        self.check_recovery(service, permit, Stage::PostResetStart)?;
        let owner = self.owner.as_mut().ok_or(EINVAL)?;
        if !owner.recovery_prepared(permit) {
            return Err(EBUSY);
        }
        Self::prime_retained(
            owner,
            &mut self.scratch,
            self.offset,
            self.length,
            &mut self.prefill,
            self.target,
        )
    }

    /// Restart both engines without readmitting ordinary route/packet
    /// operations before the final two firmware ACKs have been consumed.
    pub(in super::super::super) fn restart_recovery(
        &mut self,
        service: &mut Service<'_>,
        permit: &StagePermit,
    ) -> Result {
        self.check_recovery(service, permit, Stage::PostResetComplete)?;
        if self.prefill != self.target {
            return Err(EBUSY);
        }
        self.owner
            .as_mut()
            .ok_or(EINVAL)?
            .restart(service, permit)
            .map_err(operation_error)
    }

    pub(in super::super::super) fn readmit_recovery(&mut self, completed: Completed) -> Result {
        self.owner
            .as_mut()
            .ok_or(EINVAL)?
            .readmit(completed)
            .map_err(|error| operation_error(OperationError::Local(error)))
    }

    /// Poll the original shared cursor exchange, both terminal streams
    /// and dedicated refill. Keep the one group activity guard through
    /// all DMA cleanup and RX debt accounting.
    pub(in super::super::super) fn poll(
        &mut self,
        service: &mut Service<'_>,
        budget: NonZeroUsize,
    ) -> Result<Poll> {
        let Some(activity) = self.pools.enter_ppe()? else {
            return Ok(Poll {
                tx: 0,
                tx_records: 0,
                rx: 0,
                refill: 0,
                wlan_refill: Pending::Idle,
                pending: Pending::Idle,
            });
        };
        let owner = self.owner.as_mut().ok_or(EINVAL)?;
        owner.exchange(service).map_err(operation_error)?;
        let mut tx = 0;
        let mut tx_records = 0;
        let mut rx = 0;
        let mut tx_idle = false;
        let mut rx_idle = false;
        for _ in 0..budget.get() {
            if !tx_idle {
                match owner.poll_tx(service).map_err(operation_error)? {
                    TxPoll::Empty => tx_idle = true,
                    TxPoll::Nonterminal => tx_records += 1,
                    TxPoll::Completed(complete) => {
                        let mut receipt = Some(complete.finish(drop));
                        owner.finish_packet(&mut receipt).map_err(|_| EIO)?;
                        tx += 1;
                        tx_records += 1;
                    }
                }
            }
            if !rx_idle {
                if activity.poll(owner)? {
                    rx += 1;
                } else {
                    rx_idle = true;
                }
            }
            if tx_idle && rx_idle {
                break;
            }
        }
        // A purely offloaded stream need not raise a normal WLAN RX
        // IRQ. Repay the shared origin's debt under the same admitted
        // pass, even when this node has no further completions. A
        // competing NAPI refill is serialized by the original lease.
        let wlan_refill = activity.refill(u32::try_from(budget.get()).map_err(|_| EOVERFLOW)?)?;
        let count = budget.get().min(self.scratch.len());
        let progress =
            Self::replenish(owner, &mut self.scratch[..count], self.offset, self.length)?;
        let pending = if !tx_idle || !rx_idle {
            Pending::Immediate
        } else if progress.shortage() {
            Pending::Deferred
        } else if progress.published == count {
            Pending::Immediate
        } else {
            Pending::Idle
        };
        Ok(Poll {
            tx,
            tx_records,
            rx,
            refill: progress.published,
            wlan_refill,
            pending,
        })
    }

    pub(in super::super::super) fn attach(
        &mut self,
        service: &mut Service<'_>,
        vif: VifTarget,
        profile: Profile,
    ) -> Result<Port> {
        let _activity = self.pools.enter_ppe()?.ok_or(EBUSY)?;
        self.owner
            .as_mut()
            .ok_or(EINVAL)?
            .attach(service, vif, profile)
            .map_err(operation_error)
    }

    /// The original route controller must revalidate this exact
    /// installed selection before admitting a hardware route.
    /// Borrow the original installed or closing port for the typed HTC
    /// peer-route command. Upper bridge/key/RF exclusion remains held
    /// by the actual route controller.
    pub(in super::super::super) fn route_port(&self, port: Port) -> Result<RoutePort<'_>> {
        self.owner
            .as_ref()
            .ok_or(EINVAL)?
            .route_port(port)
            .map_err(|_| EINVAL)
    }

    pub(in super::super::super) fn ast_selection(&self, port: Port) -> Option<AstSelection> {
        self.owner.as_ref()?.ast_selection(port)
    }

    pub(in super::super::super) fn begin_ast(
        &mut self,
        service: &mut Service<'_>,
        port: Port,
        selection: AstSelection,
    ) -> Result<AstTicket> {
        let _activity = self.pools.enter_ppe()?.ok_or(EBUSY)?;
        self.owner
            .as_mut()
            .ok_or(EINVAL)?
            .begin_ast(service, port, selection)
            .map_err(operation_error)
    }

    pub(in super::super::super) fn poll_ast(
        &mut self,
        service: &mut Service<'_>,
        ticket: AstTicket,
    ) -> Result<AstProgress> {
        let _activity = self.pools.enter_ppe()?.ok_or(EBUSY)?;
        self.owner
            .as_mut()
            .ok_or(EINVAL)?
            .poll_ast(service, ticket)
            .map_err(operation_error)
    }

    pub(in super::super::super) fn detach(
        &mut self,
        service: &mut Service<'_>,
        port: Port,
    ) -> Result {
        let _activity = self.pools.enter_ppe()?.ok_or(EBUSY)?;
        self.owner
            .as_mut()
            .ok_or(EINVAL)?
            .detach(service, port)
            .map_err(operation_error)
    }

    pub(in super::super::super) fn poll_detach(
        &mut self,
        service: &mut Service<'_>,
        port: Port,
    ) -> Result<bool> {
        let _activity = self.pools.enter_ppe()?.ok_or(EBUSY)?;
        self.owner
            .as_mut()
            .ok_or(EINVAL)?
            .poll_detach(service, port)
            .map_err(operation_error)
    }

    pub(in super::super::super) fn stop(&mut self, service: &mut Service<'_>) -> Result {
        self.owner
            .as_mut()
            .ok_or(EINVAL)?
            .stop(service)
            .map_err(operation_error)
    }

    pub(in super::super::super) fn poll_fence(
        &mut self,
        service: &mut Service<'_>,
    ) -> Result<bool> {
        self.owner
            .as_mut()
            .ok_or(EINVAL)?
            .poll_fence(service)
            .map_err(operation_error)
    }

    /// Join the terminal TX pool before returning the permanent group
    /// fence receipt. The original shared RX pools may drain only after
    /// every issued node's receipt is accepted by the group.
    pub(in super::super::super) fn seal_group(&mut self, proof: &Quiesced) -> Result<GroupFence> {
        let owner = self.owner.as_mut().ok_or(EINVAL)?;
        if owner.phase() == Phase::Fenced {
            owner
                .drain_tx(DrainMode::Reset(proof), drop)
                .map_err(|_| EIO)?;
        }
        owner.seal_group(proof).map_err(|_| EIO)
    }

    /// The group has joined its original RX owners, including uncertain
    /// completions. Retire this exact backend and hand back both issued
    /// resources. The caller retains the pair until group return succeeds.
    #[inline(never)]
    pub(in super::super::super) fn retire_group(
        &mut self,
        service: &mut Service<'_>,
        proof: &GroupDrained<'_>,
    ) -> Result<(packets::PpeTx, GroupLease)> {
        if self.directory.is_none()
            || self.pools.routing().inventory() != proof.quiesced().inventory()
        {
            return Err(EINVAL);
        }
        let owner = self.owner.as_mut().ok_or(EINVAL)?;
        if owner.phase() == Phase::Fenced {
            owner.confirm_group_drained(proof).map_err(|_| EIO)?;
        }
        let retired = Owner::retire(&mut self.owner, service).map_err(operation_error)?;
        let directory = self.directory.take().ok_or(EINVAL)?;
        // SAFETY: explicit portable retirement has returned the original
        // backend only after its complete producer and owner fence.
        let lease = unsafe { retired.backend.into_lease() };
        Ok((
            packets::PpeTx {
                directory,
                pool: retired.tx,
            },
            lease,
        ))
    }
}

/// Geometry and packet window supplied by the qualified physical profile.
/// No node assignment or packet layout is inferred from probe order.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(in super::super::super) struct Config {
    pub reo: u16,
    pub tcl: u16,
    pub refill: u16,
    pub completion: u16,
    pub release: u16,
    pub batch: NonZeroUsize,
    pub offset: u16,
    pub length: NonZeroU16,
}

/// HIF-retained issuance state. A failure during local ring allocation,
/// provider preparation or runtime adoption leaves the original group
/// lease and pool here. No callback or DMA producer is exposed before
/// the complete runtime has been installed.
pub(in super::super::super) struct Node {
    identity: NodeIdentity,
    pools: Arc<Pools>,
    lease: ManuallyDrop<Option<GroupLease>>,
    tx: ManuallyDrop<Option<packets::PpeTx>>,
    runtime: Option<KBox<Runtime>>,
    config: Option<Config>,
    receipt: Option<GroupFence>,
    sealed: bool,
}

impl Node {
    /// Move the original pair from its installed datapath group into
    /// preallocated HIF storage. Failure leaves group ownership unchanged.
    #[inline(never)]
    pub(in super::super::super) fn issue(
        group: &mut datapath_group::Group,
        boot: BootIdentity,
        instance: NonZeroU64,
    ) -> Result<KBox<Self>> {
        let pools = group.pools().ok_or(EBUSY)?.clone();
        let storage = KBox::new_uninit(GFP_KERNEL)?;
        let (tx, lease) = group.take_ppe(boot)?;
        let identity = NodeIdentity {
            wlan: boot,
            edma: lease.domain().boot(),
            lease: lease.identity(),
            instance,
        };
        Ok(storage.write(Self {
            identity,
            pools,
            lease: ManuallyDrop::new(Some(lease)),
            tx: ManuallyDrop::new(Some(tx)),
            runtime: None,
            config: None,
            receipt: None,
            sealed: false,
        }))
    }

    pub(in super::super::super) const fn identity(&self) -> NodeIdentity {
        self.identity
    }

    /// Retain every successful partial preparation before attempting the
    /// next allocation. Only the original powered UMAC binding is used.
    pub(in super::super::super) fn prepare(
        &mut self,
        device: &Device<Bound>,
        bindings: &mut ce::UmacBindings<'_>,
        config: Config,
    ) -> Result {
        if self.sealed
            || self.runtime.is_some()
            || self.config.is_some_and(|previous| previous != config)
            || bindings.initialized().init().boot() != self.identity.wlan
        {
            return Err(EBUSY);
        }
        self.config = Some(config);
        let lease = self.lease.as_mut().ok_or(EINVAL)?;
        if lease.wlan_rings.is_none() {
            lease.bind_wlan(device, bindings, config.release)?;
        }
        if lease.rings.is_none() {
            lease.prepare_rings(config.reo, config.tcl, config.refill, config.completion)?;
        }
        self.runtime = Some(Runtime::new(
            &self.pools,
            &mut self.lease,
            &mut self.tx,
            self.identity.instance,
            config.batch,
            config.offset,
            config.length,
        )?);
        Ok(())
    }

    pub(in super::super::super) fn runtime(&mut self) -> Option<&mut Runtime> {
        self.runtime.as_deref_mut()
    }

    pub(in super::super::super) const fn sealed(&self) -> bool {
        self.sealed
    }

    fn matches_group(&self, group: &datapath_group::Group) -> bool {
        group
            .pools()
            .is_some_and(|pools| Arc::ptr_eq(pools, &self.pools))
    }

    /// Accept the exact node fence before group RX drain. Retain the
    /// noncloneable receipt on any failed group handoff. A partially
    /// prepared but unregistered node seals its still-unowned TX pool.
    pub(in super::super::super) fn seal_group(
        &mut self,
        group: &mut datapath_group::Group,
        proof: &Quiesced,
    ) -> Result {
        if !self.matches_group(group)
            || self.pools.routing().inventory() != proof.inventory()
            || !group.joined()
        {
            return Err(EINVAL);
        }
        if self.sealed {
            return Ok(());
        }
        if self.receipt.is_none() {
            let receipt = if let Some(runtime) = self.runtime.as_deref_mut() {
                runtime.seal_group(proof)?
            } else {
                // All partial preparation occurred before register.
                self.tx
                    .as_mut()
                    .ok_or(EINVAL)?
                    .pool
                    .seal_unowned(proof)
                    .map_err(|_| EIO)?
            };
            self.receipt = Some(receipt);
        }
        group.accept_ppe_fence(&mut self.receipt)?;
        self.sealed = true;
        Ok(())
    }

    /// Return the original pair after the shared group drain. Preserve
    /// the pair across a failed handback; do not rerun runtime retirement.
    /// A never-registered partial node requires no MMIO service context.
    #[inline(never)]
    pub(in super::super::super) fn return_group(
        &mut self,
        group: &mut datapath_group::Group,
        service: Option<&mut Service<'_>>,
        proof: &GroupDrained<'_>,
    ) -> Result {
        if !self.sealed
            || !self.matches_group(group)
            || self.pools.routing().inventory() != proof.quiesced().inventory()
        {
            return Err(EINVAL);
        }
        if let Some(runtime) = self.runtime.as_deref_mut() {
            if self.tx.is_some() || self.lease.is_some() {
                return Err(EBUSY);
            }
            let (tx, lease) = runtime.retire_group(service.ok_or(EINVAL)?, proof)?;
            *self.tx = Some(tx);
            *self.lease = Some(lease);
            self.runtime = None;
        }
        group.return_ppe(self.identity.wlan, &mut self.tx, &mut self.lease, proof)
    }
}
