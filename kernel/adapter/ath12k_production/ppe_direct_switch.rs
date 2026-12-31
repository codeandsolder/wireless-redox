// SPDX-License-Identifier: GPL-2.0-only
//! Original Qualcomm EDMA provider lease, DMA geometry and node-local controls.
//! The original provider owns all EDMA arrays and register access. The WLAN
//! group retains the lease through every shared mapping and producer fence.

use super::super::{ce, packets, spt, streaming};
use super::{Pool, Prepared};
use core::{
    num::{NonZeroU16, NonZeroU64},
    ptr::NonNull,
};
use kernel::{
    bindings::device,
    device::{Bound, Device},
    dma::DmaAddress,
    prelude::*,
    sync::aref::ARef,
};
use wireless_ath12k::{
    platform_lifecycle::{GroupDrained, Quiesced},
    ppe_direct_switch::{
        FIRST_EXTERNAL_VP, InitialIndices, Port, RefillEntry, Ring, Rings, TxBinding, TxRecord,
        VP_COUNT, local_port::AstOverride, wlan_control::Halt,
    },
    srng_hw::DmaRegion,
    transport::{BootIdentity, VifTarget},
};

unsafe extern "C" {
    fn devm_qcom_ppe_ds_get(consumer: *mut c_void, supplier: *mut c_void, node: u32)
    -> *mut c_void;
    fn qcom_ppe_ds_dma_device(lease: *const c_void) -> *mut c_void;
    fn qcom_ppe_ds_generation(lease: *const c_void) -> u64;
    fn qcom_ppe_ds_group_hold(lease: *mut c_void) -> c_int;
    fn qcom_ppe_ds_group_release(lease: *mut c_void) -> c_int;
    fn qcom_ppe_ds_group_unprepare(lease: *mut c_void) -> c_int;
    fn qcom_ppe_ds_prepare(
        lease: *mut c_void,
        counts: *const RawCounts,
        rings: *mut RawRings,
    ) -> c_int;
    fn qcom_ppe_ds_register(lease: *mut c_void, indices: *mut RawIndices) -> c_int;
    fn qcom_ppe_ds_refill_space(lease: *mut c_void, maximum: u32, space: *mut u32) -> c_int;
    fn qcom_ppe_ds_stage_refill(lease: *mut c_void, offset: u32, words: *const u32) -> c_int;
    fn qcom_ppe_ds_publish_refill(lease: *mut c_void, count: u32) -> c_int;
    fn qcom_ppe_ds_start(lease: *mut c_void) -> c_int;
    fn qcom_ppe_ds_recover(lease: *mut c_void, serial: u64, indices: *mut RawIndices) -> c_int;
    fn qcom_ppe_ds_restart(lease: *mut c_void, serial: u64) -> c_int;
    fn qcom_ppe_ds_stop(lease: *mut c_void) -> c_int;
    fn qcom_ppe_ds_stop_observed(lease: *mut c_void) -> c_int;
    fn qcom_ppe_ds_exchange(
        lease: *mut c_void,
        tcl_tail: u32,
        reo_head: u32,
        indices: *mut RawPeerIndices,
    ) -> c_int;
    fn qcom_ppe_ds_next_completion(lease: *mut c_void, words: *mut u32) -> c_int;
    fn qcom_ppe_ds_vp_reserve(
        lease: *mut c_void,
        vdev: u32,
        incarnation: u64,
        vp: *mut RawVp,
    ) -> c_int;
    fn qcom_ppe_ds_vp_prepare(lease: *mut c_void, vp: *const RawVp) -> c_int;
    fn qcom_ppe_ds_vp_release(lease: *mut c_void, vp: *const RawVp) -> c_int;
}

/// Exact provider reservation ABI, never reconstructed from a local index.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RawVp {
    serial: u64,
    incarnation: u64,
    vdev: u32,
    port: u32,
}

struct ExternalVp {
    vif: VifTarget,
    raw: RawVp,
    port: Option<Port>,
}

/// The one original EDMA DMA domain shared by qualified node leases.
/// The provider device link must outlive the entire WLAN group, including
/// partner-radio refill owners and teardown. No radio probe-order inference.
#[derive(Clone)]
pub(in super::super) struct SharedDomain {
    device: ARef<Device>,
    boot: BootIdentity,
}

impl SharedDomain {
    /// Acquire the supplier from its actual exclusive provider lease.
    /// # Safety
    /// `lease` is a live qcom_ppe_ds_lease from the original EDMA provider.
    /// The provider's explicit group hold retains the original device
    /// object and backing even if the binding is lost. Mapping requires
    /// the group's still-live binding. `device` is the unique lifecycle
    /// device identity; the boot generation comes from the actual supplier.
    unsafe fn from_lease(lease: NonNull<c_void>, device: NonZeroU64) -> Result<Self> {
        // SAFETY: the live lease guarantees the supplier pointer is valid.
        let raw = NonNull::new(unsafe { qcom_ppe_ds_dma_device(lease.as_ptr()) }).ok_or(EINVAL)?;
        // SAFETY: the provider generation is immutable in the retained lease.
        let generation =
            NonZeroU64::new(unsafe { qcom_ppe_ds_generation(lease.as_ptr()) }).ok_or(EINVAL)?;
        // SAFETY: get_device retains the original device object.
        Ok(Self {
            device: unsafe { Device::get_device(raw.as_ptr().cast()) },
            boot: BootIdentity { device, generation },
        })
    }

    pub(in super::super) fn raw(&self) -> *mut device {
        core::ptr::from_ref(&*self.device)
            .cast::<device>()
            .cast_mut()
    }

    pub(in super::super) const fn boot(&self) -> BootIdentity {
        self.boot
    }

    pub(in super::super) fn same(&self, other: &Self) -> bool {
        self.boot == other.boot && self.raw() == other.raw()
    }
}

/// Exact qcom_ppe_ds_counts ABI. EDMA has 16-bit hardware cursors.
#[repr(C)]
struct RawCounts {
    reo: u32,
    tcl: u32,
    refill: u32,
    completion: u32,
}

/// The kernel DMA address type follows the actual target configuration.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RawArray {
    address: DmaAddress,
    bytes: u32,
    entries: u32,
}

impl RawArray {
    fn region(self, expected: u32) -> Result<(DmaRegion, u16)> {
        if self.entries != expected {
            return Err(EINVAL);
        }
        let region = DmaRegion::new(u64::from(self.address), self.bytes).map_err(|_| EINVAL)?;
        let entries = u16::try_from(self.entries).map_err(|_| EINVAL)?;
        Ok((region, entries))
    }

    fn shared(self, expected: u32) -> Result<Ring> {
        let (region, entries) = self.region(expected)?;
        // The original provider maps one actual page allocation in both
        // devices, rejecting bounce and unequal DMA addresses before
        // returning this single common extent.
        Ring::shared(region, region, entries).map_err(|_| EINVAL)
    }

    fn local(self, expected: u32, auxiliary: bool) -> Result<Ring> {
        let (region, entries) = self.region(expected)?;
        if auxiliary {
            Ring::edma_aux(region, entries)
        } else {
            Ring::edma(region, entries)
        }
        .map_err(|_| EINVAL)
    }
}

#[repr(C)]
#[derive(Default)]
struct RawRings {
    arrays: [RawArray; 4],
    shared: [RawArray; 2],
}

impl RawRings {
    fn rings(self, counts: &RawCounts, release: Ring) -> Result<Rings> {
        let [fill, completion, rx_preheader, tx_secondary] = self.arrays;
        let [reo, tcl] = self.shared;
        Rings::new(
            reo.shared(counts.reo)?,
            tcl.shared(counts.tcl)?,
            release,
            fill.local(counts.refill, false)?,
            completion.local(counts.completion, false)?,
            rx_preheader.local(counts.tcl, true)?,
            tx_secondary.local(counts.reo, true)?,
        )
        .map_err(|_| EINVAL)
    }
}

#[repr(C)]
#[derive(Default)]
struct RawIndices {
    tcl_head: u32,
    reo_tail: u32,
    refill_producer: u32,
    completion_consumer: u32,
}

#[repr(C)]
#[derive(Default)]
struct RawPeerIndices {
    tcl_head: u32,
    reo_tail: u32,
}

/// WLAN SRNG word offsets observed from the original EDMA peer rings.
/// A local cursor observation is not a producer fence.
struct PeerPointers {
    pub tcl_head: u32,
    pub reo_tail: u32,
}

/// Local control observations from both original engines. These do not
/// attest to fabric exclusion or allow packet/mapping retirement.
pub(in super::super) struct LocalStop {
    pub edma: bool,
    /// None means WLAN ring programming never began.
    pub wlan: Option<Halt>,
}

/// The exact issued dedicated directory and its concrete page allocator.
struct TxBacking {
    directory: spt::OwnedDirectory,
    binding: TxBinding,
    pages: Option<Pool>,
}

/// Exclusive EDMA group hold obtained during the original WLAN probe.
/// The provider retains the lease and both DMA devices even if Linux
/// later detaches a quarantined consumer. There is no independent raw
/// device/boot constructor for a group reservation.
pub(in super::super) struct GroupLease {
    raw: NonNull<c_void>,
    domain: SharedDomain,
    wlan: BootIdentity,
    consumer_identity: usize,
    rings: Option<KBox<Rings>>,
    wlan_rings: Option<KBox<ce::ppe::Wlan>>,
    tx: Option<TxBacking>,
    external_vps: KVVec<Option<ExternalVp>>,
    initial: Option<InitialIndices>,
    pending_restart: Option<NonZeroU64>,
    faulted: bool,
    running: bool,
    armed: bool,
    released: bool,
}

// SAFETY: the provider serializes all lease access and retains its heap
// owner through failed unbind. The group moves the sole Rust authority
// between its serialized process-context workers; it does not share it.
unsafe impl Send for GroupLease {}

impl GroupLease {
    /// Acquire exactly the qualified supplier and node, before the original
    /// consumer probe returns. Neither device nor IRQ is enabled here.
    /// # Safety
    /// The caller holds the original WLAN probe lock and has qualified the
    /// physical node assignment. `wlan` is its original boot identity;
    /// `edma_device` is the unique lifecycle identity of the original
    /// supplier device (shared by its nodes). The provider supplies its
    /// actual generation. An error must unwind consumer probe.
    pub(in super::super) unsafe fn acquire(
        consumer: &Device<Bound>,
        supplier: &Device,
        node: u32,
        wlan: BootIdentity,
        edma_device: NonZeroU64,
    ) -> Result<Self> {
        if wlan.device == edma_device {
            return Err(EINVAL);
        }
        // Reserve all journal storage before acquiring any provider resource.
        let mut external_vps = KVVec::with_capacity(VP_COUNT, GFP_KERNEL)?;
        for _ in 0..VP_COUNT {
            external_vps.push(None, GFP_KERNEL)?;
        }
        // SAFETY: the caller holds the original consumer probe lock and
        // the supplier's device is live. C validates its binding and the
        // exclusive node, installing a managed supplier link.
        let raw = unsafe {
            devm_qcom_ppe_ds_get(
                core::ptr::from_ref(consumer).cast_mut().cast(),
                core::ptr::from_ref(supplier).cast_mut().cast(),
                node,
            )
        };
        let raw = NonNull::new(kernel::error::from_err_ptr(raw)?).ok_or(EINVAL)?;
        // SAFETY: the provider's original probe lease is live. A successful
        // hold outlives consumer devres even on a failed group fence.
        kernel::error::to_result(unsafe { qcom_ppe_ds_group_hold(raw.as_ptr()) })?;
        // SAFETY: the successful group hold retains this original lease.
        let domain = match unsafe { SharedDomain::from_lease(raw, edma_device) } {
            Ok(domain) => domain,
            Err(error) => {
                // SAFETY: no group mappings or hardware publication yet.
                let _ = unsafe { qcom_ppe_ds_group_release(raw.as_ptr()) };
                return Err(error);
            }
        };
        Ok(Self {
            raw,
            domain,
            wlan,
            consumer_identity: core::ptr::from_ref(consumer).addr(),
            rings: None,
            wlan_rings: None,
            tx: None,
            external_vps,
            initial: None,
            pending_restart: None,
            faulted: false,
            running: false,
            armed: false,
            released: false,
        })
    }

    pub(in super::super) const fn wlan(&self) -> BootIdentity {
        self.wlan
    }

    /// Opaque identity of this original retained C lease. Its allocation
    /// cannot be reused until explicit group release or final reboot.
    pub(in super::super) fn identity(&self) -> usize {
        self.raw.as_ptr().addr()
    }

    pub(in super::super) fn domain(&self) -> &SharedDomain {
        &self.domain
    }

    /// Must precede the first armed group mapping or publication. Once
    /// armed, ordinary destruction cannot release this provider hold.
    pub(in super::super) fn arm(&mut self) {
        self.armed = true;
    }

    fn issued(&self) -> Result<*mut c_void> {
        if !self.armed || self.released {
            return Err(EBUSY);
        }
        Ok(self.raw.as_ptr())
    }

    /// Bind the exact dedicated TX directory during group issuance.
    /// The original group has already checked its boot and page range.
    pub(in super::super) fn bind_tx_directory(&mut self, pool: &packets::PpeTx) {
        self.tx = Some(TxBacking {
            directory: pool.directory.clone(),
            binding: pool.pool.binding(),
            pages: None,
        });
    }

    /// Take the original QCN6432 WLAN completion allocation and its
    /// three exclusive RDP slots from the existing UMAC mapping owner.
    pub(in super::super) fn bind_wlan(
        &mut self,
        device: &Device<Bound>,
        bindings: &mut ce::UmacBindings<'_>,
        release_entries: u16,
    ) -> Result {
        self.issued()?;
        if self.wlan_rings.is_some()
            || core::ptr::from_ref(device).addr() != self.consumer_identity
            || bindings.initialized().init().boot() != self.wlan
        {
            return Err(EINVAL);
        }
        let tx = self.tx.as_mut().ok_or(EINVAL)?;
        if tx.pages.is_some() || tx.directory.boot() != self.wlan {
            return Err(EINVAL);
        }
        let count = u32::try_from(tx.binding.layout.slots_per_pool()).map_err(|_| EOVERFLOW)?;
        // SAFETY: this is the original live consumer of the retained
        // provider lease. Both DMA devices survive all group mappings.
        let reference = unsafe { streaming::DeviceRef::from_bound(device) };
        let pages = Prepared::shared(reference, self.wlan, count, &self.domain)?;
        self.wlan_rings = Some(bindings.take_ppe_wlan(device, release_entries)?);
        tx.pages = Some(pages.arm());
        Ok(())
    }

    /// Allocate the provider's six original arrays and qualify the exact
    /// ring geometry against the WLAN-owned WBM release allocation.
    /// The group retains every successful allocation even if conversion
    /// rejects a provider reply. No active register access is implied.
    pub(in super::super) fn prepare_rings(
        &mut self,
        reo: u16,
        tcl: u16,
        refill: u16,
        completion: u16,
    ) -> Result<Rings> {
        let raw = self.issued()?;
        if self.faulted || self.rings.is_some() {
            return Err(EBUSY);
        }
        let release = self.wlan_rings.as_deref().ok_or(EINVAL)?.release_ring();
        let storage = KBox::new_uninit(GFP_KERNEL)?;
        let counts = RawCounts {
            reo: u32::from(reo),
            tcl: u32::from(tcl),
            refill: u32::from(refill),
            completion: u32::from(completion),
        };
        let mut rings = RawRings::default();
        // SAFETY: the issued, exclusively held provider lease retains
        // its original devices; both ABI pointers live through the call.
        self.faulted = true;
        kernel::error::to_result(unsafe { qcom_ppe_ds_prepare(raw, &counts, &mut rings) })?;
        let rings = rings.rings(&counts, release)?;
        self.rings = Some(storage.write(rings));
        self.faulted = false;
        Ok(rings)
    }

    /// Register the actual inactive EDMA rings and return hardware
    /// producer/consumer indices, in entries rather than SRNG words.
    pub(in super::super) fn register(&mut self) -> Result<InitialIndices> {
        let raw = self.issued()?;
        if self.faulted || self.initial.is_some() {
            return Err(EBUSY);
        }
        let rings = self.rings.as_deref().ok_or(EINVAL)?;
        let mut indices = RawIndices::default();
        self.faulted = true;
        // SAFETY: original issued lease and writable ABI reply. The C
        // provider owns and checks every leased register field.
        kernel::error::to_result(unsafe { qcom_ppe_ds_register(raw, &mut indices) })?;
        let initial = Self::decode_indices(rings, indices)?;
        self.initial = Some(initial);
        self.faulted = false;
        Ok(initial)
    }

    fn decode_indices(rings: &Rings, indices: RawIndices) -> Result<InitialIndices> {
        let initial = InitialIndices {
            tcl_head: u16::try_from(indices.tcl_head).map_err(|_| EINVAL)?,
            reo_tail: u16::try_from(indices.reo_tail).map_err(|_| EINVAL)?,
        };
        rings.tcl().words(initial.tcl_head).map_err(|_| EINVAL)?;
        rings.reo().words(initial.reo_tail).map_err(|_| EINVAL)?;
        rings
            .rxfill()
            .words(u16::try_from(indices.refill_producer).map_err(|_| EINVAL)?)
            .map_err(|_| EINVAL)?;
        rings
            .txcmpl()
            .words(u16::try_from(indices.completion_consumer).map_err(|_| EINVAL)?)
            .map_err(|_| EINVAL)?;
        Ok(initial)
    }

    fn producer(&self) -> Result<*mut c_void> {
        if self.faulted || self.initial.is_none() {
            return Err(EBUSY);
        }
        self.issued()
    }

    /// Allocate a concrete, unpublished packet from the original node's
    /// dedicated shared page pool. The original owner supplies only a
    /// qualified data window; neither DMA mapping can be fabricated.
    pub(in super::super) fn allocate_tx_buffer(
        &mut self,
        offset: u16,
        length: NonZeroU16,
    ) -> Result<packets::PpeBuffer> {
        self.producer()?;
        self.tx
            .as_mut()
            .and_then(|tx| tx.pages.as_mut())
            .ok_or(EINVAL)?
            .allocate_ppe_tx(self.wlan, self.domain.boot(), offset, length)
    }

    pub(in super::super) fn refill_space(&mut self, maximum: usize) -> Result<usize> {
        let raw = self.producer()?;
        let maximum = u32::try_from(maximum).map_err(|_| EOVERFLOW)?;
        let mut space = 0;
        // SAFETY: the live exclusive lease owns the original RXFILL
        // indices; space is a writable u32 and remains live.
        kernel::error::to_result(unsafe { qcom_ppe_ds_refill_space(raw, maximum, &mut space) })
            .inspect_err(|_| self.faulted = true)?;
        if space > maximum {
            self.faulted = true;
            return Err(EIO);
        }
        usize::try_from(space).map_err(|_| EOVERFLOW)
    }

    pub(in super::super) fn stage_refill(&mut self, offset: usize, entry: RefillEntry) -> Result {
        let raw = self.producer()?;
        let offset = u32::try_from(offset).map_err(|_| EOVERFLOW)?;
        let words = entry.words();
        // SAFETY: original issued lease and the portable owner's exact
        // 16-byte descriptor. C validates its bounded staged prefix.
        kernel::error::to_result(unsafe { qcom_ppe_ds_stage_refill(raw, offset, words.as_ptr()) })
            .inspect_err(|_| self.faulted = true)
    }

    pub(in super::super) fn publish_refill(&mut self, count: usize) -> Result {
        let raw = self.producer()?;
        let count = u32::try_from(count).map_err(|_| EOVERFLOW)?;
        // SAFETY: original issued lease; provider orders coherent stores
        // and verifies the exact staged prefix before returning success.
        kernel::error::to_result(unsafe { qcom_ppe_ds_publish_refill(raw, count) })
            .inspect_err(|_| self.faulted = true)
    }

    /// Initialize the original WLAN shared rings and WBM2SW6, then
    /// enable the original EDMA side in poll-only mode.
    /// # Safety
    /// The caller holds the powered original mapping, has closed all
    /// steering producers, owns all published buffers, and has a
    /// qualified bilateral producer/callback shutdown path. Local
    /// register readback is not a substitute for that external fence.
    pub(in super::super) unsafe fn start_edma(&mut self, mapping: &ce::Mapping) -> Result {
        let raw = self.producer()?;
        if self.running
            || self.pending_restart.is_some()
            || self.tx.as_ref().is_none_or(|tx| tx.pages.is_none())
        {
            return Err(EBUSY);
        }
        let rings = self.rings.as_deref().ok_or(EINVAL)?;
        let initial = self.initial.ok_or(EINVAL)?;
        let wlan = self.wlan_rings.as_deref_mut().ok_or(EINVAL)?;
        self.faulted = true;
        // SAFETY: caller owns the original powered boot and both
        // engines' quiescent ring allocations.
        unsafe { wlan.initialize(mapping, rings, initial) }?;
        // SAFETY: WLAN initialization succeeded; C latches exposure
        // before the first EDMA enable write.
        kernel::error::to_result(unsafe { qcom_ppe_ds_start(raw) })?;
        self.running = true;
        self.faulted = false;
        Ok(())
    }

    /// Rebase the original provider cursors and reconstruct the original
    /// WLAN rings while both domains remain excluded. Neither operation
    /// releases the retained DMA backing, VP journals or cookie pool.
    ///
    /// # Safety
    /// Caller holds the exact paired stage and bilateral DMA/route
    /// exclusion, and has joined all original packet owners.
    #[inline(never)]
    unsafe fn recover_edma(
        &mut self,
        mapping: &ce::Mapping,
        serial: NonZeroU64,
    ) -> Result<InitialIndices> {
        let raw = self.issued()?;
        if self.running
            || self.initial.is_none()
            || self.pending_restart.is_some()
            || self.tx.as_ref().is_none_or(|tx| tx.pages.is_none())
        {
            return Err(EBUSY);
        }
        let stopped = self.stop_observed(mapping)?;
        if !stopped.edma || stopped.wlan != Some(Halt::Acknowledged) {
            return Err(EBUSY);
        }
        let rings = self.rings.as_deref().ok_or(EINVAL)?;
        let wlan = self.wlan_rings.as_deref_mut().ok_or(EINVAL)?;
        self.faulted = true;
        self.pending_restart = Some(serial);
        let mut reply = RawIndices::default();
        // SAFETY: original lease, original group-wide producer exclusion
        // and packet-owner join. Provider independently verifies stopped
        // controls, registration, VP fields and all cursor readbacks.
        kernel::error::to_result(unsafe { qcom_ppe_ds_recover(raw, serial.get(), &mut reply) })?;
        let initial = Self::decode_indices(rings, reply)?;
        // SAFETY: EDMA rebased its retained host cursors under the same
        // authority and both original domains remain excluded.
        unsafe { wlan.reconstruct(mapping, rings, initial) }?;
        self.initial = Some(initial);
        self.faulted = false;
        Ok(initial)
    }

    /// # Safety
    /// Both original members have restored their packet and peer owners;
    /// route exclusion remains held and the exact fresh refill is ready.
    #[inline(never)]
    unsafe fn restart_edma(&mut self, mapping: &ce::Mapping, serial: NonZeroU64) -> Result {
        let raw = self.producer()?;
        if self.running || self.pending_restart != Some(serial) {
            return Err(EBUSY);
        }
        let stopped = self.stop_observed(mapping)?;
        if !stopped.edma || stopped.wlan != Some(Halt::Acknowledged) {
            return Err(EBUSY);
        }
        let wlan = self.wlan_rings.as_deref_mut().ok_or(EINVAL)?;
        self.faulted = true;
        self.pending_restart = None;
        // SAFETY: paired reconstruction and fresh refill completed.
        // Consume provider restart authority before opening WLAN halt.
        kernel::error::to_result(unsafe { qcom_ppe_ds_restart(raw, serial.get()) })?;
        // SAFETY: both domains' original rings and fresh refill are ready,
        // external ingress remains closed until paired readmission.
        unsafe { wlan.resume(mapping) }?;
        self.running = true;
        self.faulted = false;
        Ok(())
    }

    /// Exchange only the original peer cursors in the retained geometry.
    /// `tcl_tail` and `reo_head` are WLAN SRNG word offsets, not entries.
    /// The C provider checks both advances against the previous peer
    /// observations and closes admission on ambiguous publication.
    fn exchange_edma(&mut self, tcl_tail: u32, reo_head: u32) -> Result<PeerPointers> {
        let raw = self.producer()?;
        let rings = self.rings.as_deref().ok_or(EINVAL)?;
        let tcl = rings.tcl();
        let reo = rings.reo();
        let mut indices = RawPeerIndices::default();
        let tail = u32::from(tcl.index(tcl_tail).map_err(|_| EINVAL)?);
        let head = u32::from(reo.index(reo_head).map_err(|_| EINVAL)?);
        // SAFETY: the retained lease owns both original EDMA pointer
        // registers. This call transfers no packet or mapping ownership.
        kernel::error::to_result(unsafe { qcom_ppe_ds_exchange(raw, tail, head, &mut indices) })?;
        Ok(PeerPointers {
            tcl_head: tcl
                .words(u16::try_from(indices.tcl_head).map_err(|_| EINVAL)?)
                .map_err(|_| EINVAL)?,
            reo_tail: reo
                .words(u16::try_from(indices.reo_tail).map_err(|_| EINVAL)?)
                .map_err(|_| EINVAL)?,
        })
    }

    /// Exchange both actual WLAN writeback words with the original
    /// EDMA lease, then publish only its validated peer observations.
    /// An ambiguous half-publication closes both producer paths.
    pub(in super::super) fn poll_shared(&mut self, mapping: &ce::Mapping) -> Result {
        if !self.running || self.faulted {
            return Err(EBUSY);
        }
        let result = self.poll_shared_inner(mapping);
        if result.is_err() {
            self.faulted = true;
        }
        result
    }

    fn poll_shared_inner(&mut self, mapping: &ce::Mapping) -> Result {
        let (tcl_tail, reo_head) = self.wlan_rings.as_deref().ok_or(EINVAL)?.observe(mapping)?;
        let peer = self.exchange_edma(tcl_tail, reo_head)?;
        self.wlan_rings
            .as_deref_mut()
            .ok_or(EINVAL)?
            .publish(mapping, peer.tcl_head, peer.reo_tail)
    }

    /// Poll the original local WBM2SW6 ring using only the dedicated
    /// prepublished PPE TX directory, never an ordinary TX pool.
    pub(in super::super) fn next_tx_record(&mut self, mapping: &ce::Mapping) -> Result<TxRecord> {
        let directory = &self.tx.as_ref().ok_or(EINVAL)?.directory;
        let result = self
            .wlan_rings
            .as_deref_mut()
            .ok_or(EINVAL)?
            .next_tx_record(mapping, directory);
        if result.is_err() {
            self.faulted = true;
        }
        result
    }

    /// Acquire exactly one terminal from the original EDMA TXCMPL ring.
    /// A failed/ambiguous consumer write returns no record; the portable
    /// owner retains its original packet mappings for group recovery.
    pub(in super::super) fn next_rx_completion(&mut self) -> Result<Option<[u8; 16]>> {
        let raw = self.issued()?;
        let mut words = [0u32; 4];
        // SAFETY: the live exclusive lease owns the original coherent
        // array. C copies the record before returning consumer space.
        let result = unsafe { qcom_ppe_ds_next_completion(raw, words.as_mut_ptr()) };
        if !matches!(result, 0 | 1) {
            self.faulted = true;
        }
        match result {
            0 => Ok(None),
            1 => {
                let mut bytes = [0; 16];
                for (word, chunk) in words.iter().zip(bytes.as_chunks_mut::<4>().0) {
                    *chunk = word.to_le_bytes();
                }
                Ok(Some(bytes))
            }
            error if error < 0 => {
                kernel::error::to_result(error)?;
                Err(EIO)
            }
            _ => Err(EIO),
        }
    }

    /// Reserve an inactive external VP from the original provider.
    /// No forwarding, queue, VSI or FDB state is configured by this API.
    /// A clean resource shortage leaves the original node unchanged.
    pub(in super::super) fn allocate_port(&mut self, vif: VifTarget) -> Result<Option<u8>> {
        if !self.running || self.faulted {
            return Err(EBUSY);
        }
        if vif.radio.boot != self.wlan || u8::try_from(vif.vdev).is_err() {
            return Err(EINVAL);
        }
        if self
            .external_vps
            .iter()
            .flatten()
            .any(|entry| entry.vif.vdev == vif.vdev)
        {
            return Err(EBUSY);
        }
        let Some(index) = self.external_vps.iter().position(Option::is_none) else {
            return Ok(None);
        };
        let raw = self.issued()?;
        let mut vp = RawVp::default();
        // SAFETY: the live exclusive group lease owns the original
        // provider namespace, and the exact output record is writable.
        let result =
            unsafe { qcom_ppe_ds_vp_reserve(raw, vif.vdev, vif.incarnation.get(), &mut vp) };
        if let Err(error) = kernel::error::to_result(result) {
            if error == ENOSPC {
                return Ok(None);
            }
            self.faulted = true;
            return Err(error);
        }
        // Retain the actual returned token even if its identity is invalid.
        self.external_vps[index] = Some(ExternalVp {
            vif,
            raw: vp,
            port: None,
        });
        let port = u8::try_from(vp.port).map_err(|_| EIO);
        if result != 0
            || vp.serial == 0
            || vp.incarnation != vif.incarnation.get()
            || vp.vdev != vif.vdev
            || !port.as_ref().is_ok_and(|p| *p >= FIRST_EXTERNAL_VP)
            || self.external_vps.iter().enumerate().any(|(i, entry)| {
                i != index
                    && entry
                        .as_ref()
                        .is_some_and(|entry| entry.raw.port == vp.port)
            })
        {
            self.faulted = true;
            return Err(EIO);
        }
        port.map(Some)
    }

    fn external_index(&self, port: Port) -> Result<usize> {
        self.external_vps
            .iter()
            .position(|entry| entry.as_ref().is_some_and(|entry| entry.port == Some(port)))
            .ok_or(EINVAL)
    }

    fn release_external(&mut self, index: usize) -> Result {
        let raw = self.issued()?;
        let entry = self
            .external_vps
            .get(index)
            .and_then(Option::as_ref)
            .ok_or(EINVAL)?;
        // SAFETY: the caller has joined the original local port fence
        // (or the complete group fence). This is the exact returned token.
        kernel::error::to_result(unsafe { qcom_ppe_ds_vp_release(raw, &entry.raw) })?;
        self.external_vps[index] = None;
        Ok(())
    }

    fn release_external_all(&mut self) -> Result {
        for index in 0..self.external_vps.len() {
            if self.external_vps[index].is_some() {
                self.release_external(index)?;
            }
        }
        Ok(())
    }

    /// # Safety
    /// The caller exclusively owns the original external VP, with both
    /// ingress directions closed and the original route lock held.
    pub(in super::super) unsafe fn install_port(
        &mut self,
        mapping: &ce::Mapping,
        port: Port,
        word: u32,
    ) -> Result {
        if !self.running || self.faulted {
            return Err(EBUSY);
        }
        let raw = self.issued()?;
        let entry = self
            .external_vps
            .iter_mut()
            .flatten()
            .find(|entry| entry.vif == port.vif() && entry.raw.port == u32::from(port.ppe_vp()))
            .ok_or(EINVAL)?;
        if entry.port.is_some() {
            return Err(EBUSY);
        }
        // Bind the incarnation before any potentially posted register write.
        entry.port = Some(port);
        // SAFETY: both ingress directions remain closed under the original
        // route lock. The provider journals the exact reserved VP's queue
        // rows before touching the local WLAN destination.
        kernel::error::to_result(unsafe { qcom_ppe_ds_vp_prepare(raw, &entry.raw) })
            .inspect_err(|_| self.faulted = true)?;
        let wlan = self.wlan_rings.as_deref_mut().ok_or(EINVAL)?;
        // SAFETY: the caller retains both original ownership boundaries.
        unsafe { wlan.install_port(mapping, port, word) }.inspect_err(|_| self.faulted = true)
    }

    /// # Safety
    /// Route admission is closed and the exact live peer's AST metadata
    /// is revalidated under the original route lock.
    pub(in super::super) unsafe fn set_ast(
        &mut self,
        mapping: &ce::Mapping,
        port: Port,
        value: Option<AstOverride>,
    ) -> Result {
        if !self.running || self.faulted {
            return Err(EBUSY);
        }
        self.external_index(port)?;
        let wlan = self.wlan_rings.as_deref_mut().ok_or(EINVAL)?;
        // SAFETY: the caller holds the original route exclusion.
        unsafe { wlan.set_ast(mapping, port, value) }.inspect_err(|_| self.faulted = true)
    }

    /// # Safety
    /// The exact route's real hardware/callback fence has completed.
    /// The external VP cannot be returned until this restore succeeds.
    pub(in super::super) unsafe fn release_port(
        &mut self,
        mapping: &ce::Mapping,
        port: Port,
    ) -> Result {
        let index = self.external_index(port)?;
        let wlan = self.wlan_rings.as_deref_mut().ok_or(EINVAL)?;
        // SAFETY: the caller retains the original fenced VP allocation.
        unsafe { wlan.restore_port(mapping, port) }.inspect_err(|_| self.faulted = true)?;
        self.release_external(index)
            .inspect_err(|_| self.faulted = true)
    }

    fn stop_edma(&mut self) -> Result {
        self.running = false;
        self.faulted = true;
        self.pending_restart = None;
        let raw = self.issued()?;
        // SAFETY: exact exclusive lease, with no external pointer input.
        kernel::error::to_result(unsafe { qcom_ppe_ds_stop(raw) })
    }

    fn edma_stop_observed(&self) -> Result<bool> {
        let raw = self.issued()?;
        // SAFETY: original live lease; provider only reads local controls.
        match unsafe { qcom_ppe_ds_stop_observed(raw) } {
            0 => Ok(false),
            1 => Ok(true),
            error if error < 0 => {
                kernel::error::to_result(error)?;
                Err(EIO)
            }
            _ => Err(EIO),
        }
    }

    /// Close host admission and attempt both independent local producer
    /// stops even if one register operation fails. The caller must have
    /// closed all peer/VP steering before requesting shutdown.
    pub(in super::super) fn stop(&mut self, mapping: &ce::Mapping) -> Result {
        let edma = self.stop_edma();
        let wlan = match self.wlan_rings.as_deref_mut() {
            Some(wlan) => wlan.request_stop(mapping),
            None => Ok(()),
        };
        edma.and(wlan)
    }

    /// Observe only local stop registers and acknowledgments. Neither
    /// local enable readback nor both acknowledgments constitute a
    /// producer/callback fence.
    pub(in super::super) fn stop_observed(&mut self, mapping: &ce::Mapping) -> Result<LocalStop> {
        let edma = self.edma_stop_observed()?;
        let wlan = match self.wlan_rings.as_deref() {
            Some(wlan) => wlan.halt_observed(mapping)?,
            None => None,
        };
        Ok(LocalStop { edma, wlan })
    }

    /// Retire only the node's ring allocations after a scoped fence.
    /// Keep the group-wide supplier hold for other shared page owners.
    /// # Safety
    /// The original backend has established bilateral DMA/callback
    /// exclusion and joined all packet owners of these rings. The group
    /// may still have other live mappings in the original EDMA domain.
    pub(in super::super) unsafe fn retire_rings(&mut self, mapping: &ce::Mapping) -> Result {
        let raw = self.issued()?;
        self.running = false;
        self.faulted = true;
        if let Some(wlan) = self.wlan_rings.as_deref_mut() {
            // SAFETY: the caller has joined the complete scoped fence.
            unsafe { wlan.retire(mapping) }?;
        }
        // The local register restoration and actual bilateral fence
        // precede reuse of every external provider VP identity.
        self.release_external_all()?;
        // SAFETY: the caller establishes the scoped fence and ownership
        // join. The provider retains the group hold across this release.
        kernel::error::to_result(unsafe { qcom_ppe_ds_group_unprepare(raw) })?;
        self.rings = None;
        self.initial = None;
        self.pending_restart = None;
        self.faulted = false;
        Ok(())
    }

    /// Retire the provider arrays after a terminal WLAN reset, without
    /// accessing the old WLAN mapping. The independent EDMA supplier
    /// remains powered and its own stop/restore is still mandatory.
    /// # Safety
    /// The caller holds the complete original bilateral hardware and
    /// callback fence, physical WLAN reset and joined packet owners.
    unsafe fn retire_rings_after_reset(&mut self, proof: &Quiesced) -> Result {
        if !proof.contains(self.wlan) {
            return Err(EINVAL);
        }
        let raw = self.issued()?;
        self.running = false;
        self.faulted = true;
        if let Some(wlan) = self.wlan_rings.as_deref_mut() {
            // SAFETY: terminal physical reset and packet join belong
            // to the caller's original group retirement.
            unsafe { wlan.retire_after_reset(proof) }?;
        }
        self.release_external_all()?;
        // SAFETY: original independent EDMA fence is also joined;
        // the provider still checks local stop and exact restoration.
        kernel::error::to_result(unsafe { qcom_ppe_ds_group_unprepare(raw) })?;
        self.rings = None;
        self.initial = None;
        self.pending_restart = None;
        self.faulted = false;
        Ok(())
    }

    /// Retire the original provider hold.
    /// # Safety
    /// The enclosing group has joined every PPE fence receipt, original
    /// pool owner and shared DMA mapping, in addition to the WLAN proof.
    pub(in super::super) unsafe fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if !proof.quiesced().contains(self.wlan) {
            return Err(EINVAL);
        }
        // The supplier hold must survive every original shared page and
        // its allocator. A pending page leaves the complete provider
        // hold intact for retry.
        if let Some(tx) = self.tx.as_mut() {
            if let Some(pages) = tx.pages.as_mut() {
                pages.release(proof)?;
            }
            tx.pages = None;
        }
        if let Some(wlan) = self.wlan_rings.as_deref_mut() {
            wlan.release(proof)?;
        }
        self.release_external_all()?;
        self.release_inner()?;
        self.wlan_rings = None;
        self.tx = None;
        Ok(())
    }

    fn release_inner(&mut self) -> Result {
        if self.released {
            return Ok(());
        }
        // SAFETY: this is the unique explicit group hold. The caller has
        // joined the complete original group or never armed this lease.
        kernel::error::to_result(unsafe { qcom_ppe_ds_group_release(self.raw.as_ptr()) })?;
        self.released = true;
        self.running = false;
        self.rings = None;
        self.initial = None;
        Ok(())
    }
}

impl Drop for GroupLease {
    fn drop(&mut self) {
        // Private construction failure has never published anything. An
        // armed owner is deliberately retained by the provider instead of
        // treating Rust destruction as evidence of DMA quiescence.
        if !self.armed && self.release_inner().is_err() {
            pr_err!("PPE private group lease restoration failed\n");
        }
    }
}

#[path = "ppe_direct_switch/runtime.rs"]
pub(in super::super) mod runtime;
