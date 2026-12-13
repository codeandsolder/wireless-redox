// SPDX-License-Identifier: GPL-2.0-only
//! Concrete skb and DMA ownership for TCL data transmission.
//!
//! Every successful map is retained before validating its wire address.
//! Failed preparation leaves the original skb unmapped and with its caller.
//! No mapped payload is copied; only the hardware extension is allocated.

use super::{ce, completions, irq::IrqSave, packets, streaming};
use core::{
    num::{NonZeroU16, NonZeroU32, NonZeroU64},
    ptr::NonNull,
    sync::atomic::{AtomicU64, Ordering},
};
use kernel::{
    bindings::sk_buff,
    prelude::*,
    sync::{Arc, lock::Lock},
};
use wireless_ath12k::{
    cookie_pool::{self, Identity},
    dp_hw::{self, Role},
    platform_lifecycle::{GroupDrained, Quiesced},
    srng,
    tcl::{self, Checksums, CommandBuffer, Mapping},
    transport::BootIdentity,
    tso_admission, tx_aggregate, tx_bank,
    tx_owner::{Retirement, Submission, SubmitError},
    tx_packet::{Admission, Payload},
    wbm,
};

unsafe extern "C" {
    fn wireless_redox_skb_data(packet: *mut sk_buff) -> *mut u8;
    fn wireless_redox_gso_metadata(packet: *const sk_buff, metadata: *mut GsoMetadata);
    fn wireless_redox_tx_shape(
        packet: *const sk_buff,
        head: *mut u32,
        total: *mut u32,
        fragments: *mut u32,
        partial: *mut bool,
        gso: *mut bool,
    ) -> c_int;
    fn wireless_redox_tx_fragment(packet: *const sk_buff, index: u32, bytes: *mut u32) -> c_int;
    fn wireless_redox_tx_map(
        dev: *mut c_void,
        packet: *mut sk_buff,
        piece: u32,
        bytes: u32,
        address: *mut u64,
    ) -> c_int;
    fn wireless_redox_tx_unmap(dev: *mut c_void, address: u64, bytes: u32, fragment: bool);
}

// The target's Rust error module exposes ENOTSUPP (524), not the
// userspace-visible EOPNOTSUPP (95). Preserve the real network errno.
fn unsupported() -> Error {
    Error::from_errno(-(kernel::bindings::EOPNOTSUPP as c_int))
}

// The shared original skb reference also feeds the native netdev queue.
pub(crate) use super::host_skb::HostSkb as Skb;

struct Shape {
    head: u32,
    total: u32,
    count: usize,
    partial: bool,
    gso: bool,
}

impl Shape {
    fn read(packet: &Skb) -> Result<Self> {
        let mut shape = Self {
            head: 0,
            total: 0,
            count: 0,
            partial: false,
            gso: false,
        };
        let mut count = 0;
        // SAFETY: immutable live skb and correctly typed out parameters.
        kernel::error::to_result(unsafe {
            wireless_redox_tx_shape(
                packet.raw(),
                &mut shape.head,
                &mut shape.total,
                &mut count,
                &mut shape.partial,
                &mut shape.gso,
            )
        })?;
        shape.count = usize::try_from(count).map_err(|_| EOVERFLOW)?;
        Ok(shape)
    }

    fn fragments(&self, packet: &Skb, lengths: &mut [u32]) -> Result {
        if lengths.len() != self.count {
            return Err(EINVAL);
        }
        for (index, length) in (0u32..).zip(lengths.iter_mut()) {
            // SAFETY: immutable fragment table and checked index.
            kernel::error::to_result(unsafe {
                wireless_redox_tx_fragment(packet.raw(), index, length)
            })?;
        }
        let total = lengths
            .iter()
            .try_fold(self.head, |sum, &bytes| sum.checked_add(bytes))
            .ok_or(EOVERFLOW)?;
        if total != self.total {
            return Err(EINVAL);
        }
        Ok(())
    }
}

#[repr(C)]
#[derive(Default)]
struct GsoMetadata {
    flags: u32,
    network: i32,
    transport: i32,
    checksum_start: i32,
    checksum_offset: u16,
    mss: u16,
    segments: u16,
    encapsulated: u8,
    vlan: u8,
}

impl GsoMetadata {
    fn read(packet: &Skb, shape: &Shape) -> Result<tso_admission::Metadata> {
        if !shape.gso {
            return Err(EINVAL);
        }
        let mut metadata = Self::default();
        // SAFETY: sole live skb and matching repr(C) output.
        unsafe { wireless_redox_gso_metadata(packet.raw(), &mut metadata) };
        let shape_kind = if metadata.encapsulated != 0 {
            tso_admission::Shape::Encapsulated
        } else if metadata.vlan != 0 {
            tso_admission::Shape::AcceleratedVlan
        } else {
            tso_admission::Shape::Ethernet
        };
        tso_admission::Metadata::try_from(tso_admission::LinuxGso {
            flags: metadata.flags,
            shape: shape_kind,
            partial: shape.partial,
            network: metadata.network,
            transport: metadata.transport,
            checksum_start: metadata.checksum_start,
            checksum_offset: metadata.checksum_offset,
            mss: metadata.mss,
            segments: metadata.segments,
        })
        .map_err(|_| unsupported())
    }
}

/// # Safety
/// Bytes are the exact linear length of this skb, and no head mapping
/// exists. The returned borrow ends before a new streaming map is made.
unsafe fn head(packet: &Skb, bytes: u32) -> Result<&[u8]> {
    let count = usize::try_from(bytes).map_err(|_| EOVERFLOW)?;
    if count == 0 || count > isize::MAX as usize {
        return Err(EINVAL);
    }
    // SAFETY: the live exclusive skb's checked head length is the actual
    // linear initialized byte extent, and its streaming mapping is absent.
    let data = NonNull::new(unsafe { wireless_redox_skb_data(packet.raw()) }).ok_or(EINVAL)?;
    Ok(unsafe { core::slice::from_raw_parts(data.as_ptr(), count) })
}

/// Borrow a complete, CPU-owned linear skb without a payload copy.
pub(crate) fn linear_bytes(packet: &Skb) -> Result<&[u8]> {
    let shape = Shape::read(packet)?;
    if shape.head != shape.total || shape.count != 0 {
        return Err(EINVAL);
    }
    // SAFETY: HostSkb owns a live, unmapped CPU skb, and shape checked the
    // complete linear extent. No mutable mapping can coexist with this borrow.
    unsafe { head(packet, shape.head) }
}

/// A terminal skb whose entire CPU-owned payload was validated as linear.
/// No mutable access or DMA mapping escapes this owner.
pub(crate) struct Linear {
    packet: Skb,
    bytes: usize,
}

impl Linear {
    pub(crate) fn new(packet: Skb) -> core::result::Result<Self, Skb> {
        let Ok(bytes) = linear_bytes(&packet).map(<[u8]>::len) else {
            return Err(packet);
        };
        Ok(Self { packet, bytes })
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        // SAFETY: new validated the exact linear extent. The sole retained
        // skb owner cannot be mapped, mutated or freed during this borrow.
        unsafe {
            core::slice::from_raw_parts(wireless_redox_skb_data(self.packet.raw()), self.bytes)
        }
    }

    pub(crate) fn into_packet(self) -> Skb {
        self.packet
    }
}

#[derive(Clone, Copy)]
struct RawMap {
    address: u64,
    bytes: NonZeroU32,
    fragment: bool,
}

impl RawMap {
    fn map(
        device: &streaming::DeviceRef,
        packet: &Skb,
        piece: usize,
        bytes: NonZeroU32,
    ) -> Result<Self> {
        let piece = u32::try_from(piece).map_err(|_| EOVERFLOW)?;
        let mut address = 0;
        // SAFETY: immutable payload and live original DMA device.
        kernel::error::to_result(unsafe {
            wireless_redox_tx_map(
                device.raw().cast(),
                packet.raw(),
                piece,
                bytes.get(),
                &mut address,
            )
        })?;
        Ok(Self {
            address,
            bytes,
            fragment: piece != 0,
        })
    }

    fn wire(self) -> Result<Mapping> {
        Mapping::new(self.address, self.bytes).map_err(|_| EOVERFLOW)
    }

    fn unmap(self, device: &streaming::DeviceRef) {
        // SAFETY: only called by the sole guard of a successful map.
        unsafe {
            wireless_redox_tx_unmap(
                device.raw().cast(),
                self.address,
                self.bytes.get(),
                self.fragment,
            )
        };
    }
}

struct Maps {
    device: streaming::DeviceRef,
    raw: [Option<RawMap>; tcl::EXTENSION_BUFFERS],
    count: usize,
}

impl Maps {
    fn new(device: streaming::DeviceRef) -> Self {
        Self {
            device,
            raw: [None; tcl::EXTENSION_BUFFERS],
            count: 0,
        }
    }

    fn map(&mut self, packet: &Skb, piece: usize, bytes: NonZeroU32) -> Result<Mapping> {
        let slot = self.raw.get_mut(self.count).ok_or(EINVAL)?;
        let raw = RawMap::map(&self.device, packet, piece, bytes)?;
        *slot = Some(raw);
        self.count += 1;
        raw.wire()
    }
}

impl Drop for Maps {
    fn drop(&mut self) {
        for map in self.raw.iter().rev().flatten() {
            map.unmap(&self.device);
        }
    }
}

// Keep the preallocated cookie slots small. Only an actual SG/override
// packet allocates the larger extension owner. The usual one-buffer
// transmission stores just its original mapping and DMA device inline.
struct Single {
    device: streaming::DeviceRef,
    raw: RawMap,
}

impl Single {
    fn map(
        device: &streaming::DeviceRef,
        packet: &Skb,
        piece: usize,
        bytes: NonZeroU32,
    ) -> Result<Self> {
        Ok(Self {
            raw: RawMap::map(device, packet, piece, bytes)?,
            device: device.clone(),
        })
    }
}

impl Drop for Single {
    fn drop(&mut self) {
        self.raw.unmap(&self.device);
    }
}

struct Extended {
    _extension: streaming::Tx,
    _maps: Maps,
}

/// A separate wire image only for the firmware-directed native-WiFi
/// exception. Keep both mappings alive under the original cookie;
/// the unchanged Ethernet skb remains the sole upper packet owner.
struct FirmwareFrame {
    _extension: streaming::Tx,
    _frame: streaming::Tx,
}

enum Dma {
    Direct(Single),
    Extended(KBox<Extended>),
    Firmware(KBox<FirmwareFrame>),
}

/// Upper-layer identity/accounting travels with the original skb, not
/// the completion ring or current vdev selection.
#[derive(Clone, Copy)]
pub(crate) struct Charge<M> {
    pub context: M,
    pub bytes: NonZeroU32,
    /// Exact peer incarnation selected for this original packet.
    pub link: wireless_ath12k::peer::LinkId,
}

/// Field order guarantees unmap-before-skb-free on aborted preparation.
pub(crate) struct Mapped<M> {
    dma: Dma,
    original: Completed<M>,
    boot: BootIdentity,
}

impl<M> Mapped<M> {
    pub(crate) fn charge(&self) -> &Charge<M> {
        self.original.charge()
    }

    /// The original metadata allocation becomes the CPU terminal owner.
    /// No allocation or payload copy after a physical cookie is claimed.
    fn unmap(self) -> Completed<M> {
        let Self { dma, original, .. } = self;
        drop(dma);
        original
    }

    pub(crate) fn complete(self) -> (Skb, Charge<M>) {
        let (packet, charge, _, _) = self.unmap().into_parts();
        (packet, charge)
    }
}

/// One original bound DMA device and its boot.
pub(crate) struct Device {
    dma: streaming::DeviceRef,
    boot: BootIdentity,
    serial: AtomicU64,
    ring_entries: u32,
    banks: tx_bank::Table,
}

impl Device {
    /// # Safety
    /// The bound device is the original DMA producer for initialized and
    /// remains configured until every packet owner is retired. Create
    /// exactly one Device per original radio boot; all preparers share it.
    pub(crate) unsafe fn new(
        device: &kernel::device::Device<kernel::device::Bound>,
        initialized: &dp_hw::Initialized,
        banks: tx_bank::Table,
    ) -> Result<Arc<Self>> {
        if banks.radio().boot != initialized.init().boot()
            || banks.radio().firmware_pdev != u32::from(initialized.init().radio().pdev())
        {
            return Err(EINVAL);
        }
        let ring_entries = dp_hw::RINGS
            .iter()
            .filter(|spec| matches!(spec.role, Role::Tcl(_)))
            .map(|spec| spec.entries(initialized.init().profile()))
            .min()
            .ok_or(EINVAL)?;
        // SAFETY: the caller guarantees the original DMA configuration.
        Ok(Arc::new(
            Self {
                dma: unsafe { streaming::DeviceRef::from_bound(device) },
                boot: initialized.init().boot(),
                serial: AtomicU64::new(0),
                ring_entries,
                banks,
            },
            GFP_KERNEL,
        )?)
    }

    pub(crate) const fn boot(&self) -> BootIdentity {
        self.boot
    }

    /// No ownership is transferred until shape, policy, DMA and extension
    /// encoding have succeeded. On failure input remains the original skb.
    pub(super) fn prepare<M: Copy>(
        &self,
        activity: wireless_ath12k::platform_lifecycle::NotifiedActivity<
            super::datapath::ProducerGate,
        >,
        input: &mut Option<Skb>,
        context: M,
        route: tx_bank::Route,
        metadata: tx_bank::Packet,
        dynamic: Option<wireless_ath12k::sawf::dynamic_owner::Selection>,
    ) -> Result<Prepared<M>> {
        let qualified = match dynamic {
            Some(selection) => self.banks.qualify_dynamic(route, metadata, selection),
            None => self.banks.qualify(route, metadata),
        }
        .map_err(|_| EINVAL)?;
        let policy = qualified.policy();
        let mode = qualified.mode();
        let packet = input.as_ref().ok_or(EINVAL)?;
        let shape = Shape::read(packet)?;
        if shape.gso {
            return Err(unsupported());
        }
        if shape.partial != (policy.checksums != Checksums::default()) {
            return Err(EINVAL);
        }
        let mut lengths = [0; tcl::EXTENSION_BUFFERS];
        let lengths = lengths.get_mut(..shape.count).ok_or_else(unsupported)?;
        shape.fragments(packet, lengths)?;
        let admission =
            Admission::new(shape.head, lengths, shape.total).map_err(|_| unsupported())?;
        let mut maps = Maps::new(self.dma.clone());
        // The small native map array lives on the stack, not on the heap.
        let mut geometry = [None; tcl::EXTENSION_BUFFERS];
        for ((piece, bytes), slot) in admission.pieces().zip(&mut geometry) {
            *slot = Some(maps.map(packet, piece, bytes)?);
        }
        let first = geometry[0].ok_or(EINVAL)?;
        let mut actual = [first; tcl::EXTENSION_BUFFERS];
        for (slot, mapping) in actual.iter_mut().zip(geometry.into_iter().flatten()) {
            *slot = mapping;
        }
        let payload = admission
            .mapped(&actual[..maps.count], mode)
            .map_err(|_| EINVAL)?;
        let (dma, buffer) = match payload {
            Payload::Direct(_) => {
                let buffer = payload.buffer(None).map_err(|_| EINVAL)?;
                let raw = maps.raw[0].take().ok_or(EINVAL)?;
                (
                    Dma::Direct(Single {
                        device: self.dma.clone(),
                        raw,
                    }),
                    buffer,
                )
            }
            Payload::Extension(bytes) => {
                let size = NonZeroU16::new(tcl::EXTENSION_BYTES_U16).ok_or(EINVAL)?;
                let extension = streaming::Tx::prepare(self.dma.clone(), size, |target| {
                    target.copy_from_slice(&bytes);
                    Ok(())
                })?;
                let window = extension.window();
                let mapping = Mapping::new(window.address(), NonZeroU32::from(size))
                    .map_err(|_| EOVERFLOW)?;
                let buffer = payload.buffer(Some(mapping)).map_err(|_| EINVAL)?;
                let extended = KBox::new(
                    Extended {
                        _extension: extension.into_owner(),
                        _maps: maps,
                    },
                    GFP_ATOMIC,
                )?;
                (Dma::Extended(extended), buffer)
            }
        };
        policy.command(0, buffer).map_err(|_| EINVAL)?;
        let storage = CompletionStorage::allocate()?;
        let original = storage.initialize(
            input.take().ok_or(EINVAL)?,
            Charge {
                context,
                bytes: NonZeroU32::from(admission.total()),
                link: route.link(),
            },
        );
        Ok(Prepared {
            boot: self.boot,
            buffer,
            qualified,
            owner: Some(Mapped {
                boot: self.boot,
                dma,
                original,
            }),
            activity: Some(activity),
        })
    }

    /// Prepare one original clear EAPOL packet for the Ethernet VDEV's
    /// firmware exception. Only the small exceptional frame is copied;
    /// ordinary Ethernet packets retain the zero-copy DMA path.
    /// All pre-doorbell failures retain the original Ethernet skb.
    #[inline(never)]
    pub(super) fn prepare_clear_control<M: Copy>(
        &self,
        activity: wireless_ath12k::platform_lifecycle::NotifiedActivity<
            super::datapath::ProducerGate,
        >,
        input: &mut Option<Skb>,
        context: M,
        route: tx_bank::Route,
        tid: Option<wireless_ieee80211::qos::Tid>,
        sequence: wireless_ieee80211::sequence::SequenceControl,
    ) -> Result<Prepared<M>> {
        let original = input.as_ref().ok_or(EINVAL)?;
        let shape = Shape::read(original)?;
        if shape.gso || shape.partial {
            return Err(unsupported());
        }
        let bytes = NonZeroU32::new(shape.total).ok_or(EINVAL)?;
        let frame = tx_bank::ClearControl::new(route, linear_bytes(original)?, tid, sequence)
            .map_err(|_| EINVAL)?;
        let qualified = self
            .banks
            .qualify_clear_control(&frame)
            .map_err(|_| EINVAL)?;
        let wire = streaming::Tx::prepare(self.dma.clone(), frame.bytes(), |target| {
            frame.encode(target).map_err(|_| EINVAL)
        })?;
        let mapping = Mapping::new(wire.window().address(), NonZeroU32::from(frame.bytes()))
            .map_err(|_| EOVERFLOW)?;
        let extent = mapping.buffer(0, frame.bytes()).map_err(|_| EINVAL)?;
        let descriptor = tcl::clear_control_extension(extent).map_err(|_| EINVAL)?;
        let size = NonZeroU16::new(tcl::FIRMWARE_EXTENSION_BYTES_U16).ok_or(EINVAL)?;
        let extension = streaming::Tx::prepare(self.dma.clone(), size, |target| {
            target.copy_from_slice(&descriptor);
            Ok(())
        })?;
        let mapping = Mapping::new(extension.window().address(), NonZeroU32::from(size))
            .map_err(|_| EOVERFLOW)?;
        let buffer = CommandBuffer::Extension(mapping.buffer(0, size).map_err(|_| EINVAL)?);
        qualified.policy().command(0, buffer).map_err(|_| EINVAL)?;
        let dma = Dma::Firmware(KBox::new(
            FirmwareFrame {
                _extension: extension.into_owner(),
                _frame: wire.into_owner(),
            },
            GFP_ATOMIC,
        )?);
        let storage = CompletionStorage::allocate()?;
        let original = storage.initialize(
            input.take().ok_or(EINVAL)?,
            Charge {
                context,
                bytes,
                link: route.link(),
            },
        );
        Ok(Prepared {
            boot: self.boot,
            buffer,
            qualified,
            owner: Some(Mapped {
                boot: self.boot,
                dma,
                original,
            }),
            activity: Some(activity),
        })
    }
}

/// Retryable preparation, independent of the selected TCL ring. Failed
/// ring capacity checks and descriptor writes leave the same DMA owner
/// here. A successful submission leaves no caller-owned packet.
pub(crate) struct Prepared<M> {
    boot: BootIdentity,
    buffer: CommandBuffer,
    qualified: tx_bank::Qualified,
    owner: Option<Mapped<M>>,
    activity: Option<
        wireless_ath12k::platform_lifecycle::NotifiedActivity<super::datapath::ProducerGate>,
    >,
}

impl<M> Prepared<M> {
    pub(crate) const fn route(&self) -> tx_bank::Route {
        self.qualified.route()
    }

    /// The original DMA mapping is still private to this staging slot.
    /// If false after an error, the physical pool may retain its owner;
    /// release the empty staging activity and fence that original pool.
    pub(crate) const fn is_private(&self) -> bool {
        self.owner.is_some()
    }

    pub(crate) fn cancel(mut self) -> Option<(Skb, Charge<M>)> {
        self.owner.take().map(Mapped::complete)
    }
}

/// The unique source cursor for a physical TCL ring.
pub(crate) struct Tcl {
    boot: BootIdentity,
    index: u8,
    ring: Option<srng::Source<ce::Source>>,
}

impl Tcl {
    pub(crate) fn bind(
        bindings: &mut ce::UmacBindings<'_>,
        index: u8,
        allocation: &mut Option<ce::Armed>,
    ) -> Result<Self> {
        let role = Role::Tcl(index);
        let geometry = completions::geometry(bindings, role)?;
        let boot = bindings.initialized().init().boot();
        let io = bindings.source(role, allocation)?;
        Ok(Self {
            boot,
            index,
            ring: Some(srng::Source::new(geometry, io)),
        })
    }

    pub(crate) const fn identity(&self) -> (BootIdentity, u8) {
        (self.boot, self.index)
    }

    pub(super) fn disable_for_recovery(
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
            .map_err(super::datapath::recovery_access_error)
    }

    /// Rebuild the original ring after both members' descriptor owners
    /// have reconciled and every original UMAC ring has settled.
    pub(super) fn restore_for_recovery(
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
            .map_err(super::datapath::recovery_access_error)?;
        super::datapath::recovery_restored(progress)
    }

    /// The caller holds only this ring lease and the original TX cookie
    /// lock. Account is nonfallible, nonblocking and must not reenter them.
    pub(crate) fn submit<M: Copy>(
        &mut self,
        owners: &mut packets::Tx<Owner<M>>,
        prepared: &mut Prepared<M>,
        account: impl FnOnce(Charge<M>, Identity),
    ) -> Result<Identity> {
        if prepared.boot != self.boot || owners.boot() != self.boot {
            return Err(EINVAL);
        }
        let ring = self.ring.as_mut().ok_or(EINVAL)?;
        let pool = owners.pool(u16::from(self.index))?;
        ring.refresh().map_err(|_| EIO)?;
        ring.reclaim_consumed();
        let command = prepared
            .qualified
            .policy()
            .command(self.index, prepared.buffer)
            .map_err(|_| EINVAL)?;
        let owner = prepared.owner.take().ok_or(EINVAL)?;
        let charge = *owner.charge();
        let mut entry = [Submission::new(Owner::Packet(owner), command)];
        let result = pool.submit_batch(
            ring,
            &mut entry,
            |io, slot, bytes| io.write(slot, 0, bytes),
            |entries| {
                if let Some(identity) = entries.first().and_then(Submission::identity) {
                    account(charge, identity);
                }
            },
        );
        let [entry] = entry;
        match result {
            Ok(1) => {
                drop(prepared.activity.take());
                entry.identity().ok_or(EIO)
            }
            Ok(_) => {
                prepared.owner = match entry.into_owner() {
                    Some(Owner::Packet(owner)) => Some(owner),
                    _ => None,
                };
                Err(EIO)
            }
            Err(error) => {
                prepared.owner = match entry.into_owner() {
                    Some(Owner::Packet(owner)) => Some(owner),
                    _ => None,
                };
                Err(match error {
                    SubmitError::RingFull
                    | SubmitError::RingBusy
                    | SubmitError::Pool(cookie_pool::Error::Exhausted) => EBUSY,
                    _ => EIO,
                })
            }
        }
    }

    pub(crate) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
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

/// Shared header capacity, independent of the extension's 72-byte prefix.
/// Native admission checks actual aligned header size before mapping.
/// The separate allocation need not include the C driver's host metadata.
const HEADER_CAPACITY: u32 = 256;

struct Shared<M> {
    header: Option<streaming::Tx>,
    mappings: KVec<Single>,
    original: Option<Completed<M>>,
}

impl<M> Shared<M> {
    fn complete(self) -> Option<Completed<M>> {
        let Self {
            header,
            mappings,
            original,
        } = self;
        drop(header);
        drop(mappings);
        original
    }
}

type Aggregate<M> = tx_aggregate::Aggregate<Shared<M>>;

#[pin_data]
struct AggregateOwner<M> {
    charge: Charge<M>,
    #[pin]
    state: Lock<Option<Aggregate<M>>, IrqSave>,
}

type AggregateCell<M> = Arc<AggregateOwner<M>>;

/// Every segment has independent extension storage. The shared aggregate
/// is referenced directly, never looked up by a recycled cookie or vdev.
pub(crate) struct SegmentDma<M> {
    extension: Option<streaming::Tx>,
    aggregate: AggregateCell<M>,
}

pub(crate) type Owner<M> = tx_aggregate::Owner<Mapped<M>, SegmentDma<M>>;

/// The original charge is available for both physical owner variants.
pub(crate) fn charge<M>(owner: &Owner<M>) -> &Charge<M> {
    match owner {
        Owner::Packet(packet) => packet.charge(),
        Owner::Segment(segment) => &segment.extension().aggregate.charge,
    }
}

/// The original per-packet metadata lives in a single allocation
/// from private preparation through CPU terminal delivery. The same
/// node links the deferred FIFO, so NAPI never allocates to retire TX.
struct CompletionData<M> {
    packet: Skb,
    charge: Charge<M>,
    acknowledged: bool,
    fenced: bool,
    status: Option<wbm::Completion>,
    next: Option<Completed<M>>,
}

struct CompletionStorage<M>(KBox<core::mem::MaybeUninit<CompletionData<M>>>);

impl<M> CompletionStorage<M> {
    fn allocate() -> Result<Self> {
        Ok(Self(KBox::new_uninit(GFP_ATOMIC)?))
    }

    fn initialize(self, packet: Skb, charge: Charge<M>) -> Completed<M> {
        Completed(self.0.write(CompletionData {
            packet,
            charge,
            acknowledged: false,
            fenced: false,
            status: None,
            next: None,
        }))
    }
}

/// The packet and accounting owner returned exactly once, after the last
/// physical segment. DMA mappings no longer exist when handed to upper work.
pub(crate) struct Completed<M>(KBox<CompletionData<M>>);

impl<M> Completed<M> {
    pub(crate) fn charge(&self) -> &Charge<M> {
        &self.0.charge
    }

    pub(crate) fn fenced(&self) -> bool {
        self.0.fenced
    }

    pub(crate) fn status(&self) -> Option<wbm::Completion> {
        self.0.status
    }

    pub(crate) fn into_parts(self) -> (Skb, Charge<M>, bool, bool) {
        let CompletionData {
            packet,
            charge,
            acknowledged,
            fenced,
            ..
        } = KBox::into_inner(self.0);
        (packet, charge, acknowledged, fenced)
    }

    fn aggregate(completed: tx_aggregate::Completed<Shared<M>>) -> Option<Self> {
        completed.owner.complete().map(|mut original| {
            original.0.acknowledged = completed.acknowledged;
            original.0.fenced = completed.fenced;
            original
        })
    }
}

impl<M> wireless_mac80211::runtime::terminal::Node for Completed<M> {
    fn next(&mut self) -> &mut Option<Self> {
        &mut self.0.next
    }
}

pub(crate) type Retained<M> = wireless_mac80211::runtime::terminal::Retained<Completed<M>>;

/// One physical terminal or fenced descriptor retirement. The original
/// per-packet charge is available for pending-credit accounting on every
/// segment, while only completed returns the final skb/AQL retirement.
pub(crate) struct Retired<M> {
    pub charge: Charge<M>,
    pub segment: Option<u16>,
    pub terminal: Option<wbm::Completion>,
    pub completed: Option<Completed<M>>,
}

/// Terminal ownership has already been checked by the original cookie
/// pool. Free the individual extension before taking the aggregate lock.
pub(crate) fn complete<M: Copy>(
    retirement: Retirement<Owner<M>>,
) -> core::result::Result<Retired<M>, Retirement<Owner<M>>> {
    let Retirement {
        identity,
        terminal,
        owner,
    } = retirement;
    match owner {
        Owner::Packet(owner) => {
            let mut original = owner.unmap();
            let completion = terminal.completion();
            original.0.acknowledged = terminal.release().acknowledged();
            original.0.status = Some(completion);
            Ok(Retired {
                charge: *original.charge(),
                segment: None,
                terminal: Some(completion),
                completed: Some(original),
            })
        }
        Owner::Segment(mut segment) => {
            let completion = terminal.completion();
            let aggregate = segment.extension().aggregate.clone();
            let index = segment.index();
            let completion = terminal.completion();
            drop(segment.extension_mut().extension.take());
            let result = {
                let mut state = aggregate.state.lock();
                let Some(state) = state.as_mut() else {
                    return Err(Retirement {
                        identity,
                        terminal,
                        owner: Owner::Segment(segment),
                    });
                };
                state.complete(
                    Retirement {
                        identity,
                        terminal,
                        owner: segment,
                    },
                    drop,
                )
            };
            // Do not unmap shared payload or free the skb under this lock.
            match result {
                Ok(completed) => Ok(Retired {
                    charge: aggregate.charge,
                    segment: Some(index),
                    terminal: Some(completion),
                    completed: completed.and_then(Completed::aggregate),
                }),
                Err(error) => {
                    let Retirement {
                        identity,
                        terminal,
                        owner,
                    } = error.owner;
                    Err(Retirement {
                        identity,
                        terminal,
                        owner: Owner::Segment(owner),
                    })
                }
            }
        }
    }
}

/// Quiesced cookie-pool drain is the only nonterminal retirement route.
pub(crate) fn aborted<M: Copy>(
    owner: Owner<M>,
    proof: &Quiesced,
) -> core::result::Result<Retired<M>, Owner<M>> {
    match owner {
        Owner::Packet(owner) => {
            if !proof.contains(owner.boot) {
                return Err(Owner::Packet(owner));
            }
            let mut original = owner.unmap();
            original.0.fenced = true;
            Ok(Retired {
                charge: *original.charge(),
                segment: None,
                terminal: None,
                completed: Some(original),
            })
        }
        Owner::Segment(mut segment) => {
            if !proof.contains(segment.aggregate().boot) {
                return Err(Owner::Segment(segment));
            }
            let aggregate = segment.extension().aggregate.clone();
            let index = segment.index();
            drop(segment.extension_mut().extension.take());
            let result = {
                let mut state = aggregate.state.lock();
                let Some(state) = state.as_mut() else {
                    return Err(Owner::Segment(segment));
                };
                state.drain_quiesced(proof, segment, drop)
            };
            match result {
                Ok(completed) => Ok(Retired {
                    charge: aggregate.charge,
                    segment: Some(index),
                    terminal: None,
                    completed: completed.and_then(Completed::aggregate),
                }),
                Err(error) => Err(Owner::Segment(error.owner)),
            }
        }
    }
}

/// Unpublished aggregate retaining all extension and shared packet maps.
/// The producer lease remains live through failed publication and retry.
pub(crate) struct PreparedTso<M> {
    entries: KVec<Submission<Owner<M>>>,
    aggregate: AggregateCell<M>,
    boot: BootIdentity,
    qualified: tx_bank::Qualified,
    activity: Option<
        wireless_ath12k::platform_lifecycle::NotifiedActivity<super::datapath::ProducerGate>,
    >,
}

impl<M: Copy> PreparedTso<M> {
    pub(crate) const fn route(&self) -> tx_bank::Route {
        self.qualified.route()
    }

    pub(crate) fn cancel(mut self) -> Option<(Skb, Charge<M>)> {
        self.entries.clear();
        let aggregate = {
            let mut state = self.aggregate.state.lock();
            if state.as_ref()?.remaining().is_some() {
                return None;
            }
            state.take()?
        };
        aggregate.cancel().ok()?.complete().map(|original| {
            let (packet, charge, _, _) = original.into_parts();
            (packet, charge)
        })
    }
}

impl Device {
    fn serial(&self) -> Result<NonZeroU64> {
        let previous = self
            .serial
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .map_err(|_| EOVERFLOW)?;
        NonZeroU64::new(previous + 1).ok_or(EOVERFLOW)
    }

    fn copied_header(
        &self,
        packet: &Skb,
        shape: &Shape,
        end: u16,
    ) -> Result<(streaming::Tx, tcl::Buffer)> {
        let padded = end
            .checked_add(7)
            .map(|value| value & !7)
            .and_then(NonZeroU16::new)
            .ok_or(EOVERFLOW)?;
        let offset = padded.get() - end;
        // SAFETY: the previous streaming head map was dropped before
        // entering this helper; Shape was read from this same skb.
        let bytes = unsafe { head(packet, shape.head) }?
            .get(..usize::from(end))
            .ok_or(EINVAL)?;
        let owner = streaming::Tx::prepare(self.dma.clone(), padded, |target| {
            let (padding, header) = target.split_at_mut(usize::from(offset));
            padding.fill(0);
            header.copy_from_slice(bytes);
            Ok(())
        })?;
        let mapping = Mapping::new(owner.window().address(), NonZeroU32::from(padded))
            .map_err(|_| EOVERFLOW)?;
        let header = mapping
            .buffer(u32::from(offset), NonZeroU16::new(end).ok_or(EINVAL)?)
            .map_err(|_| EINVAL)?;
        if !(header.address() + u64::from(header.length())).is_multiple_of(8) {
            return Err(EINVAL);
        }
        Ok((owner.into_owner(), header))
    }

    /// Preflight the actual Linux skb without changing its ownership.
    /// Copy only a header whose DMA end cannot meet the hardware alignment.
    pub(super) fn prepare_tso<M: Copy>(
        &self,
        activity: wireless_ath12k::platform_lifecycle::NotifiedActivity<
            super::datapath::ProducerGate,
        >,
        input: &mut Option<Skb>,
        context: M,
        route: tx_bank::Route,
        metadata: tx_bank::Packet,
        dynamic: Option<wireless_ath12k::sawf::dynamic_owner::Selection>,
    ) -> Result<PreparedTso<M>> {
        if route.config().format() != wireless_ath12k::wmi_vdev::DataFormat::Ethernet {
            return Err(unsupported());
        }
        let qualified = match dynamic {
            Some(selection) => self.banks.qualify_dynamic(route, metadata, selection),
            None => self.banks.qualify(route, metadata),
        }
        .map_err(|_| EINVAL)?;
        let policy = qualified.policy();
        let packet = input.as_ref().ok_or(EINVAL)?;
        let shape = Shape::read(packet)?;
        let metadata = GsoMetadata::read(packet, &shape)?;
        if policy.to_firmware || policy.checksums == Checksums::default() {
            return Err(unsupported());
        }
        let mut lengths = KVec::with_capacity(shape.count, GFP_ATOMIC)?;
        for _ in 0..shape.count {
            lengths.push(0, GFP_ATOMIC)?;
        }
        shape.fragments(packet, lengths.as_mut_slice())?;
        let admission = tso_admission::Admission::new(
            // SAFETY: still in pre-DMA admission, exact skb head length.
            unsafe { head(packet, shape.head) }?,
            lengths.as_slice(),
            metadata,
            tso_admission::Limits {
                ring_entries: self.ring_entries,
                header_capacity: HEADER_CAPACITY,
            },
        )
        .map_err(|_| unsupported())?;
        let end = admission.headers().end;
        let count = NonZeroU16::new(admission.segments()).ok_or(EINVAL)?;
        let total = NonZeroU32::new(shape.total).ok_or(EINVAL)?;
        let mut maps = KVec::with_capacity(shape.count + 1, GFP_ATOMIC)?;
        let mut geometry = KVec::with_capacity(shape.count + 1, GFP_ATOMIC)?;
        let mut entries = KVec::with_capacity(usize::from(count.get()), GFP_ATOMIC)?;
        let identity = tx_aggregate::Identity {
            boot: self.boot,
            serial: self.serial()?,
        };
        let charge = Charge {
            context,
            bytes: total,
            link: route.link(),
        };
        let cell: AggregateCell<M> = Arc::pin_init(
            pin_init!(AggregateOwner {
                charge,
                state <- Lock::new(None,kernel::c_str!("wireless-redox-tso"),kernel::static_lock_class!()),
            }),
            GFP_ATOMIC,
        )?;

        // The first map may have a different alignment from the CPU
        // pointer. Never read or copy bytes until that map is unmapped.
        let mut header_owner = None;
        let head_bytes = NonZeroU32::new(shape.head).ok_or(EINVAL)?;
        let mut head_map = Single::map(&self.dma, packet, 0, head_bytes)?;
        let mut head_wire = head_map.raw.wire()?;
        let header_bytes = NonZeroU16::new(end).ok_or(EINVAL)?;
        let mut header = head_wire.buffer(0, header_bytes).map_err(|_| EINVAL)?;
        if !(header.address() + u64::from(header.length())).is_multiple_of(8) {
            drop(head_map);
            let (owner, copied) = self.copied_header(packet, &shape, end)?;
            header_owner = Some(owner);
            header = copied;
            head_map = Single::map(&self.dma, packet, 0, head_bytes)?;
            head_wire = head_map.raw.wire()?;
        }
        geometry.push(head_wire, GFP_ATOMIC)?;
        maps.push(head_map, GFP_ATOMIC)?;
        for (index, &bytes) in lengths.iter().enumerate() {
            let map = Single::map(
                &self.dma,
                packet,
                index + 1,
                NonZeroU32::new(bytes).ok_or(EINVAL)?,
            )?;
            geometry.push(map.raw.wire()?, GFP_ATOMIC)?;
            maps.push(map, GFP_ATOMIC)?;
        }
        let plan = admission
            .mapped_plan(geometry.as_slice(), header)
            .map_err(|_| EINVAL)?;
        let mut aggregate = Aggregate::new(
            identity,
            count,
            Shared {
                header: header_owner,
                mappings: maps,
                original: None,
            },
        );
        for segment in plan.segments() {
            let segment = segment.map_err(|_| EINVAL)?;
            let bytes = segment.descriptor;
            let size = NonZeroU16::new(tcl::EXTENSION_BYTES_U16).ok_or(EINVAL)?;
            let extension = streaming::Tx::prepare(self.dma.clone(), size, |target| {
                target.copy_from_slice(&bytes);
                Ok(())
            })?;
            let window = extension.window();
            let mapping =
                Mapping::new(window.address(), NonZeroU32::from(size)).map_err(|_| EOVERFLOW)?;
            let buffer = CommandBuffer::Extension(mapping.buffer(0, size).map_err(|_| EINVAL)?);
            let command = policy.command(0, buffer).map_err(|_| EINVAL)?;
            let owner = aggregate
                .segment(SegmentDma {
                    extension: Some(extension.into_owner()),
                    aggregate: cell.clone(),
                })
                .map_err(|_| EIO)?;
            entries.push(Submission::new(Owner::Segment(owner), command), GFP_ATOMIC)?;
        }
        if entries.len() != usize::from(count.get()) {
            return Err(EIO);
        }
        // All allocation, encoding, and token issuance is finished before
        // taking the original skb. Failures above never consume input.
        let storage = CompletionStorage::allocate()?;
        let shared = aggregate.prepared_mut().ok_or(EIO)?;
        shared.original = Some(storage.initialize(input.take().ok_or(EINVAL)?, charge));
        *cell.state.lock() = Some(aggregate);
        Ok(PreparedTso {
            entries,
            aggregate: cell,
            boot: self.boot,
            qualified,
            activity: Some(activity),
        })
    }
}

impl Tcl {
    /// Atomically submit all segments or leave every extension and the
    /// shared owner prepared for a retry on any of the four TCL rings.
    pub(crate) fn submit_tso<M: Copy>(
        &mut self,
        owners: &mut packets::Tx<Owner<M>>,
        prepared: &mut PreparedTso<M>,
        account: impl FnOnce(Charge<M>, &[Submission<Owner<M>>]),
    ) -> Result<u32> {
        if prepared.boot != self.boot || owners.boot() != self.boot {
            return Err(EINVAL);
        }
        let ring = self.ring.as_mut().ok_or(EINVAL)?;
        let pool = owners.pool(u16::from(self.index))?;
        ring.refresh().map_err(|_| EIO)?;
        ring.reclaim_consumed();
        let manager = wireless_ath12k::release_layout::WAVE7
            .tx(self.index)
            .map_err(|_| EINVAL)?
            .manager;
        for entry in prepared.entries.as_mut_slice() {
            let command = tcl::Command {
                return_manager: manager,
                ..entry.command()
            };
            if !entry.replace_command(command) {
                return Err(EINVAL);
            }
        }
        let result = {
            let mut aggregate = prepared.aggregate.state.lock();
            let aggregate = aggregate.as_mut().ok_or(EINVAL)?;
            aggregate.submit(
                pool,
                ring,
                prepared.entries.as_mut_slice(),
                |io, slot, bytes| io.write(slot, 0, bytes),
                |entries| account(prepared.aggregate.charge, entries),
            )
        };
        match result {
            Ok(count) => {
                drop(prepared.activity.take());
                Ok(count)
            }
            Err(tx_aggregate::SubmitError::Tx(
                SubmitError::RingFull
                | SubmitError::RingBusy
                | SubmitError::Pool(cookie_pool::Error::Exhausted),
            )) => Err(EBUSY),
            Err(_) => Err(EIO),
        }
    }
}
