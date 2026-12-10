// SPDX-License-Identifier: GPL-2.0-only
//! QCN6432 PPE direct-switch DMA and virtual-port ownership.
//!
//! The descriptor field layouts follow pinned backports-7.2
//! `ath12k/wifi7/hal_desc.h`. VP and routing layouts are recovered from
//! Wave 7 stock 067 host code; see qualification feature 243.
//! No platform backend or Linux offload admission is implied by these
//! contracts. Failed/uncertain operations close admission, retaining DMA
//! and port owners until a fence covering *both* hardware engines.

use core::mem::ManuallyDrop;
use core::num::NonZeroU64;

use crate::{
    cookie_pool::{self, Identity, Layout, Pool, ReservationError, ReserveError, Storage},
    platform_lifecycle::Quiesced,
    srng::Geometry,
    srng_hw::DmaRegion,
    transport::{BootIdentity, VifTarget},
    tx_owner::Retirement,
    wbm::Terminal,
    wmi_peer::Target,
};

/// QCN6432 local TCL virtual-port table extent.
pub const VP_COUNT: usize = 32;
/// QCN6432 AST override search-index register extent.
pub const SEARCH_COUNT: usize = 8;
/// Peer PPE direct-switch route command including its WMI header.
pub const PEER_ROUTE_BYTES: usize = 36;
/// The two direct-switch data rings have two-word entries.
pub const DIRECT_BYTES: u32 = 8;
/// The PPE-specific WBM release ring uses the shared WBM TX layout.
pub const RELEASE_BYTES: u32 = 32;

const DMA_LIMIT: u64 = 1 << 32;

/// Wire, ownership or lifecycle validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Ring geometry, DMA mapping or pointer is invalid.
    Geometry,
    /// Descriptor or firmware field is invalid.
    Wire,
    /// Identity does not name this boot or live VP incarnation.
    Identity,
    /// No local virtual-port or search register is available.
    Full,
    /// Host incarnation serial space is exhausted.
    Exhausted,
    /// The operation cannot run in the current phase.
    Phase,
    /// The original resource input is absent.
    Missing,
    /// Retained VP slot storage or TX pool is not vacant.
    Storage,
}

fn direct_extent(region: DmaRegion) -> bool {
    region.address() + u64::from(region.bytes()) <= DMA_LIMIT
}

/// REO-to-PPE descriptor. Flags occupy the three top bits of info0.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReoToPpe {
    /// 32-bit shared DMA buffer address.
    pub address: u32,
    /// Valid data length.
    pub length: u16,
    /// Offset from the start of the buffer.
    pub offset: u8,
    /// Hardware buffer-pool identifier (five bits).
    pub pool: u8,
    /// Preheader, TSO, and continuation, in that bit order.
    pub flags: u8,
}

impl ReoToPpe {
    /// Encode the two little-endian descriptor words.
    /// # Errors
    /// Pool or flags cannot be represented.
    pub fn encode(self) -> Result<[u8; 8], Error> {
        if self.pool >= 32 || self.flags >= 8 {
            return Err(Error::Wire);
        }
        let info = u32::from(self.length)
            | u32::from(self.offset) << 16
            | u32::from(self.pool) << 24
            | u32::from(self.flags) << 29;
        Ok(encode_words(self.address, info))
    }

    /// Parse one complete descriptor, independent of packet ownership.
    /// # Errors
    /// The record is truncated.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (address, info) = decode_words(bytes)?;
        Ok(Self {
            address,
            length: (info & 0xffff) as u16,
            offset: ((info >> 16) & 255) as u8,
            pool: ((info >> 24) & 31) as u8,
            flags: (info >> 29) as u8,
        })
    }

    /// Check the data window against the exact shared DMA buffer mapping.
    /// # Errors
    /// Wrong address, empty data or out-of-mapping data window.
    pub fn data(self, region: DmaRegion) -> Result<DmaRegion, Error> {
        if !direct_extent(region) || region.address() != u64::from(self.address) {
            return Err(Error::Geometry);
        }
        region
            .slice(u32::from(self.offset), u32::from(self.length))
            .map_err(|_| Error::Geometry)
    }
}

/// PPE-to-TCL descriptor. No upper DMA-address word exists in this layout.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PpeToTcl {
    /// 32-bit shared DMA buffer address.
    pub address: u32,
    /// Data length (14 bits).
    pub length: u16,
    /// L4 and L3 checksum statuses, respectively.
    pub checksums: u8,
    /// PPE port identifier (four bits).
    pub port: u8,
    /// QDISC, multicast, continuation and valid toggle, respectively.
    pub flags: u8,
}

impl PpeToTcl {
    /// Encode one descriptor, with reserved bits zero.
    /// # Errors
    /// Length, checksum status, port or flags exceed their fields.
    pub fn encode(self) -> Result<[u8; 8], Error> {
        if self.length >= 1 << 14 || self.checksums >= 4 || self.port >= 16 || self.flags >= 16 {
            return Err(Error::Wire);
        }
        let info = u32::from(self.length)
            | u32::from(self.checksums) << 14
            | u32::from(self.port) << 24
            | u32::from(self.flags) << 28;
        Ok(encode_words(self.address, info))
    }

    /// Parse one complete descriptor, rejecting reserved bits.
    /// # Errors
    /// Short record or nonzero bits 16 through 23.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (address, info) = decode_words(bytes)?;
        if info & 0x00ff_0000 != 0 {
            return Err(Error::Wire);
        }
        Ok(Self {
            address,
            length: (info & 0x3fff) as u16,
            checksums: ((info >> 14) & 3) as u8,
            port: ((info >> 24) & 15) as u8,
            flags: (info >> 28) as u8,
        })
    }

    /// Validate a DMA buffer against the mapped address and data length.
    /// # Errors
    /// Wrong address, empty data or data outside the mapping.
    pub fn data(self, region: DmaRegion) -> Result<DmaRegion, Error> {
        if !direct_extent(region) || region.address() != u64::from(self.address) {
            return Err(Error::Geometry);
        }
        region
            .slice(0, u32::from(self.length))
            .map_err(|_| Error::Geometry)
    }
}

fn encode_words(address: u32, info: u32) -> [u8; 8] {
    let mut bytes = [0; 8];
    bytes[..4].copy_from_slice(&address.to_le_bytes());
    bytes[4..].copy_from_slice(&info.to_le_bytes());
    bytes
}

fn decode_words(bytes: &[u8]) -> Result<(u32, u32), Error> {
    let (a, rest) = bytes.split_first_chunk::<4>().ok_or(Error::Wire)?;
    let b = rest.first_chunk::<4>().ok_or(Error::Wire)?;
    Ok((u32::from_le_bytes(*a), u32::from_le_bytes(*b)))
}

/// One qualified direct ring allocation, with a matching address in the
/// WLAN and PPE DMA domains. The platform must establish both mappings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ring {
    region: DmaRegion,
    geometry: Geometry,
}

impl Ring {
    /// Validate the two actual DMA mappings of one direct-switch ring.
    /// # Errors
    /// Different addresses/extents, out-of-domain address or invalid geometry.
    pub fn shared(wlan: DmaRegion, ppe: DmaRegion, entries: u16) -> Result<Self, Error> {
        if wlan != ppe || !direct_extent(wlan) {
            return Err(Error::Geometry);
        }
        Self::new(wlan, entries, DIRECT_BYTES)
    }

    /// Validate the WLAN-owned WBM release ring's extent.
    /// # Errors
    /// Incorrect ring extent or geometry.
    pub fn release(region: DmaRegion, entries: u16) -> Result<Self, Error> {
        Self::new(region, entries, RELEASE_BYTES)
    }

    fn new(region: DmaRegion, entries: u16, stride: u32) -> Result<Self, Error> {
        let geometry = Geometry::new(u32::from(entries), stride).map_err(|_| Error::Geometry)?;
        if region.bytes() != geometry.words() * 4 || !region.address().is_multiple_of(8) {
            return Err(Error::Geometry);
        }
        Ok(Self { region, geometry })
    }

    /// Exact mapped extent.
    #[must_use = "retain the qualified DMA extent"]
    pub const fn region(self) -> DmaRegion {
        self.region
    }

    /// Shared SRNG geometry.
    #[must_use = "use the physical ring geometry for pointer validation"]
    pub const fn geometry(self) -> Geometry {
        self.geometry
    }

    /// Convert a PPE descriptor index into a WLAN SRNG word offset.
    /// # Errors
    /// The index lies outside the ring.
    pub fn words(self, index: u16) -> Result<u32, Error> {
        let index = u32::from(index);
        if index >= self.geometry.entries() {
            return Err(Error::Geometry);
        }
        Ok(index * self.geometry.stride_words())
    }

    /// Convert an observed WLAN word offset into a PPE descriptor index.
    /// # Errors
    /// Out of range or not aligned to a descriptor.
    pub fn index(self, words: u32) -> Result<u16, Error> {
        if words >= self.geometry.words() || !words.is_multiple_of(self.geometry.stride_words()) {
            return Err(Error::Geometry);
        }
        u16::try_from(words / self.geometry.stride_words()).map_err(|_| Error::Geometry)
    }
}

/// The three non-aliasing ring resources for a direct-switch instance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rings {
    reo: Ring,
    tcl: Ring,
    release: Ring,
}

impl Rings {
    /// Validate ring roles and ensure independently owned allocations do not alias.
    /// # Errors
    /// Incorrect strides or overlapping extents.
    pub const fn new(reo: Ring, tcl: Ring, release: Ring) -> Result<Self, Error> {
        if reo.geometry.stride_words() != 2
            || tcl.geometry.stride_words() != 2
            || release.geometry.stride_words() != 8
            || reo.region.overlaps(tcl.region)
            || reo.region.overlaps(release.region)
            || tcl.region.overlaps(release.region)
        {
            return Err(Error::Geometry);
        }
        Ok(Self { reo, tcl, release })
    }

    /// REO producer / PPE consumer ring.
    #[must_use = "retain the qualified ring resource"]
    pub const fn reo(self) -> Ring {
        self.reo
    }

    /// PPE producer / TCL consumer ring.
    #[must_use = "retain the qualified ring resource"]
    pub const fn tcl(self) -> Ring {
        self.tcl
    }

    /// WBM release ring.
    #[must_use = "retain the qualified ring resource"]
    pub const fn wbm(self) -> Ring {
        self.release
    }
}

/// Initial PPE registration reply, in descriptor indices rather than words.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InitialIndices {
    /// PPE-to-TCL producer.
    pub tcl_head: u16,
    /// REO-to-PPE consumer.
    pub reo_tail: u16,
}

/// Virtual-port profile fields proved by stock host packing.
/// The two selectors retain their wire widths; the caller qualifies their
/// mapping to its VDEV and bank configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Profile {
    /// Low two bits of the second VP word byte.
    pub selector_low: u8,
    /// Upper six bits of the second VP word byte.
    pub selector_high: u8,
    /// Three profile flags, in order of VP word bits 27 through 29.
    pub flags: u8,
    /// Reserve an exclusive AST search register for this profile.
    pub search: bool,
}

impl Profile {
    fn validate(self, vif: VifTarget) -> Result<(), Error> {
        if self.selector_low >= 4
            || self.selector_high >= 64
            || self.flags >= 8
            || u8::try_from(vif.vdev).is_err()
        {
            return Err(Error::Wire);
        }
        Ok(())
    }

    /// Encode the exact VP register word.
    /// # Errors
    /// A selector, flag, VDEV or assigned search index is invalid.
    pub fn word(self, vif: VifTarget, ppe_vp: u8, search: Option<u8>) -> Result<u32, Error> {
        self.validate(vif)?;
        if self.search != search.is_some() || search.is_some_and(|s| usize::from(s) >= SEARCH_COUNT)
        {
            return Err(Error::Wire);
        }
        Ok(u32::from(ppe_vp)
            | u32::from(self.selector_low) << 8
            | u32::from(self.selector_high) << 10
            | vif.vdev << 16
            | u32::from(search.unwrap_or(0)) << 24
            | u32::from(self.flags) << 27)
    }
}

/// Stock peer-route mode encoding. The two enabled variants correspond to
/// the flow-tag branch in the stock default-routing caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum RouteMode {
    /// Ordinary WLAN path, not PPE direct switching.
    Ordinary = 0,
    /// Direct switching with the caller's RX flow tagging disabled.
    EnabledWithoutFlowTag = 1,
    /// Direct switching with the caller's RX flow tagging enabled.
    EnabledWithFlowTag = 2,
}

/// Peer route WMI request. Encoding does not authorize or send the command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RouteRequest {
    /// Exact peer VIF and link address.
    pub target: Target,
    /// Routing mode.
    pub mode: RouteMode,
    /// Stock service-code field.
    pub service_code: u16,
    /// Stock priority-valid selector.
    pub priority_valid: bool,
    /// Stock source information field.
    pub source_info: u16,
}

impl RouteRequest {
    /// Encode command 0x601f with fixed TLV 0x3ea/28, including WMI header.
    /// # Errors
    /// Invalid link address or VDEV not representable by the stock interface.
    pub fn encode(self) -> Result<[u8; PEER_ROUTE_BYTES], Error> {
        let address = self.target.address;
        if address == [0; 6] || address[0] & 1 != 0 || u8::try_from(self.target.vif.vdev).is_err() {
            return Err(Error::Wire);
        }
        let words = [
            0x601f,
            0x03ea_001c,
            u32::from_le_bytes([address[0], address[1], address[2], address[3]]),
            u32::from(u16::from_le_bytes([address[4], address[5]])),
            self.mode as u32,
            u32::from(self.service_code),
            u32::from(self.priority_valid),
            u32::from(self.source_info),
            self.target.vif.vdev,
        ];
        let mut bytes = [0; PEER_ROUTE_BYTES];
        for (out, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            out.copy_from_slice(&word.to_le_bytes());
        }
        Ok(bytes)
    }
}

/// Unique host identity for a reserved local VP. The hardware table index
/// is not by itself a reusable host handle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Port {
    vif: VifTarget,
    instance: NonZeroU64,
    serial: NonZeroU64,
    index: u8,
    ppe_vp: u8,
    search: Option<u8>,
}

impl Port {
    /// Bound VIF incarnation.
    #[must_use = "preserve the exact VIF incarnation"]
    pub const fn vif(self) -> VifTarget {
        self.vif
    }
    /// Local hardware table slot (not the external PPE VP number).
    #[must_use = "program only the allocated resource identity"]
    pub const fn index(self) -> u8 {
        self.index
    }
    /// External PPE VP number.
    #[must_use = "program only the allocated resource identity"]
    pub const fn ppe_vp(self) -> u8 {
        self.ppe_vp
    }
    /// Exclusive search register, if reserved.
    #[must_use = "program only the allocated resource identity"]
    pub const fn search(self) -> Option<u8> {
        self.search
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PortState {
    port: Port,
    draining: bool,
    outstanding: u32,
    cleaning: u32,
}

/// One caller-allocated local VP table slot. Allocation belongs to the
/// original process-context platform owner, not the kernel call stack.
#[derive(Debug, Default)]
pub struct PortSlot(Option<PortState>);

impl PortSlot {
    /// Vacant local VP storage.
    #[must_use]
    pub const fn vacant() -> Self {
        Self(None)
    }
}

/// Retained VP table storage. The extent must be exactly `VP_COUNT`.
pub trait PortStorage: AsRef<[PortSlot]> + AsMut<[PortSlot]> {}

impl<P: AsRef<[PortSlot]> + AsMut<[PortSlot]>> PortStorage for P {}

/// Lifecycle of an exclusive direct-switch instance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// Resources have never been registered or exposed to hardware.
    Private,
    /// Stopped before exposing any resources to hardware.
    Closed,
    /// Both engines registered and started.
    Running,
    /// Admission closed; completion/drain work may remain.
    Stopping,
    /// Hardware operation failed or had an ambiguous outcome.
    Faulted,
    /// Both engines and producer callbacks are fenced. The backend still
    /// retains all registrations, mappings and virtual-port resources.
    Fenced,
}

/// Failure to make a direct-switch operation effective. On a backend
/// failure the caller must use the ordinary WLAN path and initiate recovery.
#[derive(Debug, Eq, PartialEq)]
pub enum OperationError<E> {
    /// Local admission or field validation failure.
    Local(Error),
    /// Backend failure; DMA ownership is retained.
    Backend(E),
    /// Invalid terminal ownership; DMA is retained for recovery.
    Completion(cookie_pool::Error),
}

impl<E> From<Error> for OperationError<E> {
    fn from(error: Error) -> Self {
        Self::Local(error)
    }
}

/// Exclusive platform owner of the actual WLAN/PPE ring mappings, pointer
/// access, external virtual ports and any uncertain partial registrations.
///
/// The implementation must serialize operations with its hardware callbacks.
/// No implementation may release a shared allocation merely because the
/// WLAN-side producer is stopped. Errors may be ambiguous: the backend
/// must retain every partially allocated or programmed resource until the
/// relevant drain or full fence. All control operations are outside the
/// packet hot path.
pub trait Backend {
    /// Platform operation error.
    type Error;

    /// WLAN boot qualified by the platform mapping owner.
    fn boot(&self) -> BootIdentity;

    /// Exact ring mappings held by this backend.
    fn rings(&self) -> Rings;

    /// Dedicated cookie range registered for the original PPE release ring.
    fn tx_binding(&self) -> TxBinding;

    /// Register the two shared rings and return PPE's initial indices.
    /// # Errors
    /// Registration failed or could not be confirmed.
    fn register(&mut self) -> Result<InitialIndices, Self::Error>;

    /// Install the initial pointers with proper DMA ordering and start both
    /// sides; the provided values are SRNG word offsets.
    /// # Errors
    /// Initialization/start failed or could not be confirmed.
    fn start(&mut self, tcl_head: u32, reo_tail: u32) -> Result<(), Self::Error>;

    /// Allocate an external PPE VP for the exact VIF.
    /// # Errors
    /// Allocation failed ambiguously; any such allocation stays owned by the backend.
    /// A clean resource shortage returns Ok(None) without changing ownership.
    fn allocate_port(&mut self, vif: VifTarget) -> Result<Option<u8>, Self::Error>;

    /// Program the local VP and any assigned search register. Does not
    /// enable peer forwarding or authorize policy bypass.
    /// # Errors
    /// Programming failed or could not be confirmed.
    fn install_port(&mut self, port: Port, word: u32) -> Result<(), Self::Error>;

    /// Close all ingress steering for this port and begin draining it.
    /// # Errors
    /// Route disablement failed or could not be confirmed.
    fn disable_port(&mut self, port: Port) -> Result<(), Self::Error>;

    /// Check that all ingress, pending DMA and deferred callbacks for this
    /// port have drained; only then may its hardware identities be reused.
    /// # Errors
    /// Drain failed or could not be confirmed.
    fn port_drained(&mut self, port: Port) -> Result<bool, Self::Error>;

    /// Clear the local VP/search programming and release the external VP.
    /// Called only after port drain; release failure keeps the slot reserved.
    /// # Errors
    /// Release failed or could not be confirmed.
    fn release_port(&mut self, port: Port) -> Result<(), Self::Error>;

    /// Acquire a terminal from the original PPE WBM release ring and its
    /// registered conversion directory. Never source ordinary WLAN rings.
    /// Return None only after all available release entries have been
    /// consumed, including any nonterminal observations. The backend
    /// retains diagnostics and implements the required DMA read ordering.
    /// # Errors
    /// Release ring or cookie resolution could not be confirmed.
    fn next_terminal(&mut self) -> Result<Option<Terminal>, Self::Error>;

    /// Close both producers, including all partially registered resources.
    /// Must be safe and idempotent after a failed register/start/stop.
    /// # Errors
    /// Stop failed or could not be confirmed.
    fn stop(&mut self) -> Result<(), Self::Error>;

    /// Check the complete two-engine DMA/callback fence.
    /// A true result guarantees no further hardware or producer callback
    /// access. Retain all registrations, mappings and VP/search resources:
    /// previously transferred packet owners can still be in host cleanup.
    /// # Errors
    /// Fence failed or could not be confirmed.
    fn fenced(&mut self) -> Result<bool, Self::Error>;

    /// Release remaining registrations, VP/search resources and platform
    /// ownership only after the two-engine fence and all packet cleanup.
    /// Must be safe to retry after an ambiguous partial release, and must
    /// not restart producers.
    /// # Errors
    /// Resource release failed or could not be confirmed.
    fn release_all(&mut self) -> Result<(), Self::Error>;
}

/// Exact dedicated TX conversion range from the platform inventory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxBinding {
    /// Original conversion layout.
    pub layout: Layout,
    /// Dedicated pool index within that layout.
    pub index: u16,
}

/// Dedicated original PPE TX pool and its retained capacity.
///
/// Cookie storage is created once through the common pool geometry. A
/// reset-retired pool cannot be adopted by a later direct-switch instance.
#[derive(Debug)]
pub struct TxPool<T, S: Storage<TxBuffer<T>>> {
    pool: Pool<TxBuffer<T>, S>,
    binding: TxBinding,
    capacity: usize,
    reset_retired: bool,
}

impl<T, S: Storage<TxBuffer<T>>> TxPool<T, S> {
    /// Initialize the dedicated pool using the original conversion layout.
    ///
    /// # Errors
    /// Invalid storage, pool range or occupied owner.
    pub fn new(
        boot: BootIdentity,
        binding: TxBinding,
        storage: &mut Option<S>,
    ) -> Result<Self, cookie_pool::Error> {
        Ok(Self {
            pool: Pool::new(boot, binding.layout, binding.index, storage)?,
            binding,
            capacity: binding.layout.slots_per_pool(),
            reset_retired: false,
        })
    }

    /// Available original descriptor slots.
    #[must_use]
    pub const fn free(&self) -> usize {
        self.pool.free()
    }

    const fn empty(&self) -> bool {
        self.free() == self.capacity
    }
}

/// Original retained backend, pool and VP inventory, returned together
/// only after both hardware and host ownership have been retired.
#[derive(Debug)]
pub struct Retired<B, T, S: Storage<TxBuffer<T>>, P: PortStorage> {
    /// Original platform mapping owner.
    pub backend: B,
    /// Original cookie pool; a reset-retired pool cannot be reused.
    pub tx: TxPool<T, S>,
    /// Original vacant VP table.
    pub ports: P,
}

/// Device-scoped direct-switch owner with exactly one dedicated TX pool.
///
/// Dropping an exposed owner deliberately cannot release its live DMA
/// mappings. Retire explicitly after fencing and joining packet owners.
#[derive(Debug)]
pub struct Owner<B, T, S: Storage<TxBuffer<T>>, P: PortStorage> {
    backend: Option<ManuallyDrop<B>>,
    tx: Option<ManuallyDrop<TxPool<T, S>>>,
    boot: BootIdentity,
    instance: NonZeroU64,
    rings: Rings,
    ports: Option<P>,
    serial: u64,
    phase: Phase,
}

impl<B: Backend, T, S: Storage<TxBuffer<T>>, P: PortStorage> Owner<B, T, S, P> {
    /// Adopt exactly one original dedicated pool and caller-allocated VP
    /// table. The platform supplies a nonrepeating instance generation.
    /// Reject mismatched resources without taking any of their ownership.
    ///
    /// # Errors
    /// Absent, foreign-boot, occupied or reset-retired resource.
    pub fn new(
        boot: BootIdentity,
        instance: NonZeroU64,
        input: &mut Option<B>,
        tx: &mut Option<TxPool<T, S>>,
        ports: &mut Option<P>,
    ) -> Result<Self, Error> {
        let backend = input.as_ref().ok_or(Error::Missing)?;
        let pool = tx.as_ref().ok_or(Error::Missing)?;
        let slots = ports.as_ref().ok_or(Error::Missing)?.as_ref();
        if backend.boot() != boot
            || pool.pool.boot_identity() != boot
            || backend.tx_binding() != pool.binding
        {
            return Err(Error::Identity);
        }
        if pool.reset_retired
            || !pool.empty()
            || slots.len() != VP_COUNT
            || slots.iter().any(|slot| slot.0.is_some())
        {
            return Err(Error::Storage);
        }
        let rings = backend.rings();
        Ok(Self {
            backend: input.take().map(ManuallyDrop::new),
            tx: tx.take().map(ManuallyDrop::new),
            boot,
            instance,
            rings,
            ports: ports.take(),
            serial: 0,
            phase: Phase::Private,
        })
    }

    fn ports(&self) -> &[PortSlot] {
        self.ports.as_ref().map_or(&[], AsRef::as_ref)
    }

    fn ports_mut(&mut self) -> &mut [PortSlot] {
        self.ports.as_mut().map_or(&mut [], AsMut::as_mut)
    }

    fn packets_joined(&self) -> bool {
        self.tx.as_deref().is_some_and(TxPool::empty)
            && self
                .ports()
                .iter()
                .all(|slot| slot.0.is_none_or(|state| state.outstanding == 0))
    }

    /// Remaining capacity in the retained original TX pool.
    #[must_use]
    pub fn tx_free(&self) -> usize {
        self.tx.as_deref().map_or(0, TxPool::free)
    }

    /// Current admission phase.
    #[must_use = "observe the actual lifecycle state"]
    pub const fn phase(&self) -> Phase {
        self.phase
    }

    /// Ring geometry of this instance.
    #[must_use = "retain the qualified ring resource"]
    pub const fn rings(&self) -> Rings {
        self.rings
    }

    fn backend(&mut self) -> Result<&mut B, Error> {
        self.backend.as_deref_mut().ok_or(Error::Missing)
    }

    fn operation<R>(&mut self, result: Result<R, B::Error>) -> Result<R, OperationError<B::Error>> {
        result.map_err(|error| {
            self.phase = Phase::Faulted;
            OperationError::Backend(error)
        })
    }

    /// Register and start an instance once. Invalid registration replies
    /// are treated as partial registration and require a physical fence.
    /// # Errors
    /// Wrong phase, registration/start error or impossible initial pointer.
    pub fn start(&mut self) -> Result<(), OperationError<B::Error>> {
        if self.phase != Phase::Private {
            return Err(Error::Phase.into());
        }
        self.phase = Phase::Faulted;
        let reply = self.backend()?.register();
        let reply = self.operation(reply)?;
        let tcl = self.rings.tcl.words(reply.tcl_head)?;
        let reo = self.rings.reo.words(reply.reo_tail)?;
        let result = self.backend()?.start(tcl, reo);
        self.operation(result)?;
        self.phase = Phase::Running;
        Ok(())
    }

    /// Allocate and program a bounded VP/search resource, without enabling
    /// ingress routing. All rejected preflight requests are side-effect free.
    /// # Errors
    /// Wrong boot/phase, invalid fields, exhausted slots or backend failure.
    pub fn attach(
        &mut self,
        vif: VifTarget,
        profile: Profile,
    ) -> Result<Port, OperationError<B::Error>> {
        if self.phase != Phase::Running {
            return Err(Error::Phase.into());
        }
        if vif.radio.boot != self.boot {
            return Err(Error::Identity.into());
        }
        profile.validate(vif)?;
        let index = self
            .ports()
            .iter()
            .position(|slot| slot.0.is_none())
            .ok_or(Error::Full)?;
        let search = if profile.search {
            let slot = (0..SEARCH_COUNT)
                .find(|&slot| {
                    !self
                        .ports()
                        .iter()
                        .filter_map(|slot| slot.0.as_ref())
                        .any(|entry| entry.port.search == u8::try_from(slot).ok())
                })
                .ok_or(Error::Full)?;
            Some(u8::try_from(slot).map_err(|_| Error::Full)?)
        } else {
            None
        };
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        let index = u8::try_from(index).map_err(|_| Error::Full)?;
        let result = self.backend()?.allocate_port(vif);
        let ppe_vp = self.operation(result)?.ok_or(Error::Full)?;
        if self
            .ports()
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .any(|entry| entry.port.ppe_vp == ppe_vp)
        {
            self.phase = Phase::Faulted;
            return Err(Error::Identity.into());
        }
        let port = Port {
            vif,
            instance: self.instance,
            serial,
            index,
            ppe_vp,
            search,
        };
        self.serial = serial.get();
        self.ports_mut()[usize::from(index)].0 = Some(PortState {
            port,
            draining: true,
            outstanding: 0,
            cleaning: 0,
        });
        let word = profile.word(vif, ppe_vp, search)?;
        let result = self.backend()?.install_port(port, word);
        self.operation(result)?;
        self.ports_mut()[usize::from(index)].0 = Some(PortState {
            port,
            draining: false,
            outstanding: 0,
            cleaning: 0,
        });
        Ok(port)
    }

    /// Whether a port still names an installed resource. Linux policy and
    /// peer/key admission must additionally authorize any forwarding.
    #[must_use = "check the exact port incarnation before use"]
    pub fn available(&self, port: Port) -> bool {
        self.phase == Phase::Running
            && self
                .ports()
                .get(usize::from(port.index))
                .and_then(|slot| slot.0.as_ref())
                .is_some_and(|state| state.port == port && !state.draining)
    }

    /// Close local admission before asking the platform to disable routes.
    /// # Errors
    /// Stale port, wrong phase or ambiguous route disablement.
    pub fn detach(&mut self, port: Port) -> Result<(), OperationError<B::Error>> {
        if !self.available(port) {
            return Err(Error::Identity.into());
        }
        let entry = self.ports_mut()[usize::from(port.index)]
            .0
            .as_mut()
            .ok_or(Error::Identity)?;
        entry.draining = true;
        let result = self.backend()?.disable_port(port);
        self.operation(result)
    }

    /// Poll a draining VP and release its local and external resources only
    /// after a real port fence. Returns false while callbacks/DMA remain.
    /// # Errors
    /// Stale port, wrong phase, or ambiguous drain/release.
    pub fn poll_detach(&mut self, port: Port) -> Result<bool, OperationError<B::Error>> {
        if self.phase != Phase::Running {
            return Err(Error::Phase.into());
        }
        let index = usize::from(port.index);
        let state = self
            .ports()
            .get(index)
            .and_then(|slot| slot.0)
            .ok_or(Error::Identity)?;
        if state.port != port || !state.draining {
            return Err(Error::Identity.into());
        }
        let result = self.backend()?.port_drained(port);
        if !self.operation(result)? || state.outstanding != 0 {
            return Ok(false);
        }
        let result = self.backend()?.release_port(port);
        self.operation(result)?;
        self.ports_mut()[index].0 = None;
        Ok(true)
    }

    /// Close admission and start global producer shutdown. Retry after an
    /// ambiguous failure is allowed; successful retirement is never inferred.
    /// # Errors
    /// Wrong phase or stop failure.
    pub fn stop(&mut self) -> Result<(), OperationError<B::Error>> {
        match self.phase {
            Phase::Running | Phase::Faulted => {
                self.phase = Phase::Stopping;
                let result = self.backend()?.stop();
                self.operation(result)
            }
            Phase::Stopping | Phase::Fenced | Phase::Closed => Ok(()),
            Phase::Private => {
                self.phase = Phase::Closed;
                Ok(())
            }
        }
    }

    /// Observe global shutdown progress without releasing DMA early.
    /// # Errors
    /// Wrong phase or ambiguous fence.
    pub fn poll_fence(&mut self) -> Result<bool, OperationError<B::Error>> {
        match self.phase {
            Phase::Fenced | Phase::Closed => Ok(true),
            Phase::Stopping => {
                let result = self.backend()?.fenced();
                if self.operation(result)? {
                    // The hardware is fenced, but original packet cleanup
                    // and reset-drain accounting still name these ports.
                    self.phase = Phase::Fenced;
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            _ => Err(Error::Phase.into()),
        }
    }

    /// Recover the original retained resources only after both producers
    /// are fenced (or never exposed) and every TX owner has been returned.
    /// A failed platform release retains the owner and the physical fence
    /// for retry, without restarting any producer.
    ///
    /// # Errors
    /// Missing owner, active hardware, outstanding packet ownership or
    /// an incomplete platform resource release.
    pub fn retire(
        owner: &mut Option<Self>,
    ) -> Result<Retired<B, T, S, P>, OperationError<B::Error>> {
        let current = owner.as_mut().ok_or(Error::Missing)?;
        if !matches!(
            current.phase,
            Phase::Fenced | Phase::Private | Phase::Closed
        ) || !current.packets_joined()
        {
            return Err(Error::Phase.into());
        }
        // Never-exposed resources do not require platform release.
        if current.phase == Phase::Fenced {
            current
                .backend()?
                .release_all()
                .map_err(OperationError::Backend)?;
        }
        let mut current = owner.take().ok_or(Error::Missing)?;
        for slot in current.ports_mut() {
            slot.0 = None;
        }
        Ok(Retired {
            backend: current
                .backend
                .take()
                .map(ManuallyDrop::into_inner)
                .ok_or(Error::Missing)?,
            tx: current
                .tx
                .take()
                .map(ManuallyDrop::into_inner)
                .ok_or(Error::Missing)?,
            ports: current.ports.take().ok_or(Error::Missing)?,
        })
    }

    /// Lend a TX mapping to PPE. Publish the shared cookie owner before
    /// returning the address/cookie to the external descriptor callback.
    /// There is no externally held prepared token that could be published
    /// after detaching its VP. The caller must authorize the packet through
    /// the Linux policy and peer/key state before lending.
    /// # Errors
    /// Local rejection returns the original owner for the ordinary path.
    /// An inconsistent shared-pool transition retains its reservation and
    /// faults the instance; recover via the two-engine fence.
    pub fn lend_tx(&mut self, port: Port, buffer: TxBuffer<T>) -> Result<Lent, LendError<T>> {
        let reason = if port.vif.radio.boot != self.boot {
            Some(cookie_pool::Error::WrongBoot)
        } else if !self.available(port) || buffer.port != port {
            Some(cookie_pool::Error::OwnerUnavailable)
        } else if buffer.region != buffer.ppe_region
            || !direct_extent(buffer.region)
            || [
                self.rings.reo.region,
                self.rings.tcl.region,
                self.rings.release.region,
            ]
            .iter()
            .any(|ring| ring.overlaps(buffer.region))
        {
            Some(cookie_pool::Error::InvalidGeometry)
        } else {
            None
        };
        let address = u32::try_from(buffer.region.address());
        let Some(state) = self
            .ports
            .as_mut()
            .and_then(|slots| slots.as_mut().get_mut(usize::from(port.index)))
            .and_then(|slot| slot.0.as_mut())
        else {
            return Err(LendError::Rejected(ReserveError {
                reason: reason.unwrap_or(cookie_pool::Error::OwnerUnavailable),
                owner: buffer,
            }));
        };
        let (Ok(address), Some(outstanding), None) =
            (address, state.outstanding.checked_add(1), reason)
        else {
            return Err(LendError::Rejected(ReserveError {
                reason: reason.unwrap_or(cookie_pool::Error::Exhausted),
                owner: buffer,
            }));
        };
        let Some(tx) = self.tx.as_deref_mut() else {
            return Err(LendError::Rejected(ReserveError {
                reason: cookie_pool::Error::Inactive,
                owner: buffer,
            }));
        };
        let reservation = tx.pool.reserve(buffer).map_err(LendError::Rejected)?;
        // A reservation whose subsequent transition is uncertain is still
        // an original owner and must participate in reset drainage.
        state.outstanding = outstanding;
        let identity = match tx.pool.publish(reservation) {
            Ok(identity) => identity,
            Err(error) => {
                self.phase = Phase::Faulted;
                return Err(LendError::Uncertain(error));
            }
        };
        Ok(Lent { identity, address })
    }

    /// Acquire the next terminal only from the original PPE release-ring
    /// backend and transfer the exact retained TX owner. An inconsistent
    /// terminal closes admission and retains outstanding owners.
    ///
    /// # Errors
    /// Inactive ring, backend failure or invalid terminal ownership.
    pub fn poll_tx(&mut self) -> Result<Option<TxCompletion<T>>, OperationError<B::Error>> {
        if matches!(self.phase, Phase::Private | Phase::Closed | Phase::Fenced) {
            return Err(Error::Phase.into());
        }
        let result = self.backend()?.next_terminal();
        let Some(terminal) = self.operation(result)? else {
            return Ok(None);
        };
        let result = self.complete_tx(terminal);
        result
            .map(|retirement| Some(TxCompletion { retirement }))
            .map_err(|error| {
                self.phase = Phase::Faulted;
                OperationError::Completion(error)
            })
    }

    fn complete_tx(
        &mut self,
        terminal: Terminal,
    ) -> Result<Retirement<TxBuffer<T>>, cookie_pool::Error> {
        if terminal.boot() != self.boot {
            return Err(cookie_pool::Error::WrongBoot);
        }
        if terminal.completion().internal_error() {
            return Err(cookie_pool::Error::OwnerUnavailable);
        }
        let ports = self
            .ports
            .as_mut()
            .ok_or(cookie_pool::Error::Inactive)?
            .as_mut();
        let tx = self.tx.as_deref_mut().ok_or(cookie_pool::Error::Inactive)?;
        let retired = tx.pool.claim(terminal, |buffer| {
            let port = buffer.port;
            ports
                .get(usize::from(port.index))
                .and_then(|slot| slot.0.as_ref())
                .is_some_and(|entry| entry.port == port && entry.outstanding > entry.cleaning)
        })?;
        let port = retired.owner.port;
        // The serialized claim checked that the original count exceeds
        // the number already transferred to host cleanup.
        if let Some(state) = ports[usize::from(port.index)].0.as_mut() {
            state.cleaning += 1;
        }
        Ok(retired)
    }

    /// Join cleanup after the original packet owner has been released
    /// outside the pool lock. Foreign receipts remain with their caller.
    ///
    /// # Errors
    /// Absent or stale port/instance receipt.
    pub fn finish_tx(&mut self, receipt: &mut Option<TxCleaned>) -> Result<(), Error> {
        let cleaned = receipt.as_ref().ok_or(Error::Missing)?;
        let port = cleaned.port;
        let state = self
            .ports_mut()
            .get_mut(usize::from(port.index))
            .and_then(|slot| slot.0.as_mut())
            .filter(|state| {
                state.port == port && state.cleaning != 0 && state.outstanding >= state.cleaning
            })
            .ok_or(Error::Identity)?;
        state.cleaning -= 1;
        state.outstanding -= 1;
        *receipt = None;
        Ok(())
    }

    /// Drain the original dedicated TX pool only after the WLAN lifecycle
    /// proof and PPE fence both cover the original producers.
    ///
    /// # Errors
    /// Active PPE DMA, wrong WLAN boot or invalid retained pool storage.
    pub fn drain_tx(
        &mut self,
        proof: &Quiesced,
        deliver: impl FnMut(TxBuffer<T>),
    ) -> Result<(), cookie_pool::Error> {
        if self.phase != Phase::Fenced {
            return Err(cookie_pool::Error::Inactive);
        }
        if !proof.contains(self.boot) {
            return Err(cookie_pool::Error::WrongBoot);
        }
        let tx = self.tx.as_deref_mut().ok_or(cookie_pool::Error::Inactive)?;
        let ports = self
            .ports
            .as_mut()
            .ok_or(cookie_pool::Error::Inactive)?
            .as_mut();
        let mut deliver = deliver;
        let mut mismatch = false;
        tx.reset_retired = true;
        tx.pool.drain_all(proof, |buffer| {
            let port = buffer.port;
            let state = ports
                .get_mut(usize::from(port.index))
                .and_then(|slot| slot.0.as_mut())
                .filter(|state| state.port == port && state.outstanding > state.cleaning);
            deliver(buffer);
            if let Some(state) = state {
                state.outstanding -= 1;
            } else {
                mismatch = true;
            }
        })?;
        if mismatch {
            return Err(cookie_pool::Error::OwnerUnavailable);
        }
        Ok(())
    }
}

impl<B, T, S: Storage<TxBuffer<T>>, P: PortStorage> Drop for Owner<B, T, S, P> {
    fn drop(&mut self) {
        // Explicit retirement performs platform release in the correct
        // context. A hardware fence alone does not establish that release.
        if matches!(self.phase, Phase::Private | Phase::Closed) {
            if let Some(backend) = self.backend.take() {
                drop(ManuallyDrop::into_inner(backend));
            }
            if let Some(tx) = self.tx.take() {
                drop(ManuallyDrop::into_inner(tx));
            }
        }
    }
}

/// Terminal packet owner retained until host cleanup completes.
#[derive(Debug)]
#[must_use = "finish original host cleanup and return its receipt"]
pub struct TxCompletion<T> {
    retirement: Retirement<TxBuffer<T>>,
}

impl<T> TxCompletion<T> {
    /// Complete original packet/DMA/accounting cleanup outside the pool lock.
    ///
    /// The callback must finish the cleanup, not defer the original owner
    /// again. Return the resulting receipt to the original direct-switch
    /// owner, which retains the port until that receipt is joined.
    pub fn finish(self, cleanup: impl FnOnce(Retirement<TxBuffer<T>>)) -> TxCleaned {
        let port = self.retirement.owner.port;
        cleanup(self.retirement);
        TxCleaned { port }
    }
}

/// Non-cloneable receipt for the original terminal packet cleanup.
#[derive(Debug)]
#[must_use = "join cleanup in the original direct-switch owner"]
pub struct TxCleaned {
    port: Port,
}

/// Published DMA identity handed to the external PPE descriptor producer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lent {
    /// Shared cookie pool's published slot identity.
    pub identity: Identity,
    /// Exact 32-bit shared buffer DMA address.
    pub address: u32,
}

/// Failure to lend a DMA mapping.
#[derive(Debug)]
pub enum LendError<T> {
    /// Ordinary rejection: original packet was never published.
    Rejected(ReserveError<TxBuffer<T>>),
    /// Inconsistent reservation transition, retained until recovery.
    Uncertain(ReservationError),
}

/// Original PPE TX DMA mapping with the VP incarnation that owns it.
///
/// Completion uses the existing cookie directory and TX terminal owner;
/// neither direct ring pointer advancement nor a nonterminal notification
/// relinquishes the buffer.
#[derive(Debug)]
pub struct TxBuffer<T> {
    /// Port at admission time (not a reused numeric VP).
    pub port: Port,
    /// Actual WLAN-visible DMA extent.
    pub region: DmaRegion,
    /// Actual PPE-visible DMA extent (must match the WLAN view).
    pub ppe_region: DmaRegion,
    /// Original zero-copy packet/mapping/accounting owner.
    pub owner: T,
}
