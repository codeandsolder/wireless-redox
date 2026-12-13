// SPDX-License-Identifier: GPL-2.0-only
//! QCN6432 PPE direct-switch DMA and virtual-port ownership.
//!
//! The descriptor field layouts follow the Wave7 `OpenWrt` HAL
//! and independently pinned QCN6432 firmware ABI. VP and routing layouts are recovered from
//! Wave 7 stock 067 host code; see qualification feature 243.
//! No platform backend or Linux offload admission is implied by these
//! contracts. Failed/uncertain operations close admission, retaining DMA
//! and port owners until a fence covering *both* hardware engines.

use core::mem::ManuallyDrop;
use core::num::{NonZeroU16, NonZeroU64};

use crate::{
    cookie::{Cookie, DirectoryHandle},
    cookie_pool::{self, Identity, Layout, Pool, Storage},
    htt::umac_recovery::{Completed, Setup, Stage, StagePermit},
    peer::{LinkId, Registry},
    platform_lifecycle::{GroupDrained, Inventory, Quiesced},
    rx_owner::{self, PpeReaped},
    rx_route::{self, Group, Origin},
    srng::Geometry,
    srng_hw::{self, DmaRegion, ExternalPlan, Interrupt, Parameters, Registers, Space},
    transport::{BootIdentity, VifTarget},
    tx_owner::Retirement,
    vdev::TxConfig,
    wbm::Terminal,
    wmi_peer::Target,
    wmi_vdev::Kind,
};

pub mod local_port;
pub mod peer_route;
pub mod wlan_control;

use peer_route::{ClosingPorts, RoutePort};

/// QCN6432 local TCL virtual-port table extent.
pub const VP_COUNT: usize = 32;
/// External PPE virtual port numbers exclude the physical port namespace.
pub const FIRST_EXTERNAL_VP: u8 = 64;
/// QCN6432 AST override search-index register extent.
pub const SEARCH_COUNT: usize = 8;
/// Stock peer direct-switch routing WMI command identifier.
pub const PEER_ROUTE_COMMAND: u32 = 0x601f;
/// Peer PPE direct-switch route command including its WMI header.
pub const PEER_ROUTE_BYTES: usize = 36;
/// Both direct-switch primary data rings have eight DWORDs per entry.
pub const DIRECT_BYTES: u32 = 32;
/// The PPE-specific WBM release ring uses the shared WBM TX layout.
pub const RELEASE_BYTES: u32 = 32;
/// EDMA-owned RXFILL and TXCMPL descriptor strides.
pub const EDMA_BYTES: u32 = 16;
/// EDMA-only TXDESC secondary and RXDESC preheader strides.
pub const EDMA_AUX_BYTES: u32 = 32;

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

/// Full eight-DWORD PPE RX primary descriptor consumed by WLAN TCL.
///
/// REO-to-PPE has the same 32-byte stride as the ordinary REO destination
/// ring, but its PPE-specific overlay must be qualified independently.
/// Neither shared data ring is a host-produced packet ring.
/// This copied descriptor is for inspection; it does not confer DMA
/// ownership. The original host owner remains in its cookie pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PpeToTcl {
    words: [u32; 8],
}

impl PpeToTcl {
    /// Parse one full primary descriptor from the qualified QCN6432 ABI.
    /// # Errors
    /// Truncated record or nonzero reserved bits in the first info word.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let bytes = bytes.first_chunk::<32>().ok_or(Error::Wire)?;
        let mut words = [0; 8];
        for (word, chunk) in words.iter_mut().zip(bytes.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*chunk);
        }
        if words[1] & ((1 << 25) | (1 << 31)) != 0 {
            return Err(Error::Wire);
        }
        Ok(Self { words })
    }

    /// The original copied descriptor words, including all metadata.
    #[must_use = "retain the complete original descriptor"]
    pub const fn words(self) -> [u32; 8] {
        self.words
    }

    /// Full 40-bit address represented by the primary descriptor.
    #[must_use = "validate the original DMA address"]
    pub const fn address(self) -> u64 {
        (self.words[0] as u64) | (((self.words[1] & 255) as u64) << 32)
    }

    /// Exact 64-bit opaque field supplied by the originating buffer owner.
    #[must_use = "match the original opaque owner"]
    pub const fn opaque(self) -> u64 {
        (self.words[2] as u64) | ((self.words[3] as u64) << 32)
    }

    /// Source and destination information words.
    #[must_use = "qualify both routing endpoints"]
    pub const fn source_destination(self) -> (u16, u16) {
        (
            (self.words[4] & 0xffff) as u16,
            (self.words[4] >> 16) as u16,
        )
    }

    /// Service code selected by PPE.
    #[must_use = "preserve the hardware service selection"]
    pub const fn service_code(self) -> u16 {
        ((self.words[1] >> 16) & 0x1ff) as u16
    }

    /// PPE internal priority.
    #[must_use = "preserve the hardware priority"]
    pub const fn priority(self) -> u8 {
        ((self.words[1] >> 26) & 15) as u8
    }

    /// 18-bit packet data length.
    #[must_use = "validate the complete packet data extent"]
    pub const fn length(self) -> u32 {
        self.words[5] & 0x3_ffff
    }

    /// Six-bit pool identifier.
    #[must_use = "select the original cookie pool"]
    pub const fn pool(self) -> u8 {
        ((self.words[5] >> 18) & 63) as u8
    }

    /// Wi-Fi `QoS` byte.
    #[must_use = "preserve the hardware QoS metadata"]
    pub const fn wifi_qos(self) -> u8 {
        (self.words[5] >> 24) as u8
    }

    /// Twelve-bit offset from the buffer's DMA base.
    #[must_use = "validate the original DMA window"]
    pub const fn offset(self) -> u16 {
        (self.words[6] & 0xfff) as u16
    }

    /// L4 and L3 checksum statuses, respectively.
    #[must_use = "preserve the hardware checksum status"]
    pub const fn checksums(self) -> u8 {
        ((self.words[6] >> 12) & 3) as u8
    }

    /// PPE source port field.
    #[must_use = "qualify the original source port"]
    pub const fn port(self) -> u8 {
        ((self.words[7] >> 12) & 15) as u8
    }

    /// Descriptor valid toggle as observed on the wire.
    #[must_use = "check the descriptor publication toggle"]
    pub const fn valid_toggle(self) -> bool {
        self.words[7] & (1 << 8) != 0
    }

    /// Whether this packet continues into another descriptor.
    #[must_use = "join every segment before returning a packet"]
    pub const fn continuation(self) -> bool {
        self.words[1] & (1 << 30) != 0
    }

    /// Validate the complete packet data window against the actual shared
    /// mapping. The EDMA-facing mapping must fit its 32-bit DMA aperture
    /// even though the WLAN primary descriptor can represent 40 bits.
    /// # Errors
    /// Foreign address, empty data or out-of-mapping data window.
    pub fn data(self, region: DmaRegion) -> Result<DmaRegion, Error> {
        if !direct_extent(region) || region.address() != self.address() {
            return Err(Error::Geometry);
        }
        region
            .slice(u32::from(self.offset()), self.length())
            .map_err(|_| Error::Geometry)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RingKind {
    Shared,
    Release,
    Edma,
    EdmaAux,
}

/// One qualified direct ring allocation, with a matching address in the
/// WLAN and PPE DMA domains. The platform must establish both mappings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ring {
    region: DmaRegion,
    geometry: Geometry,
    kind: RingKind,
}

impl Ring {
    /// Validate the two actual DMA mappings of one direct-switch ring.
    /// # Errors
    /// Different addresses/extents, out-of-domain address or invalid geometry.
    pub fn shared(wlan: DmaRegion, ppe: DmaRegion, entries: u16) -> Result<Self, Error> {
        if wlan != ppe || !direct_extent(wlan) || !entries.is_power_of_two() {
            return Err(Error::Geometry);
        }
        Self::new(wlan, entries, DIRECT_BYTES, RingKind::Shared)
    }

    /// Validate the WLAN-owned WBM release ring's extent.
    /// # Errors
    /// Incorrect ring extent or geometry.
    pub fn release(region: DmaRegion, entries: u16) -> Result<Self, Error> {
        Self::new(region, entries, RELEASE_BYTES, RingKind::Release)
    }

    /// Validate one original EDMA-local RXFILL or TXCMPL ring.
    /// EDMA's index wrap uses the power-of-two entry mask.
    /// # Errors
    /// Invalid geometry, address domain or descriptor alignment.
    pub fn edma(region: DmaRegion, entries: u16) -> Result<Self, Error> {
        if !entries.is_power_of_two()
            || !direct_extent(region)
            || !region.address().is_multiple_of(u64::from(EDMA_BYTES))
        {
            return Err(Error::Geometry);
        }
        Self::new(region, entries, EDMA_BYTES, RingKind::Edma)
    }

    /// Validate one original EDMA-only secondary descriptor or preheader
    /// array. The stock allocator rounds these 32-byte entries to 64-byte
    /// storage alignment.
    /// # Errors
    /// Invalid geometry, address domain or alignment.
    pub fn edma_aux(region: DmaRegion, entries: u16) -> Result<Self, Error> {
        if !entries.is_power_of_two()
            || !direct_extent(region)
            || !region.address().is_multiple_of(64)
        {
            return Err(Error::Geometry);
        }
        Self::new(region, entries, EDMA_AUX_BYTES, RingKind::EdmaAux)
    }

    fn new(region: DmaRegion, entries: u16, stride: u32, kind: RingKind) -> Result<Self, Error> {
        let geometry = Geometry::new(u32::from(entries), stride).map_err(|_| Error::Geometry)?;
        if region.bytes() != geometry.words() * 4 || !region.address().is_multiple_of(8) {
            return Err(Error::Geometry);
        }
        Ok(Self {
            region,
            geometry,
            kind,
        })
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

/// Complete original WLAN/EDMA ring resource inventory.
///
/// Shared primaries are mapped at the same address in both DMA domains.
/// EDMA owns four additional arrays: RXFILL, TXCMPL, RXDESC preheader,
/// and TXDESC secondary. The WLAN-local WBM release and EDMA-local
/// arrays can have equal IOVAs in independent domains but must retain
/// independent physical backing allocations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rings {
    reo: Ring,
    tcl: Ring,
    release: Ring,
    rxfill: Ring,
    txcmpl: Ring,
    rx_preheader: Ring,
    tx_secondary: Ring,
}

impl Rings {
    /// Validate original roles, matching secondary counts and exact
    /// non-overlapping extents within each participating DMA domain.
    /// # Errors
    /// Incorrect ring kind, geometry or overlapping extents.
    pub fn new(
        reo: Ring,
        tcl: Ring,
        release: Ring,
        rxfill: Ring,
        txcmpl: Ring,
        rx_preheader: Ring,
        tx_secondary: Ring,
    ) -> Result<Self, Error> {
        if reo.kind != RingKind::Shared
            || tcl.kind != RingKind::Shared
            || release.kind != RingKind::Release
            || rxfill.kind != RingKind::Edma
            || txcmpl.kind != RingKind::Edma
            || rx_preheader.kind != RingKind::EdmaAux
            || tx_secondary.kind != RingKind::EdmaAux
            || rx_preheader.geometry.entries() != tcl.geometry.entries()
            || tx_secondary.geometry.entries() != reo.geometry.entries()
            || !Self::disjoint(&[reo, tcl, release])
            || !Self::disjoint(&[reo, tcl, rxfill, txcmpl, rx_preheader, tx_secondary])
        {
            return Err(Error::Geometry);
        }
        Ok(Self {
            reo,
            tcl,
            release,
            rxfill,
            txcmpl,
            rx_preheader,
            tx_secondary,
        })
    }

    fn disjoint(rings: &[Ring]) -> bool {
        rings.iter().enumerate().all(|(index, ring)| {
            rings[..index]
                .iter()
                .all(|other| !ring.region.overlaps(other.region))
        })
    }

    /// REO producer / EDMA TXDESC consumer primary ring.
    #[must_use = "bind the original REO ring"]
    pub const fn reo(self) -> Ring {
        self.reo
    }

    /// EDMA RXDESC producer / TCL consumer primary ring.
    #[must_use = "bind the original TCL ring"]
    pub const fn tcl(self) -> Ring {
        self.tcl
    }

    /// WLAN-local WBM release ring.
    #[must_use = "bind the original WLAN release ring"]
    pub const fn wbm(self) -> Ring {
        self.release
    }

    /// Original EDMA RXFILL ring.
    #[must_use = "bind the original refill ring"]
    pub const fn rxfill(self) -> Ring {
        self.rxfill
    }

    /// Original EDMA TXCMPL ring.
    #[must_use = "bind the original completion ring"]
    pub const fn txcmpl(self) -> Ring {
        self.txcmpl
    }

    /// EDMA RXDESC preheader array, one entry per TCL primary.
    #[must_use = "bind the corresponding preheader array"]
    pub const fn rx_preheader(self) -> Ring {
        self.rx_preheader
    }

    /// EDMA TXDESC secondary array, one entry per REO primary.
    #[must_use = "bind the corresponding secondary array"]
    pub const fn tx_secondary(self) -> Ring {
        self.tx_secondary
    }

    fn overlaps_shared_buffer(&self, region: DmaRegion) -> bool {
        [
            self.reo,
            self.tcl,
            self.release,
            self.rxfill,
            self.txcmpl,
            self.rx_preheader,
            self.tx_secondary,
        ]
        .iter()
        .any(|ring| ring.region.overlaps(region))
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

/// Stock QCN6432 hardware REO-to-PPE destination ring.
pub const REO_TO_PPE_ID: u8 = 10;
/// Stock QCN6432 hardware PPE-to-TCL source ring.
pub const PPE_TO_TCL_ID: u8 = 30;
/// Stock host WBM2SW ring index 6. `WBM_PPE_RELEASE` (123) is a
/// different source ring and is not the host PPE completion ring.
pub const PPE_TX_COMPLETION_ID: u8 = 134;

/// Original physical WLAN ring roles, disjoint from ordinary datapath
/// inventory. Each selects its exact RDP word in the device-wide table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WlanRing {
    /// REO producer / EDMA consumer.
    Reo,
    /// EDMA producer / TCL consumer.
    Tcl,
    /// Host-consumed WBM2SW6 terminal ring.
    Completion,
}

impl WlanRing {
    /// Physical hardware ring ID and original pointer table index.
    #[must_use = "address the original hardware ring"]
    pub const fn id(self) -> u8 {
        match self {
            Self::Reo => REO_TO_PPE_ID,
            Self::Tcl => PPE_TO_TCL_ID,
            Self::Completion => PPE_TX_COMPLETION_ID,
        }
    }

    const fn ring(self, rings: &Rings) -> Ring {
        match self {
            Self::Reo => rings.reo,
            Self::Tcl => rings.tcl,
            Self::Completion => rings.release,
        }
    }

    /// Exact register block of this stock QCN6432 physical ring.
    /// # Errors
    /// The physical register geometry cannot be represented.
    pub fn registers(self) -> Result<Registers, Error> {
        let (base, head) = match self {
            Self::Reo => (0xa3_8938, 0xa3_b090),
            Self::Tcl => (0xa4_4c58, 0xa4_6038),
            Self::Completion => (0xa3_50d8, 0xa3_70f8),
        };
        Registers::new(Space::Device, base, head).map_err(|_| Error::Geometry)
    }

    fn parameters(self, rings: &Rings, read_table: DmaRegion) -> Result<Parameters, Error> {
        use srng_hw::Direction::{Destination, Source};
        let direction = match self {
            Self::Tcl => Source,
            Self::Reo | Self::Completion => Destination,
        };
        let ring = self.ring(rings);
        Ok(Parameters {
            registers: self.registers()?,
            direction,
            ring_id: self.id(),
            geometry: ring.geometry,
            ring: ring.region,
            remote: read_table
                .slice(u32::from(self.id()) * 4, 4)
                .map_err(|_| Error::Geometry)?,
            interrupt: Interrupt::default(),
        })
    }
}

/// WLAN-side SRNG initialization failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WlanInitError<E> {
    /// Original ring geometry or pointer inventory is invalid.
    Geometry(Error),
    /// An actual platform operation failed, possibly after publication.
    Io(E),
}

/// Validated QCN6432 WLAN plan for two externally prepared primary rings
/// and one fresh, locally coherent host completion ring. Retain the
/// original inventory, expanding only one register plan at a time.
#[derive(Debug)]
pub struct WlanPlan<'a> {
    rings: &'a Rings,
    read_table: DmaRegion,
    initial: InitialIndices,
}

impl<'a> WlanPlan<'a> {
    /// Validate every original DMA extent and agreed index before any
    /// hardware access. The caller must qualify the original QCN6432
    /// radio/node assignment. The initial implementation is poll-only.
    /// # Errors
    /// Unsupported chip, invalid RDP extent, overlap or cursor geometry.
    pub fn new(
        chip: crate::ce_hw::Chip,
        rings: &'a Rings,
        initial: InitialIndices,
        read_table: DmaRegion,
    ) -> Result<Self, Error> {
        if chip != crate::ce_hw::Chip::Qcn6432 {
            return Err(Error::Identity);
        }
        if !read_table.address().is_multiple_of(4)
            || [rings.reo, rings.tcl, rings.release]
                .iter()
                .any(|ring| ring.region.overlaps(read_table))
        {
            return Err(Error::Geometry);
        }
        let plan = Self {
            rings,
            read_table,
            initial,
        };
        plan.external(WlanRing::Reo)?;
        plan.external(WlanRing::Tcl)?;
        plan.plan(WlanRing::Completion)?;
        Ok(plan)
    }

    /// Exact original parameters, including the physical RDP index.
    /// # Errors
    /// Invalid retained geometry.
    pub fn parameters(&self, role: WlanRing) -> Result<Parameters, Error> {
        role.parameters(self.rings, self.read_table)
    }

    fn plan(&self, role: WlanRing) -> Result<srng_hw::Plan, Error> {
        srng_hw::Plan::new(self.parameters(role)?).map_err(|_| Error::Geometry)
    }

    fn external(&self, role: WlanRing) -> Result<ExternalPlan, Error> {
        let index = match role {
            WlanRing::Reo => self.initial.reo_tail,
            WlanRing::Tcl => self.initial.tcl_head,
            WlanRing::Completion => return Err(Error::Geometry),
        };
        ExternalPlan::new(self.plan(role)?, role.ring(self.rings).words(index)?)
            .map_err(|_| Error::Geometry)
    }

    /// Initialize the original WLAN registers, matching the EDMA-agreed
    /// empty cursors. Both engines and all steering producers must be
    /// quiescent; the external shared backing remains provider-owned.
    /// This does not enable EDMA or admit any VP/peer traffic.
    /// # Errors
    /// Any ambiguous programming retains all original mappings and
    /// requires the real joined producer fence before retirement.
    pub fn initialize<I: srng_hw::ExternalIo>(
        &self,
        io: &mut I,
    ) -> Result<(), WlanInitError<I::Error>> {
        for role in [WlanRing::Reo, WlanRing::Tcl] {
            self.external(role)
                .map_err(WlanInitError::Geometry)?
                .initialize(io)
                .map_err(WlanInitError::Io)?;
        }
        self.plan(WlanRing::Completion)
            .map_err(WlanInitError::Geometry)?
            .initialize_explicit_msi(io)
            .map_err(WlanInitError::Io)
    }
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
        if ppe_vp < FIRST_EXTERNAL_VP
            || self.search != search.is_some()
            || search.is_some_and(|s| usize::from(s) >= SEARCH_COUNT)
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
            PEER_ROUTE_COMMAND,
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

/// Exact original peer-map and control revision selected for an AST
/// override.
///
/// No numeric peer or AST supplied by a caller is trusted.
/// The route authority additionally qualifies the VIF/bank and upper
/// authorization policy under its existing serialization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AstPeer {
    port: Port,
    config: TxConfig,
    link: LinkId,
    revision: u64,
    hardware: crate::htt::PeerHardware,
}

impl AstPeer {
    /// Capture the station BSS AST from the original committed VDEV and registry.
    /// # Errors
    /// Stale or transitional peer/VDEV, wrong BSS, absent AST or search slot.
    pub fn capture(
        registry: &Registry<'_>,
        port: Port,
        config: TxConfig,
        link: LinkId,
    ) -> Result<Self, Error> {
        let peer = registry.live_link(link).map_err(|_| Error::Identity)?;
        if port.search.is_none()
            || config.target() != port.vif
            || config.kind() != Kind::Station
            || peer.spec.address != config.bssid()
            || peer.spec.address == config.address()
            || peer.spec.vif != port.vif
            || peer.boot != port.vif.radio.boot
            || !registry.associated(link).map_err(|_| Error::Identity)?
        {
            return Err(Error::Identity);
        }
        Ok(Self {
            port,
            config,
            link,
            revision: registry.tx_revision(link).map_err(|_| Error::Identity)?,
            hardware: peer.peer.hardware.ok_or(Error::Missing)?,
        })
    }

    /// Revalidate at the actual register update after route drainage.
    /// The original registry and upper policy exclusion must remain
    /// held through the register write; a previous validation is stale.
    #[must_use = "revalidate the AST under the original registry authority"]
    pub fn matches(self, registry: &Registry<'_>, port: Port, config: TxConfig) -> bool {
        self.port == port
            && self.config == config
            && Self::capture(registry, port, config, self.link) == Ok(self)
    }

    /// Exact link incarnation for upper authorization checks.
    #[must_use = "qualify the exact link incarnation"]
    pub const fn link(self) -> LinkId {
        self.link
    }

    /// Derive the register field after revalidation. The AST hash is
    /// the low four bits of the original firmware hardware map.
    /// # Errors
    /// Invalid hardware encoding.
    pub const fn value(self) -> Result<local_port::AstOverride, Error> {
        local_port::AstOverride::new(
            self.hardware.hardware_peer,
            self.hardware.ast_hash.to_le_bytes()[0] & 15,
        )
    }
}

/// Requested search state, retained by the original port owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AstSelection {
    /// Clear the override after draining both ingress directions.
    Clear,
    /// Install only if the original peer evidence remains current.
    Peer(AstPeer),
}

/// Exact update incarnation; an older asynchronous poll cannot
/// complete a subsequent update even on the same installed port.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AstTicket {
    port: Port,
    serial: NonZeroU64,
}

/// Result of a bounded AST progress pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AstProgress {
    /// Original route still has pending DMA or callbacks.
    Pending,
    /// Requested register state is installed. Routes remain closed.
    Applied,
    /// The requested peer became ineligible; override cleared and
    /// route remains closed until a new qualified update or detach.
    Superseded,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PortPhase {
    Installed(AstSelection),
    Updating {
        ticket: AstTicket,
        selection: AstSelection,
    },
    Closed,
    Detaching,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PortState {
    port: Port,
    route_revision: NonZeroU64,
    phase: PortPhase,
}

/// One caller-allocated local VP table slot. Allocation belongs to the
/// original process-context platform owner, not the kernel call stack.
#[derive(Debug, Default)]
pub struct PortSlot(Option<PortState>);

impl PortSlot {
    /// Vacant local VP storage.
    #[must_use = "initialize the retained VP journal"]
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
    /// Ring registration and pointer validation succeeded; fill buffers
    /// may be published, but packet producers are not started.
    Registered,
    /// Original rings rebased for a paired recovery; only fresh refill is admitted.
    Recovering,
    /// Both engines restarted, awaiting the original paired final acknowledgement.
    RecoveryStarted,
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
    /// Invalid descriptor ownership; DMA is retained if exposed.
    Ownership(cookie_pool::Error),
    /// Invalid terminal EDMA receive conversion.
    RxRoute(rx_route::Error),
    /// Original RX pool did not accept the terminal EDMA return.
    RxOwnership(rx_owner::Error),
}

impl<E> From<Error> for OperationError<E> {
    fn from(error: Error) -> Self {
        Self::Local(error)
    }
}

/// One consumed WBM record, or an observed empty ring. Nonterminal
/// observations count against the service budget but transfer no owner.
#[derive(Debug)]
pub enum TxRecord {
    /// No available record at the original consumer cursor.
    Empty,
    /// A consumed nonterminal hardware record.
    Nonterminal,
    /// One validated terminal from the dedicated conversion directory.
    Terminal(Terminal),
}

/// Result of one bounded original WBM completion service operation.
#[derive(Debug)]
#[must_use = "consume each terminal record and preserve its packet owner"]
pub enum TxPoll<T> {
    /// No record available.
    Empty,
    /// Consumed a nonterminal without transferring a packet.
    Nonterminal,
    /// Transferred the original packet owner for host cleanup.
    Completed(TxCompletion<T>),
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

    /// Access borrowed from the current serialized physical service scope.
    /// No backend needs to retain or duplicate the original MMIO owner.
    type Context<'a>;

    /// WLAN boot qualified by the platform mapping owner.
    fn boot(&self) -> BootIdentity;

    /// Physical EDMA DMA-domain boot, shared by its qualified nodes.
    fn edma_boot(&self) -> BootIdentity;

    /// Exact ring mappings held by this backend.
    fn rings(&self) -> Option<&Rings>;

    /// Dedicated cookie range registered for the original PPE release ring.
    fn tx_binding(&self) -> TxBinding;

    /// Register all seven ring allocations and return the shared-ring initial indices.
    /// No producer or callback may start before explicit activation.
    /// # Errors
    /// Registration failed or could not be confirmed.
    fn register(&mut self) -> Result<InitialIndices, Self::Error>;

    /// Acquire available entries in the original EDMA RXFILL ring, up to
    /// the specified maximum. No descriptor or producer index is modified.
    /// This is a read-only snapshot; a later space query may replace it
    /// if no entries were staged. Calls are serialized by the owner.
    /// # Errors
    /// Invalid ring indices or unavailable original ring.
    fn refill_space(&mut self, maximum: usize) -> Result<usize, Self::Error>;

    /// Stage one entry at the acquired cursor plus the batch offset.
    /// Do not advance the producer until the complete prefix is staged.
    /// # Errors
    /// Cannot stage the entry in the original ring.
    fn stage_refill(&mut self, offset: usize, entry: RefillEntry) -> Result<(), Self::Error>;

    /// Order the staged descriptor writes and publish exactly this prefix
    /// to EDMA. Partial/ambiguous publication requires a complete fence.
    /// # Errors
    /// Publication failed or could not be confirmed.
    fn publish_refill(&mut self, count: usize) -> Result<(), Self::Error>;

    /// Install the initial pointers with proper DMA ordering and start both
    /// sides; the provided values are SRNG word offsets.
    /// # Errors
    /// Initialization/start failed or could not be confirmed.
    fn start(
        &mut self,
        context: &mut Self::Context<'_>,
        tcl_head: u32,
        reo_tail: u32,
    ) -> Result<(), Self::Error>;

    /// Allocate an external PPE VP for the exact VIF.
    /// # Errors
    /// Allocation failed ambiguously; any such allocation stays owned by the backend.
    /// A clean resource shortage returns Ok(None) without changing ownership.
    fn allocate_port(
        &mut self,
        context: &mut Self::Context<'_>,
        vif: VifTarget,
    ) -> Result<Option<u8>, Self::Error>;

    /// Program the local VP and any assigned search register. Does not
    /// enable peer forwarding or authorize policy bypass.
    /// # Errors
    /// Programming failed or could not be confirmed.
    fn install_port(
        &mut self,
        context: &mut Self::Context<'_>,
        port: RoutePort<'_>,
        word: u32,
    ) -> Result<(), Self::Error>;

    /// Close all ingress steering for this port and begin draining it.
    /// # Errors
    /// Route disablement failed or could not be confirmed.
    fn disable_port(
        &mut self,
        context: &mut Self::Context<'_>,
        port: RoutePort<'_>,
    ) -> Result<(), Self::Error>;

    /// Check that all ingress, pending route-specific DMA and callbacks
    /// for this port have drained, including route-specific host references.
    /// Global, unassigned RXFILL buffers are not a port-owned resource.
    /// Only then may its hardware identities be reused.
    /// # Errors
    /// Drain failed or could not be confirmed.
    fn port_drained(
        &mut self,
        context: &mut Self::Context<'_>,
        port: Port,
    ) -> Result<bool, Self::Error>;

    /// Update the exact original AST search slot only after route drain.
    /// Revalidate the retained peer against the live registry and upper
    /// authorization while holding route exclusion through the write.
    /// Return false if the peer is superseded; clear the override in
    /// that case. Neither outcome may reopen either ingress direction.
    /// # Errors
    /// Access failed or the register state cannot be confirmed.
    fn apply_ast(
        &mut self,
        context: &mut Self::Context<'_>,
        port: Port,
        selection: AstSelection,
    ) -> Result<bool, Self::Error>;

    /// Clear the local VP/search programming and release the external VP.
    /// Called only after port drain; release failure keeps the slot reserved.
    /// # Errors
    /// Release failed or could not be confirmed.
    fn release_port(
        &mut self,
        context: &mut Self::Context<'_>,
        port: Port,
    ) -> Result<(), Self::Error>;

    /// Exchange the two shared primary ring cursors using the original
    /// WLAN/EDMA producer observations. No packet ownership changes.
    /// # Errors
    /// Invalid or ambiguous cursor exchange.
    fn exchange(&mut self, context: &mut Self::Context<'_>) -> Result<(), Self::Error>;

    /// Consume at most one original PPE WBM release record, using its
    /// registered conversion directory. Never source ordinary WLAN rings.
    /// The backend establishes visibility and terminal semantics.
    /// # Errors
    /// Release ring or cookie resolution could not be confirmed.
    fn next_tx_record(&mut self, context: &mut Self::Context<'_>) -> Result<TxRecord, Self::Error>;

    /// Acquire one terminal from the original EDMA TXCMPL ring. Stock
    /// direct switching returns the converted RX identity in word zero.
    /// The backend establishes visibility and terminal semantics before
    /// returning the record; ordinary Ethernet completions are excluded.
    /// # Errors
    /// Completion acquisition or terminal status could not be established.
    fn next_rx_completion(&mut self) -> Result<Option<[u8; 16]>, Self::Error>;

    /// Close both producers, including all partially registered resources.
    /// Must be safe and idempotent after a failed register/start/stop.
    /// # Errors
    /// Stop failed or could not be confirmed.
    fn stop(
        &mut self,
        context: &mut Self::Context<'_>,
        ports: ClosingPorts<'_>,
    ) -> Result<(), Self::Error>;

    /// Check the complete two-engine DMA/callback fence.
    /// A true result guarantees no further hardware or producer callback
    /// access. Retain all registrations, mappings and VP/search resources:
    /// previously transferred packet owners can still be in host cleanup.
    /// # Errors
    /// Fence failed or could not be confirmed.
    fn fenced(&mut self, context: &mut Self::Context<'_>) -> Result<bool, Self::Error>;

    /// Release remaining registrations, VP/search resources and platform
    /// ownership only after the two-engine fence and all packet cleanup.
    /// Must be safe to retry after an ambiguous partial release, and must
    /// not restart producers.
    /// # Errors
    /// Resource release failed or could not be confirmed.
    fn release_all(&mut self, context: &mut Self::Context<'_>) -> Result<(), Self::Error>;
}

/// Retained same-boot recovery of the original backend.
pub trait RecoveryBackend: Backend {
    /// Rebuild the original WLAN and EDMA cursors without replacing any
    /// mappings, register journals, VP reservations or cookie namespace.
    /// Both original members' physical exclusion and shared RX owner
    /// reconciliation must have completed for this exact permit. Clear
    /// stale AST overrides and restore original VP fields while routes
    /// remain closed. Local stop acknowledgment is not sufficient.
    ///
    /// # Errors
    /// Foreign or expired permit, incomplete exclusion, or ambiguous restore.
    fn recover(
        &mut self,
        context: &mut Self::Context<'_>,
        permit: &StagePermit,
    ) -> Result<InitialIndices, Self::Error>;

    /// Restart the same node after paired ring reconstruction and fresh
    /// refill. Revalidate physical authority and keep external route
    /// admission closed until the upper group readmits it.
    ///
    /// # Errors
    /// Foreign or expired permit, missing reconstruction or ambiguous enable.
    fn restart(
        &mut self,
        context: &mut Self::Context<'_>,
        permit: &StagePermit,
    ) -> Result<(), Self::Error>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RecoveryEpoch {
    local: Setup,
    peer: Setup,
    serial: NonZeroU64,
}

impl RecoveryEpoch {
    fn new(permit: &StagePermit) -> Self {
        Self {
            local: permit.setup(),
            peer: permit.peer(),
            serial: permit.serial(),
        }
    }

    fn matches(self, permit: &StagePermit) -> bool {
        self == Self::new(permit)
    }
}

/// Actual acquired refill capacity and published prefix.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RefillProgress {
    /// Entries offered by the original ring and free-cookie inventory.
    pub offered: usize,
    /// Original buffers actually staged and published.
    pub published: usize,
}

impl RefillProgress {
    /// Allocation shortage, distinct from a full ring or cookie pool.
    #[must_use = "distinguish allocation shortage from ring backpressure"]
    pub const fn shortage(self) -> bool {
        self.published < self.offered
    }
}

/// The original concrete backend's unpublished packet allocator.
pub trait RefillBackend<T>: Backend {
    /// Allocate one dual-mapped packet with the requested data window.
    /// A clean resource shortage returns None; no ownership was published.
    /// # Errors
    /// Invalid or unqualified DMA mapping or backend failure.
    fn allocate_tx(
        &mut self,
        offset: u16,
        length: NonZeroU16,
    ) -> Result<Option<TxBuffer<T>>, Self::Error>;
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
    group: Inventory,
    edma: BootIdentity,
    reset_retired: bool,
    fence_issued: bool,
}

impl<T, S: Storage<TxBuffer<T>>> TxPool<T, S> {
    /// Initialize the dedicated pool using the original conversion layout.
    ///
    /// # Errors
    /// Invalid storage, pool range or occupied owner.
    pub fn new(
        group: &Inventory,
        boot: BootIdentity,
        edma: BootIdentity,
        binding: TxBinding,
        storage: &mut Option<S>,
    ) -> Result<Self, cookie_pool::Error> {
        if !group.contains(boot)
            || group
                .boots()
                .iter()
                .flatten()
                .any(|member| member.device == edma.device)
        {
            return Err(cookie_pool::Error::WrongBoot);
        }
        Ok(Self {
            pool: Pool::new(boot, binding.layout, binding.index, storage)?,
            binding,
            capacity: binding.layout.slots_per_pool(),
            group: *group,
            edma,
            reset_retired: false,
            fence_issued: false,
        })
    }

    /// Exact prepublished conversion layout and dedicated pool identity.
    #[must_use = "retain the original dedicated conversion layout"]
    pub const fn binding(&self) -> TxBinding {
        self.binding
    }

    /// Exact physical WLAN group owning this dedicated range.
    #[must_use = "qualify the original group inventory"]
    pub const fn inventory(&self) -> &Inventory {
        &self.group
    }

    /// Available original descriptor slots.
    #[must_use = "bound allocation by the original free slots"]
    pub const fn free(&self) -> usize {
        self.pool.free()
    }

    const fn empty(&self) -> bool {
        self.free() == self.capacity
    }

    fn seal(&mut self, proof: &Quiesced) -> Result<GroupFence, Error> {
        if self.fence_issued {
            return Err(Error::Phase);
        }
        if &self.group != proof.inventory() {
            return Err(Error::Identity);
        }
        // A pool that has issued a group fence can never seed another
        // instance. Its outstanding owners remain until the real drain.
        self.reset_retired = true;
        self.fence_issued = true;
        Ok(GroupFence {
            group: self.group,
            boot: self.pool.boot_identity(),
            edma: self.edma,
            binding: self.binding,
        })
    }

    /// Seal a pool that has not been adopted by a producer or has already
    /// been returned by explicit owner retirement after a scoped fence.
    /// A caller holding this pool cannot simultaneously hold a live owner
    /// of it. This also covers partial startup and deferred restart.
    /// # Errors
    /// Outstanding owners, foreign group or repeated seal.
    pub fn seal_unowned(&mut self, proof: &Quiesced) -> Result<GroupFence, Error> {
        if !self.empty() {
            return Err(Error::Phase);
        }
        self.seal(proof)
    }

    /// Retire an empty, returned pool at whole-group release, including a
    /// reserved pool which never started. This cannot take a pool from a
    /// running owner, whose backend must first be explicitly retired.
    ///
    /// # Errors
    /// Rejects a different boot/range or outstanding packet owners.
    pub fn retire_returned(
        &mut self,
        boot: BootIdentity,
        binding: TxBinding,
        proof: &GroupDrained<'_>,
    ) -> Result<(), cookie_pool::Error> {
        if self.pool.boot_identity() != boot || &self.group != proof.quiesced().inventory() {
            return Err(cookie_pool::Error::WrongBoot);
        }
        if self.binding != binding {
            return Err(cookie_pool::Error::WrongPool);
        }
        if !self.empty() {
            return Err(cookie_pool::Error::OwnerUnavailable);
        }
        self.pool.drain_all(proof.quiesced(), |owner| {
            drop(owner);
            Ok(())
        })?;
        self.reset_retired = true;
        Ok(())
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
    cleaning: usize,
    group: Inventory,
    rx_uncertain: bool,
    initial: Option<(u32, u32)>,
    recovery: Option<RecoveryEpoch>,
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
            || backend.edma_boot() != pool.edma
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
        let rings = *backend.rings().ok_or(Error::Missing)?;
        let group = pool.group;
        Ok(Self {
            backend: input.take().map(ManuallyDrop::new),
            tx: tx.take().map(ManuallyDrop::new),
            boot,
            instance,
            rings,
            ports: ports.take(),
            serial: 0,
            cleaning: 0,
            group,
            rx_uncertain: false,
            initial: None,
            recovery: None,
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
        self.tx.as_deref().is_some_and(TxPool::empty) && self.cleaning == 0 && !self.rx_uncertain
    }

    /// Remaining capacity in the retained original TX pool.
    #[must_use = "bound refill by retained TX capacity"]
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

    /// Register and validate the original rings before prefill.
    /// Invalid replies retain partial hardware ownership for fencing.
    /// # Errors
    /// Wrong phase, invalid RX conversion inventory, failed registration
    /// or impossible initial indices.
    pub fn register<D: DirectoryHandle>(
        &mut self,
        group: &Group<D>,
    ) -> Result<(), OperationError<B::Error>> {
        if self.phase != Phase::Private {
            return Err(Error::Phase.into());
        }
        group
            .validate_ppe(self.boot)
            .map_err(OperationError::RxRoute)?;
        if &self.group != group.inventory() {
            return Err(Error::Identity.into());
        }
        self.phase = Phase::Faulted;
        let reply = self.backend()?.register();
        let reply = self.operation(reply)?;
        self.initial = Some((
            self.rings.tcl.words(reply.tcl_head)?,
            self.rings.reo.words(reply.reo_tail)?,
        ));
        self.phase = Phase::Registered;
        Ok(())
    }

    /// Start both engines after registration and initial RXFILL publication.
    /// # Errors
    /// Wrong phase, absent registration or failed activation.
    pub fn start(&mut self, context: &mut B::Context<'_>) -> Result<(), OperationError<B::Error>> {
        if self.phase != Phase::Registered {
            return Err(Error::Phase.into());
        }
        let (tcl, reo) = self.initial.ok_or(Error::Missing)?;
        self.phase = Phase::Faulted;
        let result = self.backend()?.start(context, tcl, reo);
        self.operation(result)?;
        self.phase = Phase::Running;
        Ok(())
    }

    /// Reconstruct the original stopped node during paired post-reset-start.
    /// The caller has joined shared RX reconciliation and every old
    /// dedicated TX owner. The backend checks the original physical
    /// authority again before touching any cursor. Recovery never
    /// retires the cookie epoch or recreates the original VP identities.
    ///
    /// # Errors
    /// Wrong phase, foreign/stale permit, outstanding owners, or failed restore.
    pub fn recover(
        &mut self,
        context: &mut B::Context<'_>,
        permit: &StagePermit,
    ) -> Result<(), OperationError<B::Error>>
    where
        B: RecoveryBackend,
    {
        if self.phase != Phase::Fenced
            || !self.packets_joined()
            || self.tx.as_deref().is_none_or(|tx| tx.reset_retired)
        {
            return Err(Error::Phase.into());
        }
        let epoch = RecoveryEpoch::new(permit);
        if permit.stage() != Stage::PostResetStart
            || epoch.local.boot() != self.boot
            || !self.group.contains(epoch.peer.boot())
            || epoch.local.boot().device == epoch.peer.boot().device
            || self.group.boots().iter().flatten().count() != 2
            || self
                .recovery
                .is_some_and(|prior| epoch.serial <= prior.serial)
        {
            return Err(Error::Identity.into());
        }
        // Every old route projection and AST transaction is invalidated,
        // including an installed AP port with no search slot.
        let revision = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        self.serial = revision.get();
        self.recovery = Some(epoch);
        self.phase = Phase::Faulted;
        for state in self
            .ports_mut()
            .iter_mut()
            .filter_map(|slot| slot.0.as_mut())
        {
            state.route_revision = revision;
            if state.phase != PortPhase::Detaching {
                state.phase = if state.port.search().is_some() {
                    PortPhase::Closed
                } else {
                    PortPhase::Installed(AstSelection::Clear)
                };
            }
        }
        let result = self.backend()?.fenced(context);
        if !self.operation(result)? {
            return Err(Error::Phase.into());
        }
        let result = self.backend()?.recover(context, permit);
        let reply = self.operation(result)?;
        let rings = self.rings;
        if self.backend()?.rings() != Some(&rings) {
            return Err(Error::Identity.into());
        }
        self.initial = Some((
            self.rings.tcl.words(reply.tcl_head)?,
            self.rings.reo.words(reply.reo_tail)?,
        ));
        self.phase = Phase::Recovering;
        Ok(())
    }

    /// Consume the exact retained recovery at paired post-reset-complete.
    /// Fresh RXFILL owners must already have been published; the backend
    /// verifies the actual prefix and both original producer authorities.
    ///
    /// # Errors
    /// Missing fresh refill, foreign stage/serial, or failed restart.
    pub fn restart(
        &mut self,
        context: &mut B::Context<'_>,
        permit: &StagePermit,
    ) -> Result<(), OperationError<B::Error>>
    where
        B: RecoveryBackend,
    {
        if self.phase != Phase::Recovering || self.tx.as_deref().is_none_or(TxPool::empty) {
            return Err(Error::Phase.into());
        }
        if permit.stage() != Stage::PostResetComplete
            || !self.recovery.is_some_and(|epoch| epoch.matches(permit))
        {
            return Err(Error::Identity.into());
        }
        self.phase = Phase::Faulted;
        let result = self.backend()?.restart(context, permit);
        self.operation(result)?;
        self.phase = Phase::RecoveryStarted;
        Ok(())
    }

    /// Readmit ordinary node operations only once both original firmware
    /// members consumed their final acknowledgements. External forwarding
    /// still requires the original upper route qualification.
    ///
    /// # Errors
    /// Foreign or stale completion, or no successful retained restart.
    pub fn readmit(&mut self, completed: Completed) -> Result<(), Error> {
        if self.phase != Phase::RecoveryStarted {
            return Err(Error::Phase);
        }
        let epoch = self.recovery.ok_or(Error::Missing)?;
        if !completed.contains(epoch.local, epoch.peer, epoch.serial) {
            return Err(Error::Identity);
        }
        self.phase = Phase::Running;
        Ok(())
    }

    /// Allocate and program a bounded VP/search resource, without enabling
    /// ingress routing. All rejected preflight requests are side-effect free.
    /// # Errors
    /// Wrong boot/phase, invalid fields, exhausted slots or backend failure.
    pub fn attach(
        &mut self,
        context: &mut B::Context<'_>,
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
        // The TCL profile encodes only the firmware-local VDEV number.
        // Never allow two incarnations (including a draining one) to
        // share that numeric hardware identity.
        if self
            .ports()
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .any(|entry| entry.port.vif.vdev == vif.vdev)
        {
            return Err(Error::Identity.into());
        }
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
        let result = self.backend()?.allocate_port(context, vif);
        let ppe_vp = self.operation(result)?.ok_or(Error::Full)?;
        if ppe_vp < FIRST_EXTERNAL_VP
            || self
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
        let closing = PortState {
            port,
            route_revision: serial,
            phase: PortPhase::Detaching,
        };
        self.ports_mut()[usize::from(index)].0 = Some(closing);
        let word = profile.word(vif, ppe_vp, search)?;
        let result = self
            .backend()?
            .install_port(context, RoutePort::new(&closing, false), word);
        self.operation(result)?;
        self.ports_mut()[usize::from(index)].0 = Some(PortState {
            phase: PortPhase::Installed(AstSelection::Clear),
            ..closing
        });
        Ok(port)
    }

    /// Whether a port still names an installed resource. Linux policy and
    /// peer/key admission must additionally authorize any forwarding.
    #[must_use = "check the exact port incarnation before use"]
    pub fn available(&self, port: Port) -> bool {
        self.ast_selection(port).is_some()
    }

    /// Last successfully installed search state of this exact port.
    /// Before reopening a peer route, the original authority must
    /// compare this selection with its current registry/upper policy.
    /// A closed, updating, faulted or stale port has no eligible state.
    #[must_use = "qualify the installed AST selection before enabling a route"]
    pub fn ast_selection(&self, port: Port) -> Option<AstSelection> {
        if self.phase != Phase::Running {
            return None;
        }
        let state = self.ports().get(usize::from(port.index))?.0?;
        match state.phase {
            PortPhase::Installed(selection) if state.port == port => Some(selection),
            _ => None,
        }
    }

    /// Borrow the exact original port through a peer route publication.
    /// The upper bridge/key/RF admission or closure remains independently
    /// serialized by its original owner. Updating, closed and detaching
    /// slots allow only ordinary-path publication.
    ///
    /// # Errors
    /// Stale port or inactive instance.
    pub fn route_port(&self, port: Port) -> Result<RoutePort<'_>, Error> {
        if self.phase != Phase::Running {
            return Err(Error::Phase);
        }
        let state = self
            .ports()
            .get(usize::from(port.index))
            .and_then(|slot| slot.0.as_ref())
            .filter(|state| state.port == port)
            .ok_or(Error::Identity)?;
        Ok(RoutePort::new(state, true))
    }

    /// Close admission and begin a retained AST update transaction.
    /// An installed port is not available during the update. A previous
    /// superseded update is already closed and can be replaced directly.
    /// # Errors
    /// Stale port/peer, absent search slot, concurrent update or failed closure.
    pub fn begin_ast(
        &mut self,
        context: &mut B::Context<'_>,
        port: Port,
        selection: AstSelection,
    ) -> Result<AstTicket, OperationError<B::Error>> {
        if self.phase != Phase::Running {
            return Err(Error::Phase.into());
        }
        if port.search.is_none()
            || matches!(selection, AstSelection::Peer(peer) if peer.port != port)
        {
            return Err(Error::Identity.into());
        }
        let index = usize::from(port.index);
        let state = self
            .ports()
            .get(index)
            .and_then(|slot| slot.0)
            .ok_or(Error::Identity)?;
        if state.port != port {
            return Err(Error::Identity.into());
        }
        if !matches!(state.phase, PortPhase::Installed(_) | PortPhase::Closed) {
            return Err(Error::Phase.into());
        }
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        let ticket = AstTicket { port, serial };
        self.serial = serial.get();
        let closing = PortState {
            port,
            route_revision: serial,
            phase: PortPhase::Updating { ticket, selection },
        };
        self.ports_mut()[index].0 = Some(closing);
        if matches!(state.phase, PortPhase::Installed(_)) {
            let result = self
                .backend()?
                .disable_port(context, RoutePort::new(&closing, false));
            self.operation(result)?;
        }
        Ok(ticket)
    }

    /// Poll the original route drain and apply its retained AST request.
    /// The exact update ticket is consumed on success or supersession.
    /// All route reopening remains with separate qualified admission.
    /// # Errors
    /// Stale ticket, invalid lifecycle or ambiguous drain/update.
    pub fn poll_ast(
        &mut self,
        context: &mut B::Context<'_>,
        ticket: AstTicket,
    ) -> Result<AstProgress, OperationError<B::Error>> {
        if self.phase != Phase::Running {
            return Err(Error::Phase.into());
        }
        let port = ticket.port;
        let index = usize::from(port.index);
        let state = self
            .ports()
            .get(index)
            .and_then(|slot| slot.0)
            .ok_or(Error::Identity)?;
        let PortPhase::Updating {
            ticket: active,
            selection,
        } = state.phase
        else {
            return Err(Error::Identity.into());
        };
        if state.port != port || active != ticket {
            return Err(Error::Identity.into());
        }
        let result = self.backend()?.port_drained(context, port);
        if !self.operation(result)? {
            return Ok(AstProgress::Pending);
        }
        let result = self.backend()?.apply_ast(context, port, selection);
        let applied = self.operation(result)?;
        self.ports_mut()[index].0 = Some(PortState {
            port,
            route_revision: state.route_revision,
            phase: if applied {
                PortPhase::Installed(selection)
            } else {
                PortPhase::Closed
            },
        });
        Ok(if applied {
            AstProgress::Applied
        } else {
            AstProgress::Superseded
        })
    }

    /// Close local admission before asking the platform to disable routes.
    /// An in-progress AST update is cancelled, retaining its original
    /// route fence and port allocation until detach completes.
    /// # Errors
    /// Stale port, wrong phase or ambiguous route disablement.
    pub fn detach(
        &mut self,
        context: &mut B::Context<'_>,
        port: Port,
    ) -> Result<(), OperationError<B::Error>> {
        if self.phase != Phase::Running {
            return Err(Error::Phase.into());
        }
        let index = usize::from(port.index);
        let state = self
            .ports()
            .get(index)
            .and_then(|slot| slot.0)
            .ok_or(Error::Identity)?;
        if state.port != port || state.phase == PortPhase::Detaching {
            return Err(Error::Identity.into());
        }
        let closing = PortState {
            phase: PortPhase::Detaching,
            ..state
        };
        self.ports_mut()[index].0 = Some(closing);
        if matches!(state.phase, PortPhase::Installed(_)) {
            let result = self
                .backend()?
                .disable_port(context, RoutePort::new(&closing, false));
            self.operation(result)?;
        }
        Ok(())
    }

    /// Poll a draining VP and release its local and external resources only
    /// after a real port fence. Returns false while callbacks/DMA remain.
    /// # Errors
    /// Stale port, wrong phase, or ambiguous drain/release.
    pub fn poll_detach(
        &mut self,
        context: &mut B::Context<'_>,
        port: Port,
    ) -> Result<bool, OperationError<B::Error>> {
        if self.phase != Phase::Running {
            return Err(Error::Phase.into());
        }
        let index = usize::from(port.index);
        let state = self
            .ports()
            .get(index)
            .and_then(|slot| slot.0)
            .ok_or(Error::Identity)?;
        if state.port != port || state.phase != PortPhase::Detaching {
            return Err(Error::Identity.into());
        }
        let result = self.backend()?.port_drained(context, port);
        if !self.operation(result)? {
            return Ok(false);
        }
        let result = self.backend()?.release_port(context, port);
        self.operation(result)?;
        self.ports_mut()[index].0 = None;
        Ok(true)
    }

    /// Close admission and start global producer shutdown. Retry after an
    /// ambiguous failure is allowed; successful retirement is never inferred.
    /// # Errors
    /// Wrong phase or stop failure.
    pub fn stop(&mut self, context: &mut B::Context<'_>) -> Result<(), OperationError<B::Error>> {
        match self.phase {
            Phase::Registered
            | Phase::Recovering
            | Phase::RecoveryStarted
            | Phase::Running
            | Phase::Faulted => {
                self.phase = Phase::Stopping;
                let ports = ClosingPorts::new(self.ports.as_ref().map_or(&[], AsRef::as_ref));
                let result = self
                    .backend
                    .as_deref_mut()
                    .ok_or(Error::Missing)?
                    .stop(context, ports);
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
    pub fn poll_fence(
        &mut self,
        context: &mut B::Context<'_>,
    ) -> Result<bool, OperationError<B::Error>> {
        match self.phase {
            Phase::Fenced | Phase::Closed => Ok(true),
            Phase::Stopping => {
                let result = self.backend()?.fenced(context);
                if self.operation(result)? {
                    // The hardware is fenced, but original packet cleanup
                    // and reset-drain accounting can still be active.
                    self.phase = Phase::Fenced;
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            _ => Err(Error::Phase.into()),
        }
    }

    /// Seal this node permanently for whole-group recovery and attest
    /// that neither of its engines nor any producer callback can access
    /// the original shared RX pages again. This precedes group RX drain,
    /// which can in turn be needed to resolve uncertain RX completions.
    /// It does not assert that packet cleanup or TX retirement is complete.
    ///
    /// # Errors
    /// Active hardware, foreign physical inventory, or repeated seal.
    pub fn seal_group(&mut self, proof: &Quiesced) -> Result<GroupFence, Error> {
        if !matches!(self.phase, Phase::Fenced | Phase::Private | Phase::Closed)
            || self.cleaning != 0
        {
            return Err(Error::Phase);
        }
        let tx = self.tx.as_deref_mut().ok_or(Error::Missing)?;
        let receipt = tx.seal(proof)?;
        if self.phase == Phase::Private {
            self.phase = Phase::Closed;
        }
        Ok(receipt)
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
        context: &mut B::Context<'_>,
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
                .release_all(context)
                .map_err(OperationError::Backend)?;
        }
        // Move only the retained fields, not another full owner onto
        // the kernel stack. Clear the shell after extracting its owners.
        for slot in current.ports_mut() {
            slot.0 = None;
        }
        let retired = Retired {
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
        };
        *owner = None;
        Ok(retired)
    }

    /// Fill the original EDMA RXFILL ring from a caller-owned batch of
    /// mapped packet buffers. Buffers belong to the instance, not a VP;
    /// EDMA chooses a route only after it receives a packet.
    ///
    /// The backend acquires space, then every accepted owner is installed
    /// in the dedicated cookie pool before its descriptor is staged.
    /// Publish once for the complete batch. Unconsumed inputs remain in
    /// their original slots. On uncertain publication the owner is faulted
    /// and all consumed inputs remain retained until the physical fence.
    ///
    /// # Errors
    /// Invalid phase, mapping, ring capacity, ownership or backend I/O.
    pub fn refill_tx(
        &mut self,
        buffers: &mut [Option<TxBuffer<T>>],
    ) -> Result<usize, OperationError<B::Error>> {
        let count = self.refill_capacity(buffers.iter().flatten().count())?;
        self.publish_buffers(buffers, count)
    }

    /// Allocate only the acquired RXFILL capacity from the original
    /// backend, then publish the exact obtained prefix once. Storage
    /// is caller-owned and must be empty; unconsumed buffers remain
    /// private to the caller on failure. A clean shortage can publish
    /// a shorter prefix without faulting the node.
    /// # Errors
    /// Occupied scratch storage, invalid phase, mapping or backend I/O.
    pub fn replenish(
        &mut self,
        buffers: &mut [Option<TxBuffer<T>>],
        offset: u16,
        length: NonZeroU16,
    ) -> Result<RefillProgress, OperationError<B::Error>>
    where
        B: RefillBackend<T>,
    {
        if buffers.iter().any(Option::is_some) {
            return Err(Error::Storage.into());
        }
        let count = self.refill_capacity(buffers.len())?;
        let mut allocated = 0;
        for slot in buffers.iter_mut().take(count) {
            let result = self.backend()?.allocate_tx(offset, length);
            let Some(buffer) = self.operation(result)? else {
                break;
            };
            *slot = Some(buffer);
            allocated += 1;
        }
        let published = self.publish_buffers(buffers, allocated)?;
        Ok(RefillProgress {
            offered: count,
            published,
        })
    }

    fn refill_capacity(&mut self, requested: usize) -> Result<usize, OperationError<B::Error>> {
        if !matches!(
            self.phase,
            Phase::Registered | Phase::Recovering | Phase::Running
        ) {
            return Err(Error::Phase.into());
        }
        let ring_capacity = usize::try_from(self.rings.rxfill.geometry.entries() - 1)
            .map_err(|_| Error::Geometry)?;
        let maximum = requested.min(self.tx_free()).min(ring_capacity);
        if maximum == 0 {
            return Ok(0);
        }
        let result = self.backend()?.refill_space(maximum);
        let count = self.operation(result)?;
        if count > maximum {
            self.phase = Phase::Faulted;
            return Err(Error::Geometry.into());
        }
        Ok(count)
    }

    fn publish_buffers(
        &mut self,
        buffers: &mut [Option<TxBuffer<T>>],
        count: usize,
    ) -> Result<usize, OperationError<B::Error>> {
        if count == 0 {
            return Ok(0);
        }

        for buffer in buffers.iter().flatten().take(count) {
            buffer.window(&self.rings)?;
        }
        self.tx
            .as_deref()
            .ok_or(Error::Missing)?
            .pool
            .preflight(u32::try_from(count).map_err(|_| Error::Geometry)?)
            .map_err(OperationError::Ownership)?;

        let mut staged = 0;
        for slot in buffers.iter_mut().filter(|slot| slot.is_some()).take(count) {
            let buffer = slot.take().ok_or(Error::Missing)?;
            let (address, length) = match buffer.window(&self.rings) {
                Ok(window) => window,
                Err(error) => {
                    *slot = Some(buffer);
                    self.phase = Phase::Faulted;
                    return Err(error.into());
                }
            };
            let tx = self.tx.as_deref_mut().ok_or(Error::Missing)?;
            let reservation = match tx.pool.reserve(buffer) {
                Ok(reservation) => reservation,
                Err(error) => {
                    *slot = Some(error.owner);
                    self.phase = Phase::Faulted;
                    return Err(OperationError::Ownership(error.reason));
                }
            };
            let identity = match tx.pool.publish(reservation) {
                Ok(identity) => identity,
                Err(error) => {
                    self.phase = Phase::Faulted;
                    return Err(OperationError::Ownership(error.reason));
                }
            };
            let entry = RefillEntry {
                identity,
                address,
                length,
            };
            let result = self.backend()?.stage_refill(staged, entry);
            self.operation(result)?;
            staged += 1;
        }
        let result = self.backend()?.publish_refill(staged);
        self.operation(result)?;
        Ok(staged)
    }

    /// Exchange the actual shared ring cursors while running. Any ambiguous
    /// exchange closes the entire instance's producer admission.
    /// # Errors
    /// Wrong phase or backend failure.
    pub fn exchange(
        &mut self,
        context: &mut B::Context<'_>,
    ) -> Result<(), OperationError<B::Error>> {
        if self.phase != Phase::Running {
            return Err(Error::Phase.into());
        }
        let result = self.backend()?.exchange(context);
        self.operation(result)
    }

    /// Consume one original PPE release-ring record. A terminal transfers
    /// the exact retained TX owner; nonterminals count as work without
    /// transferring ownership. Inconsistent records fault the instance.
    /// # Errors
    /// Inactive ring, backend failure or invalid terminal ownership.
    pub fn poll_tx(
        &mut self,
        context: &mut B::Context<'_>,
    ) -> Result<TxPoll<T>, OperationError<B::Error>> {
        if !matches!(
            self.phase,
            Phase::Running | Phase::Stopping | Phase::Faulted
        ) {
            return Err(Error::Phase.into());
        }
        let result = self.backend()?.next_tx_record(context);
        let terminal = match self.operation(result)? {
            TxRecord::Empty => return Ok(TxPoll::Empty),
            TxRecord::Nonterminal => return Ok(TxPoll::Nonterminal),
            TxRecord::Terminal(terminal) => terminal,
        };
        let result = self.complete_tx(terminal);
        result
            .map(|retirement| {
                TxPoll::Completed(TxCompletion {
                    retirement,
                    instance: self.instance,
                })
            })
            .map_err(|error| {
                self.phase = Phase::Faulted;
                OperationError::Ownership(error)
            })
    }

    /// Acquire an EDMA TXCMPL record and transfer the original group's
    /// shared RX page through the caller's original RX pool authority.
    /// The claim callback is serialized with this owner; it must not
    /// acquire this owner recursively. A failed route/claim faults the
    /// instance, requiring group recovery of any unclaimed RX owners.
    ///
    /// # Errors
    /// Inactive producer, backend, conversion, or packet ownership error.
    pub fn poll_rx<D: DirectoryHandle, R>(
        &mut self,
        group: &Group<D>,
        claim: impl FnOnce(PpeRxReturn) -> Result<PpeReaped<R>, rx_owner::Error>,
    ) -> Result<Option<PpeReaped<R>>, OperationError<B::Error>> {
        if !matches!(
            self.phase,
            Phase::Running | Phase::Stopping | Phase::Faulted
        ) {
            return Err(Error::Phase.into());
        }
        let cleaning = self
            .cleaning
            .checked_add(1)
            .ok_or(OperationError::Ownership(cookie_pool::Error::Exhausted))?;
        // Reject foreign or unrepresentable directories before advancing
        // the original completion consumer.
        group
            .validate_ppe(self.boot)
            .map_err(OperationError::RxRoute)?;
        if &self.group != group.inventory() {
            return Err(OperationError::RxRoute(rx_route::Error::InventoryMismatch));
        }
        let edma_boot = self.backend()?.edma_boot();
        let result = self.backend()?.next_rx_completion();
        let record = match result {
            Ok(Some(record)) => record,
            Ok(None) => return Ok(None),
            Err(error) => {
                self.phase = Phase::Faulted;
                self.rx_uncertain = true;
                return Err(OperationError::Backend(error));
            }
        };
        // TXCMPL carries two opaque DWORDs. Never silently truncate a
        // foreign upper word into a valid local conversion identity.
        if record[4..8] != [0; 4] {
            self.phase = Phase::Faulted;
            self.rx_uncertain = true;
            return Err(OperationError::RxRoute(rx_route::Error::PpeConversionWidth));
        }
        let converted = u32::from_le_bytes([record[0], record[1], record[2], record[3]]);
        let (origin, cookie) = group.ppe_return(self.boot, converted).map_err(|error| {
            self.phase = Phase::Faulted;
            self.rx_uncertain = true;
            OperationError::RxRoute(error)
        })?;
        let completion = PpeRxReturn {
            origin,
            cookie,
            edma_boot,
            boot: self.boot,
            instance: self.instance,
        };
        let reaped = claim(completion).map_err(|error| {
            self.phase = Phase::Faulted;
            self.rx_uncertain = true;
            OperationError::RxOwnership(error)
        })?;
        self.cleaning = cleaning;
        Ok(Some(reaped))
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
        let cleaning = self
            .cleaning
            .checked_add(1)
            .ok_or(cookie_pool::Error::Exhausted)?;
        let tx = self.tx.as_deref_mut().ok_or(cookie_pool::Error::Inactive)?;
        let retired = tx.pool.claim(terminal, |_| true)?;
        self.cleaning = cleaning;
        Ok(retired)
    }

    /// Join cleanup after the original packet owner has been released
    /// outside the pool lock. Foreign receipts remain with their caller.
    ///
    /// # Errors
    /// Absent or stale boot/instance receipt.
    pub fn finish_packet(&mut self, receipt: &mut Option<PacketCleaned>) -> Result<(), Error> {
        let cleaned = receipt.as_ref().ok_or(Error::Missing)?;
        if cleaned.boot != self.boot || cleaned.instance != self.instance || self.cleaning == 0 {
            return Err(Error::Identity);
        }
        self.cleaning -= 1;
        *receipt = None;
        Ok(())
    }

    /// Join the whole WLAN group's owner-drain barrier after an uncertain
    /// RX return. Its original pool may still own a consumed descriptor,
    /// so a direct-switch-only fence cannot establish a clean restart.
    /// The group must have joined both EDMA and WLAN DMA before issuing
    /// its proof. Retire the now-empty PPE cookie epoch as well.
    ///
    /// # Errors
    /// Rejects a foreign group, active DMA or outstanding local cleanup.
    pub fn confirm_group_drained(&mut self, proof: &GroupDrained<'_>) -> Result<(), Error> {
        if self.phase != Phase::Fenced || self.cleaning != 0 {
            return Err(Error::Phase);
        }
        if &self.group != proof.quiesced().inventory() {
            return Err(Error::Identity);
        }
        let tx = self.tx.as_deref_mut().ok_or(Error::Missing)?;
        if !tx.empty() {
            return Err(Error::Phase);
        }
        tx.pool
            .drain_all(proof.quiesced(), |owner| {
                drop(owner);
                Ok(())
            })
            .map_err(|_| Error::Identity)?;
        tx.reset_retired = true;
        self.rx_uncertain = false;
        Ok(())
    }

    /// Drain the original dedicated TX pool after the complete scoped
    /// hardware and producer callback fence. A clean restart can reuse the
    /// original pool, retaining allocation serials. Whole-WLAN reset
    /// retires the cookie epoch permanently.
    ///
    /// # Errors
    /// Active PPE DMA, wrong reset boot or inactive retained pool.
    pub fn drain_tx(
        &mut self,
        mode: DrainMode<'_>,
        mut deliver: impl FnMut(TxBuffer<T>),
    ) -> Result<(), cookie_pool::Error> {
        if self.phase != Phase::Fenced {
            return Err(cookie_pool::Error::Inactive);
        }
        let tx = self.tx.as_deref_mut().ok_or(cookie_pool::Error::Inactive)?;
        match mode {
            DrainMode::Restart => {
                if self.rx_uncertain || tx.reset_retired {
                    return Err(cookie_pool::Error::Inactive);
                }
                tx.pool.drain_after_exclusive_fence(deliver)
            }
            DrainMode::Reset(proof) => {
                if &self.group != proof.inventory() {
                    return Err(cookie_pool::Error::WrongBoot);
                }
                tx.reset_retired = true;
                tx.pool.drain_all(proof, |owner| {
                    deliver(owner);
                    Ok(())
                })
            }
        }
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

/// Non-cloneable receipt of permanent fencing of one direct-switch node.
///
/// The exact WLAN group may retire its shared RX owners only once every
/// issued node is sealed. The dedicated pool cannot seed another instance.
#[derive(Debug)]
#[must_use = "join the fence before draining shared RX pages"]
pub struct GroupFence {
    group: Inventory,
    boot: BootIdentity,
    edma: BootIdentity,
    binding: TxBinding,
}

impl GroupFence {
    /// Original WLAN node owning the issued PPE pool.
    #[must_use = "qualify the original WLAN boot"]
    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    /// Original EDMA DMA-domain incarnation.
    #[must_use = "qualify the original EDMA boot"]
    pub const fn edma(&self) -> BootIdentity {
        self.edma
    }

    /// Original dedicated cookie range issued to the fenced node.
    #[must_use = "return only the original cookie range"]
    pub const fn binding(&self) -> TxBinding {
        self.binding
    }

    /// Physical WLAN inventory covered by the retirement.
    #[must_use = "join the exact physical group inventory"]
    pub const fn inventory(&self) -> &Inventory {
        &self.group
    }
}

/// Terminal EDMA return resolved against the original WLAN group.
/// Only an acquired direct-switch completion may construct this value.
#[derive(Debug)]
pub struct PpeRxReturn {
    origin: Origin,
    cookie: Cookie,
    edma_boot: BootIdentity,
    boot: BootIdentity,
    instance: NonZeroU64,
}

impl PpeRxReturn {
    /// Original RX pool origin, not the EDMA polling device.
    #[must_use = "return the page to its original refill owner"]
    pub const fn origin(&self) -> Origin {
        self.origin
    }

    /// The validated cookie in the original WLAN RX pool.
    #[must_use = "retain the validated original cookie"]
    pub const fn cookie(&self) -> Cookie {
        self.cookie
    }

    /// Original EDMA DMA-domain boot.
    #[must_use = "qualify the original EDMA DMA domain"]
    pub const fn edma_boot(&self) -> BootIdentity {
        self.edma_boot
    }

    pub(crate) const fn cleaned(&self) -> PacketCleaned {
        PacketCleaned {
            boot: self.boot,
            instance: self.instance,
        }
    }
}

/// Terminal packet owner retained until host cleanup completes.
#[derive(Debug)]
#[must_use = "finish original host cleanup and return its receipt"]
pub struct TxCompletion<T> {
    retirement: Retirement<TxBuffer<T>>,
    instance: NonZeroU64,
}

impl<T> TxCompletion<T> {
    /// Complete original packet/DMA/accounting cleanup outside the pool lock.
    ///
    /// The callback must finish the cleanup, not defer the original owner
    /// again. Return the resulting receipt to the original direct-switch
    /// owner, which retains the instance until that receipt is joined.
    pub fn finish(self, cleanup: impl FnOnce(Retirement<TxBuffer<T>>)) -> PacketCleaned {
        let boot = self.retirement.identity.boot;
        cleanup(self.retirement);
        PacketCleaned {
            boot,
            instance: self.instance,
        }
    }
}

/// Non-cloneable receipt for the original terminal RX or TX cleanup.
#[derive(Debug)]
#[must_use = "join cleanup in the original direct-switch owner"]
pub struct PacketCleaned {
    boot: BootIdentity,
    instance: NonZeroU64,
}

/// Scope of retirement of the dedicated cookie pool.
#[derive(Clone, Copy, Debug)]
pub enum DrainMode<'a> {
    /// Both direct-switch engines are fenced; preserve the surrounding
    /// WLAN boot and the original cookie allocation serial sequence.
    Restart,
    /// The surrounding WLAN group has also been physically quiesced;
    /// permanently retire this cookie pool.
    Reset(&'a Quiesced),
}

/// One staged EDMA RXFILL record from an original published slot.
/// Only the retained backend receives these records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RefillEntry {
    identity: Identity,
    address: u32,
    length: u16,
}

impl RefillEntry {
    /// Exact host cookie identity for original descriptor ownership.
    #[must_use = "match the original descriptor owner"]
    pub const fn identity(self) -> Identity {
        self.identity
    }

    /// Encode the 16-byte EDMA RXFILL descriptor: 32-bit data DMA
    /// address, buffer length in the upper half of word 1, raw cookie
    /// in opaque low word and zero opaque high word.
    #[must_use = "publish the exact complete refill descriptor"]
    pub const fn words(self) -> [u32; 4] {
        [
            self.address,
            (self.length as u32) << 16,
            self.identity.cookie.raw(),
            0,
        ]
    }
}

/// An original globally prefilled PPE TX packet buffer.
///
/// Before publication both actual DMA mappings must cover the same region,
/// with a nonempty data window inside it. The original owner retains both
/// mappings and the packet until WBM completion or exclusive scoped drain.
#[derive(Debug)]
pub struct TxBuffer<T> {
    /// Actual WLAN-visible DMA extent.
    pub region: DmaRegion,
    /// Actual PPE-visible DMA extent (must match the WLAN view).
    pub ppe_region: DmaRegion,
    /// Offset to the packet data, excluding headroom.
    pub offset: u32,
    /// Maximum writable packet data length.
    pub length: NonZeroU16,
    /// Original zero-copy packet/mapping/accounting owner.
    pub owner: T,
}

impl<T> TxBuffer<T> {
    fn window(&self, rings: &Rings) -> Result<(u32, u16), Error> {
        if self.region != self.ppe_region
            || !direct_extent(self.region)
            || rings.overlaps_shared_buffer(self.region)
        {
            return Err(Error::Geometry);
        }
        let data = self
            .region
            .slice(self.offset, u32::from(self.length.get()))
            .map_err(|_| Error::Geometry)?;
        Ok((
            u32::try_from(data.address()).map_err(|_| Error::Geometry)?,
            self.length.get(),
        ))
    }
}
