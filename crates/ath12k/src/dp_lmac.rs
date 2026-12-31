// SPDX-License-Identifier: GPL-2.0-only
//! Firmware-managed RXDMA and monitor rings for the two Wave 7 chips.
//!
//! The reference HAL treats DMAC/PMAC ring pointers as coherent words,
//! not UMAC MMIO doorbells. The HTT command transfers the exact same
//! allocations to firmware; successful CE publication is not an ACK.

use crate::{
    dp_hw,
    htt::{self, Addresses, Interrupt, RingSetup, Role, Swaps},
    ring_claim, rx_compact,
    srng_hw::{self, DmaRegion, Io, Msi},
    wmi_init::{self, MemoryProfile},
};

/// Number of firmware-managed LMAC rings in the selected single-PHY profile.
pub const RING_COUNT: usize = 3;
/// Receive-buffer mapped extent in bytes.
pub const RX_BUFFER_BYTES: u16 = 2048;
/// Largest HTT command required by the LMAC publication sequence.
pub const MAX_COMMAND_BYTES: usize = htt::RX_FILTER_BYTES;
const DMAC_START: u32 = 160;

/// LMAC hardware geometry, wire encoding or ownership failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid coherent extent or ring hardware parameters.
    Hardware(srng_hw::Error),
    /// HTT setup or compact filter encoding failed.
    Wire(htt::Error),
    /// Worker binding does not match the initialized allocation.
    Claim(ring_claim::Error),
}

impl From<srng_hw::Error> for Error {
    fn from(error: srng_hw::Error) -> Self {
        Self::Hardware(error)
    }
}

impl From<htt::Error> for Error {
    fn from(error: htt::Error) -> Self {
        Self::Wire(error)
    }
}

/// Actual HAL ring identities for the selected single-PHY Wave 7 device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// Firmware receive-buffer refill ring.
    Refill,
    /// Firmware receive monitor buffer ring.
    MonitorBuffer,
    /// Hardware receive monitor destination ring.
    MonitorDestination,
}

impl Kind {
    /// Physical HAL ring identifier used to select pointer table slots.
    #[must_use = "select the exact device-wide RDP and WRP slots"]
    pub const fn id(self) -> u32 {
        match self {
            Self::Refill => 160,
            Self::MonitorBuffer => 168,
            Self::MonitorDestination => 184,
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Refill => 0,
            Self::MonitorBuffer => 1,
            Self::MonitorDestination => 2,
        }
    }

    const fn role(self) -> Role {
        match self {
            Self::Refill => Role::RxBuffer,
            Self::MonitorBuffer => Role::MonitorBuffer,
            Self::MonitorDestination => Role::MonitorDestination,
        }
    }

    /// Whether the host produces descriptors on this ring.
    #[must_use = "bind the matching ring pointer direction"]
    pub const fn source(self) -> bool {
        !matches!(self, Self::MonitorDestination)
    }

    /// Descriptor count selected by the firmware memory profile.
    #[must_use = "allocate the ring with the selected memory profile"]
    pub const fn entries(self, profile: MemoryProfile) -> u32 {
        match (self, profile) {
            (Self::Refill, _) | (Self::MonitorBuffer, MemoryProfile::Default) => 4096,
            (Self::MonitorDestination, MemoryProfile::Default) => 8092,
            (Self::MonitorBuffer, _) => 256,
            (Self::MonitorDestination, _) => 512,
        }
    }

    /// Hardware descriptor stride in bytes.
    #[must_use = "allocate the exact hardware descriptor stride"]
    pub const fn entry_bytes(self) -> u32 {
        match self {
            Self::Refill => 8,
            Self::MonitorBuffer | Self::MonitorDestination => 16,
        }
    }
}

/// Coherent allocations for the firmware-managed LMAC rings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Memory {
    /// Ring backing extents in LMAC kind order.
    pub rings: [DmaRegion; RING_COUNT],
    /// Device-wide coherent write-pointer table.
    pub write_pointers: DmaRegion,
}

/// The allocation layout used by both the native ring owner and HTT.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ring {
    /// Physical ring role.
    pub kind: Kind,
    /// Exact coherent descriptor memory extent.
    pub memory: DmaRegion,
    /// Coherent pointer word updated by the remote producer or consumer.
    pub remote: DmaRegion,
    /// Coherent host publication pointer word.
    pub host: DmaRegion,
    setup: RingSetup,
}

impl Ring {
    /// HTT setup command describing the same physical ring allocation.
    #[must_use = "use exactly the prepared physical ring geometry"]
    pub const fn setup(&self) -> RingSetup {
        self.setup
    }
}

/// Coherent access to the retained common refill ring, not an MMIO ring
/// disable interface. The backend must bind every extent to its original owner.
pub trait RefillRecoveryIo {
    /// Physical access failure.
    type Error;
    /// Original DMA epoch.
    fn boot(&self) -> crate::transport::BootIdentity;
    /// Sample the pair's monotonic clock.
    /// # Errors
    /// Clock access failed.
    fn now_ns(&mut self) -> Result<u64, Self::Error>;
    /// Clear an original coherent extent.
    /// # Errors
    /// Extent or DMA access failed.
    fn zero_dma(&mut self, region: DmaRegion) -> Result<(), Self::Error>;
    /// Order coherent descriptor and pointer writes.
    /// # Errors
    /// DMA ordering failed.
    fn publish_dma(&mut self) -> Result<(), Self::Error>;
    /// Read one original coherent pointer after DMA ordering.
    /// # Errors
    /// Pointer access failed.
    fn read_pointer(&mut self, region: DmaRegion) -> Result<u32, Self::Error>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RefillState {
    Running,
    Restored(core::num::NonZeroU64),
    Faulted,
}

/// Original common RXDMA ring's reconstruction state. Retained by its
/// sole worker; no replacement ring, HTT advertisement or terminal release.
#[derive(Debug)]
pub struct RefillReset {
    boot: crate::transport::BootIdentity,
    ring: Ring,
    state: RefillState,
}

impl RefillReset {
    /// Bind the common RXDMA ring, never either monitor ring.
    #[must_use = "retain the original common ring recovery state"]
    pub fn new(boot: crate::transport::BootIdentity, ring: Ring) -> Option<Self> {
        (ring.kind == Kind::Refill).then_some(Self {
            boot,
            ring,
            state: RefillState::Running,
        })
    }

    /// The original ring and coherent pointer extents.
    #[must_use = "use the original ring and coherent pointer extents"]
    pub const fn ring(&self) -> Ring {
        self.ring
    }

    /// Reconstruct the common refill ring after the paired UMAC settle
    /// barrier. QCA5332/QCN6432 HAL skips hardware disable for LMAC;
    /// only the original coherent descriptor extent and RDP/WRP are reset.
    ///
    /// Backend contract: both members' firmware and external DMA producers must be excluded,
    /// host workers joined and the original packet inventory reconciled.
    /// A stage permit alone is not evidence of firmware exclusion. No
    /// producer may access these extents until paired readmission.
    ///
    /// # Errors
    /// Wrong epoch/stage, expired deadline or uncertain physical access.
    pub fn restore<I: RefillRecoveryIo>(
        &mut self,
        permit: &crate::htt::umac_recovery::StagePermit,
        group_ready_ns: u64,
        io: &mut I,
    ) -> Result<srng_hw::restore::Progress, srng_hw::restore::Error<I::Error>> {
        use crate::htt::umac_recovery::Stage;
        use srng_hw::restore::{Error, Progress};
        if self.state == RefillState::Faulted {
            return Err(Error::Faulted);
        }
        let result = (|| {
            if io.boot() != self.boot
                || permit.setup().boot() != self.boot
                || permit.stage() != Stage::PostResetStart
            {
                return Err(Error::Authority);
            }
            let serial = permit.serial();
            let now = io.now_ns().map_err(Error::Access)?;
            if now >= permit.deadline_ns() || group_ready_ns >= permit.deadline_ns() {
                return Err(Error::Deadline);
            }
            if let RefillState::Restored(previous) = self.state {
                if previous == serial {
                    return Ok(Progress::AlreadyRestored);
                }
                if previous > serial {
                    return Err(Error::Authority);
                }
            }
            if now < group_ready_ns {
                return Ok(Progress::WaitUntil(group_ready_ns));
            }
            for region in [self.ring.memory, self.ring.remote, self.ring.host] {
                io.zero_dma(region).map_err(Error::Access)?;
            }
            io.publish_dma().map_err(Error::Access)?;
            if io.read_pointer(self.ring.remote).map_err(Error::Access)? != 0
                || io.read_pointer(self.ring.host).map_err(Error::Access)? != 0
            {
                return Err(Error::Readback);
            }
            let completed = io.now_ns().map_err(Error::Access)?;
            if completed < now || completed >= permit.deadline_ns() {
                return Err(Error::Deadline);
            }
            self.state = RefillState::Restored(serial);
            Ok(Progress::Restored)
        })();
        if result.is_err() {
            self.state = RefillState::Faulted;
        }
        result
    }
}

fn ring(
    kind: Kind,
    profile: MemoryProfile,
    memory: DmaRegion,
    read_pointers: DmaRegion,
    write_pointers: DmaRegion,
    msi: Option<Msi>,
) -> Result<Ring, Error> {
    let entries = kind.entries(profile);
    let stride = kind.entry_bytes();
    let memory = memory.slice(0, entries * stride)?;
    if !memory.address().is_multiple_of(8) {
        return Err(srng_hw::Error::Address.into());
    }
    let id = kind.id();
    let remote = read_pointers.slice(id * 4, 4)?;
    let host = write_pointers.slice((id - DMAC_START) * 4, 4)?;
    let (head, tail) = if kind.source() {
        (host, remote)
    } else {
        (remote, host)
    };
    let (msi, msi_data) = msi.map_or((0, 0), |msi| (msi.address, msi.data));
    let low = if kind.source() {
        Some(u16::try_from(entries / 8).map_err(|_| htt::Error::InvalidLowThreshold)?)
    } else {
        None
    };
    let setup = RingSetup {
        route: htt::Route::lmac(kind.role(), 0)?,
        geometry: htt::Geometry::new(entries, stride)?,
        addresses: Addresses {
            ring: memory.address(),
            head: head.address(),
            tail: tail.address(),
            msi,
            msi_data,
        },
        swaps: Swaps::default(),
        interrupt: Interrupt {
            batch_entries: u32::from(!kind.source()),
            timer_us: if kind.source() { 500 } else { 256 },
            low_threshold: low,
            ..Interrupt::default()
        },
    };
    // Validate the full wire representation before touching DMA.
    setup.encode()?;
    Ok(Ring {
        kind,
        memory,
        remote,
        host,
        setup,
    })
}

/// Validated LMAC ring initialization and firmware-publication geometry.
#[derive(Debug)]
pub struct Plan {
    init: wmi_init::Plan,
    cmem: dp_hw::Cmem,
    read_pointers: DmaRegion,
    write_pointers: DmaRegion,
    rings: [Ring; RING_COUNT],
}

impl Plan {
    /// Preflight the complete LMAC allocation set, including existing REO
    /// storage and the shared RDP table. No rounded power-of-two geometry:
    /// the default monitor destination is exactly 8,092 entries.
    ///
    /// # Errors
    /// Rejects overlapping regions, missing slots, invalid interrupt or
    /// unrepresentable wire geometry.
    pub fn new(hardware: &dp_hw::Initialized, memory: Memory) -> Result<Self, Error> {
        let init = *hardware.init();
        let rdp = hardware.read_pointers();
        let wrp = memory.write_pointers;
        let regions = [memory.rings[0], memory.rings[1], memory.rings[2], rdp, wrp];
        for (index, region) in regions.iter().enumerate() {
            if regions[..index].iter().any(|other| region.overlaps(*other))
                || hardware.regions().iter().any(|reo| region.overlaps(*reo))
            {
                return Err(srng_hw::Error::Overlap.into());
            }
        }
        let [refill, monitor, destination] = memory.rings;
        let build = |kind, region, msi| ring(kind, init.profile(), region, rdp, wrp, msi);
        Ok(Self {
            init,
            cmem: hardware.cmem(),
            read_pointers: rdp,
            write_pointers: wrp,
            rings: [
                build(Kind::Refill, refill, None)?,
                build(Kind::MonitorBuffer, monitor, None)?,
                build(Kind::MonitorDestination, destination, hardware.msi(8))?,
            ],
        })
    }

    /// Initialize each exact descriptor and pointer extent before firmware
    /// receives any address. All allocations remain armed on failure.
    ///
    /// # Errors
    /// Stops at the first adapter error; no setup witness escapes.
    pub fn initialize<I: Io>(self, io: &mut I) -> Result<Initialized, I::Error> {
        for ring in &self.rings {
            io.zero_dma(ring.memory)?;
            io.zero_dma(ring.remote)?;
            io.zero_dma(ring.host)?;
        }
        io.publish_dma()?;
        Ok(Initialized {
            init: self.init,
            cmem: self.cmem,
            read_pointers: self.read_pointers,
            write_pointers: self.write_pointers,
            rings: self.rings,
        })
    }

    /// Planned ring allocations and pointer words in LMAC kind order.
    #[must_use = "reserve only the disjoint RDP slots used by the planned rings"]
    pub const fn rings(&self) -> &[Ring; RING_COUNT] {
        &self.rings
    }
}

/// Successfully initialized LMAC ring and pointer inventory.
#[derive(Debug)]
pub struct Initialized {
    init: wmi_init::Plan,
    cmem: dp_hw::Cmem,
    read_pointers: DmaRegion,
    write_pointers: DmaRegion,
    rings: [Ring; RING_COUNT],
}

impl Initialized {
    /// Original WMI resource plan for this physical boot.
    #[must_use = "bind the ring set to the exact acknowledged radio plan"]
    pub const fn init(&self) -> &wmi_init::Plan {
        &self.init
    }

    /// CMEM aperture shared with common UMAC cookie conversion.
    #[must_use = "require the corresponding programmed copy-cache table"]
    pub const fn cmem(&self) -> dp_hw::Cmem {
        self.cmem
    }

    /// Shared coherent remote pointer table.
    #[must_use = "retain the same coherent hardware pointer table"]
    pub const fn read_pointers(&self) -> DmaRegion {
        self.read_pointers
    }

    /// Coherent host publication pointer table for firmware-managed rings.
    #[must_use = "retain the same coherent firmware doorbell table"]
    pub const fn write_pointers(&self) -> DmaRegion {
        self.write_pointers
    }

    /// Exact initialized ring geometry for native workers.
    #[must_use = "bind ring workers to their prepared allocation extents"]
    pub const fn rings(&self) -> &[Ring; RING_COUNT] {
        &self.rings
    }
}

/// One per-device inventory of worker bindings.
///
/// A claim survives worker
/// destruction: restarting a worker requires recovering its original owner,
/// not reconstructing another cursor over live firmware memory.
#[derive(Debug)]
pub struct Workers {
    initialized: Initialized,
    claims: ring_claim::Claims<RING_COUNT>,
}

impl Workers {
    /// Transfer the initialized inventory into exclusive worker claim ownership.
    #[must_use = "retain the initialized ring inventory"]
    pub const fn new(initialized: Initialized) -> Self {
        Self {
            claims: ring_claim::Claims::new(initialized.init().boot()),
            initialized,
        }
    }

    /// Original initialized LMAC hardware inventory.
    #[must_use = "use the original initialized inventory for HTT publication"]
    pub const fn initialized(&self) -> &Initialized {
        &self.initialized
    }

    /// Whether every LMAC ring has been claimed.
    #[must_use = "all ring workers must be bound before admitting runtime packets"]
    pub fn complete(&self) -> bool {
        self.claims.complete()
    }

    /// Check that the supplied allocation belongs to an unclaimed worker.
    ///
    /// # Errors
    /// Rejects stale boots, duplicate claims, wrong allocation bases and short
    /// allocations without changing the inventory.
    pub fn candidate(
        &self,
        boot: crate::transport::BootIdentity,
        kind: Kind,
        allocation: DmaRegion,
    ) -> Result<Ring, Error> {
        let index = kind.index();
        let ring = self.initialized.rings[index];
        self.claims
            .check(boot, index, ring.memory, allocation)
            .map_err(Error::Claim)?;
        Ok(ring)
    }

    /// Transfer a previously checked ring into its sole worker.
    ///
    /// # Errors
    /// Same validation as candidate; failures leave all claims unchanged.
    pub fn claim(
        &mut self,
        boot: crate::transport::BootIdentity,
        kind: Kind,
        allocation: DmaRegion,
    ) -> Result<Ring, Error> {
        let ring = self.candidate(boot, kind, allocation)?;
        self.claims
            .claim(boot, kind.index(), ring.memory, allocation)
            .map_err(Error::Claim)?;
        Ok(ring)
    }
}

/// Order from `dp_rx_htt_setup` followed by `dp_rx_pdev_alloc`. The compact
/// filter must be published before the monitor destination is advertised;
/// its own status filter follows destination setup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    /// Publish the receive-buffer refill ring.
    Refill,
    /// Publish the monitor-buffer ring.
    MonitorBuffer,
    /// Publish the compact receive metadata filter.
    CompactFilter,
    /// Publish the monitor destination ring after the filter.
    MonitorDestination,
    /// Select PHY status delivery on the now-advertised monitor destination.
    MonitorStatusFilter,
    /// Every required LMAC publication step completed.
    Complete,
}

impl Step {
    pub(crate) const fn next(self) -> Self {
        match self {
            Self::Refill => Self::MonitorBuffer,
            Self::MonitorBuffer => Self::CompactFilter,
            Self::CompactFilter => Self::MonitorDestination,
            Self::MonitorDestination => Self::MonitorStatusFilter,
            Self::MonitorStatusFilter | Self::Complete => Self::Complete,
        }
    }
}

/// Initial monitor destination policy, before any capture VDEV exists.
/// Both policies publish all rings and retain their original DMA owners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PhyStatus {
    /// Deliver PHY status for a registered consumer.
    Enabled,
    /// No PHY status consumer. Leave the separate compact RX filter active.
    Disabled,
}

impl PhyStatus {
    pub(crate) const fn mode(self) -> MonitorMode {
        match self {
            Self::Enabled => MonitorMode::Status,
            Self::Disabled => MonitorMode::Disabled,
        }
    }
}

/// Last published monitor filter intent, not an acknowledgement or a DMA fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MonitorMode {
    /// Normal PHY-only status.
    Status,
    /// Full packet capture owned by this exact live monitor VDEV.
    Capture(crate::transport::VifTarget),
    /// Global monitor disable.
    Disabled,
}

impl MonitorMode {
    const fn filter(self) -> htt::MonitorFilter {
        match self {
            Self::Status => htt::MonitorFilter::Status,
            Self::Capture(_) => htt::MonitorFilter::Capture,
            Self::Disabled => htt::MonitorFilter::Disabled,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Program {
    setups: [RingSetup; RING_COUNT],
    pub(crate) phy_status: PhyStatus,
    pub(crate) step: Step,
    pub(crate) monitor: Option<MonitorMode>,
    pub(crate) monitor_publication: Option<crate::transport::ControlTicket>,
}

impl Program {
    pub(crate) fn new(initialized: &Initialized, phy_status: PhyStatus) -> Self {
        Self {
            setups: initialized.rings.each_ref().map(Ring::setup),
            phy_status,
            step: Step::Refill,
            monitor: None,
            monitor_publication: None,
        }
    }

    pub(crate) fn payload(&self, bytes: &mut [u8; MAX_COMMAND_BYTES]) -> Result<usize, htt::Error> {
        let setup = match self.step {
            Step::Refill => self.setups[0],
            Step::MonitorBuffer => self.setups[1],
            Step::CompactFilter => {
                *bytes = compact_filter(self.setups[0])?;
                return Ok(bytes.len());
            }
            Step::MonitorDestination => self.setups[2],
            Step::MonitorStatusFilter => {
                *bytes = self.monitor_payload(self.phy_status.mode())?;
                return Ok(bytes.len());
            }
            Step::Complete => return Ok(0),
        };
        let encoded = setup.encode()?;
        bytes[..encoded.len()].copy_from_slice(&encoded);
        Ok(encoded.len())
    }
    pub(crate) fn monitor_payload(
        &self,
        mode: MonitorMode,
    ) -> Result<[u8; MAX_COMMAND_BYTES], htt::Error> {
        let setup = self.setups[2];
        mode.filter().encode(setup.route, setup.swaps)
    }
}

/// Data-path RX TLV selection from the reference QCN9274-family filter.
/// The three selected TLVs and two compact masks must match `rx_compact`.
/// Packet buffer size is independent of the refill-ring entry count.
fn compact_filter(setup: RingSetup) -> Result<[u8; MAX_COMMAND_BYTES], htt::Error> {
    htt::RxFilter {
        route: setup.route,
        swaps: setup.swaps,
        buffer_bytes: RX_BUFFER_BYTES,
        capture_lengths: [0; 3],
        packet_flags: [0, 0, 1 << 24, (1 << 18) | (1 << 21) | (1 << 24)],
        tlvs: 0x0d,
        offsets: Some(htt::RxOffsets {
            packet: rx_compact::DESCRIPTOR_BYTES_U16,
            mpdu_start: u16::try_from(rx_compact::MSDU_END_BYTES)
                .map_err(|_| htt::Error::InvalidFilter)?,
            ..htt::RxOffsets::default()
        }),
        compact: Some(htt::CompactMasks {
            mpdu_start: rx_compact::MPDU_START_MASK,
            mpdu_end: 0,
            msdu_end: rx_compact::MSDU_END_MASK,
        }),
        drop_threshold: None,
        logs: [false; 3],
        packet_tlv_offset: None,
        monitor_enabled: true,
    }
    .encode()
}
