// SPDX-License-Identifier: GPL-2.0-only
//! Wave 7 datapath configuration before WMI INIT.
//!
//! Register geometry follows backports 7.2 `wifi7/hal.c`, `wifi7/hal.h`,
//! `wifi7/hal_qcn9274.c`, `dp.c`, `dp_rx.c` and downstream patches 701/733.
//! Both chips use the IPQ5332 WBM release profile and four REO rings.

use core::num::NonZeroU32;

pub mod general_stop;
pub mod idle_trial;
pub mod observation;
pub mod peer;
pub mod retained;
pub mod rx_gate;
pub mod tcl_halt;
pub mod tqm;
pub mod wbm;

use crate::{
    qmi_target::DeviceMemory,
    ring_claim,
    srng::{self, Geometry},
    srng_hw::{
        self, Direction, DmaRegion, Interrupt, Io, Msi, Parameters, Register, Registers, Space,
    },
    transport::BootIdentity,
    wmi_init::{self, MemoryProfile},
};

/// Number of common UMAC rings in the Wave 7 datapath profile.
pub const RING_COUNT: usize = 18;
/// Byte extent required for the complete cookie conversion primary table.
pub const PPT_BYTES: u32 = 4 * crate::cookie::PPT_ENTRIES as u32;

const REO_BASE: u32 = 0x00a3_8000;
const WBM_BASE: u32 = 0x00a3_4000;
const TCL_BASE: u32 = 0x00a4_4000;

/// Datapath register, geometry or binding validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// CMEM aperture is absent, unaligned or too short for the primary table.
    Cmem,
    /// Hardware witness belongs to another physical boot.
    WrongBoot,
    /// SRNG cursor or geometry validation failed.
    Ring(srng::Error),
    /// Register or DMA extent validation failed.
    Hardware(srng_hw::Error),
    /// Interrupt resources disagree with the physical chip.
    Interrupt,
    /// An existing initialized output must not be overwritten.
    OccupiedOutput,
    /// Ring allocation ownership or claim validation failed.
    Claim(ring_claim::Error),
}

impl From<srng::Error> for Error {
    fn from(error: srng::Error) -> Self {
        Self::Ring(error)
    }
}

impl From<srng_hw::Error> for Error {
    fn from(error: srng_hw::Error) -> Self {
        Self::Hardware(error)
    }
}

/// QMI-reported CMEM base, with room for the hardware's entire PPT.
/// CMEM uses a device register aperture, not a host DMA address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cmem {
    boot: BootIdentity,
    base: u32,
}

impl Cmem {
    /// # Errors
    /// Requires an aligned, nonzero 32-bit device offset and complete PPT.
    pub fn new(boot: BootIdentity, memory: DeviceMemory) -> Result<Self, Error> {
        let start = u32::try_from(memory.start).map_err(|_| Error::Cmem)?;
        if start == 0
            || !start.is_multiple_of(4)
            || memory.size < u64::from(PPT_BYTES)
            || start.checked_add(PPT_BYTES - 4).is_none()
        {
            return Err(Error::Cmem);
        }
        Ok(Self { boot, base: start })
    }

    /// Original physical boot identity of the validated CMEM aperture.
    #[must_use = "bind the CMEM aperture to the same hardware boot"]
    pub const fn boot(self) -> BootIdentity {
        self.boot
    }

    /// Validated device register offset for primary-table programming.
    #[must_use = "use the validated device aperture for PPT programming"]
    pub const fn base(self) -> u32 {
        self.base
    }

    const fn settings(self) -> [retained::Setting; 6] {
        use retained::Setting;
        // CMEM upper address field = 0x10; cookie bits 0..8 SPT, 9..19 PPT.
        const COMMON: u32 = 0x10 | (19 << 8) | (8 << 13) | (1 << 18);
        const CONVERSION: u32 = crate::release_layout::WAVE7.conversion_mask() | 0x100;
        [
            Setting::direct(device(REO_BASE + 0x6c), self.base, u32::MAX),
            Setting::direct(
                device(REO_BASE + 0x70),
                COMMON | (1 << 19) | (1 << 20),
                0x1f_ffff,
            ),
            Setting::direct(device(WBM_BASE + 0x40), self.base, u32::MAX),
            Setting::direct(device(WBM_BASE + 0x44), COMMON, 0x7_ffff),
            Setting::masked(device(WBM_BASE + 0x90), 0xb, 0xb),
            // Patch 733: rings 0,1,2,3,5. Preserve unrelated register bits.
            Setting::masked(device(WBM_BASE + 0x94), CONVERSION, CONVERSION),
        ]
    }

    #[inline(never)]
    fn configure<I: Io>(self, io: &mut I) -> Result<(), I::Error> {
        for setting in self.settings() {
            setting.program(io)?;
        }
        Ok(())
    }
}

const fn device(offset: u32) -> Register {
    Register {
        space: Space::Device,
        offset,
    }
}

/// Logical owner of each common UMAC ring.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// Host receive completion ring selected by REO destination index.
    ReoDestination(u8),
    /// Host-produced link-descriptor release ring.
    LinkRelease,
    /// Host-produced transmit data ring selected by logical TCL index.
    Tcl(u8),
    /// Hardware-produced transmit completion ring for a logical TCL index.
    TxCompletion(u8),
    /// Host-produced REO reinjection ring.
    Reinject,
    /// Hardware-produced WBM receive release ring.
    RxRelease,
    /// Hardware-produced REO exception destination.
    Exception,
    /// Host-produced REO command ring.
    ReoCommand,
    /// Hardware-produced REO command status ring.
    ReoStatus,
}

/// Physical ring specification shared by both Wave 7 chips.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RingSpec {
    /// Logical role served by this physical ring.
    pub role: Role,
    /// Physical hardware ring identifier used for pointer-table indexing.
    pub id: u8,
    /// Whether the host produces or consumes descriptors.
    pub direction: Direction,
    base: u32,
    head: u32,
    /// Hardware descriptor stride in bytes.
    pub descriptor_bytes: usize,
    /// Actual group in the QCN6432 external interrupt mask, before modulo
    /// assignment to the allocated DP MSI vectors.
    pub msi_group: Option<u8>,
}

impl RingSpec {
    /// Descriptor count selected by the firmware memory profile.
    #[must_use = "allocate the exact selected profile geometry"]
    pub const fn entries(self, profile: MemoryProfile) -> u32 {
        match self.role {
            Role::ReoDestination(_) | Role::ReoStatus => 2048,
            Role::LinkRelease => 64,
            Role::Tcl(_) => 512,
            Role::TxCompletion(_) => match profile {
                MemoryProfile::Default => 32768,
                MemoryProfile::Low512 | MemoryProfile::Low256 => 16384,
            },
            Role::Reinject => 32,
            Role::RxRelease => match profile {
                MemoryProfile::Default => 16384,
                MemoryProfile::Low512 | MemoryProfile::Low256 => 8192,
            },
            Role::Exception => 128,
            Role::ReoCommand => 256,
        }
    }

    const fn registers(self) -> Result<Registers, srng_hw::Error> {
        Registers::new(Space::Device, self.base, self.head)
    }

    fn plan(
        self,
        profile: MemoryProfile,
        pointers: DmaRegion,
        ring: DmaRegion,
        msi: Option<Msi>,
    ) -> Result<srng_hw::Plan, Error> {
        let (batch_entries, timer_us) = match self.role {
            Role::ReoDestination(_) => (128, 500),
            Role::TxCompletion(_) => (256, 1000),
            _ => (1, 256),
        };
        let geometry = Geometry::new(
            self.entries(profile),
            u32::try_from(self.descriptor_bytes).map_err(|_| srng_hw::Error::Field)?,
        )?;
        Ok(srng_hw::Plan::new(Parameters {
            registers: self.registers()?,
            direction: self.direction,
            ring_id: self.id,
            geometry,
            ring,
            remote: pointers.slice(u32::from(self.id) * 4, 4)?,
            interrupt: Interrupt {
                msi,
                batch_entries,
                timer_us,
                low_entries: 0,
            },
        })?)
    }
}

const fn reo(index: u8) -> RingSpec {
    RingSpec {
        role: Role::ReoDestination(index),
        id: index + 1,
        direction: Direction::Destination,
        base: REO_BASE + 0x500 + index as u32 * 0x78,
        head: REO_BASE + 0x3048 + index as u32 * 8,
        descriptor_bytes: crate::rx_wire::RECEIVE_BYTES,
        msi_group: Some(index + 4),
    }
}

const fn tcl(index: u8) -> RingSpec {
    RingSpec {
        role: Role::Tcl(index),
        id: 24 + index,
        direction: Direction::Source,
        base: TCL_BASE + 0x910 + index as u32 * 0x78,
        head: TCL_BASE + 0x2000 + index as u32 * 8,
        descriptor_bytes: crate::tcl::COMMAND_BYTES,
        msi_group: None,
    }
}

const fn release(role: Role, physical: u8, group: u8) -> RingSpec {
    RingSpec {
        role,
        id: 128 + physical,
        direction: Direction::Destination,
        base: WBM_BASE + 0xe08 + physical as u32 * 0x78,
        head: WBM_BASE + 0x30c8 + physical as u32 * 8,
        descriptor_bytes: crate::wbm::COMPLETION_BYTES,
        msi_group: Some(group),
    }
}

/// Allocation inventory. REO destinations precede the common rings in the
/// array, but initialization follows the original common-ring-first order.
pub const RINGS: [RingSpec; RING_COUNT] = [
    reo(0),
    reo(1),
    reo(2),
    reo(3),
    RingSpec {
        role: Role::LinkRelease,
        id: 121,
        direction: Direction::Source,
        base: WBM_BASE + 0x37c,
        head: WBM_BASE + 0x3010,
        descriptor_bytes: crate::wbm::COMPLETION_BYTES,
        msi_group: None,
    },
    tcl(0),
    release(Role::TxCompletion(0), 0, 0),
    tcl(1),
    release(Role::TxCompletion(1), 1, 1),
    tcl(2),
    release(Role::TxCompletion(2), 2, 2),
    tcl(3),
    release(Role::TxCompletion(3), 3, 11),
    RingSpec {
        role: Role::Reinject,
        id: 16,
        direction: Direction::Source,
        base: REO_BASE + 0x320,
        head: REO_BASE + 0x3028,
        descriptor_bytes: 32,
        msi_group: None,
    },
    release(Role::RxRelease, 5, 3),
    RingSpec {
        role: Role::Exception,
        id: 0,
        direction: Direction::Destination,
        base: REO_BASE + 0x8c0,
        head: REO_BASE + 0x3088,
        descriptor_bytes: crate::rx_wire::RECEIVE_BYTES,
        msi_group: Some(3),
    },
    RingSpec {
        role: Role::ReoCommand,
        id: 20,
        direction: Direction::Source,
        base: REO_BASE + 0x2a8,
        head: REO_BASE + 0x3020,
        descriptor_bytes: crate::reo_wire::COMMAND_BYTES,
        msi_group: None,
    },
    RingSpec {
        role: Role::ReoStatus,
        id: 21,
        direction: Direction::Destination,
        base: REO_BASE + 0xaa0,
        head: REO_BASE + 0x30a8,
        descriptor_bytes: crate::reo_wire::STATUS_BYTES,
        msi_group: Some(3),
    },
];

const fn reo_settings() -> [retained::Setting; 8] {
    use retained::Setting;
    [
        Setting::masked(device(REO_BASE), 0xc, 0xc),
        // Fragments and BARs both go to REO2SW0 (exception ring).
        Setting::masked(device(REO_BASE + 0xb9c), 0, 0xff << 17),
        Setting::direct(device(REO_BASE + 0xb28), 100_000, u32::MAX),
        Setting::direct(device(REO_BASE + 0xb2c), 100_000, u32::MAX),
        Setting::direct(device(REO_BASE + 0xb30), 100_000, u32::MAX),
        Setting::direct(device(REO_BASE + 0xb34), 40_000, u32::MAX),
        // Hash routes repeat SW1, SW2, SW3, SW4.
        Setting::direct(device(REO_BASE + 0xc), 0x4321_4321, u32::MAX),
        Setting::direct(device(REO_BASE + 0x10), 0x4321_4321, u32::MAX),
    ]
}

#[inline(never)]
fn configure_reo<I: Io>(io: &mut I) -> Result<(), I::Error> {
    for setting in reo_settings() {
        setting.program(io)?;
    }
    Ok(())
}

/// Maximum DP vector allocation supported by the native group map.
pub const MAX_MSI_VECTORS: usize = 16;

/// Actual MSI messages for the platform's allocated DP vectors. GIC MSI
/// data and doorbell addresses need not form a contiguous numerical range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MsiVectors {
    messages: [Msi; MAX_MSI_VECTORS],
    count: NonZeroU32,
}

impl MsiVectors {
    /// Validate every allocated message before ring programming.
    /// # Errors
    /// Requires a nonempty supported count, valid doorbell addresses and
    /// distinct address/data pairs for distinct vectors.
    pub fn new(messages: &[Msi]) -> Result<Self, Error> {
        let count = u32::try_from(messages.len())
            .ok()
            .and_then(NonZeroU32::new)
            .ok_or(Error::Interrupt)?;
        let first = *messages.first().ok_or(Error::Interrupt)?;
        if messages.len() > MAX_MSI_VECTORS {
            return Err(Error::Interrupt);
        }
        for (index, message) in messages.iter().enumerate() {
            DmaRegion::new(message.address, 4)?;
            if message.address == 0
                || !message.address.is_multiple_of(4)
                || messages[..index].contains(message)
            {
                return Err(Error::Interrupt);
            }
        }
        let mut stored = [first; MAX_MSI_VECTORS];
        stored[..messages.len()].copy_from_slice(messages);
        Ok(Self {
            messages: stored,
            count,
        })
    }

    /// Number of actually allocated vectors, not active NAPI groups.
    #[must_use = "match the exact Linux IRQ vector inventory"]
    pub const fn vector_count(&self) -> NonZeroU32 {
        self.count
    }

    /// Use the actual message for the vector assigned to this group.
    #[must_use = "use the reference modulo mapping of interrupt groups to MSI vectors"]
    pub const fn group(&self, group: u8) -> Msi {
        self.messages[(group as u32 % self.count.get()) as usize]
    }
}

/// Coherent allocations and interrupt messages required for common UMAC setup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Memory {
    /// Ring allocations indexed in the order of the common hardware specification.
    pub rings: [DmaRegion; RING_COUNT],
    /// The same device-wide RDP table used by CE.
    pub read_pointers: DmaRegion,
    /// Platform DP vector messages on QCN6432, absent on direct IPQ5332.
    pub msi: Option<MsiVectors>,
}

/// Validate the complete configuration before changing hardware.
///
/// Keep only the immutable allocation geometry, not an array of expanded
/// register plans: expanding one ring at a time bounds kernel stack use.
#[derive(Debug)]
pub struct Plan {
    init: wmi_init::Plan,
    cmem: Cmem,
    memory: Memory,
}

/// Failure while expanding or publishing a validated configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InitError<E> {
    /// Register geometry could not be represented.
    Geometry(Error),
    /// Actual register or DMA operation failed.
    Io(E),
}

impl Plan {
    /// # Errors
    /// Rejects overlapping regions, missing pointer slots, invalid geometry
    /// and MSI assignments inconsistent with the physical chip.
    pub fn new(init: wmi_init::Plan, cmem: Cmem, memory: &Memory) -> Result<Self, Error> {
        if cmem.boot != init.boot {
            return Err(Error::WrongBoot);
        }
        if (init.chip() == crate::ce_hw::Chip::Qcn6432) != memory.msi.is_some() {
            return Err(Error::Interrupt);
        }
        for (index, ring) in memory.rings.iter().enumerate() {
            if ring.overlaps(memory.read_pointers)
                || memory.rings[..index]
                    .iter()
                    .any(|other| ring.overlaps(*other))
            {
                return Err(Error::Hardware(srng_hw::Error::Overlap));
            }
        }
        let plan = Self {
            init,
            cmem,
            memory: *memory,
        };
        for index in 0..RING_COUNT {
            plan.ring(index)?;
        }
        Ok(plan)
    }

    fn ring(&self, index: usize) -> Result<srng_hw::Plan, Error> {
        let spec = *RINGS
            .get(index)
            .ok_or(Error::Claim(ring_claim::Error::Unavailable))?;
        spec.plan(
            self.init.profile(),
            self.memory.read_pointers,
            self.memory.rings[index],
            spec.msi_group
                .and_then(|group| self.memory.msi.as_ref().map(|vectors| vectors.group(group))),
        )
    }

    /// Exact remote pointer words of the validated UMAC rings.
    /// # Errors
    /// A pointer word is not representable in the retained RDP region.
    pub fn pointer_words(&self) -> Result<[DmaRegion; RING_COUNT], Error> {
        let mut words = [self.memory.read_pointers; RING_COUNT];
        for (word, spec) in words.iter_mut().zip(RINGS) {
            *word = self.memory.read_pointers.slice(u32::from(spec.id) * 4, 4)?;
        }
        Ok(words)
    }

    /// Initialize common UMAC rings, REO routing and cookie conversion.
    ///
    /// The REO command owner writes the full slot-numbered descriptor before
    /// publication, so pre-seeding unused command headers is unnecessary.
    /// # Errors
    /// Rejects occupied output before touching hardware. Propagates the first
    /// failed MMIO or DMA operation; the output stays empty on failure.
    #[inline(never)]
    pub fn initialize<I: Io>(
        self,
        io: &mut I,
        output: &mut Option<Initialized>,
    ) -> Result<(), InitError<I::Error>> {
        if output.is_some() {
            return Err(InitError::Geometry(Error::OccupiedOutput));
        }
        self.cmem.configure(io).map_err(InitError::Io)?;
        for index in 4..RING_COUNT {
            self.ring(index)
                .map_err(InitError::Geometry)?
                .initialize(io)
                .map_err(InitError::Io)?;
        }
        configure_reo(io).map_err(InitError::Io)?;
        for index in 0..4 {
            self.ring(index)
                .map_err(InitError::Geometry)?
                .initialize(io)
                .map_err(InitError::Io)?;
        }
        *output = Some(Initialized { plan: self });
        Ok(())
    }
}

/// Witness for initialized pre-INIT hardware.
#[derive(Debug)]
pub struct Initialized {
    plan: Plan,
}

impl Initialized {
    /// Original WMI initialization plan associated with this hardware.
    #[must_use = "publish INIT only for this exact discovered radio plan"]
    pub const fn init(&self) -> &wmi_init::Plan {
        &self.plan.init
    }

    /// CMEM aperture programmed for cookie conversion.
    #[must_use = "use the configured CMEM aperture for cookie page setup"]
    pub const fn cmem(&self) -> Cmem {
        self.plan.cmem
    }

    /// Device-wide coherent hardware read-pointer table.
    #[must_use = "reuse the same device-wide pointer table for LMAC rings"]
    pub const fn read_pointers(&self) -> DmaRegion {
        self.plan.memory.read_pointers
    }

    /// Actual interrupt message assigned to a logical DP group, if hybrid.
    #[must_use = "share one DP vector allocation with firmware-managed rings"]
    pub const fn msi(&self, group: u8) -> Option<Msi> {
        match &self.plan.memory.msi {
            Some(vectors) => Some(vectors.group(group)),
            None => None,
        }
    }

    /// Actual allocation regions, for cross-inventory alias checks.
    #[must_use = "validate every hardware-visible allocation before publication"]
    pub const fn regions(&self) -> &[DmaRegion; RING_COUNT] {
        &self.plan.memory.rings
    }

    /// Exact initialized parameters for one ring, derived from immutable geometry.
    /// # Errors
    /// Invalid index or unrepresentable register geometry.
    pub fn parameters(&self, index: usize) -> Result<Parameters, Error> {
        Ok(self.plan.ring(index)?.parameters())
    }

    /// Retain every original common UMAC host source-ring stop plan.
    /// The caller holds this inventory through both member producer joins.
    /// # Errors
    /// The original ring configuration is incomplete or invalid.
    pub fn host_source_stop(&self) -> Result<HostSourceStop, Error> {
        self.host_ring_stop([
            Role::Tcl(0),
            Role::Tcl(1),
            Role::Tcl(2),
            Role::Tcl(3),
            Role::Reinject,
            Role::ReoCommand,
            Role::LinkRelease,
        ])
    }

    /// Retain the eleven original host-consumed completion rings.
    /// The special idle-link and firmware-owned rings are excluded.
    /// # Errors
    /// The original ring configuration is incomplete or invalid.
    pub fn host_destination_stop(&self) -> Result<HostDestinationStop, Error> {
        self.host_ring_stop([
            Role::ReoDestination(0),
            Role::ReoDestination(1),
            Role::ReoDestination(2),
            Role::ReoDestination(3),
            Role::TxCompletion(0),
            Role::TxCompletion(1),
            Role::TxCompletion(2),
            Role::TxCompletion(3),
            Role::RxRelease,
            Role::Exception,
            Role::ReoStatus,
        ])
    }

    fn host_ring_stop<const N: usize>(&self, roles: [Role; N]) -> Result<HostRingStop<N>, Error> {
        let boot = self.plan.init.boot();
        let ring = |role| {
            let index = RINGS
                .iter()
                .position(|spec| spec.role == role)
                .ok_or(Error::Claim(ring_claim::Error::Unavailable))?;
            Ok::<_, Error>(srng_hw::stop::Ring::new(boot, self.plan.ring(index)?)?)
        };
        // Build incrementally instead of materializing a second array of plans.
        let mut rings = core::array::from_fn(|_| None);
        for (slot, role) in rings.iter_mut().zip(roles) {
            *slot = Some(ring(role)?);
        }
        Ok(HostRingStop {
            boot,
            rings,
            prepared: false,
        })
    }

    /// Enumerate ring parameters without materializing a register-plan array.
    pub fn rings(&self) -> impl ExactSizeIterator<Item = Result<Parameters, Error>> + '_ {
        (0..RING_COUNT).map(|index| self.parameters(index))
    }
}

/// Retained local stop for one original common UMAC host ring inventory.
/// No firmware-owned or idle-link ring is modified.
#[derive(Debug)]
pub struct HostRingStop<const N: usize> {
    boot: BootIdentity,
    rings: [Option<srng_hw::stop::Ring>; N],
    prepared: bool,
}

/// Original host-produced ring inventory.
pub type HostSourceStop = HostRingStop<7>;
/// Original host-consumed ring inventory.
pub type HostDestinationStop = HostRingStop<11>;

impl<const N: usize> HostRingStop<N> {
    /// Original initialized physical boot.
    #[must_use = "correlate observations and operations with the original physical boot"]
    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    /// Check all original local rings before either member issues a write.
    /// # Errors
    /// An inaccessible, changed or non-idle ring rejects the stage.
    pub fn prepare<I: srng_hw::stop::Io>(
        &mut self,
        io: &mut I,
    ) -> Result<(), srng_hw::stop::Error<I::Error>> {
        self.prepared = false;
        for ring in &mut self.rings {
            ring.as_mut()
                .ok_or(srng_hw::stop::Error::NotPrepared)?
                .prepare(io)?;
        }
        self.prepared = true;
        Ok(())
    }

    /// Stop all original idle rings after both members have been preflighted.
    /// # Errors
    /// A failed or partial local stop retains all original DMA owners.
    pub fn stop<I: srng_hw::stop::Io>(
        &self,
        io: &mut I,
    ) -> Result<(), srng_hw::stop::Error<I::Error>> {
        if !self.prepared {
            return Err(srng_hw::stop::Error::NotPrepared);
        }
        for ring in &self.rings {
            ring.as_ref()
                .ok_or(srng_hw::stop::Error::NotPrepared)?
                .stop(io)?;
        }
        self.verify_held(io)
    }

    /// Recheck all original local stops after peer operations.
    /// # Errors
    /// Lost idle/disable state, geometry, cursor or epoch rejects readback.
    pub fn verify_held<I: srng_hw::stop::Io>(
        &self,
        io: &mut I,
    ) -> Result<(), srng_hw::stop::Error<I::Error>> {
        if !self.prepared {
            return Err(srng_hw::stop::Error::NotPrepared);
        }
        for ring in &self.rings {
            ring.as_ref()
                .ok_or(srng_hw::stop::Error::NotPrepared)?
                .verify_held(io)?;
        }
        Ok(())
    }
}

/// Own the single-use hardware witness and all UMAC binding claims.
#[derive(Debug)]
pub struct Workers {
    initialized: Initialized,
    claims: ring_claim::Claims<RING_COUNT>,
}

impl Workers {
    /// Transfer the initialized ring inventory into exclusive worker claim ownership.
    #[must_use = "keep the original initialized inventory"]
    pub const fn new(initialized: Initialized) -> Self {
        Self {
            claims: ring_claim::Claims::new(initialized.init().boot()),
            initialized,
        }
    }

    /// Original initialized hardware witness retained by the worker inventory.
    #[must_use = "retain the original hardware witness for WMI INIT"]
    pub const fn initialized(&self) -> &Initialized {
        &self.initialized
    }

    /// Whether every common UMAC ring has been claimed.
    #[must_use = "require every UMAC ring worker before packet admission"]
    pub fn complete(&self) -> bool {
        self.claims.complete()
    }

    fn index(role: Role) -> Result<usize, Error> {
        RINGS
            .iter()
            .position(|spec| spec.role == role)
            .ok_or(Error::Claim(ring_claim::Error::Unavailable))
    }

    fn extent(parameters: &Parameters) -> Result<DmaRegion, Error> {
        Ok(parameters.ring.slice(
            0,
            parameters
                .geometry
                .words()
                .checked_mul(4)
                .ok_or(srng_hw::Error::Field)?,
        )?)
    }

    /// Check that an allocation belongs to an unclaimed physical ring.
    ///
    /// # Errors
    /// Rejects invalid roles, stale generations, duplicate or wrong extents.
    pub fn candidate(
        &self,
        boot: BootIdentity,
        role: Role,
        allocation: DmaRegion,
    ) -> Result<Parameters, Error> {
        let index = Self::index(role)?;
        let parameters = self.initialized.parameters(index)?;
        self.claims
            .check(boot, index, Self::extent(&parameters)?, allocation)
            .map_err(Error::Claim)?;
        Ok(parameters)
    }

    /// Claim the checked descriptor allocation once for this boot.
    ///
    /// # Errors
    /// Same checks as candidate; invalid claims do not change ownership.
    pub fn claim(
        &mut self,
        boot: BootIdentity,
        role: Role,
        allocation: DmaRegion,
    ) -> Result<Parameters, Error> {
        let parameters = self.candidate(boot, role, allocation)?;
        self.claims
            .claim(
                boot,
                Self::index(role)?,
                Self::extent(&parameters)?,
                allocation,
            )
            .map_err(Error::Claim)?;
        Ok(parameters)
    }
}
