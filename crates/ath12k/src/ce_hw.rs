// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// CE initialization from ath12k/ce.c, wifi7/hal_qcn9274.c and Wave 7 patch 701.
//! Copy-engine register geometry and platform-specific interrupt setup.

use crate::{
    ce_owner::Identity,
    ce_profile::{self, HostPipe},
    ce_wire,
    srng::{self, Geometry},
    srng_hw::{
        self, Direction, DmaRegion, Interrupt, Io, Msi, Parameters, Register, Registers, Space,
    },
    transport::BootIdentity,
};

pub mod halt;
pub mod observation;

fn engine_base(chip: Chip, pipe: u8) -> (Space, u32) {
    let (space, base) = match chip {
        Chip::Ipq5332 => (Space::CopyEngine, 0),
        Chip::Qcn6432 => (Space::Device, crate::mmio::CE_BASE),
    };
    (space, base + u32::from(pipe) * 0x2000)
}

/// Physical Wave 7 chip profile for CE register and interrupt routing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Chip {
    /// IPQ5332 integrated radio with direct register resources and interrupts.
    Ipq5332,
    /// QCN6432 hybrid radio with windowed registers and MSI delivery.
    Qcn6432,
}

impl Chip {
    /// Physical WMI endpoint count from the corresponding hardware profile.
    /// Both Wave 7 chips use one radio per `SoC`; MLO spans device instances.
    #[must_use = "derive HTC startup from the selected hardware profile"]
    pub const fn wmi_endpoints(self) -> u8 {
        match self {
            Self::Ipq5332 | Self::Qcn6432 => 1,
        }
    }
}

/// Descriptor ring role within one copy engine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// Host-produced transmit descriptor ring.
    Source,
    /// Host-produced receive-buffer descriptor ring.
    Destination,
    /// Hardware-produced receive completion status ring.
    Status,
}

impl Kind {
    /// Exact hardware descriptor stride in bytes for this ring role.
    #[must_use = "use the exact descriptor stride for this CE ring"]
    pub const fn descriptor_bytes(self) -> u32 {
        match self {
            Self::Source => ce_wire::SOURCE_BYTES,
            Self::Destination => ce_wire::DESTINATION_BYTES,
            Self::Status => ce_wire::STATUS_BYTES,
        }
    }

    const fn ring_base(self) -> u32 {
        match self {
            Self::Source => 0,
            Self::Destination => 0x1000,
            Self::Status => 0x1058,
        }
    }

    const fn ring_id(self, pipe: u8) -> u8 {
        match self {
            Self::Source => 64 + pipe,
            Self::Destination => 81 + pipe,
            Self::Status => 100 + pipe,
        }
    }

    const fn direction(self) -> Direction {
        match self {
            Self::Source | Self::Destination => Direction::Source,
            Self::Status => Direction::Destination,
        }
    }

    const fn entries(self, profile: HostPipe) -> u32 {
        match self {
            Self::Source => profile.source_entries,
            Self::Destination | Self::Status => profile.destination_entries,
        }
    }

    fn geometry(self, profile: HostPipe) -> Result<Geometry, Error> {
        let entries = self
            .entries(profile)
            .checked_next_power_of_two()
            .ok_or(Error::Geometry)?;
        let geometry = Geometry::new(entries, self.descriptor_bytes())?;
        if geometry.words() > 0xffff
            || profile.max_bytes == 0
            || profile.max_bytes > 0xffff
            || (self != Self::Source && entries < 3)
        {
            return Err(Error::Geometry);
        }
        Ok(geometry)
    }

    /// Exact coherent allocation size, or absence for a disabled ring.
    /// Uses the same rounded geometry as the hardware programming plan.
    ///
    /// # Errors
    /// Invalid ring geometry or transfer size.
    pub fn allocation_bytes(self, profile: HostPipe) -> Result<Option<u32>, Error> {
        if self.entries(profile) == 0 {
            return Ok(None);
        }
        Ok(Some(self.geometry(profile)?.words() * 4))
    }
}

/// Exact register and read-pointer slot identity shared by CE setup and
/// read-only diagnostic observations of the original host-owned rings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RingLocation {
    /// Physical register block and head/tail pointer locations.
    pub registers: Registers,
    /// Index into the original coherent hardware read-pointer table.
    pub ring_id: u8,
}

impl RingLocation {
    /// Resolve a ring that is actually present in the original host profile.
    /// No firmware-only or absent CE register is accessible through this API.
    ///
    /// # Errors
    /// Invalid pipe, absent host ring or unrepresentable register geometry.
    pub fn new(chip: Chip, pipe: u8, kind: Kind) -> Result<Self, Error> {
        let profile = *ce_profile::HOST.get(usize::from(pipe)).ok_or(Error::Pipe)?;
        if kind.entries(profile) == 0 {
            return Err(Error::Geometry);
        }
        let (space, engine) = engine_base(chip, pipe);
        let base = engine + kind.ring_base();
        let head = engine
            + match kind {
                Kind::Source => 0x400,
                Kind::Destination => 0x1400,
                Kind::Status => 0x1408,
            };
        Ok(Self {
            registers: Registers::new(space, base, head)?,
            ring_id: kind.ring_id(pipe),
        })
    }
}

/// Invalid CE geometry, profile, interrupt assignment or ownership transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// CE pipe index is outside the supported inventory.
    Pipe,
    /// Ring allocation presence or geometry differs from the configured pipe.
    Geometry,
    /// MSI assignment differs from the chip and interrupt policy.
    Interrupt,
    /// Pipe configuration disagrees with the required hardware profile.
    Profile,
    /// Device handoff is incomplete or already sealed.
    Incomplete,
    /// Output already contains a ring witness.
    OccupiedOutput,
    /// SRNG geometry validation failed.
    Ring(srng::Error),
    /// Hardware register or DMA extent validation failed.
    Hardware(srng_hw::Error),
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RingSetup {
    chip: Chip,
    identity: Identity,
    kind: Kind,
    profile: HostPipe,
    ring: DmaRegion,
    /// Entire coherent read-pointer table; select the actual ring-ID word.
    read_pointers: DmaRegion,
    /// QCN6432 uses the actual GIC MSI message assigned to this CE.
    /// IPQ5332 uses its direct IRQs, and disabled CE interrupts have no MSI.
    msi: Option<Msi>,
}

/// Register and allocation identity retained for one initialized ring.
#[derive(Debug)]
struct InitializedRing {
    parameters: Parameters,
}

/// A single-use source-ring witness.
#[derive(Debug)]
pub struct InitializedTx {
    pub(crate) identity: Identity,
    pub(crate) profile: HostPipe,
    ring: InitializedRing,
}

impl InitializedTx {
    /// Register parameters bound to the initialized transmit ring.
    #[must_use = "bind the source backend to the actual initialized DMA geometry"]
    pub const fn parameters(&self) -> Parameters {
        self.ring.parameters
    }

    pub(crate) const fn into_parts(self) -> (Identity, HostPipe, Parameters) {
        (self.identity, self.profile, self.ring.parameters)
    }
}

/// A paired receive-buffer/status witness.
#[derive(Debug)]
pub struct InitializedRx {
    pub(crate) identity: Identity,
    pub(crate) profile: HostPipe,
    destination: InitializedRing,
    status: InitializedRing,
}

impl InitializedRx {
    /// Register parameters for the receive-buffer and completion rings, respectively.
    #[must_use = "bind the receive backend to the exact initialized ring pair"]
    pub const fn parameters(&self) -> (Parameters, Parameters) {
        (self.destination.parameters, self.status.parameters)
    }

    pub(crate) const fn into_parts(self) -> (Identity, HostPipe, Parameters, Parameters) {
        (
            self.identity,
            self.profile,
            self.destination.parameters,
            self.status.parameters,
        )
    }
}

/// Successfully initialized ownership witnesses for one host pipe.
#[derive(Debug)]
pub struct Initialized {
    /// Transmit witness when the pipe has a source ring.
    pub tx: Option<InitializedTx>,
    /// Paired receive witness when the pipe has a destination ring.
    pub rx: Option<InitializedRx>,
}

#[derive(Debug)]
struct RingPlan {
    setup: RingSetup,
    program: srng_hw::Plan,
    destination_control: Option<Register>,
}

fn interrupt(setup: RingSetup, geometry: Geometry) -> Result<Interrupt, Error> {
    let enabled = setup.profile.flags & ce_profile::DISABLE_INTERRUPT == 0;
    if setup.msi.is_some() != (enabled && setup.chip == Chip::Qcn6432) {
        return Err(Error::Interrupt);
    }
    if !enabled {
        return Ok(Interrupt::default());
    }
    let mut interrupt = Interrupt {
        msi: setup.msi,
        ..Interrupt::default()
    };
    match setup.kind {
        Kind::Source => interrupt.batch_entries = 1,
        Kind::Destination => {
            interrupt.timer_us = 1024;
            interrupt.low_entries = geometry.entries().checked_sub(3).ok_or(Error::Geometry)?;
        }
        Kind::Status => {
            interrupt.batch_entries = 1;
            interrupt.timer_us = 4096;
        }
    }
    Ok(interrupt)
}

impl RingPlan {
    /// Derive the register and interrupt setup from the actual CE profile.
    ///
    /// # Errors
    /// Rejects nonexistent rings, invalid address/size/interrupt fields,
    /// and incoherent DMA regions before any MMIO access.
    fn new(setup: RingSetup) -> Result<Self, Error> {
        let pipe = setup.identity.pipe;
        if usize::from(pipe) >= ce_profile::HOST.len() {
            return Err(Error::Pipe);
        }
        let geometry = setup.kind.geometry(setup.profile)?;
        let (space, engine) = engine_base(setup.chip, pipe);
        let RingLocation { registers, ring_id } = RingLocation::new(setup.chip, pipe, setup.kind)?;
        let remote = setup.read_pointers.slice(u32::from(ring_id) * 4, 4)?;
        let parameters = Parameters {
            registers,
            direction: setup.kind.direction(),
            ring_id,
            geometry,
            ring: setup.ring,
            remote,
            interrupt: interrupt(setup, geometry)?,
        };
        if setup.ring.overlaps(setup.read_pointers) {
            return Err(Error::Hardware(srng_hw::Error::Overlap));
        }
        let program = srng_hw::Plan::new(parameters)?;
        let destination_control = (setup.kind == Kind::Destination).then_some(Register {
            space,
            offset: engine + 0x10b0,
        });
        Ok(Self {
            setup,
            program,
            destination_control,
        })
    }

    fn initialize<I: Io>(self, io: &mut I) -> Result<InitializedRing, InitError<I::Error>> {
        let parameters = self.program.parameters();
        let failed = |reason| InitError::Io {
            identity: self.setup.identity,
            kind: self.setup.kind,
            reason,
        };
        self.program.initialize(io).map_err(failed)?;
        if let Some(register) = self.destination_control {
            let old = io.read32(register).map_err(failed)?;
            io.write32(register, (old & !0xffff) | self.setup.profile.max_bytes)
                .map_err(failed)?;
        }
        Ok(InitializedRing { parameters })
    }
}

/// A failed setup cannot be used as evidence that the ring is stopped.
/// Even the failing pipe's mappings must be retained for recovery.
#[derive(Debug, Eq, PartialEq)]
pub enum InitError<E> {
    /// Complete plan validation failed before initialization.
    Plan(Error),
    /// MMIO initialization failed; mappings may still be hardware-visible.
    Io {
        /// Physical boot and pipe of the failing register operation.
        identity: Identity,
        /// Ring role being initialized when the operation failed.
        kind: Kind,
        /// Original adapter register access failure.
        reason: E,
    },
}

impl<E> From<Error> for InitError<E> {
    fn from(error: Error) -> Self {
        Self::Plan(error)
    }
}

/// Coherent allocations for exactly the rings present on the host pipe.
/// Receive rings are created and validated as a pair.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Memory {
    /// Coherent allocation for the host transmit ring, if present.
    pub source: Option<DmaRegion>,
    /// Coherent allocation for the host receive-buffer ring, if present.
    pub destination: Option<DmaRegion>,
    /// Coherent allocation for the matching receive completion ring, if present.
    pub status: Option<DmaRegion>,
}

/// Complete inputs for validating and programming one physical CE pipe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Setup {
    /// Physical chip controlling register and interrupt layout.
    pub chip: Chip,
    /// Original physical boot and CE pipe identity.
    pub identity: Identity,
    /// Host ring counts and required pipe attributes.
    pub profile: HostPipe,
    /// Coherent ring allocations for this pipe.
    pub memory: Memory,
    /// Shared coherent read-pointer table covering the actual ring IDs.
    pub read_pointers: DmaRegion,
    /// Actual assigned MSI message when required by the chip and pipe.
    pub msi: Option<Msi>,
}

/// Validate the complete pipe before the first register write. The
/// platform owns resource acquisition and reset; this plan is single-use.
#[derive(Debug)]
pub struct Plan {
    setup: Setup,
}

impl Plan {
    /// # Errors
    /// Requires every configured ring's allocation, disjoint mapped
    /// extents and the correct IRQ delivery policy for this chip.
    pub fn new(setup: Setup) -> Result<Self, Error> {
        let expected = ce_profile::HOST
            .get(usize::from(setup.identity.pipe))
            .ok_or(Error::Pipe)?;
        if setup.profile.max_bytes != expected.max_bytes
            || setup.profile.flags != expected.flags
            || setup.profile.receive != expected.receive
            || (setup.profile.source_entries != 0) != (expected.source_entries != 0)
            || (setup.profile.destination_entries != 0) != (expected.destination_entries != 0)
        {
            return Err(Error::Profile);
        }
        let Memory {
            source,
            destination,
            status,
        } = setup.memory;
        if source.is_some() != (setup.profile.source_entries != 0)
            || destination.is_some() != (setup.profile.destination_entries != 0)
            || status.is_some() != destination.is_some()
            || (source.is_none() && destination.is_none() && setup.msi.is_some())
        {
            return Err(Error::Geometry);
        }
        for (first, second) in [
            (source, destination),
            (source, status),
            (destination, status),
        ] {
            if let (Some(first), Some(second)) = (first, second)
                && first.overlaps(second)
            {
                return Err(Error::Hardware(srng_hw::Error::Overlap));
            }
        }
        let plan = Self { setup };
        // Validate each ring before retaining the immutable compact setup.
        for (kind, region) in [
            (Kind::Source, source),
            (Kind::Destination, destination),
            (Kind::Status, status),
        ] {
            if let Some(region) = region {
                plan.ring(kind, region)?;
            }
        }
        Ok(plan)
    }

    fn ring(&self, kind: Kind, ring: DmaRegion) -> Result<RingPlan, Error> {
        RingPlan::new(RingSetup {
            chip: self.setup.chip,
            identity: self.setup.identity,
            kind,
            profile: self.setup.profile,
            ring,
            read_pointers: self.setup.read_pointers,
            msi: self.setup.msi,
        })
    }

    // Expand and program one ring at a time; no simultaneous source,
    // destination and status register-program arrays on the kernel stack.
    #[inline(never)]
    fn initialize_ring<I: Io>(
        &self,
        kind: Kind,
        region: DmaRegion,
        io: &mut I,
    ) -> Result<InitializedRing, InitError<I::Error>> {
        self.ring(kind, region)?.initialize(io)
    }

    /// Initialize all allocated rings and issue their ownership witnesses.
    /// Requires actual device reset/quiescence and the adapter's exclusive
    /// mapping of every resource. No descriptor is published by this step.
    ///
    /// # Errors
    /// Stops at the first adapter error, without a witness for an incomplete
    /// pipe. All mappings remain owned by the platform for recovery.
    #[inline(never)]
    pub fn initialize<I: Io>(self, io: &mut I) -> Result<Initialized, InitError<I::Error>> {
        let tx = self
            .setup
            .memory
            .source
            .map(|region| {
                Ok::<_, InitError<I::Error>>(InitializedTx {
                    identity: self.setup.identity,
                    profile: self.setup.profile,
                    ring: self.initialize_ring(Kind::Source, region, io)?,
                })
            })
            .transpose()?;
        let rx = self
            .setup
            .memory
            .destination
            .zip(self.setup.memory.status)
            .map(|(destination, status)| {
                Ok::<_, InitError<I::Error>>(InitializedRx {
                    identity: self.setup.identity,
                    profile: self.setup.profile,
                    destination: self.initialize_ring(Kind::Destination, destination, io)?,
                    status: self.initialize_ring(Kind::Status, status, io)?,
                })
            })
            .transpose()?;
        Ok(Initialized { tx, rx })
    }
}

/// Number of CE pipes in the shared Wave 7 host profile.
pub const PIPE_COUNT: usize = ce_profile::HOST.len();

impl Memory {
    const fn regions(self) -> [Option<DmaRegion>; 3] {
        [self.source, self.destination, self.status]
    }
}

/// All CE resources for one device. The default profile's ring counts
/// may be tuned, but the firmware-visible direction, buffer size, IRQ
/// policy and callback type must agree with the selected hardware.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceSetup {
    /// Physical chip controlling all device register programming.
    pub chip: Chip,
    /// Identity of the physical firmware boot.
    pub boot: BootIdentity,
    /// Host pipe configurations in CE index order.
    pub profiles: [HostPipe; PIPE_COUNT],
    /// Coherent allocations in the same CE index order.
    pub memory: [Memory; PIPE_COUNT],
    /// Device-wide coherent read-pointer table.
    pub read_pointers: DmaRegion,
    /// Actual MSI assignments indexed by physical CE pipe.
    pub msi: [Option<Msi>; PIPE_COUNT],
}

/// Borrowed, validated initialization plan for every pipe of one device.
#[derive(Debug)]
pub struct DevicePlan<'a> {
    setup: &'a DeviceSetup,
}

impl DeviceSetup {
    #[inline(never)]
    fn plan_at(&self, index: usize) -> Result<Plan, Error> {
        let identity = Identity {
            boot: self.boot,
            pipe: u8::try_from(index).map_err(|_| Error::Pipe)?,
        };
        Plan::new(Setup {
            chip: self.chip,
            identity,
            profile: self.profiles[index],
            memory: self.memory[index],
            read_pointers: self.read_pointers,
            msi: self.msi[index],
        })
    }

    #[inline(never)]
    fn initialize_at<I: Io>(
        &self,
        index: usize,
        io: &mut I,
        slot: &mut Option<Initialized>,
    ) -> Result<(), InitError<I::Error>> {
        let plan = self.plan_at(index)?;
        if plan.setup.memory.source.is_some() || plan.setup.memory.destination.is_some() {
            *slot = Some(plan.initialize(io)?);
        }
        Ok(())
    }
}

impl<'a> DevicePlan<'a> {
    /// Preflight every ring of every active pipe before touching any register.
    /// The immutable setup is borrowed; no large array of temporary register
    /// plans is placed on the kernel stack.
    ///
    /// # Errors
    /// Rejects inconsistent profiles, invalid geometry, missing resources,
    /// overlapping allocations (including cross-pipe aliasing), or wrong MSI.
    pub fn new(setup: &'a DeviceSetup) -> Result<Self, Error> {
        for (index, memory) in setup.memory.iter().enumerate() {
            for region in memory.regions().into_iter().flatten() {
                if setup.memory[..index]
                    .iter()
                    .flat_map(|previous| previous.regions())
                    .flatten()
                    .any(|previous| previous.overlaps(region))
                {
                    return Err(Error::Hardware(srng_hw::Error::Overlap));
                }
            }
            setup.plan_at(index)?;
        }
        Ok(Self { setup })
    }

    /// Initialize every active CE ring from a completely validated plan.
    /// Requires fresh hardware and exclusive mapped resources.
    ///
    /// # Errors
    /// Rejects occupied output before touching hardware or stops at the first
    /// adapter failure. Earlier completed pipe witnesses remain in output. The immutable
    /// setup is re-evaluated one pipe at a time, keeping stack use bounded.
    pub fn initialize<'out, I: Io>(
        self,
        io: &mut I,
        output: &'out mut [Option<Initialized>; PIPE_COUNT],
    ) -> Result<Device<'out>, InitError<I::Error>> {
        if output.iter().any(Option::is_some) {
            return Err(Error::OccupiedOutput.into());
        }
        for (index, slot) in output.iter_mut().enumerate() {
            self.setup.initialize_at(index, io, slot)?;
        }
        Ok(Device {
            boot: self.setup.boot,
            chip: self.setup.chip,
            pipes: output,
            sealed: false,
        })
    }
}

/// Initialized ring witnesses waiting for their corresponding pipe owners.
#[derive(Debug)]
pub struct Device<'a> {
    boot: BootIdentity,
    chip: Chip,
    pipes: &'a mut [Option<Initialized>; PIPE_COUNT],
    sealed: bool,
}

impl Device<'_> {
    /// Transfer an initialized pipe to its sole software owner.
    ///
    /// # Errors
    /// Rejects an out-of-range pipe number. An absent/already transferred
    /// pipe returns no witness.
    pub fn take(&mut self, pipe: u8) -> Result<Option<Initialized>, Error> {
        Ok(self
            .pipes
            .get_mut(usize::from(pipe))
            .ok_or(Error::Pipe)?
            .take())
    }

    /// Preflight the complete initialized-device handoff before starting
    /// any callback or DMA publication.
    ///
    /// # Errors
    /// Requires the matching boot and every initialized pipe transferred.
    pub fn validate_handoff(&self, boot: BootIdentity) -> Result<(), Error> {
        if self.boot != boot || self.sealed || self.pipes.iter().any(Option::is_some) {
            return Err(Error::Incomplete);
        }
        Ok(())
    }

    /// Seal HIF readiness after transferring all active ring witnesses,
    /// constructing their owners, posting RX buffers and starting the bus
    /// interrupt path. Those external operations must actually have
    /// succeeded; taking witnesses alone does not establish hardware readiness.
    ///
    /// # Errors
    /// Rejects an incomplete handoff or a second seal.
    pub fn confirm_hif_started(&mut self) -> Result<Ready, Error> {
        self.validate_handoff(self.boot)?;
        self.sealed = true;
        Ok(Ready {
            boot: self.boot,
            chip: self.chip,
        })
    }
}

/// Single-use device-wide HIF readiness witness for the current boot.
#[derive(Debug)]
pub struct Ready {
    pub(crate) boot: BootIdentity,
    pub(crate) chip: Chip,
}

impl Ready {
    /// Physical chip associated with the initialized HIF witness.
    #[must_use = "identify the initialized hardware profile"]
    pub const fn chip(&self) -> Chip {
        self.chip
    }
}
