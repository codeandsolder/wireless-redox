// SPDX-License-Identifier: GPL-2.0-only
//! WBE1.4 IPQ5332/QCN6432 UMAC recovery mailbox wire contract.
//!
//! The firmware transfers the entire mailbox using its own DMA path.
//! Recovery completion is not an interconnect drain. The platform must
//! retain the original coherent allocation for the firmware incarnation.

use core::num::NonZeroU64;

use crate::{ce_hw::Chip, srng_hw::DmaRegion, transport::BootIdentity};

/// Firmware advertisement required before recovery setup.
pub const SERVICE: u16 = 340;

/// Exact length of the HTT host-to-target setup message.
pub const SETUP_BYTES: usize = 20;
/// Exact firmware DMA transfer extent.
pub const MAILBOX_BYTES: usize = 12;
const MAILBOX_WIRE_BYTES: u32 = 12;
/// Firmware-checked mailbox signature.
pub const MAGIC: u32 = 0xdead_beef;
/// Firmware-to-host request word offset.
pub const REQUEST_OFFSET: u32 = 4;
/// Host-to-firmware acknowledgement word offset.
pub const ACK_OFFSET: u32 = 8;

/// WMI unit-test command extent including the WMI header. Used only by
/// an explicitly selected physical recovery qualification.
pub const TEST_COMMAND_BYTES: usize = 36;

/// Encode the exact WBE1.4 WAL debug request for ordinary UMAC recovery.
///
/// The original handler requires an existing VDEV and a configured mailbox.
/// QCN6432 dispatch: module 0x48 -> d01a945c, group 2 index 0x8e ->
/// d01acb30; option 1 calls d0168db0(4). No MLO teardown or error injection.
#[must_use = "publish on the original VDEV's negotiated WMI endpoint"]
pub fn test_command(vdev: u32) -> [u8; TEST_COMMAND_BYTES] {
    let mut output = [0; TEST_COMMAND_BYTES];
    let words = [
        0x1f003_u32,
        0x0147_0010,
        vdev,
        0x48,
        2,
        0,
        0x0010_0008,
        0x28e,
        1,
    ];
    for (bytes, word) in output.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *bytes = word.to_le_bytes();
    }
    output
}

/// Invalid setup geometry, sample, or acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Mailbox must be an eight-byte-aligned, nonzero 12-byte device-visible extent.
    Geometry,
    /// Mailbox does not have the exact wire extent.
    Extent,
    /// Firmware magic assertion would fail.
    Magic,
    /// Observation does not belong to this original boot and allocation.
    Ownership,
    /// Mailbox does not contain exactly the requested stage and no acknowledgement.
    NotPending,
}

/// Dedicated Wave7 IPC interrupt routing, separate from ordinary CE/DP MSI.
///
/// The exact stock device tree and matching QSDK host select these routes.
/// Physical activation and the IPQ5332 root QDI path still require live
/// qualification. Linux IRQ numbers are resolved from platform resources.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NotificationRoute {
    chip: Chip,
}

impl NotificationRoute {
    /// Select the physical member's dedicated IPC route on Wave7.
    #[must_use = "use the actual physical member"]
    pub const fn new(chip: Chip) -> Self {
        Self { chip }
    }

    /// Physical member associated with this route.
    #[must_use = "bind the route to the original chip"]
    pub const fn chip(self) -> Chip {
        self.chip
    }

    /// Original device-tree GIC SPI (not a Linux IRQ number).
    #[must_use = "resolve the named platform interrupt"]
    pub const fn spi(self) -> u32 {
        match self.chip {
            Chip::Ipq5332 => 419,
            Chip::Qcn6432 => 410,
        }
    }

    /// Exact HTT setup word, not the ordinary MSI data or Linux IRQ.
    #[must_use = "encode only the dedicated IPC notification selector"]
    pub const fn setup_data(self) -> u32 {
        match self.chip {
            Chip::Ipq5332 => 451,
            Chip::Qcn6432 => 7,
        }
    }

    /// QCN6432's root `PCIe1` MSI status W1C bit, absent on IPQ5332.
    /// The caller must own the original platform mapping and verify the
    /// status bit has cleared; do not clear unrelated MSI bits.
    #[must_use = "clear only the dedicated IPC notification"]
    pub const fn pcie_clear(self) -> Option<PcieClear> {
        match self.chip {
            Chip::Ipq5332 => None,
            Chip::Qcn6432 => Some(PcieClear {
                address: 0x1800_0884,
                mask: 1 << 8,
            }),
        }
    }
}

/// Host-side dedicated notification W1C register on the original root.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PcieClear {
    /// Physical address, not a radio-window offset.
    pub address: u64,
    /// Exact single bit written to the W1C register.
    pub mask: u32,
}

impl PcieClear {
    /// Check only the dedicated notification bit after its ordered clear.
    #[must_use = "do not infer clearing unrelated interrupt sources"]
    pub const fn cleared(self, status: u32) -> bool {
        status & self.mask == 0
    }
}

/// Recovery setup bound to the original firmware boot and mailbox region.
///
/// Use the physical Wave7 member's dedicated notification route. No
/// arbitrary MSI data or spare descriptor may be substituted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Setup {
    boot: BootIdentity,
    region: DmaRegion,
    route: NotificationRoute,
}

impl Setup {
    /// Prepare a setup description for the original coherent allocation.
    /// # Errors
    /// The mailbox must be nonzero, eight-byte aligned, and exactly 12 bytes.
    pub const fn new(boot: BootIdentity, region: DmaRegion, chip: Chip) -> Result<Self, Error> {
        if region.address() == 0
            || !region.address().is_multiple_of(8)
            || region.bytes() != MAILBOX_WIRE_BYTES
        {
            return Err(Error::Geometry);
        }
        Ok(Self {
            boot,
            region,
            route: NotificationRoute::new(chip),
        })
    }

    /// Dedicated route that must be owned before publication.
    #[must_use = "retain the original IPC notification resource"]
    pub const fn route(self) -> NotificationRoute {
        self.route
    }

    /// Original coherent storage that must remain owned after setup.
    #[must_use = "retain the original recovery mailbox"]
    pub const fn region(self) -> DmaRegion {
        self.region
    }

    /// Original firmware incarnation.
    #[must_use = "match the original firmware incarnation"]
    pub const fn boot(self) -> BootIdentity {
        self.boot
    }

    /// Encode the five original setup words.
    #[must_use = "submit only after retaining the mailbox and resolving the interrupt route"]
    pub fn encode(self) -> [u8; SETUP_BYTES] {
        let address = self.region.address().to_le_bytes();
        let mut bytes = [0; SETUP_BYTES];
        bytes[..4].copy_from_slice(&0x21_u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.route.setup_data().to_le_bytes());
        bytes[8..12].copy_from_slice(&(MAILBOX_WIRE_BYTES).to_le_bytes());
        bytes[12..].copy_from_slice(&address);
        bytes
    }

    /// Decode a copy of the original coherent mailbox, after platform DMA
    /// read ordering. This is not an atomic DMA witness.
    ///
    /// # Errors
    /// Rejects mismatched boot or allocation, malformed extent, or bad magic.
    pub fn observe(
        self,
        boot: BootIdentity,
        region: DmaRegion,
        bytes: &[u8],
    ) -> Result<Observation, Error> {
        if boot != self.boot || region != self.region {
            return Err(Error::Ownership);
        }
        let words: &[u8; MAILBOX_BYTES] = bytes.try_into().map_err(|_| Error::Extent)?;
        let (magic, tail) = words.split_first_chunk::<4>().ok_or(Error::Extent)?;
        let (request, ack) = tail.split_first_chunk::<4>().ok_or(Error::Extent)?;
        if u32::from_le_bytes(*magic) != MAGIC {
            return Err(Error::Magic);
        }
        Ok(Observation {
            setup: self,
            request: u32::from_le_bytes(*request),
            ack: u32::from_le_bytes(ack.try_into().map_err(|_| Error::Extent)?),
        })
    }
}

/// Three handshake stages named by the exact firmware timeout assertions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Stage {
    /// Host must quiesce its data path before reset.
    PreReset = 1,
    /// Host must participate in post-reset start.
    PostResetStart = 2,
    /// Host must participate in post-reset completion.
    PostResetComplete = 4,
}

/// Firmware-initiated group recovery indication, distinct from a stage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Initiation {
    /// UMAC hang recovery requested by the initiating member.
    UmacHang = 8,
    /// Mode-1 target recovery synchronized through UMAC recovery.
    TargetRecovery = 16,
}

/// Interpretation of one sample; other notification bits are preserved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// No request or acknowledgement remains visible.
    Idle,
    /// An original firmware request to start a coordinated recovery.
    Initiate(Initiation),
    /// Exactly one named firmware request is pending.
    Pending(Stage),
    /// Host acknowledgement remains visible and the request is clear.
    AwaitingFirmware(Stage),
    /// Other combinations require explicit handling; do not acknowledge them.
    Other,
}

/// Boot- and allocation-qualified raw snapshot, not an atomic DMA witness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    setup: Setup,
    request: u32,
    ack: u32,
}

const fn stage(mask: u32) -> Option<Stage> {
    match mask {
        1 => Some(Stage::PreReset),
        2 => Some(Stage::PostResetStart),
        4 => Some(Stage::PostResetComplete),
        _ => None,
    }
}

impl Observation {
    /// Original retained mailbox identity.
    #[must_use = "bind work to the original recovery mailbox"]
    pub const fn setup(self) -> Setup {
        self.setup
    }

    /// Raw target-to-host request mask.
    #[must_use = "preserve all firmware notification bits"]
    pub const fn request(self) -> u32 {
        self.request
    }

    /// Raw host-to-target acknowledgement mask.
    #[must_use = "check the original acknowledgement word"]
    pub const fn ack(self) -> u32 {
        self.ack
    }

    /// Classify only unambiguous single-stage exchanges.
    #[must_use = "distinguish pending, acknowledged and unrelated states"]
    pub const fn state(self) -> State {
        match (self.request, self.ack) {
            (0, 0) => State::Idle,
            (8, 0) => State::Initiate(Initiation::UmacHang),
            (16, 0) => State::Initiate(Initiation::TargetRecovery),
            (request, 0) => match stage(request) {
                Some(stage) => State::Pending(stage),
                None => State::Other,
            },
            (0, ack) => match stage(ack) {
                Some(stage) => State::AwaitingFirmware(stage),
                None => State::Other,
            },
            _ => State::Other,
        }
    }

    /// Describe the host acknowledgement after the named host operation.
    /// The live mailbox must be revalidated and the acknowledgement word
    /// published before clearing the request word, with DMA ordering.
    /// Firmware checks its acknowledgement bit and a clear request, then
    /// clears the acknowledgement itself.
    ///
    /// # Errors
    /// Rejects another owner or a mixed or wrong-stage sample.
    pub fn acknowledgement(self, setup: Setup, completed: Stage) -> Result<Acknowledgement, Error> {
        if self.setup != setup {
            return Err(Error::Ownership);
        }
        if self.state() != State::Pending(completed) {
            return Err(Error::NotPending);
        }
        Ok(Acknowledgement {
            setup,
            stage: completed,
        })
    }
}

/// Write description for a single qualified pending stage.
/// Not a completion token or a DMA-fence witness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Acknowledgement {
    setup: Setup,
    stage: Stage,
}

impl Acknowledgement {
    /// Original setup whose mailbox must still be retained.
    #[must_use = "validate the live owner before publishing"]
    pub const fn setup(self) -> Setup {
        self.setup
    }

    /// First write: host-to-firmware acknowledgement at `ACK_OFFSET`.
    #[must_use = "publish the named acknowledgement before clearing the request"]
    pub const fn ack_word(self) -> [u8; 4] {
        (self.stage as u32).to_le_bytes()
    }

    /// Second write, after the DMA write barrier: clear `REQUEST_OFFSET`.
    /// Never overwrite the signature or the entire mailbox.
    #[must_use = "clear the request after publishing the acknowledgement"]
    pub const fn request_word() -> [u8; 4] {
        [0; 4]
    }
}

/// Initial mailbox bytes, to be written before firmware setup.
#[must_use = "initialize the original coherent mailbox before firmware setup"]
pub const fn initial_mailbox() -> [u8; MAILBOX_BYTES] {
    let [a, b, c, d] = MAGIC.to_le_bytes();
    [a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0]
}

/// Exact firmware-initiated group start, generated only by the paired
/// recovery owner after consuming the original initiation indication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Start {
    setup: Setup,
    serial: NonZeroU64,
    initiation: Initiation,
    initiator: bool,
}

impl Start {
    /// Original member whose setup was published before recovery.
    #[must_use = "match the published recovery setup"]
    pub const fn setup(self) -> Setup {
        self.setup
    }

    /// Non-repeating group recovery serial within these original boots.
    #[must_use = "reject duplicate recovery start publication"]
    pub const fn serial(self) -> NonZeroU64 {
        self.serial
    }

    /// Encode HTT 0x22 with the original initiator and UMAC-hang flags.
    #[must_use = "publish only through the original HTT CE owner"]
    pub const fn encode(self) -> [u8; 4] {
        let flags = (self.initiator as u32) << 8
            | (matches!(self.initiation, Initiation::UmacHang) as u32) << 9;
        (0x22 | flags).to_le_bytes()
    }
}

/// Authority for exactly one host-stage invocation on the original member.
///
/// Only the paired owner can construct this non-cloneable permit, after
/// both original mailboxes request the same stage. The backend may retain
/// progress keyed by its setup, serial and stage, not the permit itself.
#[derive(Debug)]
pub struct StagePermit {
    setup: Setup,
    peer: Setup,
    serial: NonZeroU64,
    stage: Stage,
    deadline_ns: u64,
}

impl StagePermit {
    /// Original published mailbox and physical boot.
    #[must_use = "bind work to the original recovery mailbox"]
    pub const fn setup(&self) -> Setup {
        self.setup
    }

    /// Original paired member whose matching request authorizes this stage.
    #[must_use = "retain the original paired member identity"]
    pub const fn peer(&self) -> Setup {
        self.peer
    }

    /// Exact group recovery serial.
    #[must_use = "preserve the original host observation order"]
    pub const fn serial(&self) -> NonZeroU64 {
        self.serial
    }

    /// Only this host operation is authorized.
    #[must_use = "perform only the authorized original recovery stage"]
    pub const fn stage(&self) -> Stage {
        self.stage
    }

    /// Absolute monotonic limit; backend work must be bounded by it.
    #[must_use = "honor the original absolute recovery deadline"]
    pub const fn deadline_ns(&self) -> u64 {
        self.deadline_ns
    }
}

/// Operations on the original retained members, under the group owner's
/// serialization.
///
/// No operation here may free DMA mappings or claim a
/// terminal device fence: firmware resumes production after recovery.
pub trait PairOps {
    /// Backend failure, including uncertain publication or hardware state.
    type Error;

    /// Current monotonic nanoseconds, from the same clock as the worker timer.
    ///
    /// # Errors
    /// Clock unavailable or unrepresentable.
    fn now_ns(&mut self) -> Result<u64, Self::Error>;

    /// Read the original coherent mailbox with DMA ordering.
    /// A changing double sample is pending, not a protocol failure.
    ///
    /// # Errors
    /// Invalid or no longer owned mailbox, or failed observation.
    fn observe(&mut self, setup: Setup) -> Result<Option<Observation>, Self::Error>;

    /// Revalidate the exact initiating observation, clear only its request
    /// word, and order the write before publishing either start command.
    ///
    /// # Errors
    /// A changed notification or uncertain write must fail the pair.
    fn consume_initiation(&mut self, observation: Observation) -> Result<(), Self::Error>;

    /// Publish this member's typed start through its original HTT/CE lane.
    /// True means actual CE publication, not a queued host request.
    /// False means known backpressure before publication; retain the exact
    /// prepared frame and retry only this same typed start when woken.
    ///
    /// # Errors
    /// Failure or uncertain publication must fail the pair without replay.
    fn publish_start(&mut self, start: Start) -> Result<bool, Self::Error>;

    /// Advance the actual member's host operation, returning true only
    /// once it is complete. Retain any asynchronous progress in the host
    /// owner, so another call continues rather than restarts the operation.
    /// Pre-reset closes admission and joins host datapath activity;
    /// post-reset start restores the retained hardware/descriptor state;
    /// post-reset completion restores host service.
    ///
    /// # Errors
    /// A failed or uncertain host operation must not be acknowledged.
    fn host_stage(&mut self, permit: &StagePermit) -> Result<bool, Self::Error>;

    /// Revalidate the completed paired host stage immediately before the
    /// first ACK, including after a deferred mailbox observation. This
    /// must never replay a completed operation. In particular,
    /// `PostResetStart` requires fresh readback of both original held
    /// physical producer exclusions while both requests remain pending.
    ///
    /// # Errors
    /// The original stage or its retained authority is no longer valid.
    fn verify_host_ready(&mut self, permit: &StagePermit) -> Result<(), Self::Error>;

    /// Revalidate the exact stage and publish its ordered ACK/clear writes.
    /// The firmware, not the host, subsequently clears the ACK word.
    ///
    /// # Errors
    /// Failure or uncertain writes must fail the pair without replay.
    fn acknowledge(&mut self, acknowledgement: Acknowledgement) -> Result<(), Self::Error>;
}

/// Paired recovery sequencing, independent of terminal retirement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PairPhase {
    Idle,
    Publishing {
        starts: [Start; 2],
        published: [bool; 2],
    },
    Waiting(Stage),
    Host {
        stage: Stage,
        done: [bool; 2],
    },
    Finishing,
    Faulted,
}

/// Exact original pair whose final host acknowledgements were consumed.
/// Only the paired mailbox sequencer can issue this receipt. It permits
/// same-boot software readmission, never terminal DMA retirement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Completed {
    members: [Setup; 2],
    serial: NonZeroU64,
}

impl Completed {
    /// Match the exact retained original member, partner and recovery serial.
    #[must_use = "validate the original member pair and recovery serial"]
    pub fn contains(self, setup: Setup, peer: Setup, serial: NonZeroU64) -> bool {
        self.serial == serial && (self.members == [setup, peer] || self.members == [peer, setup])
    }
}

/// Command/topology admission for one original frontend. The caller
/// serializes all mutations with that frontend's existing owner lock.
/// This does not grant physical exclusion or retire any DMA resource.
#[derive(Debug)]
pub struct CommandAdmission {
    boot: BootIdentity,
    last: u64,
    paused: Option<(Setup, Setup, NonZeroU64)>,
}

impl CommandAdmission {
    /// Initially open for the exact original frontend boot.
    #[must_use = "retain the admission in the original frontend"]
    pub const fn new(boot: BootIdentity) -> Self {
        Self {
            boot,
            last: 0,
            paused: None,
        }
    }

    /// Whether ordinary commands can mutate the retained topology.
    #[must_use = "exclude topology changes while recovery is paused"]
    pub const fn open(&self) -> bool {
        self.paused.is_none()
    }

    /// Close admission before joining the original producers. Retries
    /// of the same pre-reset permit are idempotent.
    ///
    /// # Errors
    /// Foreign boot, stale serial, wrong stage or overlapping pause.
    pub fn pause(&mut self, permit: &StagePermit) -> Result<(), Error> {
        if permit.setup().boot() != self.boot || permit.stage() != Stage::PreReset {
            return Err(Error::Ownership);
        }
        let scope = (permit.setup(), permit.peer(), permit.serial());
        if let Some(old) = self.paused {
            return if old == scope {
                Ok(())
            } else {
                Err(Error::Ownership)
            };
        }
        if permit.serial().get() <= self.last {
            return Err(Error::Ownership);
        }
        self.last = permit.serial().get();
        self.paused = Some(scope);
        Ok(())
    }

    /// Verify that a recovery operation has the same retained pair and
    /// serial. The operation must separately validate its allowed stage.
    #[must_use = "validate the original upper exclusion"]
    pub fn holds(&self, permit: &StagePermit) -> bool {
        self.paused == Some((permit.setup(), permit.peer(), permit.serial()))
    }

    /// Check the final receipt before any deferred administrative work.
    #[must_use = "do not reopen on a foreign or incomplete receipt"]
    pub fn completed(&self, receipt: Completed) -> bool {
        self.paused
            .is_some_and(|(setup, peer, serial)| receipt.contains(setup, peer, serial))
    }

    /// Reopen only after both firmware members consumed the final ACKs.
    ///
    /// # Errors
    /// No outstanding pause or a foreign/stale completion.
    pub fn resume(&mut self, receipt: Completed) -> Result<(), Error> {
        if !self.completed(receipt) {
            return Err(Error::Ownership);
        }
        self.paused = None;
        Ok(())
    }
}

/// Progress from one serialized event-driven recovery advancement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PairProgress {
    /// Waiting for an indication, stable sample, publication or host operation; no busy wait.
    Pending,
    /// Both original start commands reached CE publication.
    Started,
    /// Both radios have requested the same stage.
    StageReady(Stage),
    /// Both host operations completed and both acknowledgements were published.
    Acknowledged(Stage),
    /// Both firmware members consumed the final acknowledgements.
    /// This is resumed service, not a terminal DMA fence.
    Recovered(Completed),
}

/// Failure closes the pair for its original boot incarnations.
#[derive(Debug, Eq, PartialEq)]
pub enum PairFailure<E> {
    /// Foreign mailbox or impossible notification/acknowledgement ordering.
    Protocol,
    /// Recovery sequence serial exhausted.
    SerialExhausted,
    /// Original bounded publication, stage or final acknowledgement expired.
    Timeout,
    /// Monotonic time regressed or the deadline cannot be represented.
    Clock,
    /// Backend could not establish the requested operation.
    Backend(E),
    /// A prior failure has already invalidated this recovery owner.
    Faulted,
}

/// One paired recovery owner for the two original Wave7 firmware boots.
///
/// The platform must instantiate this once from the two published setup
/// identities, retain it for those boots, and serialize it against terminal
/// group retirement. It owns protocol progress, not the actual DMA memory.
#[derive(Debug)]
pub struct Pair {
    members: [Setup; 2],
    phase: PairPhase,
    serial: u64,
    timeout_ns: NonZeroU64,
    deadline_ns: Option<u64>,
    last_ns: Option<u64>,
    retry_observation: bool,
}

impl Pair {
    /// Bind the two original physical members, in IPQ5332/QCN6432 order.
    ///
    /// # Errors
    /// Both distinct device identities and exact physical chips are required.
    /// The caller selects a nonzero budget based on the actual firmware's
    /// recovery timing and schedules deadline wakes on the same clock.
    pub fn new(integrated: Setup, hybrid: Setup, timeout_ns: NonZeroU64) -> Result<Self, Error> {
        if integrated.route().chip() != Chip::Ipq5332
            || hybrid.route().chip() != Chip::Qcn6432
            || integrated.boot().device == hybrid.boot().device
        {
            return Err(Error::Ownership);
        }
        Ok(Self {
            members: [integrated, hybrid],
            phase: PairPhase::Idle,
            serial: 0,
            timeout_ns,
            deadline_ns: None,
            last_ns: None,
            retry_observation: false,
        })
    }

    /// Invalidate recovery on terminal shutdown, timeout or lost ownership.
    /// Retain the original memory and platform resources for terminal fencing.
    pub const fn invalidate(&mut self) {
        self.phase = PairPhase::Faulted;
        self.deadline_ns = None;
        self.retry_observation = false;
    }

    /// Absolute deadline of the current in-flight recovery phase. The
    /// original worker must schedule a wake at this time even without IRQs.
    #[must_use = "honor the original absolute recovery deadline"]
    pub const fn deadline_ns(&self) -> Option<u64> {
        self.deadline_ns
    }

    /// True only when a changing sample or final ACK clearance needs
    /// another observation without an assured producer notification.
    #[must_use = "resample only when coherent mailbox observation was unstable"]
    pub const fn needs_observation_retry(&self) -> bool {
        self.retry_observation
    }

    fn clock<O: PairOps>(&mut self, ops: &mut O) -> Result<u64, PairFailure<O::Error>> {
        let now = ops.now_ns().map_err(PairFailure::Backend)?;
        if self.last_ns.is_some_and(|last| now < last) {
            return Err(PairFailure::Clock);
        }
        self.last_ns = Some(now);
        if self.deadline_ns.is_some_and(|deadline| now >= deadline) {
            return Err(PairFailure::Timeout);
        }
        Ok(now)
    }

    fn arm<O: PairOps>(&mut self, ops: &mut O) -> Result<(), PairFailure<O::Error>> {
        let now = self.clock(ops)?;
        self.deadline_ns = Some(
            now.checked_add(self.timeout_ns.get())
                .ok_or(PairFailure::Clock)?,
        );
        Ok(())
    }

    /// Advance once when the original IRQ, host worker or timeout owner
    /// has new evidence. No retry of uncertain writes or CE publication.
    ///
    /// # Errors
    /// Changing mailbox samples and known CE backpressure remain pending.
    /// Expiry, ambiguous protocol state or backend failure permanently closes
    /// this recovery instance; only terminal lifecycle retirement may follow.
    #[inline(never)]
    pub fn advance<O: PairOps>(
        &mut self,
        ops: &mut O,
    ) -> Result<PairProgress, PairFailure<O::Error>> {
        self.retry_observation = false;
        let result = self.step(ops);
        if result.is_err() {
            self.invalidate();
        }
        result
    }

    fn observe<O: PairOps>(
        &mut self,
        ops: &mut O,
    ) -> Result<Option<[Observation; 2]>, PairFailure<O::Error>> {
        self.clock(ops)?;
        let [a, b] = self.members;
        let a_sample = ops.observe(a).map_err(PairFailure::Backend)?;
        self.clock(ops)?;
        let b_sample = ops.observe(b).map_err(PairFailure::Backend)?;
        self.clock(ops)?;
        if a_sample.is_some_and(|sample| sample.setup != a)
            || b_sample.is_some_and(|sample| sample.setup != b)
        {
            return Err(PairFailure::Protocol);
        }
        let samples = a_sample.zip(b_sample).map(Into::into);
        self.retry_observation = samples.is_none();
        Ok(samples)
    }

    fn step<O: PairOps>(&mut self, ops: &mut O) -> Result<PairProgress, PairFailure<O::Error>> {
        match self.phase {
            PairPhase::Idle => self.start(ops),
            PairPhase::Publishing { starts, published } => self.publish(ops, starts, published),
            PairPhase::Waiting(stage) => {
                let Some(samples) = self.observe(ops)? else {
                    return Ok(PairProgress::Pending);
                };
                let mut ready = true;
                for sample in samples {
                    match sample.state() {
                        State::Pending(pending) if pending == stage => {}
                        State::Idle => ready = false,
                        State::AwaitingFirmware(ack) if next_stage(ack) == Some(stage) => {
                            ready = false;
                        }
                        _ => return Err(PairFailure::Protocol),
                    }
                }
                if !ready {
                    return Ok(PairProgress::Pending);
                }
                self.phase = PairPhase::Host {
                    stage,
                    done: [false; 2],
                };
                Ok(PairProgress::StageReady(stage))
            }
            PairPhase::Host { stage, done } => self.host(ops, stage, done),
            PairPhase::Finishing => {
                let mut finished = true;
                let Some(samples) = self.observe(ops)? else {
                    return Ok(PairProgress::Pending);
                };
                for sample in samples {
                    match sample.state() {
                        State::Idle | State::Initiate(_) => {}
                        State::AwaitingFirmware(Stage::PostResetComplete) => finished = false,
                        _ => return Err(PairFailure::Protocol),
                    }
                }
                if finished {
                    self.phase = PairPhase::Idle;
                    self.deadline_ns = None;
                    Ok(PairProgress::Recovered(Completed {
                        members: self.members,
                        serial: NonZeroU64::new(self.serial).ok_or(PairFailure::Protocol)?,
                    }))
                } else {
                    self.retry_observation = true;
                    Ok(PairProgress::Pending)
                }
            }
            PairPhase::Faulted => Err(PairFailure::Faulted),
        }
    }

    #[inline(never)]
    fn start<O: PairOps>(&mut self, ops: &mut O) -> Result<PairProgress, PairFailure<O::Error>> {
        let Some(samples) = self.observe(ops)? else {
            if self.deadline_ns.is_none() {
                self.arm(ops)?;
            }
            return Ok(PairProgress::Pending);
        };
        let (initiator, initiation) = match samples.map(Observation::state) {
            [State::Idle, State::Idle] => {
                self.deadline_ns = None;
                return Ok(PairProgress::Pending);
            }
            [State::Initiate(initiation), State::Idle] => (0, initiation),
            [State::Idle, State::Initiate(initiation)] => (1, initiation),
            _ => return Err(PairFailure::Protocol),
        };
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(PairFailure::SerialExhausted)?;
        if self.deadline_ns.is_none() {
            self.arm(ops)?;
        }
        self.serial = serial.get();
        self.clock(ops)?;
        ops.consume_initiation(samples[initiator])
            .map_err(PairFailure::Backend)?;
        let starts = core::array::from_fn(|index| Start {
            setup: self.members[index],
            serial,
            initiation,
            initiator: index == initiator,
        });
        self.publish(ops, starts, [false; 2])
    }

    #[inline(never)]
    fn publish<O: PairOps>(
        &mut self,
        ops: &mut O,
        starts: [Start; 2],
        mut published: [bool; 2],
    ) -> Result<PairProgress, PairFailure<O::Error>> {
        for (start, done) in starts.into_iter().zip(&mut published) {
            if !*done {
                self.clock(ops)?;
                *done = ops.publish_start(start).map_err(PairFailure::Backend)?;
            }
        }
        self.clock(ops)?;
        if published.into_iter().all(core::convert::identity) {
            self.phase = PairPhase::Waiting(Stage::PreReset);
            // Keep the original deadline: one member may already be
            // waiting for its pre-reset ACK while its peer was blocked.
            Ok(PairProgress::Started)
        } else {
            self.phase = PairPhase::Publishing { starts, published };
            Ok(PairProgress::Pending)
        }
    }

    #[inline(never)]
    fn host<O: PairOps>(
        &mut self,
        ops: &mut O,
        stage: Stage,
        mut done: [bool; 2],
    ) -> Result<PairProgress, PairFailure<O::Error>> {
        // Both notifications remain pending until both host operations finish.
        let serial = NonZeroU64::new(self.serial).ok_or(PairFailure::Protocol)?;
        let deadline_ns = self.deadline_ns.ok_or(PairFailure::Protocol)?;
        for (index, complete) in done.iter_mut().enumerate() {
            if !*complete {
                // A host operation can outlast the previous observation.
                // Recheck both original mailboxes before invoking its peer.
                let Some(samples) = self.observe(ops)? else {
                    break;
                };
                if samples
                    .iter()
                    .any(|sample| sample.state() != State::Pending(stage))
                {
                    return Err(PairFailure::Protocol);
                }
                *complete = ops
                    .host_stage(&StagePermit {
                        setup: self.members[index],
                        peer: self.members[1 - index],
                        serial,
                        stage,
                        deadline_ns,
                    })
                    .map_err(PairFailure::Backend)?;
            }
        }
        self.clock(ops)?;
        self.phase = PairPhase::Host { stage, done };
        if !done.into_iter().all(core::convert::identity) {
            return Ok(PairProgress::Pending);
        }
        let Some([a, b]) = self.observe(ops)? else {
            return Ok(PairProgress::Pending);
        };
        let acknowledgements = [
            a.acknowledgement(self.members[0], stage)
                .map_err(|_| PairFailure::Protocol)?,
            b.acknowledgement(self.members[1], stage)
                .map_err(|_| PairFailure::Protocol)?,
        ];
        // A stable mailbox can arrive on a later pass, after both host
        // operations were cached as complete. Revalidate the actual host
        // stage again, not just the two mailbox request words. Once the
        // first ACK is published its firmware may legitimately advance.
        ops.verify_host_ready(&StagePermit {
            setup: self.members[0],
            peer: self.members[1],
            serial,
            stage,
            deadline_ns,
        })
        .map_err(PairFailure::Backend)?;
        // The first ACK can let its firmware start the next stage before
        // the second ACK returns. Charge that time to the next phase too.
        let next_deadline = self
            .clock(ops)?
            .checked_add(self.timeout_ns.get())
            .ok_or(PairFailure::Clock)?;
        for acknowledgement in acknowledgements {
            self.clock(ops)?;
            ops.acknowledge(acknowledgement)
                .map_err(PairFailure::Backend)?;
        }
        let now = self.clock(ops)?;
        if now >= next_deadline {
            return Err(PairFailure::Timeout);
        }
        self.deadline_ns = Some(next_deadline);
        self.phase = next_stage(stage).map_or(PairPhase::Finishing, PairPhase::Waiting);
        Ok(PairProgress::Acknowledged(stage))
    }
}

const fn next_stage(stage: Stage) -> Option<Stage> {
    match stage {
        Stage::PreReset => Some(Stage::PostResetStart),
        Stage::PostResetStart => Some(Stage::PostResetComplete),
        Stage::PostResetComplete => None,
    }
}
