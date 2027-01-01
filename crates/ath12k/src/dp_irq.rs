// SPDX-License-Identifier: GPL-2.0-only
//! Physical datapath interrupt ownership for grouped AHB and shared MSI.
//!
//! Each Linux line is registered and masked exactly once, independently
//! from the number of logical NAPI groups using it. Closing admission and
//! draining scheduling tickets does not itself establish a DMA fence.

use core::num::{NonZeroU32, NonZeroU64};

use crate::{
    ce_hw::Chip,
    ce_irq::Io,
    dp_hw::MsiVectors,
    dp_service::{GROUPS, Group, Work},
    transport::BootIdentity,
};

const COUNT: usize = GROUPS as usize;
const MAX_LINES: usize = 12;

/// Physical interrupt inventory or logical service ticket failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Inconsistent or unsupported physical vector inventory.
    Inventory,
    /// Distinct physical allocations identify the same Linux IRQ.
    AliasedLine,
    /// Interrupt does not belong to the registered device.
    UnknownLine,
    /// Work belongs to another physical boot.
    WrongBoot,
    /// Logical interrupt group is absent or out of range.
    Group,
    /// Gate is not in the required lifecycle state.
    State,
    /// Ticket does not match the outstanding work owner.
    StaleWork,
    /// Work serial domain cannot advance without reuse.
    SerialExhausted,
}

/// Original AHB logical TCL/REO indices, not physical WBM ring numbers.
/// All four TX lines are mandatory (Wave 7 patches 721 and 731).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Direct {
    /// Physical TX-completion IRQs in logical TCL order.
    pub tx: [NonZeroU32; 4],
    /// Physical REO destination IRQs in logical receive-ring order.
    pub reo: [NonZeroU32; 4],
    /// Physical REO exception IRQ.
    pub exception: NonZeroU32,
    /// Physical WBM receive release IRQ.
    pub rx_release: NonZeroU32,
    /// Physical REO command status IRQ.
    pub status: NonZeroU32,
    /// Physical receive monitor completion IRQ.
    pub monitor: NonZeroU32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Line {
    irq: NonZeroU32,
    groups: u16,
}

/// Validated physical IRQ to logical service group mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Inventory {
    chip: Chip,
    lines: [Option<Line>; MAX_LINES],
    active: u16,
}

const fn bit(group: u8) -> u16 {
    1 << group
}

impl Inventory {
    fn insert(&mut self, irq: NonZeroU32, groups: u16) -> Result<(), Error> {
        if self.lines.iter().flatten().any(|line| line.irq == irq) {
            return Err(Error::AliasedLine);
        }
        let slot = self
            .lines
            .iter_mut()
            .find(|line| line.is_none())
            .ok_or(Error::Inventory)?;
        *slot = Some(Line { irq, groups });
        self.active |= groups;
        Ok(())
    }

    /// # Errors
    /// Requires twelve distinct direct IRQs from the actual platform.
    pub fn direct(lines: Direct) -> Result<Self, Error> {
        let mut inventory = Self {
            chip: Chip::Ipq5332,
            lines: [None; MAX_LINES],
            active: 0,
        };
        for (group, irq) in (0u8..4).zip(lines.tx) {
            inventory.insert(irq, bit(group))?;
        }
        for (group, irq) in (4u8..8).zip(lines.reo) {
            inventory.insert(irq, bit(group))?;
        }
        for irq in [lines.exception, lines.rx_release, lines.status] {
            inventory.insert(irq, bit(3))?;
        }
        inventory.insert(lines.monitor, bit(8))?;
        Ok(inventory)
    }

    /// Bind the actual DP MSI allocation and its Linux IRQ lines.
    /// Groups sharing a vector are collected into one physical registration.
    ///
    /// # Errors
    /// Rejects inconsistent vector count or aliases between distinct vectors.
    pub fn hybrid(msi: &MsiVectors, vectors: &[NonZeroU32]) -> Result<Self, Error> {
        if u32::try_from(vectors.len()).ok() != Some(msi.vector_count().get()) {
            return Err(Error::Inventory);
        }
        if vectors
            .iter()
            .enumerate()
            .any(|(index, irq)| vectors[..index].contains(irq))
        {
            return Err(Error::AliasedLine);
        }
        let mut inventory = Self {
            chip: Chip::Qcn6432,
            lines: [None; MAX_LINES],
            active: 0,
        };
        for (index, &irq) in vectors.iter().take(COUNT).enumerate() {
            let mut groups = 0;
            for group in 0..GROUPS {
                if usize::from(group) % vectors.len() == index {
                    groups |= bit(group);
                }
            }
            if groups != 0 {
                inventory.insert(irq, groups)?;
            }
        }
        Ok(inventory)
    }

    /// Physical chip whose group service layout applies.
    #[must_use = "use the hardware service layout belonging to this IRQ inventory"]
    pub const fn chip(&self) -> Chip {
        self.chip
    }

    /// Iterate each physical registered line once.
    pub fn lines(&self) -> impl Iterator<Item = NonZeroU32> + '_ {
        self.lines.iter().flatten().map(|line| line.irq)
    }

    /// Dedicated IPQ5332 transmit or receive ring served by this IRQ.
    /// A refill follows its receive ring. Mixed service groups, monitor
    /// lines and the QCN6432 MSI domain have no dedicated direct role.
    #[must_use = "route the dedicated TX or REO destination ring served by this IRQ"]
    pub fn dedicated_direct_ring(&self, irq: NonZeroU32) -> Option<Work> {
        let groups = self.groups(irq)?;
        if self.chip != Chip::Ipq5332 || !groups.is_power_of_two() {
            return None;
        }
        let index = u8::try_from(groups.trailing_zeros()).ok()?;
        let mut work = Group::new(self.chip, index)
            .ok()?
            .work()
            .filter(|item| *item != Work::Refill);
        match (work.next(), work.next()) {
            (Some(ring @ (Work::Tx(_) | Work::ReoDestination(_))), None) => Some(ring),
            _ => None,
        }
    }

    /// Bit mask of logical groups attached to the supplied physical IRQ.
    #[must_use = "dispatch every logical group sharing the actual line"]
    pub fn groups(&self, irq: NonZeroU32) -> Option<u16> {
        self.lines
            .iter()
            .flatten()
            .find(|line| line.irq == irq)
            .map(|line| line.groups)
    }

    /// Whether the logical group has a registered physical interrupt.
    #[must_use = "allocate workers only for the actual group inventory"]
    pub const fn active(&self, group: u8) -> bool {
        group < GROUPS && self.active & bit(group) != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Initial,
    Open,
    Paused,
    Closed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Idle,
    Queued(NonZeroU64),
    Running(NonZeroU64),
    Deferred(NonZeroU64),
    Faulted,
}

#[derive(Clone, Copy, Debug)]
struct Lane {
    state: State,
    retrigger: bool,
}

#[derive(Debug)]
struct Ticket {
    boot: BootIdentity,
    group: u8,
    serial: NonZeroU64,
}

/// Unique queued NAPI scheduling owner.
#[derive(Debug)]
#[must_use = "schedule the unique queued group or cancel it after closing"]
pub struct Queued(Ticket);

impl Queued {
    /// Logical group whose queued operation must be scheduled.
    #[must_use = "route scheduling to the original logical group"]
    pub const fn group(&self) -> u8 {
        self.0.group
    }
}

/// Unique actively running NAPI service owner.
#[derive(Debug)]
#[must_use = "complete the unique running group"]
pub struct Running(Ticket);

impl Running {
    /// Logical group whose bounded poll is running.
    #[must_use = "service the original logical group"]
    pub const fn group(&self) -> u8 {
        self.0.group
    }
}

/// Unique retained process-context retry owner.
#[derive(Debug)]
#[must_use = "retain the group while process-context work is pending"]
pub struct Deferred(Ticket);

impl Deferred {
    /// Logical group awaiting process-context service.
    #[must_use = "resume the same group after process-context service"]
    pub const fn group(&self) -> u8 {
        self.0.group
    }
}

/// Rejected ownership transfer retaining its original work ticket.
#[derive(Debug)]
pub struct Rejected<T> {
    /// Reason the transition failed.
    pub reason: Error,
    /// Unconsumed original ticket.
    pub owner: T,
}

/// Native scheduling decision after a service pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    /// All known work complete; allow the physical line to rearm.
    Rearm,
    /// Known immediately available work requires another NAPI pass.
    Repoll,
    /// Retain ownership for process-context work before resuming the poll.
    Defer,
    /// Uncertain service failure requires recovery without rearming.
    Fault,
}

/// The Linux callback must never call completion with a zero budget.
///
/// Full-budget repolls leave the NAPI scheduled; a deliberate completion
/// returns at most budget minus one, including when a deferred retry is
/// needed after exactly exhausting RX quota.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PollPlan {
    /// Keep Linux's existing scheduled NAPI owner.
    Retain {
        /// Value returned to the NAPI callback without completing it.
        returned: u32,
    },
    /// Attempt completion of the current Linux scheduling owner.
    Complete {
        /// Packet count returned on successful completion, below budget.
        returned: u32,
        /// Native scheduling action requested after successful completion.
        disposition: Disposition,
    },
}

/// Final native scheduling decision and Linux callback result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PollFinish {
    /// Packet-budget return value for Linux.
    pub returned: u32,
    /// Actual native disposition after attempting Linux completion.
    pub disposition: Disposition,
    /// A native retrigger after successful completion needs an explicit
    /// new NAPI schedule. A retained Linux scheduling owner does not.
    pub reschedule: bool,
}

impl PollPlan {
    /// Resolve zero-budget, full-budget, shutdown and deferred completion policy.
    #[must_use = "respect Linux completion and zero-budget rules"]
    pub const fn new(
        budget: u32,
        packets: u32,
        mut disposition: Disposition,
        closed: bool,
    ) -> Self {
        let packets = if packets > budget {
            disposition = Disposition::Fault;
            0
        } else {
            packets
        };
        if budget == 0 || (!closed && matches!(disposition, Disposition::Repoll)) {
            return Self::Retain { returned: budget };
        }
        let returned = if packets == budget {
            budget - 1
        } else {
            packets
        };
        Self::Complete {
            returned,
            disposition: if closed {
                Disposition::Rearm
            } else {
                disposition
            },
        }
    }

    /// Finalize with the actual kernel completion result, not a prediction.
    #[must_use = "transfer the same native ticket using actual NAPI completion"]
    pub const fn finish(self, completed: bool) -> PollFinish {
        match self {
            Self::Retain { returned } => PollFinish {
                returned,
                disposition: Disposition::Repoll,
                reschedule: false,
            },
            Self::Complete {
                returned,
                disposition,
            } => PollFinish {
                returned,
                disposition: if completed {
                    disposition
                } else {
                    Disposition::Repoll
                },
                reschedule: completed,
            },
        }
    }
}

/// Resulting logical service ownership after a completed native pass.
#[derive(Debug)]
#[must_use = "schedule the retained poll or process-context ticket"]
pub enum Next {
    /// No further ticket remains for the current pass.
    Idle,
    /// Retain a unique queued NAPI pass.
    Poll(Queued),
    /// Retain a unique process-context retry.
    Process(Deferred),
}

/// All newly queued logical groups claimed by an interrupt or software request.
pub type Batch = [Option<Queued>; COUNT];

/// Exclusive per-boot DP scheduling and physical IRQ mask authority.
#[derive(Debug)]
pub struct Gate {
    boot: BootIdentity,
    inventory: Inventory,
    phase: Phase,
    lanes: [Lane; COUNT],
    masked: [bool; MAX_LINES],
    serial: u64,
}

impl Gate {
    /// The actual physical registrations begin disabled.
    #[must_use = "retain the same gate until callbacks are joined"]
    pub const fn new(boot: BootIdentity, inventory: Inventory) -> Self {
        Self {
            boot,
            inventory,
            phase: Phase::Initial,
            lanes: [Lane {
                state: State::Idle,
                retrigger: false,
            }; COUNT],
            masked: [true; MAX_LINES],
            serial: 0,
        }
    }

    /// Report failures to every logical worker sharing a physical IRQ.
    #[must_use = "use the same inventory that owns masking and scheduling"]
    pub fn groups(&self, irq: NonZeroU32) -> Option<u16> {
        self.inventory.groups(irq)
    }

    fn reconcile(&mut self, io: &mut impl Io) {
        let mut blocked = 0u16;
        for (group, lane) in (0u8..GROUPS).zip(self.lanes) {
            if lane.state != State::Idle {
                blocked |= bit(group);
            }
        }
        for (line, masked) in self.inventory.lines.iter().zip(&mut self.masked) {
            let Some(line) = line else { continue };
            let next = self.phase != Phase::Open || line.groups & blocked != 0;
            if next != *masked {
                if next {
                    io.mask_nosync(line.irq);
                } else {
                    io.unmask(line.irq);
                }
                *masked = next;
            }
        }
    }

    /// # Errors
    /// A closed or already open gate cannot be reopened.
    pub fn start(&mut self, io: &mut impl Io) -> Result<(), Error> {
        if self.phase != Phase::Initial {
            return Err(Error::State);
        }
        self.phase = Phase::Open;
        self.reconcile(io);
        Ok(())
    }

    /// Open with an initial snapshot of every active group. Keep physical
    /// lines masked until all corresponding snapshots have been serviced.
    /// # Errors
    /// Rejects an already opened or closed gate.
    pub fn start_poll(&mut self, io: &mut impl Io) -> Result<Batch, Error> {
        if self.phase != Phase::Initial {
            return Err(Error::State);
        }
        self.phase = Phase::Open;
        let result = self.claim(self.inventory.active, io);
        if result.is_err() {
            self.phase = Phase::Initial;
        }
        result
    }

    /// Stop new scheduling and mask the original physical lines while
    /// preserving every queued/running/deferred ticket and serial.
    ///
    /// # Errors
    /// Requires the original open, nonfaulted scheduling gate.
    pub fn pause(&mut self, io: &mut impl Io) -> Result<(), Error> {
        if self.phase != Phase::Open || self.lanes.iter().any(|lane| lane.state == State::Faulted) {
            return Err(Error::State);
        }
        self.phase = Phase::Paused;
        for lane in &mut self.lanes {
            lane.retrigger = false;
        }
        self.reconcile(io);
        Ok(())
    }

    /// Resume only after every original scheduling ticket retires and
    /// the caller joins callbacks and restores the original rings.
    /// Schedule every active group to cover edges lost during the pause.
    ///
    /// # Errors
    /// Rejects a busy, faulted or terminally closed gate.
    pub fn resume_poll(&mut self, io: &mut impl Io) -> Result<Batch, Error> {
        if !self.paused_drained() {
            return Err(Error::State);
        }
        self.phase = Phase::Open;
        let result = self.claim(self.inventory.active, io);
        if result.is_err() {
            self.phase = Phase::Paused;
        }
        result
    }

    fn claim(&mut self, groups: u16, io: &mut impl Io) -> Result<Batch, Error> {
        let mut queued = [const { None }; COUNT];
        if self.phase != Phase::Open {
            return Ok(queued);
        }
        let idle = (0u8..GROUPS)
            .filter(|&group| {
                groups & bit(group) != 0 && self.lanes[usize::from(group)].state == State::Idle
            })
            .count();
        let count = u64::try_from(idle).map_err(|_| Error::SerialExhausted)?;
        self.serial
            .checked_add(count)
            .ok_or(Error::SerialExhausted)?;
        for (group, lane) in (0u8..GROUPS).zip(&mut self.lanes) {
            if groups & bit(group) == 0 {
                continue;
            }
            if matches!(lane.state, State::Running(_)) {
                lane.retrigger = true;
            }
            if lane.state != State::Idle {
                continue;
            }
            self.serial += 1;
            let serial = NonZeroU64::new(self.serial).ok_or(Error::SerialExhausted)?;
            lane.state = State::Queued(serial);
            queued[usize::from(group)] = Some(Queued(Ticket {
                boot: self.boot,
                group,
                serial,
            }));
        }
        if idle != 0 {
            self.reconcile(io);
        }
        Ok(queued)
    }

    /// Mask every physical line of the newly scheduled groups, exactly once.
    /// The caller enqueues each returned ticket while holding serialization.
    ///
    /// # Errors
    /// Rejects a stale boot, unknown line or exhausted serial domain.
    pub fn interrupt(
        &mut self,
        boot: BootIdentity,
        irq: NonZeroU32,
        io: &mut impl Io,
    ) -> Result<Batch, Error> {
        if boot != self.boot {
            return Err(Error::WrongBoot);
        }
        let groups = self.inventory.groups(irq).ok_or(Error::UnknownLine)?;
        self.claim(groups, io)
    }

    /// Schedule a software retry without duplicating an existing ticket.
    ///
    /// # Errors
    /// Rejects an inactive group or stale boot.
    pub fn request(
        &mut self,
        boot: BootIdentity,
        group: u8,
        io: &mut impl Io,
    ) -> Result<Batch, Error> {
        if boot != self.boot {
            return Err(Error::WrongBoot);
        }
        if !self.inventory.active(group) {
            return Err(Error::Group);
        }
        // Masking an MSI vector for a software request also masks every
        // other group attached to it. Give those groups a snapshot rather
        // than relying on a new interrupt edge to wake them later.
        let groups = self
            .inventory
            .lines
            .iter()
            .flatten()
            .filter(|line| line.groups & bit(group) != 0)
            .fold(0, |groups, line| groups | line.groups);
        self.claim(groups, io)
    }

    fn check(&self, ticket: &Ticket, expected: State) -> Result<usize, Error> {
        if ticket.boot != self.boot {
            return Err(Error::WrongBoot);
        }
        let index = usize::from(ticket.group);
        if !self.inventory.active(ticket.group)
            || self
                .lanes
                .get(index)
                .is_none_or(|lane| lane.state != expected)
        {
            return Err(Error::StaleWork);
        }
        Ok(index)
    }

    /// # Errors
    /// Wrong ticket retains the original scheduled owner.
    pub fn begin(&mut self, owner: Queued) -> Result<Option<Running>, Rejected<Queued>> {
        let index = match self.check(&owner.0, State::Queued(owner.0.serial)) {
            Ok(index) => index,
            Err(reason) => return Err(Rejected { reason, owner }),
        };
        if self.phase != Phase::Open {
            self.lanes[index].state = State::Idle;
            return Ok(None);
        }
        self.lanes[index].state = State::Running(owner.0.serial);
        Ok(Some(Running(owner.0)))
    }

    /// Complete a poll under the same IRQ-safe serialization. A shared
    /// line cannot rearm until all its attached groups are idle.
    ///
    /// # Errors
    /// Wrong ticket retains the original running owner.
    pub fn finish(
        &mut self,
        owner: Running,
        disposition: Disposition,
        io: &mut impl Io,
    ) -> Result<Next, Rejected<Running>> {
        let index = match self.check(&owner.0, State::Running(owner.0.serial)) {
            Ok(index) => index,
            Err(reason) => return Err(Rejected { reason, owner }),
        };
        let lane = &mut self.lanes[index];
        let retrigger = core::mem::take(&mut lane.retrigger);
        let ticket = owner.0;
        let (state, next) = if self.phase == Phase::Open {
            match disposition {
                Disposition::Fault => (State::Faulted, Next::Idle),
                Disposition::Defer => (
                    State::Deferred(ticket.serial),
                    Next::Process(Deferred(ticket)),
                ),
                Disposition::Repoll => (State::Queued(ticket.serial), Next::Poll(Queued(ticket))),
                Disposition::Rearm if retrigger => {
                    (State::Queued(ticket.serial), Next::Poll(Queued(ticket)))
                }
                Disposition::Rearm => (State::Idle, Next::Idle),
            }
        } else if self.phase == Phase::Paused && disposition == Disposition::Fault {
            // A fault observed by an in-flight pre-pause pass cannot
            // become a successful same-boot restart.
            (State::Faulted, Next::Idle)
        } else {
            (State::Idle, Next::Idle)
        };
        lane.state = state;
        self.reconcile(io);
        Ok(next)
    }

    /// Resume after a successful process-context allocation or retry.
    ///
    /// # Errors
    /// Wrong ticket retains the deferred owner.
    pub fn resume(&mut self, owner: Deferred) -> Result<Option<Queued>, Rejected<Deferred>> {
        let index = match self.check(&owner.0, State::Deferred(owner.0.serial)) {
            Ok(index) => index,
            Err(reason) => return Err(Rejected { reason, owner }),
        };
        if self.phase != Phase::Open {
            self.lanes[index].state = State::Idle;
            return Ok(None);
        }
        self.lanes[index].state = State::Queued(owner.0.serial);
        Ok(Some(Queued(owner.0)))
    }

    /// Permanently close admission before joining IRQs, NAPI and retry work.
    pub fn close(&mut self, io: &mut impl Io) {
        self.phase = Phase::Closed;
        for lane in &mut self.lanes {
            lane.retrigger = false;
            if lane.state == State::Faulted {
                lane.state = State::Idle;
            }
        }
        self.reconcile(io);
    }

    /// # Errors
    /// Requires paused or closed scheduling and successful external callback cancellation.
    pub fn cancel_poll(&mut self, owner: Queued) -> Result<(), Rejected<Queued>> {
        match self.cancel(&owner.0, State::Queued(owner.0.serial)) {
            Ok(()) => Ok(()),
            Err(reason) => Err(Rejected { reason, owner }),
        }
    }

    /// # Errors
    /// Requires paused or closed scheduling and successful external work cancellation.
    pub fn cancel_process(&mut self, owner: Deferred) -> Result<(), Rejected<Deferred>> {
        match self.cancel(&owner.0, State::Deferred(owner.0.serial)) {
            Ok(()) => Ok(()),
            Err(reason) => Err(Rejected { reason, owner }),
        }
    }

    fn cancel(&mut self, ticket: &Ticket, expected: State) -> Result<(), Error> {
        if !matches!(self.phase, Phase::Paused | Phase::Closed) {
            return Err(Error::State);
        }
        let index = self.check(ticket, expected)?;
        self.lanes[index].state = State::Idle;
        Ok(())
    }

    /// A reversible scheduling pause has retired all original tickets.
    /// It does not imply host-producer join or physical DMA isolation.
    #[must_use = "do not advance until every original scheduling ticket retires"]
    pub fn paused_drained(&self) -> bool {
        self.phase == Phase::Paused && self.lanes.iter().all(|lane| lane.state == State::Idle)
    }

    /// Whether admission is closed and all software work tickets have retired.
    #[must_use = "join every callback separately before DMA retirement"]
    pub fn drained(&self) -> bool {
        self.phase == Phase::Closed && self.lanes.iter().all(|lane| lane.state == State::Idle)
    }
}
