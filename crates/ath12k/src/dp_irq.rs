// SPDX-License-Identifier: GPL-2.0-only
//! Physical datapath interrupt ownership for grouped AHB and shared MSI.
//!
//! Each Linux line is registered and masked exactly once, independently
//! from the number of logical NAPI groups using it. Closing admission and
//! draining scheduling tickets does not itself establish a DMA fence.

use core::num::{NonZeroU32, NonZeroU64};

use crate::{
    ce_hw::Chip, ce_irq::Io, dp_hw::MsiVectors, dp_service::GROUPS, transport::BootIdentity,
};

const COUNT: usize = GROUPS as usize;
const MAX_LINES: usize = 12;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Inventory,
    AliasedLine,
    UnknownLine,
    WrongBoot,
    Group,
    State,
    StaleWork,
    SerialExhausted,
}

/// Original AHB logical TCL/REO indices, not physical WBM ring numbers.
/// All four TX lines are mandatory (Wave 7 patches 721 and 731).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Direct {
    pub tx: [NonZeroU32; 4],
    pub reo: [NonZeroU32; 4],
    pub exception: NonZeroU32,
    pub rx_release: NonZeroU32,
    pub status: NonZeroU32,
    pub monitor: NonZeroU32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Line {
    irq: NonZeroU32,
    groups: u16,
}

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

    #[must_use = "use the hardware service layout belonging to this IRQ inventory"]
    pub const fn chip(&self) -> Chip {
        self.chip
    }

    pub fn lines(&self) -> impl Iterator<Item = NonZeroU32> + '_ {
        self.lines.iter().flatten().map(|line| line.irq)
    }

    #[must_use = "dispatch every logical group sharing the actual line"]
    pub fn groups(&self, irq: NonZeroU32) -> Option<u16> {
        self.lines
            .iter()
            .flatten()
            .find(|line| line.irq == irq)
            .map(|line| line.groups)
    }

    #[must_use = "allocate workers only for the actual group inventory"]
    pub const fn active(&self, group: u8) -> bool {
        group < GROUPS && self.active & bit(group) != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Initial,
    Open,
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

#[derive(Debug)]
#[must_use = "schedule the unique queued group or cancel it after closing"]
pub struct Queued(Ticket);

impl Queued {
    #[must_use = "route scheduling to the original logical group"]
    pub const fn group(&self) -> u8 {
        self.0.group
    }
}

#[derive(Debug)]
#[must_use = "complete the unique running group"]
pub struct Running(Ticket);

impl Running {
    #[must_use = "service the original logical group"]
    pub const fn group(&self) -> u8 {
        self.0.group
    }
}

#[derive(Debug)]
#[must_use = "retain the group while process-context work is pending"]
pub struct Deferred(Ticket);

impl Deferred {
    #[must_use = "resume the same group after process-context service"]
    pub const fn group(&self) -> u8 {
        self.0.group
    }
}

#[derive(Debug)]
pub struct Rejected<T> {
    pub reason: Error,
    pub owner: T,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    Rearm,
    Repoll,
    Defer,
    Fault,
}

/// The Linux callback must never call completion with a zero budget.
///
/// Full-budget repolls leave the NAPI scheduled; a deliberate completion
/// returns at most budget minus one, including when a deferred retry is
/// needed after exactly exhausting RX quota.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PollPlan {
    Retain {
        returned: u32,
    },
    Complete {
        returned: u32,
        disposition: Disposition,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PollFinish {
    pub returned: u32,
    pub disposition: Disposition,
    /// A native retrigger after successful completion needs an explicit
    /// new NAPI schedule. A retained Linux scheduling owner does not.
    pub reschedule: bool,
}

impl PollPlan {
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

#[derive(Debug)]
#[must_use = "schedule the retained poll or process-context ticket"]
pub enum Next {
    Idle,
    Poll(Queued),
    Process(Deferred),
}

pub type Batch = [Option<Queued>; COUNT];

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
    /// Requires closed admission and successful external callback cancellation.
    pub fn cancel_poll(&mut self, owner: Queued) -> Result<(), Rejected<Queued>> {
        match self.cancel(&owner.0, State::Queued(owner.0.serial)) {
            Ok(()) => Ok(()),
            Err(reason) => Err(Rejected { reason, owner }),
        }
    }

    /// # Errors
    /// Requires closed admission and successful external work cancellation.
    pub fn cancel_process(&mut self, owner: Deferred) -> Result<(), Rejected<Deferred>> {
        match self.cancel(&owner.0, State::Deferred(owner.0.serial)) {
            Ok(()) => Ok(()),
            Err(reason) => Err(Rejected { reason, owner }),
        }
    }

    fn cancel(&mut self, ticket: &Ticket, expected: State) -> Result<(), Error> {
        if self.phase != Phase::Closed {
            return Err(Error::State);
        }
        let index = self.check(ticket, expected)?;
        self.lanes[index].state = State::Idle;
        Ok(())
    }

    #[must_use = "join every callback separately before DMA retirement"]
    pub fn drained(&self) -> bool {
        self.phase == Phase::Closed && self.lanes.iter().all(|lane| lane.state == State::Idle)
    }
}
