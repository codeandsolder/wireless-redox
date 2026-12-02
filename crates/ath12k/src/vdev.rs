// SPDX-License-Identifier: GPL-2.0-only
//! Transactional WMI virtual-device ownership.
//!
//! The device owner assigns unique firmware VDEV IDs across its radios and
//! serializes this lane with publication and event dispatch. Create/up/down
//! are ordered fire-and-forget commands, not firmware acknowledgements.
//! Start/restart/stop/delete must receive their matching terminal event.
//! A published timeout or failed start requires boot recovery; cancellation
//! is valid only before publication. No numeric VDEV ID is reusable until
//! ordered WMI ingress, DMA and dependent packet/peer owners are drained.

use crate::{
    transport::{BootIdentity, VifTarget},
    wmi_vdev::{self, Create, Event, Simple, Start, StartKind, Started, Up},
};
use core::num::NonZeroU64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Vacant,
    Created,
    Started,
    Up,
    StoppedUp,
    Deleted,
    Faulted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    WrongTarget,
    WrongPhase,
    Busy,
    Exhausted,
    WrongTicket,
    NotPublished,
    AlreadyPublished,
    WrongEvent,
    Wire(wmi_vdev::Error),
}

impl From<wmi_vdev::Error> for Error {
    fn from(error: wmi_vdev::Error) -> Self {
        Self::Wire(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command<'a> {
    Create(Create),
    Start(Start<'a>),
    Up(Up),
    Down(VifTarget),
    Stop(VifTarget),
    Delete(VifTarget),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Expected {
    None,
    Start { restart: bool },
    Stop,
    Delete,
}

impl Command<'_> {
    const fn target(self) -> VifTarget {
        match self {
            Self::Create(command) => command.target,
            Self::Start(command) => command.target,
            Self::Up(command) => command.target,
            Self::Down(target) | Self::Stop(target) | Self::Delete(target) => target,
        }
    }

    const fn transition(self, phase: Phase) -> Result<(Phase, Expected), Error> {
        match (self, phase) {
            (Self::Create(_), Phase::Vacant) => Ok((Phase::Created, Expected::None)),
            (
                Self::Start(Start {
                    kind: StartKind::Initial { .. },
                    ..
                }),
                Phase::Created,
            ) => Ok((Phase::Started, Expected::Start { restart: false })),
            (
                Self::Start(Start {
                    kind: StartKind::Restart,
                    ..
                }),
                Phase::Up,
            ) => Ok((phase, Expected::Start { restart: true })),
            (Self::Up(_), Phase::Started | Phase::Up) => Ok((Phase::Up, Expected::None)),
            (Self::Down(_), Phase::Up | Phase::Started) => Ok((Phase::Started, Expected::None)),
            (Self::Down(_), Phase::StoppedUp | Phase::Created) => {
                Ok((Phase::Created, Expected::None))
            }
            (Self::Stop(_), Phase::Started) => Ok((Phase::Created, Expected::Stop)),
            (Self::Stop(_), Phase::Up) => Ok((Phase::StoppedUp, Expected::Stop)),
            (Self::Delete(_), Phase::Created) => Ok((Phase::Deleted, Expected::Delete)),
            _ => Err(Error::WrongPhase),
        }
    }

    fn write(self, dst: &mut [u8]) -> Result<usize, Error> {
        fn copy(dst: &mut [u8], data: &[u8]) -> Result<usize, Error> {
            dst.get_mut(..data.len())
                .ok_or(wmi_vdev::Error::ShortOutput)?
                .copy_from_slice(data);
            Ok(data.len())
        }
        match self {
            Self::Create(command) => Ok(command.write(dst)?),
            Self::Start(command) => Ok(command.write(dst)?),
            Self::Up(command) => copy(dst, &command.encode()?),
            Self::Down(target) => copy(dst, &Simple::Down.encode(target)),
            Self::Stop(target) => copy(dst, &Simple::Stop.encode(target)),
            Self::Delete(target) => copy(dst, &Simple::Delete.encode(target)),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    target: VifTarget,
    serial: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Prepared {
    pub ticket: Ticket,
    pub bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Pending {
    ticket: Ticket,
    next: Phase,
    expected: Expected,
    published: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Completion {
    Started(Started),
    StartFailed(Started),
    Stopped,
    Deleted,
}

/// One VIF incarnation. Construct a new lane only for a newly allocated
/// incarnation, not to reset a faulted or in-flight firmware VDEV.
#[derive(Debug)]
pub struct Lane {
    target: VifTarget,
    phase: Phase,
    serial: u64,
    pending: Option<Pending>,
}

impl Lane {
    #[must_use = "retain the owner through firmware deletion and ingress drain"]
    pub const fn new(target: VifTarget) -> Self {
        Self {
            target,
            phase: Phase::Vacant,
            serial: 0,
            pending: None,
        }
    }

    #[must_use = "route commands and dependent owners to this incarnation"]
    pub const fn target(&self) -> VifTarget {
        self.target
    }

    #[must_use = "inspect the committed phase"]
    pub const fn phase(&self) -> Phase {
        self.phase
    }

    #[must_use = "do not admit dependent operations while a transition is pending"]
    pub const fn busy(&self) -> bool {
        self.pending.is_some()
    }

    /// Encode a command and reserve its exact lifecycle transition.
    /// # Errors
    /// Wrong target/phase, pending command, exhausted serial or invalid wire data.
    pub fn prepare(&mut self, command: Command<'_>, dst: &mut [u8]) -> Result<Prepared, Error> {
        if command.target() != self.target {
            return Err(Error::WrongTarget);
        }
        if self.busy() {
            return Err(Error::Busy);
        }
        let (next, expected) = command.transition(self.phase)?;
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        let bytes = command.write(dst)?;
        self.serial = serial.get();
        let ticket = Ticket {
            target: self.target,
            serial,
        };
        self.pending = Some(Pending {
            ticket,
            next,
            expected,
            published: false,
        });
        Ok(Prepared { ticket, bytes })
    }

    fn pending(&mut self, ticket: Ticket) -> Result<&mut Pending, Error> {
        self.pending
            .as_mut()
            .filter(|pending| pending.ticket == ticket)
            .ok_or(Error::WrongTicket)
    }

    /// Commit only after transport ownership has been installed and before
    /// the device can deliver a response; publication and ingress are serialized.
    /// # Errors
    /// Stale ticket or repeated publication.
    pub fn publish(&mut self, ticket: Ticket) -> Result<(), Error> {
        let pending = self.pending(ticket)?;
        if pending.published {
            return Err(Error::AlreadyPublished);
        }
        if pending.expected == Expected::None {
            self.phase = pending.next;
            self.pending = None;
        } else {
            pending.published = true;
        }
        Ok(())
    }

    /// Cancel only an unpublished reservation (e.g. unavailable HTC credits).
    /// # Errors
    /// Stale ticket or already published operation.
    pub fn cancel(&mut self, ticket: Ticket) -> Result<(), Error> {
        if self.pending(ticket)?.published {
            return Err(Error::AlreadyPublished);
        }
        self.pending = None;
        Ok(())
    }

    /// Published operations without terminal evidence poison the incarnation.
    /// # Errors
    /// Stale ticket or command has not yet been published.
    pub fn timeout(&mut self, ticket: Ticket) -> Result<(), Error> {
        if !self.pending(ticket)?.published {
            return Err(Error::NotPublished);
        }
        self.pending = None;
        self.phase = Phase::Faulted;
        Ok(())
    }

    /// Accept only the expected event for this boot and VDEV. Firmware does
    /// not echo the host incarnation; transport ordering is mandatory.
    /// # Errors
    /// Wrong boot/VDEV, unsolicited, premature or mismatched response.
    pub fn receive(&mut self, boot: BootIdentity, event: Event) -> Result<Completion, Error> {
        if boot != self.target.radio.boot {
            return Err(Error::WrongTarget);
        }
        let pending = self.pending.ok_or(Error::WrongEvent)?;
        if !pending.published {
            return Err(Error::NotPublished);
        }
        let (vdev, completion) = match (pending.expected, event) {
            (Expected::Start { restart }, Event::Started(started))
                if started.restart == restart =>
            {
                (
                    started.vdev,
                    if started.status == 0 {
                        Completion::Started(started)
                    } else {
                        Completion::StartFailed(started)
                    },
                )
            }
            (Expected::Stop, Event::Stopped(vdev)) => (vdev, Completion::Stopped),
            (Expected::Delete, Event::Deleted(vdev)) => (vdev, Completion::Deleted),
            _ => return Err(Error::WrongEvent),
        };
        if vdev != self.target.vdev {
            return Err(Error::WrongTarget);
        }
        self.phase = if matches!(completion, Completion::StartFailed(_)) {
            Phase::Faulted
        } else {
            pending.next
        };
        self.pending = None;
        Ok(completion)
    }
}
