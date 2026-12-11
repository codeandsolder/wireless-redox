// SPDX-License-Identifier: GPL-2.0-only
//! Device-local regulatory inventory and ordered scan-list publication.
//!
//! The transport serializes this owner with CE publication and WMI ingress.
//! Published means submitted in order to firmware, not a firmware ACK or
//! autonomous RF/DMA fence. The platform must drain autonomous users.

use crate::{
    transport::{BootIdentity, ControlTicket, Radio},
    wmi_regulatory::{ChannelList, Country, Event, Inventory, Notice, ScanChannel},
};
use core::num::NonZeroU64;

/// Exact revision of the original firmware rule inventory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Revision {
    boot: BootIdentity,
    serial: NonZeroU64,
}

/// Exact host-policy revocation, independently of firmware rule revision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostRevision {
    pub(crate) ticket: ControlTicket,
    pub(crate) country: Option<Country>,
}

/// Exact identity of a completed scan-list transaction. It can be copied
/// into the retained RF policy, but never authorizes RF by itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProgramIdentity {
    pub(crate) radio: Radio,
    pub(crate) ticket: ControlTicket,
    pub(crate) revision: Revision,
}

impl ProgramIdentity {
    /// Original acknowledged physical radio.
    #[must_use = "bind the value to its original physical radio"]
    pub const fn radio(self) -> Radio {
        self.radio
    }
}

/// Original firmware rules borrowed from the transport owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rules<'a> {
    /// Revision required by a replacement scan program.
    pub revision: Revision,
    /// Complete original regulatory event.
    pub event: Event<'a>,
}

/// Exact immutable inventory for one replace/append sequence.
///
/// The caller owns the channel slice and this non-copyable token until
/// publication finishes or a new program supersedes it.
#[derive(Debug)]
pub struct Program<S> {
    pub(crate) revision: Revision,
    pub(crate) host: HostRevision,
    pub(crate) ticket: ControlTicket,
    pub(crate) list: ChannelList<S>,
}

impl<S: AsRef<[ScanChannel]>> Program<S> {
    /// Identity of this exact replace/append program, including host revision.
    #[must_use = "correlate the original immutable program publication"]
    pub const fn ticket(&self) -> ControlTicket {
        self.ticket
    }

    /// The physical radio for which the immutable scan list was built.
    #[must_use = "bind the value to its original physical radio"]
    pub const fn radio(&self) -> Radio {
        self.list.radio()
    }

    /// Identity of the exact immutable list, including its original rules.
    #[must_use = "retain the original correlated service or program identity"]
    pub const fn identity(&self) -> ProgramIdentity {
        ProgramIdentity {
            radio: self.radio(),
            ticket: self.ticket,
            revision: self.revision,
        }
    }

    /// Complete original channel inventory of this program.
    #[must_use = "qualify requested channel geometry against the published inventory"]
    pub fn channels(&self) -> &[ScanChannel] {
        self.list.channels()
    }
}

/// Exact country command's state, never inferred from a same-alpha2 event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CountryState {
    /// Reserved; no response can complete it yet.
    Prepared,
    /// Published and awaiting its response.
    Awaiting,
    /// The original published country was accepted.
    Accepted,
    /// Cancelled, superseded or not owned by this boot.
    Unknown,
}

/// Current ordered programming progress.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Progress {
    /// Next channel offset; zero implies a replacement command.
    pub next: usize,
    /// Total number of channels in the original immutable list.
    pub total: usize,
}

/// Failure to establish the original regulatory transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// No current matching firmware inventory.
    MissingRules,
    /// Another radio or superseded rule revision.
    Stale,
    /// Active or pending VDEV/monitor owners must be drained.
    Busy,
    /// Unexpected response before publication or wrong country/PHY.
    Response,
    /// Firmware rejected the country selection.
    Rejected(Notice),
    /// A complete scan list has not been published for this revision.
    NotProgrammed,
    /// Channel inventory exceeds firmware/physical regulatory constraints.
    ChannelPolicy,
    /// Revision sequence exhausted.
    Exhausted,
    /// The program is already complete or no longer current.
    Program,
}

#[derive(Debug)]
pub(crate) struct Owner {
    boot: BootIdentity,
    serial: u64,
    inventory: Inventory,
    current: Option<Revision>,
    programmed: Option<(HostRevision, Revision)>,
    host: Option<HostRevision>,
    program: Option<(ControlTicket, Progress)>,
    accepted_country: Option<ControlTicket>,
}

impl Owner {
    pub(crate) const fn new(boot: BootIdentity) -> Self {
        Self {
            boot,
            serial: 0,
            inventory: Inventory::new(),
            current: None,
            programmed: None,
            host: None,
            program: None,
            accepted_country: None,
        }
    }

    // Called exclusively during activation of a virgin transport slot.
    pub(crate) const fn bind_boot(&mut self, boot: BootIdentity) {
        self.boot = boot;
    }

    pub(crate) fn observe(&mut self, event: Event<'_>) -> Result<Revision, Error> {
        self.revoke();
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        let revision = Revision {
            boot: self.boot,
            serial,
        };
        self.serial = serial.get();
        self.inventory.retain(event);
        self.current = Some(revision);
        Ok(revision)
    }

    pub(crate) const fn accept_country(&mut self, ticket: ControlTicket) {
        self.accepted_country = Some(ticket);
    }

    pub(crate) fn country_accepted(&self, ticket: ControlTicket) -> bool {
        self.accepted_country == Some(ticket)
    }

    pub(crate) fn rules(&self, phy: u32) -> Option<Rules<'_>> {
        let event = self.inventory.event()?;
        (event.phy() == phy && event.status() == 0).then_some(Rules {
            revision: self.current?,
            event,
        })
    }

    // Revocation preserves original rules for a cancelled, unpublished
    // country request, but invalidates every prior scan program.
    pub(crate) const fn revoke(&mut self) {
        self.program = None;
        self.programmed = None;
    }

    pub(crate) const fn invalidate(&mut self) {
        self.revoke();
        self.current = None;
        self.inventory.clear();
    }

    pub(crate) fn programmed(&self, phy: u32) -> bool {
        self.inventory.phy() == Some(phy)
            && self
                .host
                .zip(self.current)
                .is_some_and(|current| self.programmed == Some(current))
    }

    pub(crate) fn host_current(&self, host: HostRevision) -> bool {
        self.host == Some(host)
    }

    pub(crate) const fn revoke_host(&mut self, host: HostRevision) {
        self.revoke();
        self.host = Some(host);
    }

    pub(crate) fn matches_event(&self, event: Event<'_>) -> bool {
        self.inventory.event() == Some(event)
    }

    pub(crate) fn begin<S: AsRef<[ScanChannel]>>(
        &mut self,
        revision: Revision,
        host: HostRevision,
        ticket: ControlTicket,
        list: ChannelList<S>,
    ) -> Program<S> {
        self.revoke();
        self.program = Some((
            ticket,
            Progress {
                next: 0,
                total: list.len(),
            },
        ));
        Program {
            revision,
            host,
            ticket,
            list,
        }
    }

    pub(crate) fn progress<S>(&self, program: &Program<S>) -> Result<Progress, Error> {
        if self.current != Some(program.revision) || !self.host_current(program.host) {
            return Err(Error::Stale);
        }
        let (ticket, progress) = self.program.ok_or(Error::Program)?;
        if ticket != program.ticket {
            return Err(Error::Program);
        }
        Ok(progress)
    }

    // The exact immutable list must still be fully published, not merely
    // some list for the same country.
    pub(crate) fn programmed_ticket(&self) -> Option<ControlTicket> {
        let (ticket, _) = self.program?;
        self.complete_program(ticket).then_some(ticket)
    }

    pub(crate) fn complete_program(&self, ticket: ControlTicket) -> bool {
        self.host
            .zip(self.current)
            .is_some_and(|current| self.programmed == Some(current))
            && self.program.is_some_and(|(current, progress)| {
                current == ticket && progress.next == progress.total
            })
    }

    pub(crate) fn valid_batch(
        &self,
        program: ControlTicket,
        host: HostRevision,
        revision: Revision,
        next: usize,
    ) -> bool {
        self.current == Some(revision)
            && self.host_current(host)
            && self.program.is_some_and(|(ticket, progress)| {
                ticket == program && next > progress.next && next <= progress.total
            })
    }

    pub(crate) fn publish(
        &mut self,
        program: ControlTicket,
        host: HostRevision,
        revision: Revision,
        next: usize,
    ) {
        // Only a prevalidated, single-use CE reservation can call this.
        if let Some((ticket, progress)) = &mut self.program
            && *ticket == program
            && self.current == Some(revision)
        {
            progress.next = next;
            if next == progress.total {
                self.programmed = Some((host, revision));
            }
        }
    }
}
