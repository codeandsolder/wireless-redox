// SPDX-License-Identifier: GPL-2.0-only
//! Firmware AP operations over the shared MAC lifecycle.
//!
//! One shared ticket spans all dependent WMI commands; no successful queue submission alone
//! opens data admission before the complete activation sequence.

use wireless_mac80211::ap::{
    BeaconOwner, BeaconTemplate, GroupOwner,
    lifecycle::{ApLink, Operation, Outcome, Retained, Ticket},
};

use crate::{
    transport::VifTarget,
    vdev::{self, Command, Completion, Receipt},
    wmi_beacon::Template,
    wmi_vdev::{Start, StartKind, Up},
};

/// Immutable shared AP template owner.
pub trait TemplateSource {
    /// Borrow the original head/tail rather than a separately supplied copy.
    ///
    /// # Errors
    /// Malformed immutable template storage.
    fn beacon(&self) -> Result<BeaconTemplate<'_>, wireless_mac80211::ap::Error>;
}

impl TemplateSource for BeaconTemplate<'_> {
    fn beacon(&self) -> Result<BeaconTemplate<'_>, wireless_mac80211::ap::Error> {
        Ok(*self)
    }
}

/// A failed or stale cross-layer transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The exact original AP operation or VDEV no longer matches.
    Stale,
    /// A command reservation or firmware response is still outstanding.
    Busy,
    /// Unsupported offload or lifecycle contract.
    Unsupported,
    /// Incorrect parameters for the original shared template.
    Template,
    /// Firmware start failed; retain owners for recovery.
    Firmware,
    /// Shared AP lifecycle rejected the transition.
    Mac(wireless_mac80211::ap::Error),
    /// Firmware template encoding failed.
    Beacon(crate::wmi_beacon::Error),
}

impl From<wireless_mac80211::ap::Error> for Error {
    fn from(value: wireless_mac80211::ap::Error) -> Self {
        Self::Mac(value)
    }
}

impl From<crate::wmi_beacon::Error> for Error {
    fn from(value: crate::wmi_beacon::Error) -> Self {
        Self::Beacon(value)
    }
}

/// Next hardware operation or completion barrier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    /// Send initial `VDEV_START` and await its matching response.
    Start,
    /// Install the exact shared template.
    Beacon,
    /// Publish `VDEV_UP` only after template installation.
    Up,
    /// Close RF on the original VDEV.
    Down,
    /// Stop and await firmware acknowledgement.
    Stop,
    /// Wait for host packet, peer and beacon consumers to drain.
    Drain,
    /// The complete operation may retire its shared ticket.
    Complete,
    /// Uncertain hardware state; only recovery may reclaim the owners.
    Faulted,
}

impl Step {
    const fn operation(self) -> Option<vdev::Operation> {
        match self {
            Self::Start => Some(vdev::Operation::Start),
            Self::Beacon => Some(vdev::Operation::Beacon),
            Self::Up => Some(vdev::Operation::Up),
            Self::Down => Some(vdev::Operation::Down),
            Self::Stop => Some(vdev::Operation::Stop),
            Self::Drain | Self::Complete | Self::Faulted => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Flight {
    Prepared(vdev::Ticket),
    Awaiting(vdev::Ticket),
}

/// One original shared AP ticket across its dependent firmware operations.
#[derive(Debug)]
pub struct Transaction {
    target: VifTarget,
    shared: Ticket,
    step: Step,
    flight: Option<Flight>,
    published: bool,
}

impl Transaction {
    /// Adopt an already reserved shared MAC operation on the exact AP VDEV.
    ///
    /// # Errors
    /// Stale ticket, unsupported CSA or offload contract.
    pub fn new<C, T>(
        target: VifTarget,
        link: &ApLink<C, T>,
        ticket: Ticket,
    ) -> Result<Self, Error> {
        if link.pending_operation() != Some((ticket, false)) || ticket.link() != link.identity() {
            return Err(Error::Stale);
        }
        let config = link.active().ok_or(Error::Stale)?;
        // WMI status lacks an actual ordered DTIM/bitmap-control receipt.
        // Firmware must own both beaconing and group-addressed buffering.
        if config.beacon_owner != BeaconOwner::Firmware
            || config.group_owner != GroupOwner::Firmware
        {
            return Err(Error::Unsupported);
        }
        let step = match ticket.operation() {
            Operation::Start => Step::Start,
            Operation::Update => Step::Beacon,
            Operation::Stop => Step::Down,
            Operation::Switch => return Err(Error::Unsupported),
        };
        Ok(Self {
            target,
            shared: ticket,
            step,
            flight: None,
            published: false,
        })
    }

    /// Exact physical VDEV incarnation.
    #[must_use = "use only the original VDEV"]
    pub const fn target(&self) -> VifTarget {
        self.target
    }

    /// Exact shared lifecycle operation.
    #[must_use = "retain the original AP operation through retirement"]
    pub const fn operation(&self) -> Operation {
        self.shared.operation()
    }

    /// Next dependent stage.
    #[must_use = "do not open data admission before the complete operation"]
    pub const fn step(&self) -> Step {
        self.step
    }

    /// Exact outstanding firmware response, if any.
    #[must_use = "correlate timeout and firmware completion"]
    pub const fn awaiting(&self) -> Option<vdev::Ticket> {
        match self.flight {
            Some(Flight::Awaiting(ticket)) => Some(ticket),
            _ => None,
        }
    }

    /// Revalidate the shared operation under its owning serialization.
    ///
    /// # Errors
    /// A different or retired shared operation.
    pub fn validate<C, T>(&self, link: &ApLink<C, T>) -> Result<(), Error> {
        if link.pending_operation() != Some((self.shared, self.published)) {
            return Err(Error::Stale);
        }
        Ok(())
    }

    fn template<'a, C, T: TemplateSource>(
        &self,
        link: &'a ApLink<C, T>,
        tim: &'a [u8],
    ) -> Result<Template<'a>, Error> {
        let config = link.active().ok_or(Error::Stale)?;
        let owner = if self.shared.operation() == Operation::Update {
            link.replacement().ok_or(Error::Stale)?
        } else {
            &config.template
        };
        let template = Template::new(self.target, owner.beacon()?, tim)?;
        if template.period() != config.dtim_period {
            return Err(Error::Template);
        }
        Ok(template)
    }

    /// Obtain the actual dependent command, using only the shared owner for
    /// beacon bytes. START parameters come from the qualified RF authority.
    ///
    /// # Errors
    /// Stale/busy operation, unsupported stage or inconsistent timing.
    pub fn command<'a, C, T: TemplateSource>(
        &self,
        link: &'a ApLink<C, T>,
        start: Option<Start<'a>>,
        tim: &'a [u8],
    ) -> Result<Command<'a>, Error> {
        self.validate(link)?;
        if self.flight.is_some() {
            return Err(Error::Busy);
        }
        match self.step {
            Step::Start => {
                let start = start.ok_or(Error::Template)?;
                let template = self.template(link, tim)?;
                if start.target != self.target
                    || !matches!(
                        start.kind,
                        StartKind::Initial {
                            multi_link: None,
                            ..
                        }
                    )
                    || start.beacon_interval != u32::from(template.interval())
                    || start.dtim_period != u32::from(template.period().get())
                {
                    return Err(Error::Template);
                }
                Ok(Command::Start(start))
            }
            Step::Beacon => Ok(Command::Beacon(self.template(link, tim)?)),
            Step::Up => Ok(Command::Up(Up {
                target: self.target,
                aid: 0,
                bssid: self.template(link, tim)?.bssid(),
                non_transmitting: None,
            })),
            Step::Down => Ok(Command::Down(self.target)),
            Step::Stop => Ok(Command::Stop(self.target)),
            _ => Err(Error::Busy),
        }
    }

    /// Retain the exact typed firmware command reservation.
    ///
    /// # Errors
    /// Another command is pending or the ticket is not for this step.
    pub fn prepared(&mut self, ticket: vdev::Ticket) -> Result<(), Error> {
        if self.flight.is_some() {
            return Err(Error::Busy);
        }
        if ticket.target() != self.target || Some(ticket.operation()) != self.step.operation() {
            return Err(Error::Stale);
        }
        self.flight = Some(Flight::Prepared(ticket));
        Ok(())
    }

    /// Cancel only the original unpublished firmware reservation.
    ///
    /// # Errors
    /// Ticket is stale or already visible to firmware.
    pub fn cancelled(&mut self, ticket: vdev::Ticket) -> Result<(), Error> {
        if self.flight != Some(Flight::Prepared(ticket)) {
            return Err(Error::Stale);
        }
        self.flight = None;
        Ok(())
    }

    /// Mark successful physical CE publication, not queue preparation.
    /// The shared ticket is published only on the first actual doorbell.
    ///
    /// # Errors
    /// A stale shared operation or unexpected hardware reservation.
    pub fn published<C, T>(
        &mut self,
        link: &mut ApLink<C, T>,
        ticket: vdev::Ticket,
    ) -> Result<(), Error> {
        self.validate(link)?;
        if self.flight != Some(Flight::Prepared(ticket)) {
            return Err(Error::Stale);
        }
        if !self.published {
            link.publish(self.shared)?;
            self.published = true;
        }
        match self.step {
            Step::Start | Step::Stop => {
                self.flight = Some(Flight::Awaiting(ticket));
                return Ok(());
            }
            Step::Beacon => {
                self.step = if self.shared.operation() == Operation::Start {
                    Step::Up
                } else {
                    Step::Complete
                };
            }
            Step::Up => self.step = Step::Complete,
            Step::Down => self.step = Step::Stop,
            _ => return Err(Error::Stale),
        }
        self.flight = None;
        Ok(())
    }

    /// Accept only the exact published firmware response.
    ///
    /// # Errors
    /// Unrelated receipt, wrong command or failed firmware start.
    pub fn receive(&mut self, receipt: Receipt) -> Result<(), Error> {
        if self.flight != Some(Flight::Awaiting(receipt.ticket)) {
            return Err(Error::Stale);
        }
        self.step = match (self.step, receipt.completion) {
            (Step::Start, Completion::Started(_)) => Step::Beacon,
            (Step::Stop, Completion::Stopped) => Step::Drain,
            (Step::Start, Completion::StartFailed(_)) => Step::Faulted,
            _ => return Err(Error::Stale),
        };
        self.flight = None;
        if self.step == Step::Faulted {
            return Err(Error::Firmware);
        }
        Ok(())
    }

    /// The caller has stopped and drained every original upper producer.
    /// A STOP response alone is not this barrier.
    ///
    /// # Errors
    /// Firmware stop has not been acknowledged.
    pub fn drained(&mut self) -> Result<(), Error> {
        if self.step != Step::Drain || self.flight.is_some() {
            return Err(Error::Busy);
        }
        self.step = Step::Complete;
        Ok(())
    }

    /// Retire the shared operation only after all of its dependent steps.
    ///
    /// # Errors
    /// The original shared operation is stale or hardware has not completed.
    pub fn complete<C, T>(&self, link: &mut ApLink<C, T>) -> Result<Retained<C, T>, Error> {
        self.validate(link)?;
        if self.step != Step::Complete || self.flight.is_some() {
            return Err(Error::Busy);
        }
        Ok(link.complete(self.shared, Outcome::Applied)?)
    }

    /// Fail or cancel after returning any unpublished transport reservation.
    /// Once any command is visible, retain the shared owners for recovery.
    ///
    /// # Errors
    /// Stale shared ticket or an unpublished command is still retained.
    pub fn fail<C, T>(&mut self, link: &mut ApLink<C, T>) -> Result<Retained<C, T>, Error> {
        self.validate(link)?;
        if matches!(self.flight, Some(Flight::Prepared(_))) {
            return Err(Error::Busy);
        }
        let retired = if self.published {
            link.complete(self.shared, Outcome::Uncertain)?
        } else {
            link.cancel(self.shared)?
        };
        self.step = Step::Faulted;
        Ok(retired)
    }
}
