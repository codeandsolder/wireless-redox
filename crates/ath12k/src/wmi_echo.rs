// SPDX-License-Identifier: GPL-2.0-only
//! Boot-bound WMI echo request and original firmware dispatch receipt.
//!
//! The target copies the supplied word into its response. This is evidence
//! of the echo handler's execution, not a hardware-application receipt or
//! a DMA fence. Ordering against another handler must be qualified
//! independently for the target and command class.

use crate::{
    htc::Endpoint,
    transport::BootIdentity,
    wmi::{self, Message, MessageId, Tag},
};
use core::num::NonZeroU32;

/// WMI miscellaneous group echo command and reply share this ID.
pub const ID: u32 = 0x1d001;
/// WMI command including its message and fixed TLV headers.
pub const COMMAND_BYTES: usize = 12;

/// Echo wire, reservation or correlation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Malformed WMI message or TLV sequence.
    Wire(wmi::Error),
    /// Message is not an echo reply.
    Message,
    /// Expected one four-byte fixed echo event TLV.
    Record,
    /// A reservation, published request, or uncollected receipt is outstanding.
    Busy,
    /// All unique nonzero wire cookies for this boot are exhausted.
    Exhausted,
    /// Operation does not identify the original prepared request.
    Reservation,
}

/// Exact original boot and negotiated WMI endpoint, with a unique wire
/// cookie. Only the original transport can allocate tickets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    boot: BootIdentity,
    endpoint: Endpoint,
    cookie: NonZeroU32,
}

impl Ticket {
    /// Original acknowledged boot.
    #[must_use = "correlate the response to the original boot"]
    pub const fn boot(self) -> BootIdentity {
        self.boot
    }

    /// Original negotiated endpoint.
    #[must_use = "retain the original WMI service route"]
    pub const fn endpoint(self) -> Endpoint {
        self.endpoint
    }

    /// Unique nonzero value sent to firmware in this boot.
    #[must_use = "the echoed word identifies the original request"]
    pub const fn cookie(self) -> NonZeroU32 {
        self.cookie
    }
}

/// A reply from the original synchronized receive route, accepted only
/// after CE publication. Not proof of application of any other command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt(Ticket);

impl Receipt {
    /// Original published echo ticket.
    #[must_use = "retain the firmware reply's original identity"]
    pub const fn ticket(self) -> Ticket {
        self.0
    }
}

/// Observable state of an exact request. Only the most recent request
/// retains state; a received receipt remains until explicitly collected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// Unknown, replaced, or foreign ticket.
    Unknown,
    /// Credits reserved, no CE publication.
    Prepared,
    /// Published, no matching firmware reply.
    Awaiting,
    /// Matching reply accepted.
    Received(Receipt),
    /// Prepublication cancellation returned the original credits.
    Cancelled,
    /// Original published request expired without a matching reply.
    TimedOut,
}

/// Encode a cookie for the exact stock echo command. Encoding by itself
/// does not authorize publication.
#[must_use = "publish only a transport-owned echo command"]
pub const fn command(cookie: NonZeroU32) -> [u8; COMMAND_BYTES] {
    let [a, b, c, d] = cookie.get().to_le_bytes();
    [1, 0xd0, 1, 0, 4, 0, 0x95, 0, a, b, c, d]
}

/// Decode the exact original fixed echo-event value, including zero for
/// unsolicited/foreign traffic.
/// # Errors
/// Wrong message, missing/duplicate/extra TLV or invalid extent.
pub fn reply(bytes: &[u8]) -> Result<u32, Error> {
    let message = Message::parse(bytes).map_err(Error::Wire)?;
    if message.header.id.get() != ID {
        return Err(Error::Message);
    }
    let mut records = message.tlvs.iter();
    let record = records.next().ok_or(Error::Record)?;
    let value = <[u8; 4]>::try_from(record.value).map_err(|_| Error::Record)?;
    if record.tag != Tag(0x36) || records.next().is_some() {
        return Err(Error::Record);
    }
    Ok(u32::from_le_bytes(value))
}

pub(crate) const fn owns(id: MessageId) -> bool {
    id.get() == ID
}

/// Embedded in the original transport. Never shared across boot epochs;
/// no external caller can create a second cookie authority.
#[derive(Debug)]
pub(crate) struct Lane {
    serial: u32,
    latest: Option<(Ticket, State)>,
}

impl Lane {
    pub(crate) const fn new() -> Self {
        Self {
            serial: 0,
            latest: None,
        }
    }

    pub(crate) fn next(&self, boot: BootIdentity, endpoint: Endpoint) -> Result<Ticket, Error> {
        if self.latest.is_some_and(|(_, state)| {
            matches!(
                state,
                State::Prepared | State::Awaiting | State::Received(_)
            )
        }) {
            return Err(Error::Busy);
        }
        let cookie = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU32::new)
            .ok_or(Error::Exhausted)?;
        Ok(Ticket {
            boot,
            endpoint,
            cookie,
        })
    }

    // Called with exclusive transport access only after credits are
    // reserved. The next ticket cannot change between check and commit.
    pub(crate) const fn prepare(&mut self, ticket: Ticket) {
        self.serial = ticket.cookie.get();
        self.latest = Some((ticket, State::Prepared));
    }

    pub(crate) fn state(&self, ticket: Ticket) -> State {
        self.latest
            .filter(|(original, _)| *original == ticket)
            .map_or(State::Unknown, |(_, state)| state)
    }

    pub(crate) fn validate(&self, ticket: Ticket) -> Result<(), Error> {
        if self.state(ticket) != State::Prepared {
            return Err(Error::Reservation);
        }
        Ok(())
    }

    // Actual transport retirement has already validated the reservation.
    pub(crate) const fn retire(&mut self, ticket: Ticket, publish: bool) {
        let state = if publish {
            State::Awaiting
        } else {
            State::Cancelled
        };
        self.latest = Some((ticket, state));
    }

    pub(crate) fn observe(
        &mut self,
        boot: BootIdentity,
        endpoint: Endpoint,
        cookie: u32,
    ) -> Option<Receipt> {
        let (ticket, State::Awaiting) = self.latest? else {
            return None;
        };
        if ticket.boot != boot || ticket.endpoint != endpoint || ticket.cookie.get() != cookie {
            return None;
        }
        let receipt = Receipt(ticket);
        self.latest = Some((ticket, State::Received(receipt)));
        Some(receipt)
    }

    pub(crate) fn take_receipt(&mut self, ticket: Ticket) -> Option<Receipt> {
        let State::Received(receipt) = self.state(ticket) else {
            return None;
        };
        self.latest = None;
        Some(receipt)
    }

    // A read-only echo can safely expire without invalidating unrelated
    // firmware operations: its cookie cannot be reused in this boot.
    pub(crate) fn timeout_if_pending(&mut self, ticket: Ticket) -> bool {
        if self.state(ticket) != State::Awaiting {
            return false;
        }
        self.latest = Some((ticket, State::TimedOut));
        true
    }
}
