// SPDX-License-Identifier: GPL-2.0-only
//! Generation-bound QRTR/QMI control transactions.
//!
//! Startup and firmware configuration serialize their exchanges per service.
//! Reserve before encoding; mark published before socket submission under
//! the owning serialization boundary. An ambiguous send or timeout faults
//! the service instead of freeing firmware-visible resources.

use core::num::NonZeroU64;

use crate::{
    qmi::{self, Datagram, Header, Kind, MessageId},
    transport::BootIdentity,
};

/// QRTR socket address of one firmware service.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Endpoint {
    /// QRTR node identifier.
    pub node: u32,
    /// QRTR port identifier.
    pub port: u32,
}

/// Origin stamped by the socket owner when a service connection is created.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Identity {
    /// Physical device and firmware boot generation.
    pub boot: BootIdentity,
    /// Socket address associated with this service incarnation.
    pub endpoint: Endpoint,
    /// Never reuse an incarnation while callbacks from it can exist.
    pub incarnation: NonZeroU64,
}

/// Admission state of a serialized QMI service connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    /// The service admits further transactions.
    Live,
    /// An uncertain send, response or timeout fenced the command lane.
    Faulted,
    /// Service disappearance permanently invalidated the connection.
    Lost,
}

/// Failure to validate a service transaction or its publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Operation belongs to another QRTR service incarnation.
    WrongService,
    /// Service no longer admits commands.
    Inactive(Status),
    /// Another transaction owns the serialized lane.
    Busy,
    /// Non-reusable wire transaction identifiers are exhausted.
    Exhausted,
    /// No outstanding transaction exists.
    NoPending,
    /// Transaction identifier does not match the pending ticket.
    WrongTransaction,
    /// Message identifier does not match the pending request.
    WrongMessage,
    /// Datagram kind is not the expected response or indication.
    WrongKind,
    /// Request publication was already committed.
    AlreadyPublished,
    /// The request has not yet been published.
    NotPublished,
    /// QMI wire header or field validation failed.
    Wire(qmi::Error),
}

/// Exact identity of a reserved command on one service incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    origin: Identity,
    message: MessageId,
    transaction: u16,
}

impl Ticket {
    /// Header for encoding the request before publication.
    #[must_use = "use the reserved transaction ID and command"]
    pub const fn header(self) -> Header {
        Header {
            kind: Kind::Request,
            message: self.message,
            transaction: self.transaction,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Publication {
    Prepared,
    Published,
}

#[derive(Clone, Copy, Debug)]
struct Pending {
    ticket: Ticket,
    publication: Publication,
}

/// Single serialized WLFW command lane for one QRTR service incarnation.
///
/// There is no in-place reset. The owner must close/drain the old socket
/// and quiesce the relevant device resources before constructing a new
/// instance. IDs are consumed even on a proven prepublication cancellation.
#[derive(Debug)]
pub struct Session {
    origin: Identity,
    status: Status,
    next_transaction: u32,
    pending: Option<Pending>,
}

impl Session {
    /// Bind an empty command lane to a new service incarnation.
    #[must_use = "retain the service transaction owner for this incarnation"]
    pub const fn new(origin: Identity) -> Self {
        Self {
            origin,
            status: Status::Live,
            next_transaction: 0,
            pending: None,
        }
    }

    /// Current service admission status.
    #[must_use = "gate further operations on the service state"]
    pub const fn status(&self) -> Status {
        self.status
    }

    /// Original socket and physical boot identity of the command lane.
    #[must_use = "associate queued operations with their actual connection"]
    pub const fn identity(&self) -> Identity {
        self.origin
    }

    pub(crate) const fn pending_published(&self) -> bool {
        matches!(
            self.pending,
            Some(Pending {
                publication: Publication::Published,
                ..
            })
        )
    }

    fn live(&self, origin: Identity) -> Result<(), Error> {
        if origin != self.origin {
            return Err(Error::WrongService);
        }
        if self.status != Status::Live {
            return Err(Error::Inactive(self.status));
        }
        Ok(())
    }

    fn pending(&self, ticket: Ticket) -> Result<Pending, Error> {
        self.live(ticket.origin)?;
        let pending = self.pending.ok_or(Error::NoPending)?;
        if pending.ticket != ticket {
            return Err(Error::WrongTransaction);
        }
        Ok(pending)
    }

    /// Reserve a nonreusable transaction before encoding or publication.
    ///
    /// # Errors
    /// Requires a live idle service and an unused wire transaction ID.
    pub fn prepare(&mut self, message: MessageId) -> Result<Ticket, Error> {
        self.live(self.origin)?;
        if self.pending.is_some() {
            return Err(Error::Busy);
        }
        let transaction = u16::try_from(self.next_transaction).map_err(|_| Error::Exhausted)?;
        self.next_transaction += 1;
        let ticket = Ticket {
            origin: self.origin,
            message,
            transaction,
        };
        self.pending = Some(Pending {
            ticket,
            publication: Publication::Prepared,
        });
        Ok(ticket)
    }

    /// Mark a request visible before the socket submission.
    ///
    /// # Errors
    /// Requires the current prepared ticket. A second publication is rejected.
    pub fn publish(&mut self, ticket: Ticket) -> Result<(), Error> {
        let pending = self.pending(ticket)?;
        if pending.publication != Publication::Prepared {
            return Err(Error::AlreadyPublished);
        }
        self.pending = Some(Pending {
            publication: Publication::Published,
            ..pending
        });
        Ok(())
    }

    /// Cancel an operation that has not been submitted to the socket.
    ///
    /// # Errors
    /// Published requests cannot be canceled this way.
    pub fn cancel_prepared(&mut self, ticket: Ticket) -> Result<(), Error> {
        let pending = self.pending(ticket)?;
        if pending.publication != Publication::Prepared {
            return Err(Error::AlreadyPublished);
        }
        self.pending = None;
        Ok(())
    }

    /// Fault the connection after an uncertain published operation.
    ///
    /// The pending identity is retained; this does not authorize DMA release.
    ///
    /// # Errors
    /// Requires the current published ticket.
    pub fn fault_published(&mut self, ticket: Ticket) -> Result<(), Error> {
        let pending = self.pending(ticket)?;
        if pending.publication != Publication::Published {
            return Err(Error::NotPublished);
        }
        self.status = Status::Faulted;
        Ok(())
    }

    /// Decode and retire the response to the current published command.
    ///
    /// Correlation is checked before invoking the schema decoder. A malformed
    /// correlated response faults the connection rather than retiring it.
    ///
    /// # Errors
    /// Rejects stale origins, wrong kinds, IDs, commands and malformed payloads.
    pub fn response<'a, T>(
        &mut self,
        origin: Identity,
        datagram: Datagram<'a>,
        decode: impl FnOnce(Datagram<'a>) -> Result<T, qmi::Error>,
    ) -> Result<T, Error> {
        self.live(origin)?;
        if datagram.header.kind != Kind::Response {
            return Err(Error::WrongKind);
        }
        let pending = self.pending.ok_or(Error::NoPending)?;
        if pending.ticket.transaction != datagram.header.transaction {
            return Err(Error::WrongTransaction);
        }
        if pending.ticket.message != datagram.header.message {
            return Err(Error::WrongMessage);
        }
        if pending.publication != Publication::Published {
            return Err(Error::NotPublished);
        }
        match decode(datagram) {
            Ok(value) => {
                self.pending = None;
                Ok(value)
            }
            Err(error) => {
                self.status = Status::Faulted;
                Err(Error::Wire(error))
            }
        }
    }

    /// Validate an indication independently of the response lane.
    ///
    /// Indications may arrive while the initiating command is outstanding.
    ///
    /// # Errors
    /// Requires a live matching service and indication kind.
    pub fn indication<'a>(
        &self,
        origin: Identity,
        datagram: Datagram<'a>,
    ) -> Result<Datagram<'a>, Error> {
        self.live(origin)?;
        if datagram.header.kind != Kind::Indication {
            return Err(Error::WrongKind);
        }
        Ok(datagram)
    }

    /// Invalidate this service after a QRTR server removal.
    ///
    /// # Errors
    /// A removal for a stale incarnation cannot affect the current service.
    pub fn service_lost(&mut self, origin: Identity) -> Result<(), Error> {
        if self.origin != origin {
            return Err(Error::WrongService);
        }
        self.status = Status::Lost;
        Ok(())
    }
}
