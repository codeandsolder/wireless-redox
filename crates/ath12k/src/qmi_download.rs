// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire schema: ath12k/qmi.{c,h}, backports-7.2 and Wave 7 patch 712.
//! Allocation-free board-data and firmware INI transfer.

use crate::{
    qmi::{self, Datagram, FirmwareResult, Header, MessageId},
    qmi_session::{self, Identity, Session, Ticket},
};

pub const CHUNK_BYTES: usize = 6144;
pub const MAX_DATAGRAM_BYTES: usize = 6189;
const EEPROM_BYTES: u32 = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum BoardKind {
    Binary = 0,
    Elf = 1,
    Calibration = 2,
    Regdb = 4,
}

/// Select the protocol and source of a single immutable firmware file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum File<'a> {
    Board {
        board_id: i32,
        kind: BoardKind,
        bytes: &'a [u8],
    },
    Eeprom {
        board_id: i32,
    },
    Ini(&'a [u8]),
}

impl File<'_> {
    const fn message(self) -> MessageId {
        match self {
            Self::Ini(_) => MessageId::INI_DOWNLOAD,
            Self::Board { .. } | Self::Eeprom { .. } => MessageId::BOARD_DOWNLOAD,
        }
    }

    fn length(self) -> Result<u32, Error> {
        let length = match self {
            Self::Board { bytes, .. } | Self::Ini(bytes) => {
                u32::try_from(bytes.len()).map_err(|_| Error::FileTooLarge)?
            }
            Self::Eeprom { .. } => EEPROM_BYTES,
        };
        if length == 0 {
            return Err(Error::EmptyFile);
        }
        Ok(length)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    EmptyFile,
    FileTooLarge,
    WrongService,
    Inactive(Status),
    NoPending,
    WrongTicket,
    Wire(qmi::Error),
    Session(qmi_session::Error),
    Rejected(FirmwareResult),
}

impl From<qmi_session::Error> for Error {
    fn from(error: qmi_session::Error) -> Self {
        Self::Session(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Active,
    Complete,
    Faulted,
}

#[derive(Clone, Copy, Debug)]
struct Segment<'a> {
    file_id: i32,
    total: u32,
    index: u32,
    data: Option<&'a [u8]>,
    final_segment: bool,
    board_kind: Option<u8>,
}

impl Segment<'_> {
    fn encode(self, header: Header, output: &mut [u8]) -> Result<usize, qmi::Error> {
        // Preflight the complete wire length before touching output.
        let data_len = self.data.map_or(0, |data| 5 + data.len());
        let board_len = usize::from(self.board_kind.is_some()) * 8;
        let payload_len = 25 + board_len + data_len;
        let wire_header = header.encode(payload_len)?;
        let total = 7 + payload_len;
        let bytes = output.get_mut(..total).ok_or(qmi::Error::BufferTooShort)?;
        let (prefix, mut body) = bytes.split_at_mut(7);
        prefix.copy_from_slice(&wire_header);
        if self.board_kind.is_some() {
            body[..4].copy_from_slice(&[1, 1, 0, 1]);
            body = &mut body[4..];
        }
        for (tag, value) in [
            (0x10, self.file_id.to_le_bytes()),
            (0x11, self.total.to_le_bytes()),
            (0x12, self.index.to_le_bytes()),
        ] {
            body[..3].copy_from_slice(&[tag, 4, 0]);
            body[3..7].copy_from_slice(&value);
            body = &mut body[7..];
        }
        if let Some(data) = self.data {
            let count = u16::try_from(data.len()).map_err(|_| qmi::Error::PayloadTooLong)?;
            let [lo, hi] = (count + 2).to_le_bytes();
            body[..3].copy_from_slice(&[0x13, lo, hi]);
            body[3..5].copy_from_slice(&count.to_le_bytes());
            body[5..5 + data.len()].copy_from_slice(data);
            body = &mut body[5 + data.len()..];
        }
        body[..4].copy_from_slice(&[0x14, 1, 0, u8::from(self.final_segment)]);
        if let Some(kind) = self.board_kind {
            body[4..].copy_from_slice(&[0x15, 1, 0, kind]);
        }
        Ok(total)
    }
}

/// A file cursor bound to one service incarnation and immutable source.
///
/// Only a correlated successful acknowledgment advances the cursor. The
/// source is borrowed for the complete transfer, so segments cannot silently
/// switch to another file after a retry.
#[derive(Debug)]
pub struct Transfer<'a> {
    origin: Identity,
    file: File<'a>,
    length: u32,
    offset: u32,
    index: u32,
    pending: Option<Ticket>,
    status: Status,
}

impl<'a> Transfer<'a> {
    /// Start a transfer without publishing any firmware request.
    ///
    /// # Errors
    /// The file must have a nonzero, representable wire length.
    pub fn new(origin: Identity, file: File<'a>) -> Result<Self, Error> {
        Ok(Self {
            origin,
            file,
            length: file.length()?,
            offset: 0,
            index: 0,
            pending: None,
            status: Status::Active,
        })
    }

    #[must_use = "observe transfer state before issuing further requests"]
    pub const fn status(&self) -> Status {
        self.status
    }

    #[must_use = "use only acknowledged bytes as progress"]
    pub const fn acknowledged_bytes(&self) -> u32 {
        self.offset
    }

    fn active(&self, session: &Session) -> Result<(), Error> {
        if self.origin != session.identity() {
            return Err(Error::WrongService);
        }
        if self.status != Status::Active {
            return Err(Error::Inactive(self.status));
        }
        Ok(())
    }

    fn pending(&self, session: &Session, ticket: Ticket) -> Result<(), Error> {
        self.active(session)?;
        let current = self.pending.ok_or(Error::NoPending)?;
        if current != ticket {
            return Err(Error::WrongTicket);
        }
        Ok(())
    }

    fn chunk_len(&self) -> u32 {
        match self.file {
            File::Eeprom { .. } => EEPROM_BYTES,
            _ => (self.length - self.offset).min(CHUNK_BYTES as u32),
        }
    }

    fn segment(&self) -> Result<Segment<'_>, Error> {
        let remaining = self.length - self.offset;
        let chunk = self.chunk_len();
        let data = |bytes: &'a [u8]| {
            let start = usize::try_from(self.offset).map_err(|_| Error::FileTooLarge)?;
            let end = usize::try_from(self.offset + chunk).map_err(|_| Error::FileTooLarge)?;
            bytes.get(start..end).ok_or(Error::FileTooLarge)
        };
        let (file_id, total, board_kind, data) = match self.file {
            File::Board {
                board_id,
                kind,
                bytes,
            } => (board_id, remaining, Some(kind as u8), Some(data(bytes)?)),
            File::Eeprom { board_id } => (board_id, remaining, Some(3), None),
            File::Ini(bytes) => (0, self.length, None, Some(data(bytes)?)),
        };
        Ok(Segment {
            file_id,
            total,
            index: self.index,
            data,
            final_segment: chunk == remaining,
            board_kind,
        })
    }

    /// Encode and reserve the next segment without publishing it.
    ///
    /// # Errors
    /// Requires an active transfer and idle matching service. A short buffer
    /// cancels the unpublished reservation without changing file progress.
    pub fn prepare(
        &mut self,
        session: &mut Session,
        output: &mut [u8],
    ) -> Result<(Ticket, usize), Error> {
        self.active(session)?;
        if self.pending.is_some() {
            return Err(Error::Session(qmi_session::Error::Busy));
        }
        let segment = self.segment()?;
        let ticket = session.prepare(self.file.message())?;
        match segment.encode(ticket.header(), output) {
            Ok(length) => {
                self.pending = Some(ticket);
                Ok((ticket, length))
            }
            Err(error) => {
                session.cancel_prepared(ticket)?;
                Err(Error::Wire(error))
            }
        }
    }

    /// Mark this exact segment published before handing it to the socket.
    ///
    /// # Errors
    /// Requires its current prepared ticket and live service.
    pub fn publish(&self, session: &mut Session, ticket: Ticket) -> Result<(), Error> {
        self.pending(session, ticket)?;
        session.publish(ticket)?;
        Ok(())
    }

    /// Cancel only a segment proven not submitted.
    ///
    /// # Errors
    /// Rejects stale tickets and published segments.
    pub fn cancel(&mut self, session: &mut Session, ticket: Ticket) -> Result<(), Error> {
        self.pending(session, ticket)?;
        session.cancel_prepared(ticket)?;
        self.pending = None;
        Ok(())
    }

    /// Retire the matching segment using a decoded firmware acknowledgment.
    ///
    /// # Errors
    /// A firmware rejection terminates the transfer. Unrelated or stale
    /// responses leave progress unchanged; malformed correlated replies fault.
    pub fn response(
        &mut self,
        session: &mut Session,
        origin: Identity,
        datagram: Datagram<'_>,
    ) -> Result<(), Error> {
        self.active(session)?;
        let ticket = self.pending.ok_or(Error::NoPending)?;
        let header = ticket.header();
        if datagram.header.transaction != header.transaction
            || datagram.header.message != header.message
        {
            return Err(Error::WrongTicket);
        }
        let result = session.response(origin, datagram, |d| {
            FirmwareResult::response(d, self.file.message())
        });
        if session.status() != qmi_session::Status::Live {
            self.status = Status::Faulted;
        }
        let result = result?;
        self.pending = None;
        if result.result != 0 {
            self.status = Status::Faulted;
            return Err(Error::Rejected(result));
        }
        self.offset += self.chunk_len();
        self.index += 1;
        if self.offset == self.length {
            self.status = Status::Complete;
        }
        Ok(())
    }

    /// Fault an uncertain published segment without advancing the cursor.
    ///
    /// # Errors
    /// Requires the active published ticket.
    pub fn fault(&mut self, session: &mut Session, ticket: Ticket) -> Result<(), Error> {
        self.pending(session, ticket)?;
        session.fault_published(ticket)?;
        self.status = Status::Faulted;
        Ok(())
    }
}
