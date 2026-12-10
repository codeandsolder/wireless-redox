// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire schema: ath12k/qmi.{c,h}, backports-7.2 and Wave 7 patch 712.
//! Allocation-free board-data and firmware INI transfer.

use crate::{
    qmi::{self, Datagram, FirmwareResult, Header, MessageId},
    qmi_session::{self, Identity, Session, Ticket},
};

/// Maximum file-data bytes per download segment.
pub const CHUNK_BYTES: u16 = 6144;
/// Maximum encoded board-data download datagram size.
pub const MAX_DATAGRAM_BYTES: usize = 6189;
const EEPROM_BYTES: u32 = 64;

/// Firmware discriminator for board-download data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum BoardKind {
    /// Binary board-data format.
    Binary = 0,
    /// ELF board-data format.
    Elf = 1,
    /// Calibration data.
    Calibration = 2,
    /// Regulatory database.
    Regdb = 4,
}

/// Select the protocol and source of a single immutable firmware file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum File<B> {
    /// Transfer immutable host-supplied bytes using the board-download protocol.
    Board {
        /// Board identifier advertised for this file.
        board_id: i32,
        /// Firmware board-download discriminator.
        kind: BoardKind,
        /// Complete immutable source file.
        bytes: B,
    },
    /// Request firmware-side EEPROM calibration without host-supplied data.
    Eeprom {
        /// Board identifier for the EEPROM request.
        board_id: i32,
    },
    /// Transfer an immutable INI file using its separate download protocol.
    Ini(B),
}

impl<B: AsRef<[u8]>> File<B> {
    const fn message(&self) -> MessageId {
        match self {
            Self::Ini(_) => MessageId::INI_DOWNLOAD,
            Self::Board { .. } | Self::Eeprom { .. } => MessageId::BOARD_DOWNLOAD,
        }
    }

    const fn download_kind(&self) -> DownloadKind {
        match self {
            Self::Board { board_id, kind, .. } => DownloadKind::Board {
                board_id: *board_id,
                kind: *kind,
            },
            Self::Eeprom { board_id } => DownloadKind::Eeprom {
                board_id: *board_id,
            },
            Self::Ini(_) => DownloadKind::Ini,
        }
    }

    fn length(&self) -> Result<u32, Error> {
        let length = match self {
            Self::Board { bytes, .. } | Self::Ini(bytes) => {
                u32::try_from(bytes.as_ref().len()).map_err(|_| Error::FileTooLarge)?
            }
            Self::Eeprom { .. } => EEPROM_BYTES,
        };
        if length == 0 {
            return Err(Error::EmptyFile);
        }
        Ok(length)
    }
}

/// Wire-level identity of the original immutable download source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DownloadKind {
    /// Host board, calibration or regulatory data.
    Board {
        /// Accepted target board identifier.
        board_id: i32,
        /// Original protocol discriminator.
        kind: BoardKind,
    },
    /// Firmware-side EEPROM calibration request.
    Eeprom {
        /// Accepted target board identifier.
        board_id: i32,
    },
    /// Pre-memory INI transfer.
    Ini,
}

/// File transfer validation or command lifecycle failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// The file contains no data.
    EmptyFile,
    /// File size cannot be represented in the wire length field.
    FileTooLarge,
    /// Session belongs to another firmware service incarnation.
    WrongService,
    /// Transfer no longer admits segments in its current state.
    Inactive(Status),
    /// There is no outstanding segment ticket.
    NoPending,
    /// Ticket does not identify the outstanding segment.
    WrongTicket,
    /// Segment encoding or response validation failed.
    Wire(qmi::Error),
    /// Session transaction ownership or correlation failed.
    Session(qmi_session::Error),
    /// Firmware rejected the published segment.
    Rejected(FirmwareResult),
}

impl From<qmi_session::Error> for Error {
    fn from(error: qmi_session::Error) -> Self {
        Self::Session(error)
    }
}

/// Lifecycle of an immutable file transfer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    /// Further segments may be prepared and acknowledged.
    Active,
    /// Firmware acknowledged the entire file.
    Complete,
    /// Transfer cannot safely continue after a command failure.
    Faulted,
}

/// A terminal correlated response for the original immutable transfer.
///
/// A prepared, stale, malformed or uncertain response cannot produce this
/// receipt. An explicit rejection retains only the preceding successfully
/// acknowledged progress.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    ticket: Ticket,
    result: FirmwareResult,
    kind: DownloadKind,
    total: u32,
    bytes: u32,
    segments: u32,
}

impl Receipt {
    /// Original terminal request, including its service incarnation.
    #[must_use = "retain the original terminal transaction"]
    pub const fn ticket(self) -> Ticket {
        self.ticket
    }

    /// The firmware's correlated terminal result.
    #[must_use = "distinguish explicit rejection from acknowledged completion"]
    pub const fn result(self) -> FirmwareResult {
        self.result
    }

    /// Original protocol source and target identity, not a guessed
    /// classification from the shared `BOARD_DOWNLOAD` message ID.
    #[must_use = "retain the original download kind"]
    pub const fn kind(self) -> DownloadKind {
        self.kind
    }

    /// Total wire extent of the original request.
    #[must_use = "distinguish the attempted extent from acknowledged progress"]
    pub const fn total_bytes(self) -> u32 {
        self.total
    }

    /// Acknowledged wire extent. For EEPROM this is the protocol's nominal
    /// request extent, not host-provided calibration bytes.
    #[must_use = "retain only successfully acknowledged extent"]
    pub const fn acknowledged_bytes(self) -> u32 {
        self.bytes
    }

    /// Number of successfully acknowledged segments.
    #[must_use = "retain the original acknowledged segment count"]
    pub const fn acknowledged_segments(self) -> u32 {
        self.segments
    }
}

#[derive(Clone, Copy, Debug)]
struct Segment<'a> {
    file_id: i32,
    total: u32,
    index: u32,
    data: Option<&'a [u8]>,
    end: bool,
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
        body[..4].copy_from_slice(&[0x14, 1, 0, u8::from(self.end)]);
        if let Some(kind) = self.board_kind {
            body[4..].copy_from_slice(&[0x15, 1, 0, kind]);
        }
        Ok(total)
    }
}

/// A file cursor bound to one service incarnation and immutable source.
///
/// Only a correlated successful acknowledgment advances the cursor. The
/// source is retained for the complete transfer, so segments cannot silently
/// switch to another file after a retry.
#[derive(Debug)]
pub struct Transfer<B> {
    origin: Identity,
    file: File<B>,
    length: u32,
    offset: u32,
    index: u32,
    pending: Option<Ticket>,
    status: Status,
    receipt: Option<Receipt>,
}

impl<B: AsRef<[u8]>> Transfer<B> {
    /// Start a transfer without publishing any firmware request.
    ///
    /// # Errors
    /// The file must have a nonzero, representable wire length.
    pub fn new(origin: Identity, file: File<B>) -> Result<Self, Error> {
        Ok(Self {
            origin,
            length: file.length()?,
            file,
            offset: 0,
            index: 0,
            pending: None,
            status: Status::Active,
            receipt: None,
        })
    }

    /// Return the original allocation to the boot owner after it has
    /// classified the terminal correlated response.
    pub(crate) fn into_terminal(self) -> Option<(File<B>, Receipt)> {
        self.receipt.map(|receipt| (self.file, receipt))
    }

    /// Borrow the original terminal receipt and complete attempted host
    /// allocation. EEPROM has no host bytes. No receipt is fabricated for
    /// cancellation or ambiguous publication.
    pub(crate) fn terminal_source(&self) -> Option<(Receipt, Option<&B>)> {
        let receipt = self.receipt?;
        let source = match &self.file {
            File::Board { bytes, .. } | File::Ini(bytes) => Some(bytes),
            File::Eeprom { .. } => None,
        };
        Some((receipt, source))
    }

    /// Only a complete or explicitly rejected correlated response seals a
    /// terminal receipt. Faulted and uncertain transfers have no receipt.
    #[must_use = "do not infer acknowledgment from a fault"]
    pub const fn receipt(&self) -> Option<Receipt> {
        self.receipt
    }

    /// Current lifecycle state of the transfer.
    #[must_use = "observe transfer state before issuing further requests"]
    pub const fn status(&self) -> Status {
        self.status
    }

    /// Cumulative file bytes acknowledged by correlated successful responses.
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
        match &self.file {
            File::Eeprom { .. } => EEPROM_BYTES,
            _ => (self.length - self.offset).min(u32::from(CHUNK_BYTES)),
        }
    }

    fn segment(&self) -> Result<Segment<'_>, Error> {
        let remaining = self.length - self.offset;
        let chunk = self.chunk_len();
        let start = usize::try_from(self.offset).map_err(|_| Error::FileTooLarge)?;
        let end = usize::try_from(self.offset + chunk).map_err(|_| Error::FileTooLarge)?;
        let (file_id, total, board_kind, data) = match &self.file {
            File::Board {
                board_id,
                kind,
                bytes,
            } => (
                *board_id,
                remaining,
                Some(*kind as u8),
                Some(bytes.as_ref().get(start..end).ok_or(Error::FileTooLarge)?),
            ),
            File::Eeprom { board_id } => (*board_id, remaining, Some(3), None),
            File::Ini(bytes) => (
                0,
                self.length,
                None,
                Some(bytes.as_ref().get(start..end).ok_or(Error::FileTooLarge)?),
            ),
        };
        Ok(Segment {
            file_id,
            total,
            index: self.index,
            data,
            end: chunk == remaining,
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
        if result.result == 0 {
            self.offset += self.chunk_len();
            self.index += 1;
            if self.offset == self.length {
                self.status = Status::Complete;
            }
        } else {
            self.status = Status::Faulted;
        }
        if self.status != Status::Active {
            self.receipt = Some(Receipt {
                ticket,
                result,
                kind: self.file.download_kind(),
                total: self.length,
                bytes: self.offset,
                segments: self.index,
            });
        }
        if result.result != 0 {
            return Err(Error::Rejected(result));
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
