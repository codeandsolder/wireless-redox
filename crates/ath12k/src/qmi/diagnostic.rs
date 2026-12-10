// SPDX-License-Identifier: GPL-2.0-only
//! Firmware-side WLFW diagnostic register control, independent of host MMIO.
//!
//! The type-zero four-byte request is physically qualified on Wave7 PD1 and
//! PD2. This grants no host mapping permission and a successful response is
//! not evidence of hardware idleness. Use the original QMI session to
//! correlate the service incarnation and transaction before decoding.

use super::{Datagram, Error, FirmwareResult, Header, Kind, MessageId, encode_fields};

/// One aligned register offset in the common Wave7 diagnostic address domain.
///
/// PD1 translates only the low 24 address bits; reject addresses that alias.
/// The running firmware still determines whether a register can be accessed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegisterWord(u32);

impl RegisterWord {
    /// Construct a firmware diagnostic word address, not a host MMIO route.
    #[must_use]
    pub const fn new(offset: u32) -> Option<Self> {
        if offset < 0x0100_0000 && offset.is_multiple_of(4) {
            Some(Self(offset))
        } else {
            None
        }
    }

    /// Register offset in the firmware device address domain.
    #[must_use]
    pub const fn offset(self) -> u32 {
        self.0
    }

    /// Encode the standard WLFW `ATHDIAG_READ` request for one 32-bit word.
    /// The caller reserves the transaction in the original QMI session.
    ///
    /// # Errors
    /// The complete datagram does not fit the output buffer.
    pub fn encode(self, transaction: u16, output: &mut [u8]) -> Result<usize, Error> {
        encode_fields(
            Header {
                kind: Kind::Request,
                transaction,
                message: MessageId::ATHDIAG_READ,
            },
            &[
                (1, Some(&self.0.to_le_bytes())),
                (2, Some(&0_u32.to_le_bytes())),
                (3, Some(&4_u32.to_le_bytes())),
            ],
            output,
        )
    }
}

/// A correlated diagnostic response, not an idle or isolation token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadResult {
    /// Firmware supplied one accessible register word.
    Word(u32),
    /// Firmware supplied an unavailable MMIO sentinel.
    Unavailable(u32),
    /// Firmware refused the request; no data may be consumed.
    Rejected(FirmwareResult),
}

impl ReadResult {
    /// Parse the standard result and counted byte-array TLVs after the
    /// original QMI session has correlated the response.
    ///
    /// # Errors
    /// Invalid message, malformed TLV, or a successful response without
    /// exactly one word. A firmware refusal is a distinct valid result.
    pub fn response(datagram: Datagram<'_>) -> Result<Self, Error> {
        datagram.expect(Kind::Response, MessageId::ATHDIAG_READ)?;
        let [status, data] = datagram.fields([2, 0x10])?;
        let status = FirmwareResult::decode(status)?;
        // Validate every present data field, even when firmware refused.
        let word = data
            .map(|bytes| {
                let [4, 0, a, b, c, d] = bytes else {
                    return Err(Error::LengthMismatch);
                };
                Ok(u32::from_le_bytes([*a, *b, *c, *d]))
            })
            .transpose()?;
        if status.result != 0 || status.error != 0 {
            return Ok(Self::Rejected(status));
        }
        let word = word.ok_or(Error::MissingField(0x10))?;
        Ok(match word {
            u32::MAX | 0xdead_c0de => Self::Unavailable(word),
            _ => Self::Word(word),
        })
    }
}

/// Physically qualified TQM prefetch control values for the Wave7 pair.
///
/// The caller must observe original control 1 and close host admission
/// before requesting a block; a command acknowledgement alone is not a
/// held gate. Restore only while the original service is still active.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TqmPrefetch {
    /// Block new TQM prefetches while preserving enable.
    Block,
    /// Restore the original enabled control.
    Restore,
}

impl TqmPrefetch {
    /// Exact firmware control value.
    #[must_use]
    pub const fn word(self) -> u32 {
        match self {
            Self::Block => 9,
            Self::Restore => 1,
        }
    }

    /// Encode the qualified four-byte write to TQM CONTROL only.
    ///
    /// # Errors
    /// The complete datagram does not fit the output buffer.
    pub fn encode(self, transaction: u16, output: &mut [u8]) -> Result<usize, Error> {
        let [a, b, c, d] = self.word().to_le_bytes();
        encode_fields(
            Header {
                kind: Kind::Request,
                transaction,
                message: MessageId::ATHDIAG_WRITE,
            },
            &[
                (1, Some(&0x00a3_c000_u32.to_le_bytes())),
                (2, Some(&0_u32.to_le_bytes())),
                (3, Some(&[4, 0, a, b, c, d])),
            ],
            output,
        )
    }
}

/// A diagnostic operation on the original serialized WLFW command lane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    /// Observe one aligned firmware register.
    Read(RegisterWord),
    /// Change the qualified TQM prefetch admission bit.
    Tqm(TqmPrefetch),
}

impl Command {
    /// The standard WLFW wire message for this operation.
    #[must_use]
    pub const fn message(self) -> MessageId {
        match self {
            Self::Read(_) => MessageId::ATHDIAG_READ,
            Self::Tqm(_) => MessageId::ATHDIAG_WRITE,
        }
    }

    /// Encode the requested operation.
    /// # Errors
    /// Insufficient output storage.
    pub fn encode(self, transaction: u16, output: &mut [u8]) -> Result<usize, Error> {
        match self {
            Self::Read(word) => word.encode(transaction, output),
            Self::Tqm(command) => command.encode(transaction, output),
        }
    }
}

/// Correlated firmware response, not a local register readback or a fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reply {
    /// Read result including refusal or inaccessible register.
    Read(ReadResult),
    /// Raw result of the TQM control write; independently read back the gate.
    Tqm(FirmwareResult),
}

impl Reply {
    /// Decode the response after the owning session checks correlation.
    /// # Errors
    /// Wrong message or malformed response schema.
    pub fn response(datagram: Datagram<'_>) -> Result<Self, Error> {
        match datagram.header.message {
            MessageId::ATHDIAG_READ => ReadResult::response(datagram).map(Self::Read),
            MessageId::ATHDIAG_WRITE => {
                FirmwareResult::response(datagram, MessageId::ATHDIAG_WRITE).map(Self::Tqm)
            }
            _ => Err(Error::WrongMessage),
        }
    }
}
