// SPDX-License-Identifier: GPL-2.0-only
//! Firmware-side WLFW diagnostic register reads, independent of host MMIO.
//!
//! The type-zero four-byte request is physically qualified on Wave7 PD1 and
//! PD2. It grants no host mapping permission and a successful response is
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
