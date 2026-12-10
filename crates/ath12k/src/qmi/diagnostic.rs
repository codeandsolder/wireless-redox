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
    #[must_use = "retain the returned owner or validated protocol value"]
    pub const fn new(offset: u32) -> Option<Self> {
        if offset < 0x0100_0000 && offset.is_multiple_of(4) {
            Some(Self(offset))
        } else {
            None
        }
    }

    /// Register offset in the firmware device address domain.
    #[must_use = "use the validated firmware register address"]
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
    #[must_use = "encode the actual qualified control word"]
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
        encode_write(0x00a3_c000, self.word(), transaction, output)
    }
}

fn encode_write(
    offset: u32,
    word: u32,
    transaction: u16,
    output: &mut [u8],
) -> Result<usize, Error> {
    let [a, b, c, d] = word.to_le_bytes();
    encode_fields(
        Header {
            kind: Kind::Request,
            transaction,
            message: MessageId::ATHDIAG_WRITE,
        },
        &[
            (1, Some(&offset.to_le_bytes())),
            (2, Some(&0_u32.to_le_bytes())),
            (3, Some(&[4, 0, a, b, c, d])),
        ],
        output,
    )
}

/// Firmware-owned RXDMA/REO MLO endpoints on each Wave7 radio.
/// These are diagnostic addresses, not host MMIO routing permission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MloRing {
    /// RXDMA producer OUT1.
    RxDmaOut1,
    /// RXDMA producer OUT2.
    RxDmaOut2,
    /// REO consumer IN1.
    ReoIn1,
    /// REO consumer IN2.
    ReoIn2,
}

impl MloRing {
    /// Source-first order for stopping admission.
    pub const ALL: [Self; 4] = [Self::RxDmaOut1, Self::RxDmaOut2, Self::ReoIn1, Self::ReoIn2];

    /// Original register block base.
    #[must_use = "use the original register block base"]
    pub const fn base(self) -> u32 {
        match self {
            Self::RxDmaOut1 => 0x0094_27f8,
            Self::RxDmaOut2 => 0x0094_2888,
            Self::ReoIn1 => 0x00a3_8110,
            Self::ReoIn2 => 0x00a3_81a0,
        }
    }

    /// Local DMA pointer writeback register.
    #[must_use = "use the original pointer writeback register"]
    pub const fn writeback(self) -> u32 {
        self.base()
            + match self {
                Self::RxDmaOut1 | Self::RxDmaOut2 => 0x14,
                Self::ReoIn1 | Self::ReoIn2 => 0x1c,
            }
    }

    /// Local enable register, accessible via original firmware diagnostics.
    #[must_use = "use the original firmware-local control register"]
    pub const fn control(self) -> RegisterWord {
        RegisterWord(self.base() + 0x10)
    }
}

/// A change to one qualified, configured MLO local ring enable.
///
/// The caller must independently verify paired geometry, empty occupancy,
/// state-machine fields and the original service before issuing the write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MloEnable {
    ring: MloRing,
    word: u32,
}

impl MloEnable {
    /// Construct from the actual current MISC readback. Only the enable
    /// bit changes; inactive rings and unsupported control profiles are
    /// rejected, including inaccessible register sentinels.
    #[must_use = "retain the returned owner or validated protocol value"]
    pub const fn new(ring: MloRing, current: u32, enabled: bool) -> Option<Self> {
        if current & !0xc0 == 3 {
            Some(Self {
                ring,
                word: (current & !0x40) | if enabled { 0x40 } else { 0 },
            })
        } else {
            None
        }
    }

    /// Original firmware-local endpoint.
    #[must_use = "retain the original hardware ring identity"]
    pub const fn ring(self) -> MloRing {
        self.ring
    }

    /// Resulting control word.
    #[must_use = "encode the actual qualified control word"]
    pub const fn word(self) -> u32 {
        self.word
    }

    /// Check actual readback. The idle bit may change independently;
    /// its assertion is not implied by clearing enable.
    #[must_use = "verify actual readback against the intended control state"]
    pub const fn matches(self, current: u32) -> bool {
        current & !0x80 == self.word & !0x80
    }

    /// Encode the qualified four-byte local control write.
    /// # Errors
    /// Insufficient output storage.
    pub fn encode(self, transaction: u16, output: &mut [u8]) -> Result<usize, Error> {
        encode_write(self.ring.control().offset(), self.word, transaction, output)
    }
}

/// A diagnostic operation on the original serialized WLFW command lane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    /// Observe one aligned firmware register.
    Read(RegisterWord),
    /// Change the qualified TQM prefetch admission bit.
    Tqm(TqmPrefetch),
    /// Change one qualified RXDMA/REO MLO local enable.
    Mlo(MloEnable),
}

impl Command {
    /// The standard WLFW wire message for this operation.
    #[must_use = "encode the exact firmware message identifier"]
    pub const fn message(self) -> MessageId {
        match self {
            Self::Read(_) => MessageId::ATHDIAG_READ,
            Self::Tqm(_) | Self::Mlo(_) => MessageId::ATHDIAG_WRITE,
        }
    }

    /// Encode the requested operation.
    /// # Errors
    /// Insufficient output storage.
    pub fn encode(self, transaction: u16, output: &mut [u8]) -> Result<usize, Error> {
        match self {
            Self::Read(word) => word.encode(transaction, output),
            Self::Tqm(command) => command.encode(transaction, output),
            Self::Mlo(command) => command.encode(transaction, output),
        }
    }
}

/// Correlated firmware response, not a local register readback or a fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reply {
    /// Read result including refusal or inaccessible register.
    Read(ReadResult),
    /// Raw result of a control write; independently read back the gate.
    Write(FirmwareResult),
}

impl Reply {
    /// Decode the response after the owning session checks correlation.
    /// # Errors
    /// Wrong message or malformed response schema.
    pub fn response(datagram: Datagram<'_>) -> Result<Self, Error> {
        match datagram.header.message {
            MessageId::ATHDIAG_READ => ReadResult::response(datagram).map(Self::Read),
            MessageId::ATHDIAG_WRITE => {
                FirmwareResult::response(datagram, MessageId::ATHDIAG_WRITE).map(Self::Write)
            }
            _ => Err(Error::WrongMessage),
        }
    }
}
