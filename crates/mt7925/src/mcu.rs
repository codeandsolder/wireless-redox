// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (C) 2020, 2023 MediaTek Inc.
// Layouts and behavior: mt7925/mcu.c, mt7925/mcu.h,
// mt76_connac_mcu.h and mt76_connac3_mac.h.
//! Connac3 MCU command framing and solicited response decoding.

/// Legacy command header length, including the hardware descriptor.
pub const LEGACY_HEADER_LEN: usize = 64;
/// Unified command header length, including the hardware descriptor.
pub const UNIFIED_HEADER_LEN: usize = 48;
/// Normal MT7925 receive descriptor length (not Connac2's 36 bytes).
pub const RX_HEADER_LEN: usize = 44;
const PATCH_STATUS_OFFSET: usize = RX_HEADER_LEN - 4;
const TX_DESCRIPTOR_LEN: usize = 32;

/// Nonzero four-bit MCU transaction sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sequence(u8);

impl Sequence {
    /// First nonzero sequence after reset.
    pub const FIRST: Self = Self(1);
    /// Construct a valid on-wire sequence.
    #[must_use = "use the validated MCU protocol value"]
    pub const fn new(value: u8) -> Option<Self> {
        if value > 0 && value <= 15 {
            Some(Self(value))
        } else {
            None
        }
    }

    /// Value written to the command descriptor.
    #[must_use = "use the validated MCU protocol value"]
    pub const fn get(self) -> u8 {
        self.0
    }

    /// Advance the sequence, skipping the asynchronous-event value zero.
    #[must_use = "use the validated MCU protocol value"]
    pub const fn next(self) -> Self {
        Self((self.0 % 15) + 1)
    }
}

/// Firmware request direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    /// Read firmware state without requesting a set operation.
    Query,
    /// Request a firmware state update.
    Set,
}

/// Command destination for legacy commands.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Destination {
    /// Network MCU destination.
    Network,
    /// Wireless accelerator destination (legacy destination field value two).
    Accelerator,
}

/// Legacy command dialect. Extended commands request an extended ACK.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LegacyKind {
    /// Basic legacy command with no query/set selector.
    Basic,
    /// Connac extended command using the query/set selector.
    Ce(Operation),
    /// Extended legacy command with an explicit subcommand and ACK.
    Extended {
        /// Nonzero extended command identifier.
        id: core::num::NonZeroU8,
        /// Query or set direction for the extended command.
        operation: Operation,
    },
}

/// Command descriptor selection; scatter firmware fragments have no header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    /// Legacy command with a 64-byte transport header.
    Legacy {
        /// Legacy command identifier.
        id: u8,
        /// Legacy command dialect and optional extended selector.
        kind: LegacyKind,
        /// Firmware destination encoded in the legacy header.
        destination: Destination,
    },
    /// Unified command with a 48-byte transport header.
    Unified {
        /// Unified command identifier.
        id: u8,
        /// Query or set direction used to select the option bits.
        operation: Operation,
    },
    /// Raw firmware fragment without an MCU or hardware TX header.
    FirmwareScatter,
}

/// Invalid framing or unrelated response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Framed transfer does not fit the 16-bit hardware length.
    FrameTooLong,
    /// Caller-provided header storage is too short.
    BufferTooShort,
    /// Raw scatter fragments cannot produce a solicited command response.
    ScatterHasNoResponse,
    /// Legacy command aliases the dedicated raw scatter variant.
    ScatterAlias,
    /// Response is shorter than its command-specific minimum extent.
    TruncatedResponse,
    /// Invalid register query address, length, or request fields.
    InvalidRegisterRequest,
    /// Register response has invalid reserved bytes or TLV geometry.
    InvalidRegisterResponse,
    /// Response sequence does not match the outstanding request.
    WrongSequence,
    /// The response carries the unsolicited-event indication.
    Unsolicited,
    /// The response belongs to another command or command namespace.
    WrongCommand,
}

/// A validated, read-only register query. The original encoded request
/// stays borrowed until its entire address list has been matched.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegisterQuery<'a>(&'a [u8]);

/// Values of a completely matched register response in request order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegisterValues<'a>(&'a [u8]);

const REGISTER_TLV_LEN: usize = 12;
const REGISTER_PREFIX: usize = 4;
const REGISTER_TLV_HEADER: [u8; 4] = [0, 0, 12, 0];

impl<'a> RegisterQuery<'a> {
    /// Unified register access query.
    pub const COMMAND: Command = Command::Unified {
        id: 0x0d,
        operation: Operation::Query,
    };
    /// Solicited register access response.
    pub const EVENT: u8 = 6;
    /// The firmware response buffer admits at most 124 tag-zero TLVs.
    pub const MAX_REGISTERS: usize = 124;
    /// Maximum exact request extent, with no trailing union padding.
    pub const MAX_REQUEST_LEN: usize = REGISTER_PREFIX + REGISTER_TLV_LEN * Self::MAX_REGISTERS;

    /// Exact size for a nonempty address list within the firmware limit.
    #[must_use = "allocate the complete query before publication"]
    pub const fn request_len(count: usize) -> Option<usize> {
        if count == 0 || count > Self::MAX_REGISTERS {
            None
        } else {
            Some(REGISTER_PREFIX + REGISTER_TLV_LEN * count)
        }
    }

    pub(crate) const fn valid_len(len: usize) -> bool {
        len >= REGISTER_PREFIX + REGISTER_TLV_LEN
            && len <= Self::MAX_REQUEST_LEN
            && (len - REGISTER_PREFIX).is_multiple_of(REGISTER_TLV_LEN)
    }

    fn valid_address(address: u32) -> bool {
        address.trailing_zeros() >= 2
            && (0x5000_0000..0xe000_0000).contains(&address)
            && address >> 24 != 0x99
    }

    /// Encode exact-length read-only tag-zero TLVs. The caller must qualify
    /// that its requested register reads have the intended hardware semantics.
    ///
    /// # Errors
    /// Invalid address/count or insufficient output storage.
    pub fn encode(addresses: &[u32], storage: &'a mut [u8]) -> Result<Self, Error> {
        let len = Self::request_len(addresses.len()).ok_or(Error::InvalidRegisterRequest)?;
        if !addresses.iter().copied().all(Self::valid_address) {
            return Err(Error::InvalidRegisterRequest);
        }
        let bytes = storage.get_mut(..len).ok_or(Error::BufferTooShort)?;
        bytes[..REGISTER_PREFIX].fill(0);
        for (entry, address) in bytes[REGISTER_PREFIX..]
            .as_chunks_mut::<REGISTER_TLV_LEN>()
            .0
            .iter_mut()
            .zip(addresses)
        {
            entry[..4].copy_from_slice(&REGISTER_TLV_HEADER);
            entry[4..8].copy_from_slice(&address.to_le_bytes());
            entry[8..].fill(0);
        }
        Ok(Self(bytes))
    }

    pub(crate) fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        if !Self::valid_len(bytes.len()) || bytes[..REGISTER_PREFIX] != [0; REGISTER_PREFIX] {
            return Err(Error::InvalidRegisterRequest);
        }
        for entry in bytes[REGISTER_PREFIX..].as_chunks::<REGISTER_TLV_LEN>().0 {
            if entry[..4] != REGISTER_TLV_HEADER
                || entry[8..] != [0; 4]
                || !Self::valid_address(u32::from_le_bytes([
                    entry[4], entry[5], entry[6], entry[7],
                ]))
            {
                return Err(Error::InvalidRegisterRequest);
            }
        }
        Ok(Self(bytes))
    }

    /// Immutable exact request, including the reserved prefix.
    #[must_use = "publish the address-bound request"]
    pub const fn request(self) -> &'a [u8] {
        self.0
    }

    /// Match the exact complete response against every original address.
    /// No value is exposed until the entire response has been checked.
    ///
    /// # Errors
    /// Truncated, oversized, malformed or unrelated response.
    pub fn decode(self, payload: &[u8]) -> Result<RegisterValues<'_>, Error> {
        if payload.len() < self.0.len() {
            return Err(Error::TruncatedResponse);
        }
        if payload.len() != self.0.len() || payload[..REGISTER_PREFIX] != [0; REGISTER_PREFIX] {
            return Err(Error::InvalidRegisterResponse);
        }
        for (request, reply) in self.0[REGISTER_PREFIX..]
            .as_chunks::<REGISTER_TLV_LEN>()
            .0
            .iter()
            .zip(
                payload[REGISTER_PREFIX..]
                    .as_chunks::<REGISTER_TLV_LEN>()
                    .0
                    .iter(),
            )
        {
            if reply[..4] != REGISTER_TLV_HEADER {
                return Err(Error::InvalidRegisterResponse);
            }
            if reply[4..8] != request[4..8] {
                return Err(Error::WrongCommand);
            }
        }
        Ok(RegisterValues(&payload[REGISTER_PREFIX..]))
    }
}

impl<'a> RegisterValues<'a> {
    /// All full-width values in the original address order.
    pub fn iter(self) -> impl ExactSizeIterator<Item = u32> + 'a {
        self.0
            .as_chunks::<REGISTER_TLV_LEN>()
            .0
            .iter()
            .map(|entry| u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]))
    }
}

impl Command {
    const fn is_scatter_alias(self) -> bool {
        matches!(
            self,
            Self::Legacy {
                id: 0xee,
                kind: LegacyKind::Basic,
                destination: Destination::Network
            }
        )
    }

    /// Number of bytes to reserve before the payload.
    #[must_use = "use the validated MCU protocol value"]
    pub const fn header_len(self) -> usize {
        match self {
            Self::Legacy { .. } => LEGACY_HEADER_LEN,
            Self::Unified { .. } => UNIFIED_HEADER_LEN,
            Self::FirmwareScatter => 0,
        }
    }

    /// Write only the descriptor; the caller owns the payload and DMA buffer.
    ///
    /// # Errors
    /// The output must fit the descriptor and the complete framed transfer
    /// must fit its 16-bit hardware length field. The raw firmware scatter
    /// command must use the dedicated variant.
    pub fn encode_header(
        self,
        sequence: Sequence,
        payload_len: usize,
        output: &mut [u8],
    ) -> Result<usize, Error> {
        if self.is_scatter_alias() {
            return Err(Error::ScatterAlias);
        }
        let header_len = self.header_len();
        if header_len == 0 {
            return Ok(0);
        }
        let total = payload_len
            .checked_add(header_len)
            .ok_or(Error::FrameTooLong)?;
        let total = u16::try_from(total).map_err(|_| Error::FrameTooLong)?;
        let header = output.get_mut(..header_len).ok_or(Error::BufferTooShort)?;
        header.fill(0);
        let dw0 = u32::from(total) | (2 << 23) | (0x20 << 25);
        header[..4].copy_from_slice(&dw0.to_le_bytes());
        header[4..8].copy_from_slice(&(1_u32 << 14).to_le_bytes());
        let firmware_len = total - 32;
        header[TX_DESCRIPTOR_LEN..34].copy_from_slice(&firmware_len.to_le_bytes());
        header[37] = 0xa0;
        header[39] = sequence.get();
        match self {
            Self::Unified { id, operation } => {
                header[34] = id;
                let option = match operation {
                    Operation::Query => 3,
                    Operation::Set => 7,
                };
                header[43] = if matches!(id, 0x32 | 0x46)
                    || (matches!(id, 0x07 | 0x0e) && operation == Operation::Set)
                {
                    option & !1
                } else {
                    option
                };
            }
            Self::Legacy {
                id,
                kind,
                destination,
            } => {
                // MCU_PQ_ID(1, 0x20) = 0x8000 (overlapping bits).
                header[34..36].copy_from_slice(&0x8000_u16.to_le_bytes());
                header[36] = id;
                header[38] = match kind {
                    LegacyKind::Basic => 3,
                    LegacyKind::Ce(operation) | LegacyKind::Extended { operation, .. } => {
                        u8::from(operation == Operation::Set)
                    }
                };
                if let LegacyKind::Extended { id, .. } = kind {
                    header[41] = id.get();
                    header[43] = 1;
                }
                header[42] = u8::from(destination == Destination::Accelerator) * 2;
            }
            Self::FirmwareScatter => {}
        }
        Ok(header_len)
    }

    /// Decode a response after matching its sequence and, for result
    /// commands, the returned command identifier. No payload is copied.
    ///
    /// # Errors
    /// Rejects truncated, unsolicited, or unrelated responses. Scatter
    /// fragments have no solicited response and must use the dedicated variant.
    pub fn response(self, sequence: Sequence, packet: &[u8]) -> Result<Response<'_>, Error> {
        if self.is_scatter_alias() {
            return Err(Error::ScatterAlias);
        }
        if self == Self::FirmwareScatter {
            return Err(Error::ScatterHasNoResponse);
        }
        let patch = matches!(
            self,
            Self::Legacy {
                id: 0x07 | 0x10,
                kind: LegacyKind::Basic,
                destination: Destination::Network,
            }
        );
        let required = if patch {
            PATCH_STATUS_OFFSET + 1
        } else {
            RX_HEADER_LEN
        };
        if packet.len() < required {
            return Err(Error::TruncatedResponse);
        }
        if packet[37] != sequence.get() {
            return Err(Error::WrongSequence);
        }
        if packet[38] & 4 != 0 {
            return Err(Error::Unsolicited);
        }
        if (packet[38] & 2 != 0) != matches!(self, Self::Unified { .. }) {
            return Err(Error::WrongCommand);
        }
        if patch {
            return Ok(Response::PatchStatus(packet[PATCH_STATUS_OFFSET]));
        }
        let payload = &packet[RX_HEADER_LEN..];
        if let Self::Unified {
            id: id @ (1 | 2 | 3 | 5 | 6 | 0x56),
            operation: Operation::Set,
        } = self
        {
            return unified_result(id, payload);
        }
        Ok(Response::Data(payload))
    }
}

pub(crate) fn unified_result(id: u8, payload: &[u8]) -> Result<Response<'_>, Error> {
    let result = payload.first_chunk::<8>().ok_or(Error::TruncatedResponse)?;
    if result[0] != id {
        return Err(Error::WrongCommand);
    }
    Ok(Response::Status(u32::from_le_bytes([
        result[4], result[5], result[6], result[7],
    ])))
}

/// Solicited MCU response, borrowing raw data where applicable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Response<'a> {
    /// Single-byte patch finish or semaphore status.
    PatchStatus(u8),
    /// Little-endian unified command result status.
    Status(u32),
    /// Borrowed payload following the normal MCU receive descriptor.
    Data(&'a [u8]),
}
