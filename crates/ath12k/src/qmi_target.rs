// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire schema: ath12k/qmi.{c,h}, backports-7.2.
//! Target capability response and M3/auxiliary image advertisement.

use crate::{
    firmware_memory::Span,
    qmi::{self, Datagram, Error, FirmwareResult, Header, Kind, MessageId, encode_fields},
};

pub const DEFAULT_BOARD_ID: u32 = 0xff;
pub const DEVICE_MEMORY_REGIONS: usize = 4;
const MAX_TIMESTAMP_BYTES: usize = 32;
const MAX_BUILD_ID_BYTES: usize = 128;

fn optional<const N: usize>(value: Option<&[u8]>) -> Result<Option<[u8; N]>, Error> {
    value
        .map(|bytes| bytes.try_into().map_err(|_| Error::LengthMismatch))
        .transpose()
}

fn bounded(value: &[u8], max: usize) -> Result<&[u8], Error> {
    if value.len() > max {
        return Err(Error::LengthMismatch);
    }
    Ok(value)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Chip {
    pub id: u32,
    pub family: u32,
}

impl Chip {
    fn parse(value: &[u8]) -> Result<Self, Error> {
        let (id, tail) = value.split_first_chunk().ok_or(Error::Truncated)?;
        Ok(Self {
            id: u32::from_le_bytes(*id),
            family: u32::from_le_bytes(tail.try_into().map_err(|_| Error::LengthMismatch)?),
        })
    }
}

/// Strings are firmware bytes, not assumed to be UTF-8.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Version<'a> {
    pub number: u32,
    pub timestamp: &'a [u8],
}

impl<'a> Version<'a> {
    fn parse(value: &'a [u8]) -> Result<Self, Error> {
        let (number, tail) = value.split_first_chunk().ok_or(Error::Truncated)?;
        let (&len, timestamp) = tail.split_first().ok_or(Error::Truncated)?;
        if usize::from(len) != timestamp.len() {
            return Err(Error::LengthMismatch);
        }
        Ok(Self {
            number: u32::from_le_bytes(*number),
            timestamp: bounded(timestamp, MAX_TIMESTAMP_BYTES)?,
        })
    }
}

/// A firmware-reported device memory extent, not permission to map it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceMemory {
    pub start: u64,
    pub size: u64,
}

fn memory(value: &[u8]) -> Result<[DeviceMemory; DEVICE_MEMORY_REGIONS], Error> {
    let (chunks, rest) = value.as_chunks::<16>();
    let chunks = <&[[u8; 16]; DEVICE_MEMORY_REGIONS]>::try_from(chunks)
        .map_err(|_| Error::LengthMismatch)?;
    if !rest.is_empty() {
        return Err(Error::LengthMismatch);
    }
    Ok(chunks.map(|chunk| {
        let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] = chunk;
        DeviceMemory {
            start: u64::from_le_bytes([a, b, c, d, e, f, g, h]),
            size: u64::from_le_bytes([i, j, k, l, m, n, o, p]),
        }
    }))
}

/// All known target capability fields, preserving absent values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TargetResponse<'a> {
    pub result: FirmwareResult,
    pub chip: Option<Chip>,
    pub board_id: Option<u32>,
    pub soc_id: Option<u32>,
    pub version: Option<Version<'a>>,
    pub build_id: Option<&'a [u8]>,
    pub num_macs: Option<u8>,
    pub voltage_mv: Option<u32>,
    pub time_freq_hz: Option<u32>,
    pub otp_version: Option<u32>,
    pub eeprom_timeout: Option<u32>,
    pub features: Option<u64>,
    pub chain_capability: Option<u32>,
    pub device_memory: Option<[DeviceMemory; DEVICE_MEMORY_REGIONS]>,
}

impl<'a> TargetResponse<'a> {
    /// Decode the complete known target capability schema.
    ///
    /// # Errors
    /// Requires a valid result, unique known TLVs, and exact nested lengths.
    pub fn parse(datagram: Datagram<'a>) -> Result<Self, Error> {
        datagram.expect(Kind::Response, MessageId::TARGET_CAPABILITY)?;
        let [
            result,
            chip,
            board,
            soc,
            version,
            build,
            macs,
            voltage,
            frequency,
            otp,
            eeprom,
            features,
            chains,
            regions,
        ] = datagram.fields([
            2, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
        ])?;
        Ok(Self {
            result: FirmwareResult::decode(result)?,
            chip: chip.map(Chip::parse).transpose()?,
            board_id: optional(board)?.map(u32::from_le_bytes),
            soc_id: optional(soc)?.map(u32::from_le_bytes),
            version: version.map(Version::parse).transpose()?,
            build_id: build
                .map(|value| bounded(value, MAX_BUILD_ID_BYTES))
                .transpose()?,
            num_macs: optional::<1>(macs)?.map(|[value]| value),
            voltage_mv: optional(voltage)?.map(u32::from_le_bytes),
            time_freq_hz: optional(frequency)?.map(u32::from_le_bytes),
            otp_version: optional(otp)?.map(u32::from_le_bytes),
            eeprom_timeout: optional(eeprom)?.map(u32::from_le_bytes),
            features: optional(features)?.map(u64::from_le_bytes),
            chain_capability: optional(chains)?.map(u32::from_le_bytes),
            device_memory: regions.map(memory).transpose()?,
        })
    }

    /// The original firmware board-selection default for an absent ID.
    #[must_use = "use the resolved board ID for file lookup and BDF download"]
    pub const fn resolved_board_id(&self) -> u32 {
        match self.board_id {
            Some(id) => id,
            None => DEFAULT_BOARD_ID,
        }
    }

    #[must_use = "select EEPROM calibration only when firmware requests it"]
    pub const fn reads_eeprom(&self) -> bool {
        matches!(self.eeprom_timeout, Some(timeout) if timeout != 0)
    }
}

/// Encode the empty target capability query.
///
/// # Errors
/// Requires room for the QMI header.
pub fn query(transaction: u16, output: &mut [u8]) -> Result<usize, Error> {
    encode_fields(
        Header {
            kind: Kind::Request,
            transaction,
            message: MessageId::TARGET_CAPABILITY,
        },
        &[],
        output,
    )
}

/// M3 already managed by remoteproc is advertised as the explicit zero pair.
/// Driver-loaded M3 and auxiliary images carry their actual DMA extent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Image {
    RemoteprocM3,
    DriverM3(Span),
    Auxiliary(Span),
}

impl Image {
    #[must_use = "use the message matching the image's ownership"]
    pub const fn message(self) -> MessageId {
        match self {
            Self::RemoteprocM3 | Self::DriverM3(_) => MessageId::M3_INFO,
            Self::Auxiliary(_) => MessageId::AUX_INFO,
        }
    }

    /// Encode the M3 or auxiliary image advertisement.
    ///
    /// # Errors
    /// Rejects an overflowing mapped extent or an undersized output buffer.
    pub fn encode(self, transaction: u16, output: &mut [u8]) -> Result<usize, Error> {
        let (address, size) = match self {
            Self::RemoteprocM3 => (0, 0),
            Self::DriverM3(span) | Self::Auxiliary(span) => {
                let address = span.address.get();
                let size = span.size.get();
                address
                    .checked_add(u64::from(size))
                    .ok_or(qmi::Error::LengthMismatch)?;
                (address, size)
            }
        };
        encode_fields(
            Header {
                kind: Kind::Request,
                transaction,
                message: self.message(),
            },
            &[
                (1, Some(&address.to_le_bytes())),
                (2, Some(&size.to_le_bytes())),
            ],
            output,
        )
    }
}

/// Internal-PCI device BAR response from Wave 7 patch 701.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceResponse {
    pub result: FirmwareResult,
    pub bar_address: Option<u64>,
    pub bar_size: Option<u32>,
}

impl DeviceResponse {
    /// Decode the optional BAR fields without treating absent values as zero.
    ///
    /// # Errors
    /// Requires a valid result and exact field sizes.
    pub fn parse(datagram: Datagram<'_>) -> Result<Self, Error> {
        datagram.expect(Kind::Response, MessageId::DEVICE_INFO)?;
        let [result, address, size] = datagram.fields([2, 0x10, 0x11])?;
        Ok(Self {
            result: FirmwareResult::decode(result)?,
            bar_address: optional(address)?.map(u64::from_le_bytes),
            bar_size: optional(size)?.map(u32::from_le_bytes),
        })
    }

    /// Check the exact BAR size required by the hardware profile.
    ///
    /// # Errors
    /// Rejects absent, zero, overflowing or mismatched extents and rejection.
    pub fn bar(self, expected: core::num::NonZeroU32) -> Result<Span, Error> {
        if self.result.result != 0 || self.bar_size != Some(expected.get()) {
            return Err(Error::LengthMismatch);
        }
        let address = self
            .bar_address
            .and_then(core::num::NonZeroU64::new)
            .ok_or(Error::LengthMismatch)?;
        address
            .get()
            .checked_add(u64::from(expected.get()))
            .ok_or(Error::LengthMismatch)?;
        Ok(Span {
            address,
            size: expected,
        })
    }
}

/// Encode the empty internal-PCI device-info request.
///
/// # Errors
/// Requires room for the QMI header.
pub fn query_device(transaction: u16, output: &mut [u8]) -> Result<usize, Error> {
    encode_fields(
        Header {
            kind: Kind::Request,
            transaction,
            message: MessageId::DEVICE_INFO,
        },
        &[],
        output,
    )
}
