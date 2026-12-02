// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire schema: ath12k/qmi.{c,h}, backports-7.2.
//! Initial firmware discovery, subscriptions and readiness indications.

use crate::qmi::{Datagram, Error, FirmwareResult, Header, Kind, MessageId, encode_fields};

const CLIENT_ID: [u8; 4] = 0x4b4e_454cu32.to_le_bytes();

/// Encode the empty physical capability query.
///
/// # Errors
/// Requires room for the seven-byte QMI header.
pub fn query_phy(transaction: u16, output: &mut [u8]) -> Result<usize, Error> {
    encode_fields(
        Header {
            kind: Kind::Request,
            transaction,
            message: MessageId::PHY_CAPABILITY,
        },
        &[],
        output,
    )
}

/// Encode the original ath12k indication subscription.
///
/// Includes firmware ready, memory request/ready, firmware init done and
/// calibration done. The pin-connect result and unused subscriptions are absent.
///
/// # Errors
/// Rejects an undersized buffer without writing to it.
pub fn register_indications(transaction: u16, output: &mut [u8]) -> Result<usize, Error> {
    encode_fields(
        Header {
            kind: Kind::Request,
            transaction,
            message: MessageId::INDICATION_REGISTER,
        },
        &[
            (0x10, Some(&[1])),
            (0x15, Some(&CLIENT_ID)),
            (0x16, Some(&[1])),
            (0x17, Some(&[1])),
            (0x18, Some(&[1])),
            (0x1b, Some(&[1])),
        ],
        output,
    )
}

fn optional<const N: usize>(value: Option<&[u8]>) -> Result<Option<[u8; N]>, Error> {
    value
        .map(|bytes| bytes.try_into().map_err(|_| Error::LengthMismatch))
        .transpose()
}

/// Physical capabilities are independent of group-level MLO policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PhyResponse {
    /// Firmware result of the PHY capability query.
    pub result: FirmwareResult,
    /// Optional number of physical radio links.
    pub radios: Option<u8>,
    /// Optional firmware board identifier.
    pub board_id: Option<u32>,
    /// Optional single-chip MLO capability byte.
    pub single_chip_mlo: Option<u8>,
}

impl PhyResponse {
    /// Decode the result and all advertised optional PHY properties.
    ///
    /// # Errors
    /// Requires the correct response, a result field and exact field lengths.
    pub fn parse(datagram: Datagram<'_>) -> Result<Self, Error> {
        datagram.expect(Kind::Response, MessageId::PHY_CAPABILITY)?;
        let [result, radios, board, mlo] = datagram.fields([2, 0x10, 0x11, 0x13])?;
        Ok(Self {
            result: FirmwareResult::decode(result)?,
            radios: optional::<1>(radios)?.map(|[value]| value),
            board_id: optional(board)?.map(u32::from_le_bytes),
            single_chip_mlo: optional::<1>(mlo)?.map(|[value]| value),
        })
    }
}

/// Firmware status reported when the indication subscription is accepted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegistrationResponse {
    /// Firmware result of indication registration.
    pub result: FirmwareResult,
    /// Optional firmware status bitmap reported at registration.
    pub firmware_status: Option<u64>,
}

impl RegistrationResponse {
    /// Decode the response without conflating status flags with readiness.
    ///
    /// # Errors
    /// Rejects the wrong response or malformed result/status fields.
    pub fn parse(datagram: Datagram<'_>) -> Result<Self, Error> {
        datagram.expect(Kind::Response, MessageId::INDICATION_REGISTER)?;
        let [result, status] = datagram.fields([2, 0x10])?;
        Ok(Self {
            result: FirmwareResult::decode(result)?,
            firmware_status: optional(status)?.map(u64::from_le_bytes),
        })
    }
}

/// Distinct firmware milestones; neither proves DMA quiescence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ready {
    /// Firmware memory grants have been accepted and initialized.
    Memory,
    /// Firmware reports its startup milestone.
    Firmware,
}

impl Ready {
    /// Validate an empty-schema readiness indication.
    ///
    /// # Errors
    /// Rejects the wrong message, malformed TLVs and unknown mandatory fields.
    pub fn parse(datagram: Datagram<'_>) -> Result<Self, Error> {
        if datagram.header.kind != Kind::Indication {
            return Err(Error::WrongMessage);
        }
        let ready = match datagram.header.message {
            MessageId::MEMORY_READY => Self::Memory,
            MessageId::FIRMWARE_READY => Self::Firmware,
            _ => return Err(Error::WrongMessage),
        };
        datagram.fields([])?;
        Ok(ready)
    }
}
