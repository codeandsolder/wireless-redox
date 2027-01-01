// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire layouts derived from ath12k/wmi.h and wmi.c.
//! Peer lifetime WMI commands and address-qualified completion events.
//!
//! Peer creation completes through HTT map; deletion needs both an HTT
//! unmap and WMI delete response. Neither event carries a host incarnation.

use crate::{
    transport::VifTarget,
    wmi::{Message, MessageId, Tag},
};

/// Whether this message requires typed peer ownership.
#[must_use = "do not send these commands through the generic service API"]
pub const fn is_command(id: MessageId) -> bool {
    matches!(
        id,
        MessageId::PEER_CREATE
            | MessageId::PEER_DELETE
            | MessageId::PEER_ASSOC
            | MessageId::PEER_SET_PARAM
    ) || id.get() == crate::peer_link_priority::COMMAND
}

/// Whether this message contains a peer completion.
#[must_use = "route peer completions through the group owner"]
pub const fn is_event(id: MessageId) -> bool {
    matches!(id, MessageId::PEER_ASSOCIATED | MessageId::PEER_DELETED)
}

/// Type of firmware peer context requested at creation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Kind {
    /// Ordinary peer.
    Default,
    /// BSS peer context.
    Bss,
    /// Direct-link peer context.
    Tdls,
}

/// Link-specific peer address under an exact host VIF incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Target {
    /// VIF owning the firmware peer.
    pub vif: VifTarget,
    /// Unicast link address, not the station's shared MLD address.
    pub address: [u8; 6],
}

/// Command encoding or completion decoding failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid unicast address or VDEV number outside the HTT map field.
    InvalidTarget,
    /// Message is not a supported peer completion.
    WrongMessage,
    /// Required fixed TLV is absent.
    MissingEvent,
    /// More than one fixed TLV matches the event.
    DuplicateEvent,
    /// Fixed record is short or contains an invalid address or VDEV.
    InvalidEvent,
}

fn valid(vdev: u32, address: [u8; 6]) -> bool {
    u8::try_from(vdev).is_ok() && address[0] & 1 == 0 && address != [0; 6]
}

/// Complete encoded WMI message, including the four-byte header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    /// `PEER_CREATE` with the fixed MLO flags array (also present for non-MLO).
    Create([u8; 36]),
    /// `PEER_DELETE`.
    Delete([u8; 20]),
    /// `PEER_SET_PARAM` for host REO routing on a single-MAC device.
    DefaultRouting([u8; 28]),
}

fn header(message: MessageId, tag: u16, len: u16, target: Target, out: &mut [u8]) {
    out[..4].copy_from_slice(&message.get().to_le_bytes());
    out[4..8].copy_from_slice(&(u32::from(tag) << 16 | u32::from(len)).to_le_bytes());
    out[8..12].copy_from_slice(&target.vif.vdev.to_le_bytes());
    out[12..18].copy_from_slice(&target.address);
}

#[derive(Clone, Copy)]
pub(crate) enum Parameter {
    Smps(wireless_mac80211::smps::Smps),
    DefaultRouting,
}

pub(crate) fn set_param(target: Target, parameter: Parameter) -> [u8; 28] {
    use wireless_mac80211::smps::Smps;
    let (id, value): (u32, u32) = match parameter {
        Parameter::Smps(mode) => (
            1,
            match mode {
                Smps::Off => 0,
                Smps::Static => 1,
                Smps::Dynamic => 2,
            },
        ),
        // DP_RX_HASH_ENABLE | ((local MAC index + 1) << 1).
        // Both Wave 7 devices set up their local LMAC rings at index 0.
        Parameter::DefaultRouting => (19, 1 | (1 << 1)),
    };
    let mut out = [0; 28];
    header(MessageId::PEER_SET_PARAM, 100, 20, target, &mut out);
    out[20..24].copy_from_slice(&id.to_le_bytes());
    out[24..28].copy_from_slice(&value.to_le_bytes());
    out
}

impl Command {
    /// Encode creation, including the nested MLO flags record.
    /// # Errors
    /// Invalid unicast address or out-of-range VDEV.
    pub fn create(target: Target, kind: Kind, mlo: bool) -> Result<Self, Error> {
        if !valid(target.vif.vdev, target.address) {
            return Err(Error::InvalidTarget);
        }
        let mut out = [0; 36];
        header(MessageId::PEER_CREATE, 97, 16, target, &mut out);
        out[20..24].copy_from_slice(&(kind as u32).to_le_bytes());
        out[24..28].copy_from_slice(&(18_u32 << 16 | 0x0008).to_le_bytes());
        out[28..32].copy_from_slice(&(981_u32 << 16 | 0x0004).to_le_bytes());
        out[32..36].copy_from_slice(&u32::from(mlo).to_le_bytes());
        Ok(Self::Create(out))
    }

    /// Enable host REO hashing with SW1 as the default destination.
    /// # Errors
    /// Invalid unicast address or out-of-range VDEV.
    pub fn default_routing(target: Target) -> Result<Self, Error> {
        if !valid(target.vif.vdev, target.address) {
            return Err(Error::InvalidTarget);
        }
        Ok(Self::DefaultRouting(set_param(
            target,
            Parameter::DefaultRouting,
        )))
    }

    /// Encode deletion for the exact link address.
    /// # Errors
    /// Invalid unicast address or out-of-range VDEV.
    pub fn delete(target: Target) -> Result<Self, Error> {
        if !valid(target.vif.vdev, target.address) {
            return Err(Error::InvalidTarget);
        }
        let mut out = [0; 20];
        header(MessageId::PEER_DELETE, 98, 12, target, &mut out);
        Ok(Self::Delete(out))
    }

    /// Borrow precisely the serialized WMI message.
    #[must_use = "publish only through the reserved peer lifetime transition"]
    pub const fn bytes(&self) -> &[u8] {
        match self {
            Self::Create(bytes) => bytes,
            Self::DefaultRouting(bytes) => bytes,
            Self::Delete(bytes) => bytes,
        }
    }
}

/// Wire address tuple; correlate against an admitted boot and pending owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Address {
    /// Device-local firmware VDEV number.
    pub vdev: u32,
    /// Unicast link address from the fixed WMI record.
    pub peer: [u8; 6],
}

/// Peer completion carried by WMI (HTT map/unmap are separate events).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    /// Firmware confirms association for this address.
    Associated(Address),
    /// Firmware confirms deletion for this address.
    Deleted(Address),
}

impl Event {
    /// Decode exactly one address-qualified fixed event TLV.
    /// # Errors
    /// Wrong ID, missing/duplicate TLV, invalid record or address.
    pub fn parse(message: Message<'_>) -> Result<Self, Error> {
        let (tag, associated) = match message.header.id {
            MessageId::PEER_ASSOCIATED => (Tag(434), true),
            MessageId::PEER_DELETED => (Tag(451), false),
            _ => return Err(Error::WrongMessage),
        };
        let mut matches = message.tlvs.iter().filter(|record| record.tag == tag);
        let record = matches.next().ok_or(Error::MissingEvent)?;
        if matches.next().is_some() {
            return Err(Error::DuplicateEvent);
        }
        let prefix = record
            .value
            .first_chunk::<12>()
            .ok_or(Error::InvalidEvent)?;
        let vdev = u32::from_le_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]);
        let peer = [
            prefix[4], prefix[5], prefix[6], prefix[7], prefix[8], prefix[9],
        ];
        if !valid(vdev, peer) {
            return Err(Error::InvalidEvent);
        }
        let address = Address { vdev, peer };
        Ok(if associated {
            Self::Associated(address)
        } else {
            Self::Deleted(address)
        })
    }
}
