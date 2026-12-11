// SPDX-License-Identifier: GPL-2.0-only
//! Unsequenced peer TTLM and firmware tuple-selection telemetry.
//!
//! Pinned QSDK 30f8398fa2da1decd57e12f771010c5a215ecab2:
//! wmi_unified.h:2598-2625,47553-47560,47910-47940,50152-50160;
//! wmi_tlv_defs.h:1445,1449,7762-7764,7892-7894.
//! Neither event contains an original command cookie, peer generation,
//! actual multicast route or evidence of producer drainage.

use crate::wmi::{self, Message, MessageId, Tag};

/// Firmware-selected tuple update, not a response to a specific command.
pub const TUPLE_EVENT: u32 = 0x4800c;
/// Peer TID mapping timer notification, not broadcast 0x48005.
pub const TIMING_EVENT: u32 = 0x4800d;
const TUPLE_TAG: Tag = Tag(0x4e0);
const TIMING_TAG: Tag = Tag(0x4e4);

/// Wire or schema failure of the original event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid WMI header or TLV sequence.
    Wire(wmi::Error),
    /// Wrong ID, malformed extent or repeated/unexpected record.
    Schema,
    /// Invalid remote MLD address.
    Address,
}

/// Firmware timer status; no command acceptance/success is encoded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Timing {
    /// Mapping-switch TSF observation (no TSF value in this event).
    SwitchTsf,
    /// Mapping-switch timer elapsed.
    SwitchExpired,
    /// Expected duration elapsed.
    DurationExpired,
    /// Unqualified status preserved for diagnostics.
    Unknown(u32),
}

impl From<u32> for Timing {
    fn from(value: u32) -> Self {
        match value {
            0 => Self::SwitchTsf,
            1 => Self::SwitchExpired,
            2 => Self::DurationExpired,
            other => Self::Unknown(other),
        }
    }
}

/// Firmware TID spray selection as reported, not a host scheduling permit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tuple {
    /// Original remote MLD address from the event.
    pub mld: [u8; 6],
    /// Five raw priority hardware identifiers. No count or sentinel
    /// semantics are specified by this event; do not infer valid links.
    pub priority: [u32; 5],
    /// Two raw words containing five-bit primary/secondary TID masks.
    pub bitmaps: [u32; 2],
}

impl Tuple {
    /// Original five-bit selection for an on-air TID. The wire mask's
    /// index namespace is retained, not converted to IEEE or hardware IDs.
    #[must_use = "preserve the reported per-TID selection"]
    pub fn tid_mask(self, tid: u8) -> Option<u8> {
        let (word, shift) = match tid {
            0 => (0, 0),
            1 => (0, 5),
            4 => (0, 10),
            6 => (0, 15),
            3 => (1, 0),
            2 => (1, 5),
            5 => (1, 10),
            7 => (1, 15),
            _ => return None,
        };
        u8::try_from((self.bitmaps[word] >> shift) & 31).ok()
    }
}

/// Exact firmware event payload, without an inferred association lifetime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Record {
    /// Asynchronous per-peer firmware tuple selection.
    Tuple(Tuple),
    /// Unsequenced peer mapping timing status.
    Timing {
        /// Firmware-local VDEV number (not a generation-qualified VDEV).
        vdev: u32,
        /// Original timer notification.
        status: Timing,
    },
}

/// Is this a peer mapping observation in the receive direction?
#[must_use = "dispatch the original receive identifier"]
pub const fn is_event(id: MessageId) -> bool {
    matches!(id.get(), TUPLE_EVENT | TIMING_EVENT)
}

impl Record {
    /// Parse the exact declared fixed TLV; reject truncation, duplicate
    /// records and unqualified layout extensions.
    /// # Errors
    /// Invalid header, TLV, event identity, length or MLD address.
    pub fn parse(payload: &[u8]) -> Result<Self, Error> {
        let message = Message::parse(payload).map_err(Error::Wire)?;
        let mut records = message.tlvs.iter();
        let tlv = records.next().ok_or(Error::Schema)?;
        if records.next().is_some() {
            return Err(Error::Schema);
        }
        match (message.header.id.get(), tlv.tag) {
            (TUPLE_EVENT, TUPLE_TAG) => {
                let [mac0, mac1, p0, p1, p2, p3, p4, primary, secondary] =
                    tlv.value.as_chunks::<4>().0
                else {
                    return Err(Error::Schema);
                };
                if tlv.value.len() != 36 {
                    return Err(Error::Schema);
                }
                let mld = [mac0[0], mac0[1], mac0[2], mac0[3], mac1[0], mac1[1]];
                if mld == [0; 6] || mld[0] & 1 != 0 {
                    return Err(Error::Address);
                }
                Ok(Self::Tuple(Tuple {
                    mld,
                    priority: [p0, p1, p2, p3, p4].map(|word| u32::from_le_bytes(*word)),
                    bitmaps: [u32::from_le_bytes(*primary), u32::from_le_bytes(*secondary)],
                }))
            }
            (TIMING_EVENT, TIMING_TAG) => {
                let [status, vdev] = tlv.value.as_chunks::<4>().0 else {
                    return Err(Error::Schema);
                };
                if tlv.value.len() != 8 {
                    return Err(Error::Schema);
                }
                Ok(Self::Timing {
                    vdev: u32::from_le_bytes(*vdev),
                    status: u32::from_le_bytes(*status).into(),
                })
            }
            _ => Err(Error::Schema),
        }
    }
}
