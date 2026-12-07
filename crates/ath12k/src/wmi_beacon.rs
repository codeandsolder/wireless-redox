// SPDX-License-Identifier: BSD-3-Clause-Clear
// Wire layout derived from ath12k/wmi.h and ath12k_wmi_bcn_tmpl.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
//! Firmware-generated beacon templates for a transmitting AP.
//!
//! The shared MAC owns the validated immutable head/tail. Firmware inserts
//! its dynamic TIM state into the supplied template; command publication
//! alone is not evidence that a beacon or DTIM has actually aired.

use crate::{
    transport::VifTarget,
    wmi::{self, Message, MessageId, Tag},
};
use core::num::NonZeroU8;
use wireless_ieee80211::element::{ElementId, Elements};
use wireless_mac80211::ap::BeaconTemplate;

const PREFIX: usize = 76;

/// Template geometry, address or encoding failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid or unsupported beacon template.
    Template,
    /// Destination cannot hold the entire encoded template.
    ShortOutput,
    /// Aligned template exceeds the WMI byte-array TLV.
    TooLong,
    /// Malformed, missing or duplicate status event.
    InvalidEvent,
    /// WMI header or TLV validation failure.
    Wire(wmi::Error),
}

impl From<wmi::Error> for Error {
    fn from(error: wmi::Error) -> Self {
        Self::Wire(error)
    }
}

/// Unsequenced firmware status event.
///
/// The firmware does not return the template generation, TBTT, or DTIM counter; never use this as a receipt
/// for a specific template replacement or buffered multicast release.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Status {
    /// Firmware-local VDEV ID.
    pub vdev: u32,
    /// Original uninterpreted transmission status.
    pub raw: u32,
}

impl Status {
    /// Decode exactly one beacon status record. Other well-formed TLVs may
    /// be present as firmware extensions.
    ///
    /// # Errors
    /// Wrong event ID, malformed TLVs, absent or repeated status record.
    pub fn parse(payload: &[u8]) -> Result<Self, Error> {
        let message = Message::parse(payload)?;
        if message.header.id != MessageId::BEACON_TX_STATUS {
            return Err(Error::InvalidEvent);
        }
        let mut status = None;
        for tlv in message.tlvs.iter() {
            if tlv.tag == Tag::BEACON_TX_STATUS {
                let mut words = tlv.words()?;
                let vdev = words.next().ok_or(Error::InvalidEvent)?;
                let raw = words.next().ok_or(Error::InvalidEvent)?;
                if status.replace(Self { vdev, raw }).is_some() {
                    return Err(Error::InvalidEvent);
                }
            }
        }
        status.ok_or(Error::InvalidEvent)
    }
}

/// Unsequenced status observation qualified by the current AP incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    /// Original firmware producer and current live virtual device.
    pub target: VifTarget,
    /// Original uninterpreted status word.
    pub raw: u32,
}

/// Shared MAC template with its firmware-owned TIM and derived offsets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Template<'a> {
    /// Exact transmitting virtual interface.
    pub target: VifTarget,
    frame: BeaconTemplate<'a>,
    tim: &'a [u8],
    period: NonZeroU8,
    mbssid: u32,
    protected: bool,
}

impl<'a> Template<'a> {
    /// Construct a normal transmitting beacon. CSA/EMA announcements need
    /// separate countdown/publication ownership and are not ordinary updates.
    ///
    /// # Errors
    /// Invalid address, duplicate extended capability or unsupported CSA.
    pub fn new(target: VifTarget, frame: BeaconTemplate<'a>, tim: &'a [u8]) -> Result<Self, Error> {
        let [5, length, count, period, control, bitmap @ ..] = tim else {
            return Err(Error::Template);
        };
        let period = NonZeroU8::new(*period).ok_or(Error::Template)?;
        if tim.len() != usize::from(*length) + 2
            || *count >= period.get()
            || bitmap.is_empty()
            || usize::from(*control & 0xfe) + bitmap.len() > 251
        {
            return Err(Error::Template);
        }
        let head = frame.head();
        let bssid = &head[16..22];
        if head[4..10] != [255; 6] || head[10..16] != *bssid || bssid[0] & 1 != 0 || bssid == [0; 6]
        {
            return Err(Error::Template);
        }
        let mut protected = None;
        let mut mbssid = 0;
        for (start, bytes) in [
            (36, &head[36..]),
            (
                head.len().checked_add(tim.len()).ok_or(Error::TooLong)?,
                frame.tail(),
            ),
        ] {
            for element in Elements::new(bytes) {
                let element = element.map_err(|_| Error::Template)?;
                match element.id {
                    ElementId::Standard(37 | 60) => return Err(Error::Template),
                    ElementId::Standard(127) => {
                        if protected
                            .replace(element.payload.get(10).is_some_and(|byte| byte & 16 != 0))
                            .is_some()
                        {
                            return Err(Error::Template);
                        }
                    }
                    ElementId::Standard(71) if mbssid == 0 => {
                        let offset = element.payload.as_ptr().addr() - bytes.as_ptr().addr() - 2;
                        mbssid = u32::try_from(start + offset).map_err(|_| Error::TooLong)?;
                    }
                    _ => {}
                }
            }
        }
        Ok(Self {
            target,
            frame,
            tim,
            period,
            mbssid,
            protected: protected.unwrap_or(false),
        })
    }

    /// The original transmitting BSSID.
    #[must_use = "bind AP activation to this exact beacon"]
    pub const fn bssid(self) -> [u8; 6] {
        let head = self.frame.head();
        [head[16], head[17], head[18], head[19], head[20], head[21]]
    }

    /// Beacon interval in time units.
    #[must_use = "match acknowledged VDEV timing"]
    pub const fn interval(self) -> u16 {
        let head = self.frame.head();
        u16::from_le_bytes([head[32], head[33]])
    }

    /// Firmware-owned DTIM period.
    #[must_use = "match acknowledged VDEV timing"]
    pub const fn period(self) -> NonZeroU8 {
        self.period
    }

    /// Exact encoded WMI extent including header and padding.
    ///
    /// # Errors
    /// Template exceeds the TLV extent.
    pub fn bytes(self) -> Result<usize, Error> {
        let len = self
            .frame
            .head()
            .len()
            .checked_add(self.tim.len())
            .and_then(|len| len.checked_add(self.frame.tail().len()))
            .ok_or(Error::TooLong)?;
        let aligned = len.checked_next_multiple_of(4).ok_or(Error::TooLong)?;
        u16::try_from(aligned).map_err(|_| Error::TooLong)?;
        Ok(PREFIX + aligned)
    }

    /// Encode the entire WMI beacon template command. The shared TIM
    /// snapshot is supplied by the MAC; firmware updates it autonomously. No partial output
    /// on a rejected extent.
    ///
    /// # Errors
    /// Invalid output extent or template exceeds WMI field.
    pub fn write(self, dst: &mut [u8]) -> Result<usize, Error> {
        let bytes = self.bytes()?;
        let out = dst.get_mut(..bytes).ok_or(Error::ShortOutput)?;
        let head = self.frame.head();
        let tail = self.frame.tail();
        let length =
            u32::try_from(head.len() + self.tim.len() + tail.len()).map_err(|_| Error::TooLong)?;
        let tim_offset = u32::try_from(head.len()).map_err(|_| Error::TooLong)?;
        let aligned = u32::try_from(bytes - PREFIX).map_err(|_| Error::TooLong)?;
        out.fill(0);
        let words = [
            MessageId::BEACON_TEMPLATE.get(),
            (u32::from(Tag::BEACON_TEMPLATE.0) << 16) | 0x34,
            self.target.vdev,
            tim_offset,
            length,
            0,
            0,
            0,
            self.mbssid,
            0,
            0,
            0,
            0,
            u32::from(self.protected),
            0,
            (u32::from(Tag::BEACON_PROBE_INFO.0) << 16) | 0x08,
            0,
            0,
            (u32::from(Tag::ARRAY_BYTE.0) << 16) | aligned,
        ];
        for (chunk, word) in out[..PREFIX].as_chunks_mut::<4>().0.iter_mut().zip(words) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        let frame = &mut out[PREFIX..];
        frame[..head.len()].copy_from_slice(head);
        let split = head.len() + self.tim.len();
        frame[head.len()..split].copy_from_slice(self.tim);
        frame[split..usize::try_from(length).map_err(|_| Error::TooLong)?].copy_from_slice(tail);
        Ok(bytes)
    }
}
