// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire layout from pinned ath12k/wmi.h and wmi.c.
//! Firmware radar observations, not CAC completion or transmission permission.
//!
//! The PDEV event has no host tune generation or detector reservation ticket.
//! Retain the original firmware values; the RF owner must correlate all
//! potentially exposed physical contexts and their actual detector lifetime.

use crate::{
    transport::Radio,
    wmi::{self, Message, MessageId, Tag},
};

/// DFS command group ownership. Commands in this group affect the detector,
/// so generic WMI publication must not bypass the original typed owner.
#[must_use = "prevent raw detector reconfiguration outside the typed owner"]
pub const fn is_command(id: MessageId) -> bool {
    matches!(id.get(), 0xa001..=0xa008)
}

/// Encode the pinned firmware PDEV PHY-error offload enable command.
/// Publication is not a firmware detector acknowledgement.
#[must_use = "publish the exact original PDEV offload command"]
pub fn enable(radio: Radio) -> [u8; 12] {
    let words = [
        MessageId::DFS_OFFLOAD_ENABLE.get(),
        (u32::from(Tag::DFS_OFFLOAD_ENABLE.0) << 16) | 4,
        radio.firmware_pdev,
    ];
    let mut bytes = [0; 12];
    for (dst, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *dst = word.to_le_bytes();
    }
    bytes
}

/// Failure to identify the original firmware radar observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Malformed WMI header or TLV sequence.
    Wire(wmi::Error),
    /// Missing, repeated or short fixed radar event record.
    Record,
    /// Message is not a PDEV radar event.
    Message,
    /// PDEV does not belong to the receiving physical radio.
    Radio,
    /// Host delivery sequence exhausted; the epoch must recover.
    Exhausted,
    /// Foreign, duplicate or out-of-order host delivery receipt.
    Receipt,
}

impl From<wmi::Error> for Error {
    fn from(error: wmi::Error) -> Self {
        Self::Wire(error)
    }
}

/// Original fixed radar report. Channel, detector and timing fields are
/// diagnostics until their physical semantics have been qualified.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Radar {
    /// Firmware physical device identifier.
    pub pdev: u32,
    /// Detection mode.
    pub mode: u32,
    /// Firmware channel frequency.
    pub frequency: u32,
    /// Firmware channel width encoding.
    pub width: u32,
    /// Detector identifier.
    pub detector: u32,
    /// Segment identifier.
    pub segment: u32,
    /// Raw firmware timestamp (not UTC or host monotonic time).
    pub timestamp: u32,
    /// Raw chirp indication.
    pub chirp: u32,
    /// Signed frequency offset.
    pub offset: i32,
    /// Signed spectral index.
    pub spectral_index: i32,
}

impl Radar {
    /// Decode exactly one fixed record, retaining the mandatory prefix of
    /// any firmware extension. Validate the entire enclosing TLV stream.
    /// # Errors
    /// Wrong event, malformed TLV, missing or ambiguous record.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let message = Message::parse(bytes)?;
        if message.header.id != MessageId::RADAR_DETECTED {
            return Err(Error::Message);
        }
        let mut records = message
            .tlvs
            .iter()
            .filter(|tlv| tlv.tag == Tag::RADAR_DETECTED);
        let value = records.next().ok_or(Error::Record)?.value;
        if records.next().is_some() {
            return Err(Error::Record);
        }
        let (words, _) = value.as_chunks::<4>();
        let [
            pdev,
            mode,
            frequency,
            width,
            detector,
            segment,
            timestamp,
            chirp,
            offset,
            index,
            ..,
        ] = words
        else {
            return Err(Error::Record);
        };
        Ok(Self {
            pdev: u32::from_le_bytes(*pdev),
            mode: u32::from_le_bytes(*mode),
            frequency: u32::from_le_bytes(*frequency),
            width: u32::from_le_bytes(*width),
            detector: u32::from_le_bytes(*detector),
            segment: u32::from_le_bytes(*segment),
            timestamp: u32::from_le_bytes(*timestamp),
            chirp: u32::from_le_bytes(*chirp),
            offset: i32::from_le_bytes(*offset),
            spectral_index: i32::from_le_bytes(*index),
        })
    }

    /// Qualify the wire PDEV by the actual receiving boot identity.
    /// # Errors
    /// The report belongs to a different PDEV.
    pub const fn observe(self, radio: Radio) -> Result<Observation, Error> {
        if self.pdev != radio.firmware_pdev {
            return Err(Error::Radio);
        }
        Ok(Observation { radio, radar: self })
    }
}

/// A radar report from the original acknowledged firmware radio.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    /// Original boot and physical radio.
    pub radio: Radio,
    /// Original detector observation, not an authorization receipt.
    pub radar: Radar,
}

/// Exact host delivery of one original radar report.
///
/// The firmware does not supply a sequence; the ingress owner allocates this receipt before
/// releasing its serialization. It is not a CAC or physical stop proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    radio: Radio,
    serial: u32,
}

impl Receipt {
    /// Radio whose RF admission was closed by this report.
    #[must_use = "bind the value to its original physical radio"]
    pub const fn radio(self) -> Radio {
        self.radio
    }

    /// Monotonic host ordering within this exact radio boot. This lets
    /// concurrent ingress callbacks enqueue in original observation order.
    #[must_use = "preserve the original host observation order"]
    pub const fn serial(self) -> u32 {
        self.serial
    }
}

/// Bounded, allocation-free handoff from IRQ ingress to the original
/// regulatory owner. Distinct reports cannot collapse into one bit, and
/// an acknowledgment cannot skip over an earlier undelivered report.
#[derive(Debug)]
pub(crate) struct Delivery {
    observed: u32,
    completed: u32,
}

impl Delivery {
    pub(crate) const fn new() -> Self {
        Self {
            observed: 0,
            completed: 0,
        }
    }

    pub(crate) const fn revision(&self) -> u32 {
        self.observed
    }

    pub(crate) const fn pending(&self) -> bool {
        self.observed != self.completed
    }

    pub(crate) fn observe(&mut self, radio: Radio) -> Result<Receipt, Error> {
        self.observed = self.observed.checked_add(1).ok_or(Error::Exhausted)?;
        Ok(Receipt {
            radio,
            serial: self.observed,
        })
    }

    pub(crate) fn complete(&mut self, radio: Radio, receipt: Receipt) -> Result<(), Error> {
        if receipt.radio != radio
            || !self.pending()
            || self.completed.checked_add(1) != Some(receipt.serial)
        {
            return Err(Error::Receipt);
        }
        self.completed = receipt.serial;
        Ok(())
    }
}
