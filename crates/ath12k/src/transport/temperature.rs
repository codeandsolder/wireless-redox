// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire ABI: ath12k/wmi.h, wmi_get_pdev_temperature_cmd and wmi_pdev_temperature_event.
//! Passive, boot-scoped PDEV temperature telemetry.
//!
//! The firmware does not echo a request cookie or timestamp: a report is a
//! sample, not a reply receipt, and its age cannot be inferred.

use super::{CommandFrame, Endpoint, Error, Lane, Radio, Transport, wmi};

/// Last accepted firmware reading from this boot's acknowledged radio.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reading {
    /// Boot identity and firmware PDEV from the receiving WMI route.
    pub radio: Radio,
    /// Firmware value, in signed whole degrees Celsius.
    pub celsius: i32,
}

impl Transport {
    /// Prepare a read-only query on the acknowledged radio's actual endpoint.
    /// The reserved parameter word is zero as in the firmware ABI. Neither
    /// preparation nor CE publication marks any previous observation fresh.
    ///
    /// # Errors
    /// Requires a ready radio, a running lane and an available service credit.
    pub fn prepare_temperature(&mut self) -> Result<CommandFrame<24, ()>, Error> {
        let ready = self.radio_ready().ok_or(Error::RadioNotReady)?;
        let reservation = self.reserve(ready.plan().endpoint(), 16)?;
        let mut frame = [0; 24];
        frame[..8].copy_from_slice(&reservation.header.to_wire());
        frame[8..12].copy_from_slice(&wmi::MessageId::GET_TEMPERATURE.get().to_le_bytes());
        frame[12..16]
            .copy_from_slice(&((u32::from(wmi::Tag::GET_TEMPERATURE.0) << 16) | 8).to_le_bytes());
        frame[20..24].copy_from_slice(&ready.radio().firmware_pdev.to_le_bytes());
        Ok(CommandFrame {
            frame,
            reservation,
            ticket: (),
        })
    }

    /// Return the last accepted sample, including across unrelated control
    /// transactions. A faulted transport exposes no current radio reading.
    #[must_use = "use only the reading from the original radio boot"]
    pub const fn last_temperature(&self) -> Option<Reading> {
        if matches!(self.lane, Lane::Faulted) {
            None
        } else {
            self.temperature
        }
    }

    pub(super) fn record_temperature(
        &mut self,
        endpoint: Endpoint,
        payload: &[u8],
    ) -> Result<(), Error> {
        let ready = self.radio_ready.as_ref().ok_or(Error::RadioNotReady)?;
        if endpoint != ready.plan().endpoint() {
            return Err(Error::InvalidService);
        }
        let radio = ready.radio();
        let event = wmi::Message::parse(payload).map_err(|_| Error::TemperatureRecord)?;
        let mut records = event
            .tlvs
            .iter()
            .filter(|record| record.tag == wmi::Tag::TEMPERATURE);
        let value = records.next().ok_or(Error::TemperatureRecord)?.value;
        let (temp, tail) = value.split_first_chunk().ok_or(Error::TemperatureRecord)?;
        let pdev = tail.first_chunk().ok_or(Error::TemperatureRecord)?;
        if records.next().is_some() {
            return Err(Error::TemperatureRecord);
        }
        if u32::from_le_bytes(*pdev) != radio.firmware_pdev {
            return Err(Error::WrongRadioPlan);
        }
        self.temperature = Some(Reading {
            radio,
            celsius: i32::from_le_bytes(*temp),
        });
        Ok(())
    }
}
