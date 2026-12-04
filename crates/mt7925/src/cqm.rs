// SPDX-License-Identifier: GPL-2.0-only
//! Connac3 connection-quality RSSI monitoring.
//!
//! The reference command is submitted without waiting for a response.
//! The notification contains a signed RSSI but no qualified BSS or link identity.
//! Retain one device-wide monitor and do not transfer attribution until
//! firmware activity and all old notifications have been fenced.

use crate::{
    mcu::{Command, Operation},
    session::Epoch,
    station::{Kind, Phase, Registry},
    status::Station,
    tlv,
};

/// Unified RSSI monitor programming command (no solicited response).
pub const COMMAND: Command = Command::Unified {
    id: 0x41,
    operation: Operation::Set,
};
/// Unsolicited RSSI monitor event.
pub const EVENT: u8 = 0x41;

/// Configuration or monitor lifecycle failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Threshold plus or minus hysteresis is not representable.
    Threshold,
    /// Station is not an active interface in the original epoch.
    Target,
    /// A monitor still owns the untagged event stream.
    Busy,
    /// Wrong phase or original operation identity.
    State,
    /// Serial space exhausted.
    Exhausted,
    /// Missing event prefix or malformed/duplicate RSSI record.
    Geometry,
    /// Invalid TLV stream.
    Wire(tlv::Error),
}

impl From<tlv::Error> for Error {
    fn from(error: tlv::Error) -> Self {
        Self::Wire(error)
    }
}

/// Host threshold and nonnegative symmetric hysteresis, in dB.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Threshold {
    /// Center of the firmware hysteresis window in dBm.
    pub dbm: i8,
    /// Distance from the center to each firmware boundary in dB.
    pub hysteresis: u8,
}

impl Threshold {
    /// Encode the exact BSS header and RSSI monitor TLV.
    ///
    /// # Errors
    /// Invalid BSS or unrepresentable signed thresholds.
    pub fn encode(self, bss: u8, enabled: bool) -> Result<[u8; 12], Error> {
        if bss >= crate::station::BSS_COUNT {
            return Err(Error::Target);
        }
        let center = i16::from(self.dbm);
        let hysteresis = i16::from(self.hysteresis);
        let high = i8::try_from(center + hysteresis).map_err(|_| Error::Threshold)?;
        let low = i8::try_from(center - hysteresis).map_err(|_| Error::Threshold)?;
        Ok([
            bss,
            0,
            0,
            0,
            0,
            0,
            8,
            0,
            u8::from(enabled),
            high.to_le_bytes()[0],
            low.to_le_bytes()[0],
            0,
        ])
    }

    /// The reference reports high only strictly above the center.
    #[must_use = "preserve the signed comparison"]
    pub const fn direction(self, rssi: i32) -> Direction {
        if rssi > self.dbm as i32 {
            Direction::High
        } else {
            Direction::Low
        }
    }
}

/// Host connection-quality threshold notification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    /// RSSI is strictly above the configured center.
    High,
    /// RSSI is at or below the configured center.
    Low,
}

/// Decode one original signed RSSI observation, without assigning a BSS.
/// Unknown TLVs are skipped; the complete stream is validated first.
///
/// # Errors
/// Truncated prefix, malformed TLV or duplicate RSSI information.
pub fn observation(payload: &[u8]) -> Result<Option<i32>, Error> {
    let mut input = payload.get(4..).ok_or(Error::Geometry)?;
    let mut rssi = None;
    while !input.is_empty() {
        let (record, rest) = tlv::split(input)?;
        input = rest;
        if record.tag == 0 {
            let bytes = record.body.first_chunk::<4>().ok_or(Error::Geometry)?;
            if rssi.replace(i32::from_le_bytes(*bytes)).is_some() {
                return Err(Error::Geometry);
            }
        }
    }
    Ok(rssi)
}

/// Exact monitor reservation, independent of wrapping MCU sequences.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    station: Station,
    serial: u64,
}

/// Original command bytes and reservation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Prepared {
    /// Exact monitor reservation.
    pub ticket: Ticket,
    /// Complete initialized command payload.
    pub bytes: [u8; 12],
}

/// Publication outcome for a command without a solicited result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Publication {
    /// Published, not an acknowledgment of firmware application.
    Published,
    /// Definitely not visible to firmware.
    Unpublished,
    /// Publication or firmware ownership is uncertain.
    Ambiguous,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    Starting,
    Running,
    Stopping,
    StopRequired,
    Draining,
    Faulted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Active {
    ticket: Ticket,
    bss: u8,
    threshold: Threshold,
    stage: Stage,
}

/// Attributed observation for the original interface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Notice {
    /// Exact monitor reservation.
    pub ticket: Ticket,
    /// Original interface incarnation.
    pub station: Station,
    /// Signed firmware RSSI in dBm.
    pub rssi: i32,
    /// Threshold direction.
    pub direction: Direction,
}

/// Device-wide owner for the firmware's untagged event stream.
#[derive(Debug)]
pub struct Owner {
    epoch: Epoch,
    serial: u64,
    active: Option<Active>,
}

impl Owner {
    /// Construct for a newly fenced device epoch.
    #[must_use = "retain one device-wide monitor owner"]
    pub const fn new(epoch: Epoch) -> Self {
        Self {
            epoch,
            serial: 0,
            active: None,
        }
    }

    /// Reserve an associated station interface selected by the caller.
    /// The platform must verify its station role and association.
    ///
    /// # Errors
    /// Busy lane, stale/inactive interface or invalid threshold.
    pub fn start(
        &mut self,
        registry: &Registry,
        station: Station,
        threshold: Threshold,
    ) -> Result<Prepared, Error> {
        if self.active.is_some() {
            return Err(Error::Busy);
        }
        let record = registry.record(station).map_err(|_| Error::Target)?;
        let Kind::Interface { bss } = record.kind else {
            return Err(Error::Target);
        };
        if station.epoch != self.epoch || record.phase != Phase::Active {
            return Err(Error::Target);
        }
        let bytes = threshold.encode(bss, true)?;
        let serial = self.serial.checked_add(1).ok_or(Error::Exhausted)?;
        let ticket = Ticket { station, serial };
        self.serial = serial;
        self.active = Some(Active {
            ticket,
            bss,
            threshold,
            stage: Stage::Starting,
        });
        Ok(Prepared { ticket, bytes })
    }

    fn exact(&mut self, ticket: Ticket) -> Result<&mut Active, Error> {
        self.active
            .as_mut()
            .filter(|a| a.ticket == ticket)
            .ok_or(Error::State)
    }

    /// Retain the publication result of enable or disable. An unpublished
    /// disable is retryable, but it never reopens observation delivery.
    ///
    /// # Errors
    /// Wrong reservation or command phase.
    pub fn published(&mut self, ticket: Ticket, outcome: Publication) -> Result<(), Error> {
        let active = self.exact(ticket)?;
        active.stage = match (active.stage, outcome) {
            (Stage::Starting, Publication::Published) => Stage::Running,
            (Stage::Starting, Publication::Unpublished) => {
                self.active = None;
                return Ok(());
            }
            (Stage::Stopping, Publication::Published) => Stage::Draining,
            (Stage::Stopping, Publication::Unpublished) => Stage::StopRequired,
            (Stage::Starting | Stage::Stopping, Publication::Ambiguous) => Stage::Faulted,
            _ => return Err(Error::State),
        };
        Ok(())
    }

    /// Disable the original BSS, suppressing delivery before publication.
    ///
    /// # Errors
    /// Wrong reservation or phase.
    pub fn stop(&mut self, ticket: Ticket) -> Result<Prepared, Error> {
        let active = self.exact(ticket)?;
        if !matches!(active.stage, Stage::Running | Stage::StopRequired) {
            return Err(Error::State);
        }
        let bytes = active.threshold.encode(active.bss, false)?;
        active.stage = Stage::Stopping;
        Ok(Prepared { ticket, bytes })
    }

    /// Retire the disabled monitor after external proof that firmware
    /// stopped producing its events and all older notifications drained.
    ///
    /// # Errors
    /// Wrong reservation or disable has not been published.
    pub fn release_after_fence(&mut self, ticket: Ticket) -> Result<(), Error> {
        if self.exact(ticket)?.stage != Stage::Draining {
            return Err(Error::State);
        }
        self.active = None;
        Ok(())
    }

    /// Whether this interface must retain its identity until monitor retirement.
    #[must_use = "stop and fence before interface reuse"]
    pub fn references(&self, station: Station) -> bool {
        self.active.is_some_and(|a| a.ticket.station == station)
    }

    /// Attribute an untagged event only to the current original active BSS.
    /// Events before enable publication or after stop are not delivered.
    ///
    /// # Errors
    /// Wrong epoch or malformed event.
    pub fn event(
        &self,
        registry: &Registry,
        epoch: Epoch,
        payload: &[u8],
    ) -> Result<Option<Notice>, Error> {
        if epoch != self.epoch {
            return Err(Error::Target);
        }
        let Some(rssi) = observation(payload)? else {
            return Ok(None);
        };
        let Some(active) = self.active.filter(|a| a.stage == Stage::Running) else {
            return Ok(None);
        };
        let station = active.ticket.station;
        if !registry
            .record(station)
            .is_ok_and(|r| r.phase == Phase::Active)
        {
            return Ok(None);
        }
        Ok(Some(Notice {
            ticket: active.ticket,
            station,
            rssi,
            direction: active.threshold.direction(rssi),
        }))
    }
}
