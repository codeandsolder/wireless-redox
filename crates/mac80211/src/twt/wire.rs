// SPDX-License-Identifier: GPL-2.0-only
//! Verified individual TWT action body and element layout.
//!
//! Pinned backports 7.2 include/linux/ieee80211-he.h,
//! ieee80211-s1g.h and net/mac80211/s1g.c. Broadcast and TWT Information
//! wire formats are intentionally not inferred from the individual layout.

use super::{Agreement, Announcement, Error, Flow, Owner, Recurrence, Result, Schedule};
use crate::telemetry::{Clock, Stamp};
use core::num::NonZeroU64;
use wireless_ieee80211::element::{Element, ElementId};

/// S1G action category used by the original TWT action path.
pub const CATEGORY: u8 = 22;
/// TWT Setup action code.
pub const SETUP_ACTION: u8 = 6;
/// TWT Teardown action code.
pub const TEARDOWN_ACTION: u8 = 7;
/// TWT information element identifier.
pub const ELEMENT: u8 = 216;
/// Length of the verified individual TWT element payload.
pub const ELEMENT_LEN: u8 = 15;
/// Full setup action body length (not including management header).
pub const SETUP_LEN: usize = 5 + ELEMENT_LEN as usize;

/// Exact setup command bits of the original request type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    /// Request parameters.
    Request,
    /// Suggest parameters.
    Suggest,
    /// Demand parameters.
    Demand,
    /// Grouping response.
    Grouping,
    /// Accept parameters.
    Accept,
    /// Alternate parameters (not acceptance).
    Alternate,
    /// Dictate parameters (not acceptance).
    Dictate,
    /// Reject negotiation.
    Reject,
}

/// Raw individual-agreement request type; all 16 bits are preserved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestType(u16);

impl RequestType {
    /// Decode the exact original little-endian word after endian conversion.
    #[must_use = "retain the original request type"]
    pub const fn from_raw(raw: u16) -> Self {
        Self(raw)
    }

    /// Original request type word.
    #[must_use = "retain original wire bits"]
    pub const fn raw(self) -> u16 {
        self.0
    }

    /// Request rather than response.
    #[must_use = "distinguish requests from accepted responses"]
    pub const fn request(self) -> bool {
        self.0 & 1 != 0
    }

    /// Original setup command.
    #[must_use = "retain the actual negotiation command"]
    pub const fn command(self) -> Command {
        match (self.0 >> 1) & 7 {
            0 => Command::Request,
            1 => Command::Suggest,
            2 => Command::Demand,
            3 => Command::Grouping,
            4 => Command::Accept,
            5 => Command::Alternate,
            6 => Command::Dictate,
            _ => Command::Reject,
        }
    }

    /// Trigger-based service.
    #[must_use = "respect negotiated trigger behavior"]
    pub const fn triggered(self) -> bool {
        self.0 & (1 << 4) != 0
    }

    /// Implicit periodic recurrence.
    #[must_use = "respect negotiated recurrence"]
    pub const fn recurrence(self) -> Recurrence {
        if self.0 & (1 << 5) != 0 {
            Recurrence::Implicit
        } else {
            Recurrence::Explicit
        }
    }

    /// Announced versus unannounced flow.
    #[must_use = "respect negotiated announcement behavior"]
    pub const fn announcement(self) -> Announcement {
        if self.0 & (1 << 6) != 0 {
            Announcement::Unannounced
        } else {
            Announcement::Announced
        }
    }

    /// Exact three-bit flow identifier.
    #[must_use = "bind the negotiated flow identifier"]
    pub const fn flow(self) -> Flow {
        Flow::Individual(((self.0 >> 7) & 7) as u8)
    }

    /// Wake interval exponent.
    #[must_use = "calculate the actual negotiated interval"]
    pub const fn exponent(self) -> u8 {
        ((self.0 >> 10) & 31) as u8
    }

    /// Protected service period.
    #[must_use = "respect negotiated protection"]
    pub const fn protected(self) -> bool {
        self.0 & (1 << 15) != 0
    }
}

/// Verified individual TWT element. Zero interval/duration are preserved in
/// negotiation/reject frames; only accepted nonzero geometry becomes a schedule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Individual {
    control: u8,
    /// Raw request type.
    pub request: RequestType,
    /// Target TSF in microseconds.
    pub target: u64,
    /// Nominal minimum wake duration in the control-selected units.
    pub min_duration: u8,
    /// Wake interval mantissa.
    pub mantissa: u16,
    /// Original TWT channel field (not implicitly a host channel index).
    pub channel: u8,
}

impl Individual {
    /// Construct the verified individual (negotiation type 0) layout.
    /// # Errors
    /// Broadcast/wake-TBTT negotiation type or reserved control bits.
    pub const fn new(
        control: u8,
        request: RequestType,
        target: u64,
        min_duration: u8,
        mantissa: u16,
        channel: u8,
    ) -> Result<Self> {
        if control & 0x0c != 0 {
            return Err(Error::Unsupported);
        }
        if control & 0xc0 != 0 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            control,
            request,
            target,
            min_duration,
            mantissa,
            channel,
        })
    }

    /// Original control octet.
    #[must_use = "retain exact control flags"]
    pub const fn control(self) -> u8 {
        self.control
    }

    /// Whether reception of TWT Information frames is disabled.
    #[must_use = "do not infer support for information actions"]
    pub const fn information_disabled(self) -> bool {
        self.control & (1 << 4) != 0
    }

    /// Wake duration unit, microseconds per duration count.
    #[must_use = "convert duration using the actual selected unit"]
    pub const fn duration_unit_us(self) -> u64 {
        if self.control & (1 << 5) != 0 {
            1024
        } else {
            256
        }
    }

    /// Decode the exact verified element payload.
    /// # Errors
    /// Invalid length, unsupported layout or reserved bits.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let &[
            control,
            r0,
            r1,
            t0,
            t1,
            t2,
            t3,
            t4,
            t5,
            t6,
            t7,
            duration,
            m0,
            m1,
            channel,
        ] = bytes
            .first_chunk::<{ ELEMENT_LEN as usize }>()
            .ok_or(Error::Invalid)?;
        if bytes.len() != usize::from(ELEMENT_LEN) {
            return Err(Error::Unsupported);
        }
        Self::new(
            control,
            RequestType::from_raw(u16::from_le_bytes([r0, r1])),
            u64::from_le_bytes([t0, t1, t2, t3, t4, t5, t6, t7]),
            duration,
            u16::from_le_bytes([m0, m1]),
            channel,
        )
    }

    /// Encode exact verified element payload, with no synthetic management header.
    #[must_use = "send the exact negotiated fields"]
    pub const fn encode(self) -> [u8; ELEMENT_LEN as usize] {
        let [r0, r1] = self.request.raw().to_le_bytes();
        let [t0, t1, t2, t3, t4, t5, t6, t7] = self.target.to_le_bytes();
        let [m0, m1] = self.mantissa.to_le_bytes();
        [
            self.control,
            r0,
            r1,
            t0,
            t1,
            t2,
            t3,
            t4,
            t5,
            t6,
            t7,
            self.min_duration,
            m0,
            m1,
            self.channel,
        ]
    }

    /// Decode accepted, supported schedule parameters. This does not prove
    /// peer acceptance or adapter installation; actual evidence belongs
    /// to the corresponding agreement authority completion.
    /// # Errors
    /// Not an acceptance, unsupported NDP/responder/channel semantics,
    /// wrong TSF clock or invalid interval/duration.
    pub fn accepted(self, clock: Clock, owner: Owner) -> Result<Agreement> {
        if self.request.request() || self.request.command() != Command::Accept {
            return Err(Error::State);
        }
        if self.control & 3 != 0 || self.channel != 0 {
            return Err(Error::Unsupported);
        }
        let interval = NonZeroU64::new(u64::from(self.mantissa) << self.request.exponent())
            .ok_or(Error::Invalid)?;
        let duration = NonZeroU64::new(u64::from(self.min_duration) * self.duration_unit_us())
            .ok_or(Error::Invalid)?;
        Ok(Agreement {
            schedule: Schedule::new(
                Stamp {
                    clock,
                    ticks: self.target,
                },
                interval,
                duration,
                self.request.recurrence(),
            )?,
            owner,
            announcement: self.request.announcement(),
            triggered: self.request.triggered(),
            protected: self.request.protected(),
        })
    }
}

/// One standard individual TWT Setup action body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Setup {
    /// Actual dialog token, not an authority completion receipt.
    pub token: u8,
    /// Original individual parameters.
    pub individual: Individual,
}

impl Setup {
    /// Parse the original action and return unconsumed trailing bytes.
    /// # Errors
    /// Invalid action/category/IE, truncation or unsupported agreement layout.
    pub fn parse(body: &[u8]) -> Result<(Self, &[u8])> {
        let (&[category, action, token], mut rest) =
            body.split_first_chunk::<3>().ok_or(Error::Invalid)?;
        if category != CATEGORY || action != SETUP_ACTION {
            return Err(Error::Invalid);
        }
        let element = Element::read(&mut rest)
            .map_err(|_| Error::Invalid)?
            .ok_or(Error::Invalid)?;
        if element.id != ElementId::Standard(ELEMENT) {
            return Err(Error::Invalid);
        }
        let individual = Individual::parse(element.payload)?;
        Ok((Self { token, individual }, rest))
    }

    /// Encode the verified action body; the management/PMF owner adds framing.
    #[must_use = "send the exact verified action body"]
    pub fn encode(self) -> [u8; SETUP_LEN] {
        let mut bytes = [0; SETUP_LEN];
        bytes[..5].copy_from_slice(&[CATEGORY, SETUP_ACTION, self.token, ELEMENT, ELEMENT_LEN]);
        bytes[5..].copy_from_slice(&self.individual.encode());
        bytes
    }
}

/// Encode the pinned individual single-flow teardown form.
/// # Errors
/// Invalid or unsupported flow form.
pub const fn teardown(flow: Flow) -> Result<[u8; 3]> {
    match flow {
        Flow::Individual(id) if id < 8 => Ok([CATEGORY, TEARDOWN_ACTION, id]),
        _ => Err(Error::Unsupported),
    }
}

/// Decode the pinned individual single-flow teardown form.
/// # Errors
/// Invalid header or unsupported negotiation/teardown-all bits.
pub fn parse_teardown(body: &[u8]) -> Result<Flow> {
    let &[category, action, id] = body.first_chunk::<3>().ok_or(Error::Invalid)?;
    if category != CATEGORY || action != TEARDOWN_ACTION || body.len() != 3 {
        return Err(Error::Invalid);
    }
    if id >= 8 {
        return Err(Error::Unsupported);
    }
    Ok(Flow::Individual(id))
}
