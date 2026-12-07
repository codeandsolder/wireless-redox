// SPDX-License-Identifier: GPL-2.0-only
//! Borrowed classic IEEE 802.11 Fine Timing Measurement (FTM) feedback.
//!
//! The fixed layout follows Linux include/linux/ieee80211.h, not the
//! different 802.11az Location Measurement Report (LMR) format. No session,
//! authentication, antenna calibration or clock-rate authority is inferred.

use core::num::{NonZeroU8, NonZeroU32};

use crate::{
    element::Elements,
    frame::Frame,
    management::{self, Header},
};

/// Public Action category and classic FTM response code.
pub const FTM_ACTION: management::Action = management::Action {
    category: 4,
    code: 33,
};

/// Raw 48-bit FTM timestamp counter width.
pub const TIMESTAMP_BITS: u8 = 48;

/// FTM nominal reporting unit, in picoseconds.
pub const TICK_PS: u32 = 1;

/// Fixed body bytes including category and action code.
pub const FIXED_LEN: usize = 20;

/// Error decoding the fixed management frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Not an unfragmented management Action header or not plaintext.
    Header,
    /// Fixed FTM fields are truncated.
    Truncated,
    /// Not the classic Public FTM response.
    Action,
}

/// Peer-declared maximum absolute timestamp error, not a local
/// calibration or a statistical confidence interval.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MaximumError {
    /// The peer has not established an upper bound (exponent zero).
    Unknown,
    /// Finite reported upper bound in picoseconds.
    Bounded(NonZeroU32),
    /// Exponent 31: the error is at least 2^30 ps, with no upper bound.
    Saturated,
}

/// Timestamp role determines which error-word bits have meaning.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorKind {
    /// Departure: bit 15 describes continuity relative to the preceding TOA.
    Tod,
    /// Arrival: bit 15 is reserved in the classic FTM format.
    Toa,
}

/// Original little-endian 16-bit classic FTM error word, with its role.
/// IEEE 802.11-2016 and 802.11-2020 equation (9-4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ErrorField {
    raw: u16,
    kind: ErrorKind,
}

impl ErrorField {
    /// Decode both original octets in their actual timestamp role.
    #[must_use = "retain the peer-reported error field"]
    pub const fn from_wire(bytes: [u8; 2], kind: ErrorKind) -> Self {
        Self {
            raw: u16::from_le_bytes(bytes),
            kind,
        }
    }

    /// Original unmodified error field.
    #[must_use = "retain the original report, including reserved bits"]
    pub const fn to_wire(self) -> [u8; 2] {
        self.raw.to_le_bytes()
    }

    /// Five-bit maximum-error exponent.
    #[must_use = "preserve unknown and saturated exponents"]
    pub const fn exponent(self) -> u8 {
        (self.raw & 31) as u8
    }

    /// Reserved bits, in their original positions.
    #[must_use = "retain the original reserved bits"]
    pub const fn reserved_bits(self) -> u16 {
        self.raw
            & match self.kind {
                ErrorKind::Tod => 0x7fe0,
                ErrorKind::Toa => 0xffe0,
            }
    }

    /// TOD continuity relative to the last transmitted TOA, not the current
    /// pair. Classic TOA has no such field, so it returns None.
    #[must_use = "do not infer intra-pair continuity from this field"]
    pub const fn not_continuous(self) -> Option<bool> {
        match self.kind {
            ErrorKind::Tod => Some(self.raw & 0x8000 != 0),
            ErrorKind::Toa => None,
        }
    }

    /// Decode equation (9-4): exponent 0 unknown, 1..=30 gives
    /// 2^(F-1) ps, 31 saturated. The 2016 explanatory text agrees with
    /// the equation; the 2020 prose saying exponent 1 is unknown does not.
    #[must_use = "retain the distinction between bounded and unknown error"]
    pub const fn maximum(self) -> MaximumError {
        match self.exponent() {
            0 => MaximumError::Unknown,
            31 => MaximumError::Saturated,
            exponent => match NonZeroU32::new(1_u32 << (exponent - 1)) {
                Some(ps) => MaximumError::Bounded(ps),
                None => MaximumError::Unknown,
            },
        }
    }
}

/// One original peer-declared timestamp. Zero is a possible counter value,
/// not an independent validity indication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReportedTimestamp {
    bytes: [u8; 6],
    error: ErrorField,
}

impl ReportedTimestamp {
    /// Original six counter octets, in wire order.
    #[must_use = "retain the raw counter representation"]
    pub const fn to_wire(self) -> [u8; 6] {
        self.bytes
    }

    /// Nominal counter ticks, without unwrapping or timebase conversion.
    #[must_use = "do not compare directly with a local clock"]
    pub const fn ticks(self) -> u64 {
        let [byte0, byte1, byte2, byte3, byte4, byte5] = self.bytes;
        u64::from_le_bytes([byte0, byte1, byte2, byte3, byte4, byte5, 0, 0])
    }

    /// Original error and continuity report.
    #[must_use = "retain the peer's error and continuity evidence"]
    pub const fn error(self) -> ErrorField {
        self.error
    }
}

/// Feedback for the *previous* FTM/ACK exchange, identified by its
/// nonzero follow-up token rather than the current frame's dialog token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FollowUp {
    /// Dialog token of the previously transmitted FTM frame.
    pub token: NonZeroU8,
    /// Responder departure timestamp (T1).
    pub tod: ReportedTimestamp,
    /// Responder ACK arrival timestamp (T4).
    pub toa: ReportedTimestamp,
}

/// A length-checked classic public FTM response, retaining the entire
/// body and original address roles. FCS must already be stripped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ftm<'a> {
    header: Header,
    fixed: &'a [u8; FIXED_LEN],
    elements: &'a [u8],
}

impl<'a> Ftm<'a> {
    /// Parse the original clear FTM management frame. This checks syntax
    /// only; caller owns RX admission and exact session correlation.
    /// # Errors
    /// Invalid management header, protected/non-Action frame, wrong category
    /// or action, or truncated fixed fields.
    pub fn parse(frame: Frame<'a>) -> Result<Self, Error> {
        let header = Header::parse(frame).map_err(|_| Error::Header)?;
        if header.control.subtype() != 13 || header.control.protected() {
            return Err(Error::Header);
        }
        let (fixed, elements) = frame
            .body()
            .split_first_chunk::<FIXED_LEN>()
            .ok_or(Error::Truncated)?;
        if fixed[0] != FTM_ACTION.category || fixed[1] != FTM_ACTION.code {
            return Err(Error::Action);
        }
        Ok(Self {
            header,
            fixed,
            elements,
        })
    }

    /// Original validated management header and address roles.
    #[must_use = "check the exact original peer and receiver"]
    pub const fn header(self) -> Header {
        self.header
    }

    /// All original fixed bytes, including reserved fields when no follow-up.
    #[must_use = "retain the original fixed body for diagnostics"]
    pub const fn fixed(self) -> &'a [u8; FIXED_LEN] {
        self.fixed
    }

    /// Token of the current FTM exchange; zero indicates that no later
    /// follow-up is expected for this frame.
    #[must_use = "do not use this token for the previous measurement"]
    pub const fn dialog(self) -> Option<NonZeroU8> {
        NonZeroU8::new(self.fixed[2])
    }

    /// The peer report is absent when the follow-up token is zero.
    /// Reserved timestamp/error bytes remain available through `fixed`.
    #[must_use = "correlate feedback with the previous exchange"]
    pub const fn feedback(self) -> Option<FollowUp> {
        let Some(token) = NonZeroU8::new(self.fixed[3]) else {
            return None;
        };
        let fixed = self.fixed;
        Some(FollowUp {
            token,
            tod: ReportedTimestamp {
                bytes: [fixed[4], fixed[5], fixed[6], fixed[7], fixed[8], fixed[9]],
                error: ErrorField::from_wire([fixed[16], fixed[17]], ErrorKind::Tod),
            },
            toa: ReportedTimestamp {
                bytes: [
                    fixed[10], fixed[11], fixed[12], fixed[13], fixed[14], fixed[15],
                ],
                error: ErrorField::from_wire([fixed[18], fixed[19]], ErrorKind::Toa),
            },
        })
    }

    /// Original variable element bytes, including any malformed tail.
    #[must_use = "retain original optional feedback elements"]
    pub const fn element_bytes(self) -> &'a [u8] {
        self.elements
    }

    /// Checked borrowed iteration over optional information elements.
    #[must_use = "inspect the original optional information elements"]
    pub const fn elements(self) -> Elements<'a> {
        Elements::new(self.elements)
    }
}
