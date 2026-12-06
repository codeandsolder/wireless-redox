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
pub const TICK_PS: u64 = 100;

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
    /// The peer has not established an upper bound (code zero).
    Unknown,
    /// Finite reported upper bound in picoseconds.
    Bounded(NonZeroU32),
    /// Code 32767: the error is at least 3.2767 us, with no upper bound.
    Saturated,
}

/// Original little-endian 16-bit classic FTM error word.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ErrorField(u16);

impl ErrorField {
    /// Decode both original octets.
    #[must_use = "retain the peer-reported error field"]
    pub const fn from_wire(bytes: [u8; 2]) -> Self {
        Self(u16::from_le_bytes(bytes))
    }

    /// Original unmodified error field.
    #[must_use = "retain the original report, including discontinuity"]
    pub const fn to_wire(self) -> [u8; 2] {
        self.0.to_le_bytes()
    }

    /// Maximum-error code, excluding the high discontinuity bit.
    #[must_use = "preserve unknown and saturated codes"]
    pub const fn code(self) -> u16 {
        self.0 & 0x7fff
    }

    /// The peer marked discontinuity relative to its previous report.
    /// This can also indicate a normal counter wrap. It does not by itself
    /// establish whether TOD and TOA *within this pair* share a timebase.
    #[must_use = "do not correlate across an unqualified discontinuity"]
    pub const fn not_continuous(self) -> bool {
        self.0 & 0x8000 != 0
    }

    /// Decode the peer's declared bound without turning zero or saturation
    /// into a finite error.
    #[must_use = "retain the distinction between bounded and unknown error"]
    pub const fn maximum(self) -> MaximumError {
        match self.code() {
            0 => MaximumError::Unknown,
            0x7fff => MaximumError::Saturated,
            code => match NonZeroU32::new(code as u32 * TICK_PS as u32) {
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
        let [a, b, c, d, e, f] = self.bytes;
        u64::from_le_bytes([a, b, c, d, e, f, 0, 0])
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
        let &[
            _,
            _,
            _,
            token,
            a,
            b,
            c,
            d,
            e,
            f,
            g,
            h,
            i,
            j,
            k,
            l,
            m,
            n,
            o,
            p,
        ] = self.fixed;
        let Some(token) = NonZeroU8::new(token) else {
            return None;
        };
        Some(FollowUp {
            token,
            tod: ReportedTimestamp {
                bytes: [a, b, c, d, e, f],
                error: ErrorField::from_wire([m, n]),
            },
            toa: ReportedTimestamp {
                bytes: [g, h, i, j, k, l],
                error: ErrorField::from_wire([o, p]),
            },
        })
    }

    /// Original variable element bytes, including any malformed tail.
    #[must_use = "retain original optional feedback elements"]
    pub const fn element_bytes(self) -> &'a [u8] {
        self.elements
    }

    /// Checked borrowed iteration over optional information elements.
    pub const fn elements(self) -> Elements<'a> {
        Elements::new(self.elements)
    }
}
