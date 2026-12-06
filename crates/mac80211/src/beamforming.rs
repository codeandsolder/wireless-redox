// SPDX-License-Identifier: GPL-2.0-only
//! Qualified beamforming feedback and sounding ownership.
//!
//! Feedback is not raw complex CSI. The transport must qualify the original
//! on-air format, peer, association, channel and capability incarnations.
//! Vendor DMA payloads without that qualification remain opaque. This module
//! owns no DMA ring, RF resource, rate table or packet publication permit.

mod geometry;
mod owner;
mod policy;
mod wire;

pub use owner::{Completion, End, Identity, Owner, Request, Status, Ticket};
pub use policy::{Authority, Decision, Demand, Limits, Measurement, Refresh};
pub use wire::{
    Angle, AngleKind, Control, Coverage, Feedback, Format, Frame, Geometry, Profile, ProfileSpec,
    Report,
};

/// A checked feedback or lifecycle failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid or reserved wire encoding or incompatible report geometry.
    Invalid,
    /// Incomplete, excessive or inconsistent feedback bytes.
    Length,
    /// Unsupported or unqualified measurement interpretation.
    Unsupported,
    /// Wrong peer, channel, capability or transaction incarnation.
    Stale,
    /// Conflicting transaction or already received evidence.
    Busy,
    /// Operation is not yet complete or cannot be performed in this state.
    State,
    /// Clock domain or modular interval is ambiguous.
    Clock,
    /// Nonreused transaction serial is exhausted.
    Exhausted,
}

/// Checked feedback operation.
pub type Result<T> = core::result::Result<T, Error>;

/// Maximum feedback segments encoded by the three-bit remaining count.
pub const SEGMENTS: usize = 8;

/// Maximum EHT MPDU length, also a conservative per-segment storage bound.
/// The transport independently enforces the actual frame/MPDU limit.
pub const MAX_SEGMENT_BYTES: usize = 11_454;

/// Original vendor measurement whose byte layout has not been qualified.
///
/// Preserve the metadata and payload unchanged. This deliberately does not
/// implement conversion to a standard report or a normalized SNR.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Opaque<'a> {
    /// Qualified transport/peer incarnation, when known.
    pub identity: Option<Identity>,
    /// Original observation clock, when known.
    pub observed: Option<crate::telemetry::Stamp>,
    /// Transport-defined format identifier, not an IEEE action category.
    pub format_tag: u32,
    /// Original vendor metadata.
    pub metadata: &'a [u8],
    /// Original vendor payload.
    pub bytes: &'a [u8],
}
