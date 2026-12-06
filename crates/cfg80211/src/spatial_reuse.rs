// SPDX-License-Identifier: GPL-2.0-only
//! HE OBSS packet detection: wire evidence, applied-power constraints and
//! bounded advisory adaptation.
//!
//! The existing RF, beacon and packet owners retain every physical publication, TXOP, expiry and retirement decision.

mod wire;
pub use wire::{Control, ControlConfig, Parameters, Srg};

/// Failure to decode or qualify spatial reuse evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Malformed wire geometry or inconsistent parameter fields.
    Invalid,
    /// Output storage too small.
    Space,
    /// Reserved or not hardware-qualified behavior.
    Unsupported,
    /// Original policy, link or measurement identity is no longer current.
    Stale,
    /// No feasible power bound for the requested threshold.
    Power,
    /// Original RF authority denied the operation.
    Authority(crate::regulatory::Error),
}

mod policy;
pub use policy::{
    Advertisement, Bss, Budget, Group, Hardware, Identity, Membership, Offset, Opportunity, Origin,
    Plan, Range, ReferencePower, Setting, Thresholds,
};

mod feedback;
pub use feedback::{
    Advice, Applied, AppliedPower, Change, Feedback, Keep, Measurement, Snapshot, TransitionOwner,
    Trial,
};
