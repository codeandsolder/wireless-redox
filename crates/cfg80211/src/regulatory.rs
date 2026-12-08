// SPDX-License-Identifier: GPL-2.0-only
//! Shared, kernel-independent RF admission. All frequencies are kHz and
//! power/gain quantities are hundredths of a dB. No country database or
//! hardware capabilities are inferred from channel numbering.

mod geometry;
mod owner;
mod policy;
pub mod regdb;

pub use geometry::{ChannelDef, Error, SpectralRange, Subchannel, Width, valid_puncturing};
pub use owner::{
    Authority, CacOutcome, Context, ContextId, DfsSlot, DfsState, Grant, GrantSlot, History,
    NetworkGrant, NetworkSlot, Owner, Resources, RetuneId, StartError, Ticket,
};
pub use policy::{
    Admission, Afc, Classes, DfsRegion, DfsRegions, Edca, Environment, HostDomain, HostScanPolicy,
    Limits, NetworkEvidence, Operation, OwnedPolicy, Phy, Policy, PolicyProvider, PowerClass,
    PowerEvidence, RadioChannel, RadioFeatures, Request, Restrictions, Rule, ScanCeiling, Source,
    Wmm, ordered_rules_at,
};
