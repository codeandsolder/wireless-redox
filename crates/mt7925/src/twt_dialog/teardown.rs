// SPDX-License-Identifier: GPL-2.0-only
//! Individual peer-originated teardown through original associated ingress.
//!
//! The action identifies a wire flow, not a local firmware slot. Closing
//! stops service but cannot free the original table/packet/command owners.

use wireless_mac80211::{
    pmf,
    twt::{self, Authority, Key, Slot, wire},
};

use crate::station::Registry;

use super::{Associated, Error};

/// Exact admitted peer teardown and newly closed local owners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observed {
    /// Flow and original association incarnations.
    pub key: Key,
    /// Number of retained owners newly closed by this observation.
    pub closed: usize,
}

/// Consume a peer's original admitted individual teardown. The caller
/// constructs the association from the actual ingress route and current
/// station/producer, and serializes flow reuse with that ingress. A wire
/// flow carries no local generation; queued frames from a retired
/// incarnation must be joined before reusing its identifier.
///
/// No MCU record is issued here. An active/paused agreement can proceed
/// through its existing termination action; an unresolved action must
/// retain ownership until its actual completion or qualified fence.
/// Multiple local owners of a conflicting observed flow all close.
/// # Errors
/// Stale association or malformed/unsupported/foreign action.
pub fn receive<S: AsRef<[Slot]> + AsMut<[Slot]>>(
    associated: &Associated,
    authority: &mut Authority<S>,
    registry: &Registry,
    frame: &pmf::Admitted<'_>,
) -> Result<Observed, Error> {
    associated.validate(registry)?;
    associated.check_action_rx(frame)?;
    let flow = wire::parse_teardown(frame.body).map_err(Error::Negotiation)?;
    let key = twt::Key::new(associated.scope(), flow).map_err(Error::Negotiation)?;
    let closed = authority.close_flow(key);
    Ok(Observed { key, closed })
}
