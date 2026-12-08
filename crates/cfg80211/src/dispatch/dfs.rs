// SPDX-License-Identifier: GPL-2.0-only
//! Original nl80211 DFS requests. Only the actual RF owner can authorize
//! observation, select a detector and complete CAC.

use super::{
    ApState, Error, LinkTarget, Policy, Result, Target,
    attributes::{Get, chandef},
};
use crate::{
    inventory::capability::Role,
    nl80211::{decoder::Request, uapi as u},
    regulatory::ChannelDef,
};

/// Requested detector placement. Background CAC requires a separately
/// qualified physical receiver; it cannot be substituted with foreground CAC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Detection {
    /// Observe the requested operating channel without transmitting.
    Foreground,
    /// Observe with the actual qualified background detector.
    Background,
}

/// Original running interface and channel for a radar detection request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Start {
    /// Exact interface registration and activation.
    pub target: Target,
    /// Exact MLD link or legacy interface.
    pub link: LinkTarget,
    /// Requested nominal channel geometry.
    pub channel: ChannelDef,
    /// Original detector placement request.
    pub detection: Detection,
}

const fn beacon_role(target: Target) -> bool {
    matches!(
        target.interface.spec.role,
        Role::Ap | Role::P2pGo | Role::Mesh | Role::Adhoc
    )
}

/// Privileged userspace radar indication.
///
/// Separate from original firmware observations; this may only invalidate authority and cannot
/// supply detector qualification, CAC credit or permission to transmit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    /// Original running netdev registration and activation.
    pub target: Target,
    /// Channel on which radar was reported.
    pub channel: ChannelDef,
}

pub(super) fn report(attrs: &Request<'_, '_>, target: Target) -> Result<Report> {
    if !beacon_role(target) {
        return Err(Error::INVALID);
    }
    Ok(Report {
        target,
        channel: chandef(attrs)?,
    })
}

pub(super) fn start(
    attrs: &Request<'_, '_>,
    target: Target,
    link: LinkTarget,
    policy: &impl Policy,
) -> Result<Start> {
    if !beacon_role(target) {
        return Err(Error::INVALID);
    }
    let channel = chandef(attrs)?;
    let detection = if attrs.flag(u::NL80211_ATTR_RADAR_BACKGROUND) {
        Detection::Background
    } else {
        Detection::Foreground
    };
    if detection == Detection::Foreground
        && match target.interface.spec.role {
            Role::Ap | Role::P2pGo => policy.ap_state(target, link) != ApState::Idle,
            Role::Adhoc => policy.interface_state(target.id()).ibss_joined,
            _ => false,
        }
    {
        return Err(Error::BUSY);
    }
    // Actual detector topology, region, DFS need, timing and RF admission
    // are decided under the original frontend's reservation lock.
    Ok(Start {
        target,
        link,
        channel,
        detection,
    })
}
