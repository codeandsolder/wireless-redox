// SPDX-License-Identifier: GPL-2.0-only
//! Common-anchored WBE observations and current peer mapping.
//!
//! The physical receive owner establishes the boot and local routing. A
//! standalone ACK may be replicated on both members; it cannot establish a
//! transmit owner. Even a common-bearing report does not prove that the
//! firmware peer number has not been reused since the transmission.

use super::{AckBa, Common, Completion, PeerTid, Profile, Report, UserRate, Value, merge, wbe};
use crate::{peer, rx_route::Origin, transport::Radio};

/// Independent wire, WMI and host-local radio coordinates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route {
    /// Actual physical boot and WMI radio identity.
    pub radio: Radio,
    /// HTT report PDEV selector, not the WMI PDEV number.
    pub wire_pdev: u8,
    /// HTT report MAC selector.
    pub mac: u8,
    /// Host-local peer registry PDEV index.
    pub local_pdev: u8,
    /// Hardware link of the acknowledged physical radio.
    pub hardware_link: u8,
}

/// Failure to inspect or attribute the original report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Typed wire decoder or conflicting observations.
    Wire(super::Error),
    /// Wrong profile or physical report route.
    Route,
    /// Missing or unavailable original transport admission.
    Unavailable,
    /// Current peer mapping is unavailable.
    Peer(peer::Error),
    /// Current mapping does not agree with the reported VDEV/radio.
    Identity,
}

impl From<super::Error> for Error {
    fn from(value: super::Error) -> Self {
        Self::Wire(value)
    }
}

/// A common-bearing report from the actual original physical ingress.
/// Not a terminal occurrence, a completion, or an accounting receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalReport<'a> {
    route: Route,
    report: Report<'a>,
    common: Common,
}

/// One user's original observations plus the mapping at inspection time.
///
/// No delivery, estimator update, TX token retirement or credit follows
/// from this snapshot. The current mapping is not a historical witness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CurrentUser {
    /// Actual physical ingress route.
    pub route: Route,
    /// Original common timing and scheduler context.
    pub common: Common,
    /// Firmware report header, including the original timestamp.
    pub header: super::Header,
    /// Current live peer/VDEV/link mapping.
    pub mapping: peer::Resolved,
    /// Explicit original peer, TID, VDEV and frame metadata.
    pub user: wbe::UserCommon,
    /// Rate if present for this exact peer/TID.
    pub rate: Option<UserRate>,
    /// Aggregate completion observation if present.
    pub completion: Option<Completion>,
    /// ACK/BA carried in this same report and referencing the exact ID.
    /// This does not imply successful delivery (including timeout reports).
    pub inline_ack: Option<AckBa>,
}

impl<'a> LocalReport<'a> {
    /// Inspect a checked report against the independently supplied route.
    ///
    /// # Errors
    /// Wrong profile or wire route, foreign common ID or conflicting common
    /// records. Standalone reports return no anchor, even when their ACK
    /// peer number happens to resolve on this physical member.
    pub fn new(route: Route, report: Report<'a>) -> Result<Option<Self>, Error> {
        let header = report.header();
        if report.profile() != Profile::Wave7Wbe
            || header.pdev() != route.wire_pdev
            || header.mac() != route.mac
        {
            return Err(Error::Route);
        }
        let mut common = None;
        for record in report.iter() {
            if let Value::Common(value) = record.value {
                if value.ppdu != header.ppdu {
                    return Err(Error::Identity);
                }
                merge(&mut common, value)?;
            }
        }
        Ok(common.map(|common| Self {
            route,
            report,
            common,
        }))
    }

    /// Original common timing; independent of any peer registry entry.
    #[must_use]
    pub const fn common(self) -> Common {
        self.common
    }

    /// Original explicit user metadata. This is a raw record iterator,
    /// not a unique-user inventory or an accounting stream.
    pub fn user_records(self) -> impl Iterator<Item = wbe::UserCommon> + 'a {
        self.report.iter().filter_map(|record| match record.value {
            Value::WbeUserCommon(value) => Some(value),
            _ => None,
        })
    }

    /// Inspect the exact peer/TID in the original common-bearing report.
    ///
    /// # Errors
    /// Conflicting typed records, foreign inline ACK ID, absent current
    /// mapping or inconsistent physical/VDEV identity. Missing user common
    /// returns no observation rather than guessing a VDEV from a rate alone.
    pub fn resolve(
        self,
        peers: &peer::Registry<'_>,
        wire: PeerTid,
    ) -> Result<Option<CurrentUser>, Error> {
        let mut user = None;
        let mut rate = None;
        let mut completion = None;
        let mut inline_ack = None;
        for record in self.report.iter() {
            match record.value {
                Value::WbeUserCommon(value) if value.user == wire => merge(&mut user, value)?,
                Value::Rate(value) if value.user == wire => merge(&mut rate, value)?,
                Value::Completion(value) if value.user == wire => merge(&mut completion, value)?,
                Value::AckBa(value) if value.user == wire => {
                    if value.ppdu != self.common.ppdu {
                        return Err(super::Error::ForeignAck.into());
                    }
                    merge(&mut inline_ack, value)?;
                }
                _ => {}
            }
        }
        let Some(user) = user else {
            return Ok(None);
        };
        let device = peers
            .device_for_boot(self.route.radio.boot)
            .map_err(Error::Peer)?;
        let origin = Origin {
            device,
            boot: self.route.radio.boot,
            link: Some(self.route.hardware_link),
            pdev: Some(self.route.local_pdev),
        };
        let mapping = peers.resolve(origin, wire.peer).map_err(Error::Peer)?;
        if mapping.spec.vif.radio != self.route.radio
            || mapping.spec.vif.vdev != u32::from(user.vdev)
        {
            return Err(Error::Identity);
        }
        Ok(Some(CurrentUser {
            route: self.route,
            common: self.common,
            header: self.report.header(),
            mapping,
            user,
            rate,
            completion,
            inline_ack,
        }))
    }
}
