// SPDX-License-Identifier: GPL-2.0-only
//! Common-anchored WBE observations and current peer mapping.
//!
//! The physical receive owner establishes the boot and local routing. A
//! standalone ACK may be replicated on both members; it cannot establish a
//! transmit owner. Even a common-bearing report does not prove that the
//! firmware peer number has not been reused since the transmission.

use super::{AckBa, Common, Completion, PeerTid, Profile, Report, UserRate, Value, merge, wbe};
use crate::{
    peer,
    rx_route::Origin,
    transport::{BootIdentity, Radio},
    wbm,
};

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
    /// Stable control-operation revision at inspection time.
    pub revision: u64,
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

    /// Original validated physical ingress, independent of user records.
    #[must_use = "preserve the physical radio and boot of the report"]
    pub const fn route(self) -> Route {
        self.route
    }

    /// Original report header, distinct from common PPDU start timing.
    #[must_use = "retain the original report identity and timestamp"]
    pub const fn header(self) -> super::Header {
        self.report.header()
    }

    /// Original common timing; independent of any peer registry entry.
    #[must_use = "the original timing is returned without changing peer state"]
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
        let revision = peers.tx_revision(mapping.link).map_err(Error::Peer)?;
        Ok(Some(CurrentUser {
            route: self.route,
            common: self.common,
            header: self.report.header(),
            mapping,
            revision,
            user,
            rate,
            completion,
            inline_ack,
        }))
    }
}

/// Which original WBM peer namespace agrees with the current HTT link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TqmPeer {
    /// Group-wide multi-link peer, projected onto the transmitting link.
    Mld(u16),
    /// Hardware peer identity explicitly supplied by the link map.
    Hardware(u16),
}

/// Relationship of the original selected TX owner to the observed link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectedLink {
    /// Exact same live link incarnation.
    Exact,
    /// A different current link of the same original MLD station.
    SameMld,
}

/// A candidate matching raw WBM fields against current topology.
///
/// The physical ring boot and observed transmitting link are independent.
/// The low-24 ID comparison is not a lifetime, unique occurrence, packet
/// retirement or accounting witness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TqmCandidate {
    /// Actual original completion-ring boot.
    pub ring_boot: BootIdentity,
    /// Original full HTT ID (not truncated to the WBM field).
    pub wire_ppdu: u32,
    /// Actual HTT link under current mapping.
    pub transmitter: peer::LinkId,
    /// Namespace that matched the original raw status.
    pub peer: TqmPeer,
    /// Relationship to the link selected by the original TX owner.
    pub selected: SelectedLink,
    /// Unmodified observed TQM status.
    pub status: wbm::TqmStatus,
}

impl CurrentUser {
    /// Compare a TQM status to this common-bearing observation and the
    /// link carried by the original packet owner. The WBM peer selector
    /// may be an MLD ID even when HTT names a device-local link peer.
    ///
    /// The caller must pass the actual original selected link (not one
    /// inferred from the WBM ring). A different live link of the same
    /// MLD is reported as such, never silently relabeled as the selected
    /// link. Revalidate the inspected link/revision before comparing.
    /// No historical or timing claim is made; a qualified occurrence
    /// owner must still exclude delayed reports and wrap/reuse.
    ///
    /// # Errors
    /// Stale ring or peer boot, retired/reassociated or transitional link.
    pub fn compare_tqm(
        self,
        peers: &peer::Registry<'_>,
        ring_boot: BootIdentity,
        selected: peer::LinkId,
        status: wbm::TqmStatus,
    ) -> Result<Option<TqmCandidate>, Error> {
        peers.device_for_boot(ring_boot).map_err(Error::Peer)?;
        if peers.live_link(self.mapping.link).map_err(Error::Peer)? != self.mapping
            || peers.tx_revision(self.mapping.link).map_err(Error::Peer)? != self.revision
        {
            return Err(Error::Identity);
        }
        let original = peers.live_link(selected).map_err(Error::Peer)?;
        let relation = if original.link == self.mapping.link {
            SelectedLink::Exact
        } else if original.station == self.mapping.station
            && original.mld.is_some()
            && original.mld == self.mapping.mld
        {
            SelectedLink::SameMld
        } else {
            return Ok(None);
        };
        if !status.details_valid
            || status.ppdu != self.common.ppdu & 0x00ff_ffff
            || status.tid != self.user.user.tid
        {
            return Ok(None);
        }
        let peer = if status.peer & peer::MLD_BIT != 0 {
            let raw = status.peer ^ peer::MLD_BIT;
            if self.mapping.mld != Some(raw) {
                return Ok(None);
            }
            TqmPeer::Mld(raw)
        } else {
            if self
                .mapping
                .peer
                .hardware
                .is_none_or(|hw| hw.hardware_peer != status.peer)
            {
                return Ok(None);
            }
            TqmPeer::Hardware(status.peer)
        };
        Ok(Some(TqmCandidate {
            ring_boot,
            wire_ppdu: self.common.ppdu,
            transmitter: self.mapping.link,
            peer,
            selected: relation,
            status,
        }))
    }
}
