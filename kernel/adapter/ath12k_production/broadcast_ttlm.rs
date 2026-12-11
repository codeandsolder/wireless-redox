// SPDX-License-Identifier: GPL-2.0-only
//! Borrow the original AP update owners for a native broadcast TTLM send.
//! The caller holds group/AP serialization and separate physical TX gates.

use wireless_ath12k::{
    ap_control::TemplateSource,
    broadcast_ttlm::{BeaconView, Error},
};
use wireless_cfg80211::{inventory::capability::Role, runtime::ap::Binding};
use wireless_mac80211::ap::lifecycle::{ApLink, Operation, Phase, Ticket};

use super::super::{ap_control::TemplateBytes, data_vdev};

/// Borrow the original unpublished immutable AP update. A foreign inventory,
/// VDEV, legacy link or stale AP ticket cannot supply TTLM beacon evidence.
/// Keep these borrows through qualification and CE submission: this prevents
/// the AP owner from replacing, cancelling or publishing the staged update
/// while the command is using its template proof.
pub(crate) fn staged_beacon<C>(
    registration: Binding,
    provision: data_vdev::Binding,
    link: &ApLink<C, TemplateBytes>,
    ticket: Ticket,
) -> Result<BeaconView<'_>, Error> {
    let identity = link.identity();
    if registration.native() != identity
        || registration.inventory() != provision.link()
        || provision.role() != Role::Ap
        || link.role() != wireless_mac80211::ap::lifecycle::Role::Ap
        || link.phase() != Phase::Updating
        || ticket.operation() != Operation::Update
        || link.pending_operation() != Some((ticket, false))
    {
        return Err(Error::Identity);
    }
    let ieee = identity.link().get().ok_or(Error::Identity)?;
    let template = link
        .replacement()
        .ok_or(Error::State)?
        .beacon()
        .map_err(|_| Error::Wire)?;
    if template.head().get(16..22) != Some(provision.address().as_slice()) {
        return Err(Error::Identity);
    }
    Ok(BeaconView {
        target: provision.target(),
        ieee,
        template,
    })
}
