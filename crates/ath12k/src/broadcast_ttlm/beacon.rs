// SPDX-License-Identifier: GPL-2.0-only
//! Validate one complete staged AP MLD beacon cohort against broadcast TTLM.
//! This checks immutable template intent, not actual transmission, RF grants,
//! operating-class selection or firmware application.

use super::{Error, MAX_LINKS};
use wireless_ieee80211::{
    element::{ElementId, Elements},
    rnr::{Partner, Records},
};
use wireless_mac80211::{
    ap::BeaconTemplate,
    tid_link::{EXTENSION_ID, Element},
};

/// A prospective immutable beacon for one original affiliated AP.
#[derive(Clone, Copy, Debug)]
pub struct Member<'a> {
    /// IEEE link identifier, not the hardware selector.
    pub ieee: u8,
    /// Exact committed AP BSSID.
    pub bssid: [u8; 6],
    /// Private immutable template selected by the AP owner.
    pub template: BeaconTemplate<'a>,
}

/// Verify all staged TTLM elements and same-MLD RNR disabled-link bits.
///
/// The expected elements are compared as a complete unordered set, including
/// the switch and duration fields. Every original partner must be present in
/// each affiliated AP's RNR, including disabled partners. Self records are
/// optional but must agree if present. Reports of the same original partner
/// must agree on its channel across the entire cohort. This does not qualify
/// actual RF channel or regulatory state. Foreign MLD records are not modified.
/// This is intentionally a prepublication check, not an over-air receipt.
///
/// # Errors
/// Incomplete/ambiguous cohort, malformed IEs, mismatched original BSSID,
/// TTLM elements or current advertised disabled-link status.
pub fn verify<'a>(
    members: &(impl Iterator<Item = Member<'a>> + Clone),
    expected: &[Element],
    disabled: u16,
) -> Result<(), Error> {
    let count = members.clone().count();
    if count == 0 || count > MAX_LINKS || expected.len() > 2 {
        return Err(Error::Geometry);
    }
    let mut mask = 0u16;
    for member in members.clone() {
        let bit = 1u16
            .checked_shl(u32::from(member.ieee))
            .ok_or(Error::Geometry)?;
        if member.ieee >= 8
            || mask & bit != 0
            || member.bssid == [0; 6]
            || member.bssid[0] & 1 != 0
            || members
                .clone()
                .filter(|other| other.bssid == member.bssid)
                .count()
                != 1
        {
            return Err(Error::Identity);
        }
        mask |= bit;
    }
    if disabled & !mask != 0 {
        return Err(Error::Identity);
    }
    let mut channels = [None; 8];
    for member in members.clone() {
        let head = member.template.head();
        if head.get(16..22) != Some(member.bssid.as_slice()) {
            return Err(Error::Identity);
        }
        let ies = head.get(36..).ok_or(Error::Wire)?;
        let tail = member.template.tail();
        check_mapping(ies, tail, expected)?;
        check_partners(
            ies,
            tail,
            member.ieee,
            members,
            mask,
            disabled,
            &mut channels,
        )?;
    }
    Ok(())
}

fn check_mapping(head: &[u8], tail: &[u8], expected: &[Element]) -> Result<(), Error> {
    let mut seen = 0u8;
    for ie in Elements::new(head).chain(Elements::new(tail)) {
        let ie = ie.map_err(|_| Error::Wire)?;
        if ie.id == ElementId::Extension(EXTENSION_ID) {
            let element = Element::from_ie(ie).map_err(|_| Error::Wire)?;
            let index = expected
                .iter()
                .position(|item| *item == element)
                .ok_or(Error::Evidence)?;
            let bit = 1 << index;
            if seen & bit != 0 {
                return Err(Error::Evidence);
            }
            seen |= bit;
        }
    }
    if seen != (1 << expected.len()) - 1 {
        return Err(Error::Evidence);
    }
    Ok(())
}

fn consistent(a: Partner, b: Partner) -> bool {
    a.operating_class == b.operating_class
        && a.channel_number == b.channel_number
        && a.mld == b.mld
        && match (a.bss, b.bss) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        }
}

fn check_partners<'a>(
    head: &[u8],
    tail: &[u8],
    source: u8,
    members: &(impl Iterator<Item = Member<'a>> + Clone),
    mask: u16,
    disabled: u16,
    channels: &mut [Option<(u8, u8)>; 8],
) -> Result<(), Error> {
    let mut seen = [None::<Partner>; 8];
    let mut covered = 0u16;
    for record in Records::new(head).chain(Records::new(tail)) {
        let Some(partner) = record.map_err(|_| Error::Wire)?.partner() else {
            continue;
        };
        // MLD ID zero identifies the reporting AP's own MLD.
        if partner.mld.id != 0 {
            continue;
        }
        let id = partner.mld.link_id();
        let member = members
            .clone()
            .find(|member| member.ieee == id)
            .ok_or(Error::Identity)?;
        let bit = 1 << id;
        if partner.mld.disabled() != (disabled & bit != 0)
            || partner.bss.is_some_and(|bss| bss.bssid != member.bssid)
        {
            return Err(Error::Evidence);
        }
        // A partner's channel is independent of which affiliated AP
        // advertised it. Do not equate reporter-relative update flags.
        let channel = channels.get_mut(usize::from(id)).ok_or(Error::Identity)?;
        let advertised = (partner.operating_class, partner.channel_number);
        if channel.is_some_and(|previous| previous != advertised) {
            return Err(Error::Evidence);
        }
        *channel = Some(advertised);
        let entry = seen.get_mut(usize::from(id)).ok_or(Error::Identity)?;
        if entry.is_some_and(|old| !consistent(old, partner)) {
            return Err(Error::Evidence);
        }
        // Keep the full BSSID-bearing form when both record forms occur,
        // so a later incompatible full record cannot hide behind an MLD-only one.
        if entry.is_none_or(|old| old.bss.is_none()) {
            *entry = Some(partner);
        }
        covered |= bit;
    }
    if covered | (1 << source) != mask {
        return Err(Error::Evidence);
    }
    Ok(())
}
