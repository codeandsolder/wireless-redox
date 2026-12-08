// SPDX-License-Identifier: GPL-2.0-only
// Reference: OpenWrt backports 7.2 net/mac80211/mlme.c,
// include/linux/ieee80211-eht.h (Basic MLE and advertised T2LM).
//! Station and MLD link identity, with checked association response topology.

use core::num::{NonZeroU16, NonZeroU64};
use wireless_ieee80211::channel::{Band, Channel};
use wireless_ieee80211::element::{ElementId, Elements};

use super::wire::{AssocResponse, Error};

/// IEEE MLD link IDs 0 through 14. ID 15 is reserved.
pub const LINK_COUNT: usize = 15;

/// Nonzero unicast MAC address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Address([u8; 6]);

impl Address {
    /// Reject multicast and zero addresses.
    #[must_use = "retain only a validated unicast address"]
    pub fn new(bytes: [u8; 6]) -> Option<Self> {
        (bytes[0] & 1 == 0 && bytes != [0; 6]).then_some(Self(bytes))
    }

    /// Original six MAC address octets.
    #[must_use = "encode the original address octets"]
    pub const fn bytes(self) -> [u8; 6] {
        self.0
    }
}

/// One allocated local/peer link incarnation. The owning inventory supplies
/// a unique lifetime independent of its reusable IEEE link ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Link {
    /// Allocated link incarnation.
    pub lifetime: NonZeroU64,
    /// Local link address, for actual on-air protection.
    pub local: Address,
    /// AP link address, for actual on-air protection.
    pub peer: Address,
    /// Selected primary channel. Regulatory approval remains with cfg80211.
    pub channel: Channel,
}

/// Selected BSS or MLD. Logical MAC addresses and actual radio link addresses
/// remain distinct. The requested link array is immutable for this attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Target {
    local: Address,
    peer: Address,
    primary: u8,
    mld: bool,
    links: [Option<Link>; LINK_COUNT],
    mask: u16,
}

/// Invalid target topology or unsupported band.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TargetError {
    /// Primary link absent, reserved ID, or single-link address mismatch.
    Primary,
    /// Reused local/peer addresses or link lifetime in a single attempt.
    Duplicate,
    /// Unsupported or invalid primary channel.
    Channel,
}

// One shared definition of a usable allocated link, independent of whether
// it is part of an initial association or an in-place reconfiguration.
pub(crate) fn validate_link(
    link: Link,
    mut others: impl Iterator<Item = Link>,
) -> Result<(), TargetError> {
    if !matches!(link.channel.band, Band::Ghz2 | Band::Ghz5 | Band::Ghz6)
        || link.channel.frequency_khz().is_none()
    {
        return Err(TargetError::Channel);
    }
    if link.local == link.peer
        || others.any(|other| {
            other.lifetime == link.lifetime || other.local == link.local || other.peer == link.peer
        })
    {
        return Err(TargetError::Duplicate);
    }
    Ok(())
}

impl Target {
    /// Construct a single-link infrastructure BSS.
    ///
    /// # Errors
    /// Invalid or unsupported channel.
    pub fn single(link: Link) -> Result<Self, TargetError> {
        let mut links = [None; LINK_COUNT];
        links[0] = Some(link);
        Self::new(link.local, link.peer, 0, false, &links)
    }

    /// Construct an MLD with an explicit initial association link.
    ///
    /// # Errors
    /// Invalid primary, duplicate identities or invalid channels.
    pub fn multi(
        local: Address,
        peer: Address,
        primary: u8,
        links: &[Option<Link>; LINK_COUNT],
    ) -> Result<Self, TargetError> {
        Self::new(local, peer, primary, true, links)
    }

    fn new(
        local: Address,
        peer: Address,
        primary: u8,
        mld: bool,
        links: &[Option<Link>; LINK_COUNT],
    ) -> Result<Self, TargetError> {
        let initial = links
            .get(usize::from(primary))
            .copied()
            .flatten()
            .ok_or(TargetError::Primary)?;
        if local == peer || (!mld && (initial.local != local || initial.peer != peer)) {
            return Err(TargetError::Primary);
        }
        let mut mask = 0;
        for (index, link) in links.iter().enumerate() {
            let Some(link) = link else { continue };
            validate_link(*link, links[..index].iter().flatten().copied())?;
            mask |= 1 << index;
        }
        if !mld && mask != 1 << primary {
            return Err(TargetError::Primary);
        }
        Ok(Self {
            local,
            peer,
            primary,
            mld,
            links: *links,
            mask,
        })
    }

    /// Logical local address.
    #[must_use = "identify the logical local station"]
    pub const fn local(&self) -> Address {
        self.local
    }

    /// Logical AP or AP MLD address.
    #[must_use = "identify the logical peer station"]
    pub const fn peer(&self) -> Address {
        self.peer
    }

    /// Association link ID.
    #[must_use = "route association through the selected link"]
    pub const fn primary(&self) -> u8 {
        self.primary
    }

    /// Requested link bitmap.
    #[must_use = "limit operation to requested link IDs"]
    pub const fn mask(&self) -> u16 {
        self.mask
    }

    /// Whether this attempt uses MLD addresses and multi-link negotiation.
    #[must_use = "choose the correct multi-link wire and identity policy"]
    pub const fn mld(&self) -> bool {
        self.mld
    }

    /// Allocated link with a matching IEEE link ID.
    #[must_use = "retain the exact link incarnation"]
    pub fn link(&self, id: u8) -> Option<Link> {
        self.links.get(usize::from(id)).copied().flatten()
    }

    /// Whether a later association preserves the authenticated primary.
    #[must_use = "preserve the authenticated primary during association"]
    pub fn same_primary(&self, other: &Self) -> bool {
        self.local == other.local
            && self.peer == other.peer
            && self.primary == other.primary
            && self.mld == other.mld
            && self.link(self.primary) == other.link(self.primary)
    }

    /// Whether this target would reuse a link incarnation from another
    /// attempt. This is forbidden until a new unique inventory allocation.
    #[must_use = "reject reused link incarnations"]
    pub fn reuses(&self, other: &Self) -> bool {
        self.links.iter().flatten().any(|link| {
            other
                .links
                .iter()
                .flatten()
                .any(|old| old.lifetime == link.lifetime)
        })
    }

    /// Match normalized logical or actual link addresses, using the exact
    /// link incarnation. Mixed logical/actual triples are not accepted.
    #[must_use = "reject frames from another link or peer"]
    pub fn matches(
        &self,
        id: u8,
        lifetime: NonZeroU64,
        receiver: [u8; 6],
        transmitter: [u8; 6],
        bssid: [u8; 6],
        group: bool,
    ) -> bool {
        let Some(link) = self.link(id) else {
            return false;
        };
        if link.lifetime != lifetime {
            return false;
        }
        let to_logical = receiver == self.local.bytes() || (group && receiver[0] & 1 != 0);
        let to_actual = receiver == link.local.bytes() || (group && receiver[0] & 1 != 0);
        (to_logical && transmitter == self.peer.bytes() && bssid == self.peer.bytes())
            || (to_actual && transmitter == link.peer.bytes() && bssid == link.peer.bytes())
    }
}

/// Negotiated association result. Only requested, acknowledged links may
/// become active. A broken AID disables power-save, not association.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Association {
    /// Negotiated capability field.
    pub capability: u16,
    /// A valid association identifier, or None for a broken AP.
    pub aid: Option<NonZeroU16>,
    /// Accepted links, including the association link.
    pub links: u16,
    /// Links disallowed by an advertised uniform TID-to-link mapping.
    pub dormant: u16,
    /// Raw peer status per requested link. Unrequested entries are None.
    pub status: [Option<u16>; LINK_COUNT],
}

impl Association {
    /// Validate trusted firmware result against the request topology.
    #[must_use = "validate negotiated links against the request"]
    pub fn valid_for(&self, target: &Target) -> bool {
        if self.links & !target.mask() != 0
            || self.links & (1 << target.primary()) == 0
            || self.dormant & !self.links != 0
            || self.links & !self.dormant == 0
            || self.aid.is_some_and(|aid| aid.get() > 2007)
        {
            return false;
        }
        self.status.iter().enumerate().all(|(index, status)| {
            let bit = 1 << index;
            if target.mask() & bit == 0 {
                status.is_none()
            } else {
                status.is_some() && (*status == Some(0)) == (self.links & bit != 0)
            }
        })
    }
}

/// Caller-owned scratch for fragmented Basic MLEs and Per-STA profiles.
/// Ordinary unfragmented elements are parsed in place.
#[derive(Debug)]
pub struct Scratch<'a> {
    /// Defragmentation storage for the containing Basic MLE.
    pub multi_link: &'a mut [u8],
    /// Independent scratch for one nested per-link profile.
    pub profile: &'a mut [u8],
}

pub(crate) fn tlv<'a>(rest: &mut &'a [u8]) -> Result<Option<(u8, &'a [u8])>, Error> {
    if rest.is_empty() {
        return Ok(None);
    }
    let (header, bytes) = rest.split_first_chunk::<2>().ok_or(Error::Element)?;
    let (payload, tail) = bytes
        .split_at_checked(usize::from(header[1]))
        .ok_or(Error::Element)?;
    *rest = tail;
    Ok(Some((header[0], payload)))
}

pub(crate) fn defragment<'a: 'b, 'b>(
    first: &'a [u8],
    first_full: bool,
    rest: &mut &'a [u8],
    fragment: u8,
    scratch: &'b mut [u8],
) -> Result<&'b [u8], Error> {
    if rest.first() != Some(&fragment) {
        return Ok(first);
    }
    if !first_full {
        return Err(Error::Element);
    }
    scratch
        .get_mut(..first.len())
        .ok_or(Error::Capacity)?
        .copy_from_slice(first);
    let mut length = first.len();
    let mut full = true;
    while rest.first() == Some(&fragment) {
        if !full {
            return Err(Error::Element);
        }
        let (_, payload) = tlv(rest)?.ok_or(Error::Element)?;
        let end = length.checked_add(payload.len()).ok_or(Error::Capacity)?;
        scratch
            .get_mut(length..end)
            .ok_or(Error::Capacity)?
            .copy_from_slice(payload);
        length = end;
        full = payload.len() == 255;
    }
    scratch.get(..length).ok_or(Error::Capacity)
}

fn common<'a>(data: &'a [u8], target: &Target) -> Result<&'a [u8], Error> {
    let (control, common) = data.split_first_chunk::<2>().ok_or(Error::MultiLink)?;
    let control = u16::from_le_bytes(*control);
    if control & 7 != 0 || control & 0x20 == 0 {
        return Err(Error::MultiLink);
    }
    let minimum = 7 + [
        (0x10, 1),
        (0x20, 1),
        (0x40, 2),
        (0x80, 2),
        (0x100, 2),
        (0x200, 1),
        (0x400, 2),
    ]
    .iter()
    .filter(|(bit, _)| control & bit != 0)
    .map(|(_, length)| length)
    .sum::<usize>();
    let length = usize::from(*common.first().ok_or(Error::MultiLink)?);
    let (common, profiles) = common.split_at_checked(length).ok_or(Error::MultiLink)?;
    if length < minimum
        || common.get(1..7) != Some(&target.peer().bytes())
        || (control & 0x10 != 0 && common.get(7).map(|id| id & 15) != Some(target.primary()))
    {
        return Err(Error::MultiLink);
    }
    Ok(profiles)
}

fn profile(data: &[u8], target: &Target) -> Result<(u8, u16), Error> {
    let (control, rest) = data.split_first_chunk::<2>().ok_or(Error::MultiLink)?;
    let control = u16::from_le_bytes(*control);
    let id = (control & 15).to_le_bytes()[0];
    let link = target.link(id).ok_or(Error::MultiLink)?;
    if id == target.primary() || control & 0x810 != 0x810 {
        return Err(Error::MultiLink);
    }
    let mut minimum = 1 + [(0x20, 6), (0x40, 2), (0x80, 8), (0x100, 2), (0x800, 1)]
        .iter()
        .filter(|(bit, _)| control & bit != 0)
        .map(|(_, length)| length)
        .sum::<usize>();
    if control & 0x200 != 0 {
        minimum += if control & 0x400 != 0 { 2 } else { 1 };
    }
    let length = usize::from(*rest.first().ok_or(Error::MultiLink)?);
    let (info, fields) = rest.split_at_checked(length).ok_or(Error::MultiLink)?;
    if length < minimum || (control & 0x20 != 0 && info.get(1..7) != Some(&link.peer.bytes())) {
        return Err(Error::MultiLink);
    }
    let fixed = fields.first_chunk::<4>().ok_or(Error::MultiLink)?;
    for ie in Elements::new(&fields[4..]) {
        let ie = ie.map_err(|_| Error::Element)?;
        if ie.id == ElementId::Extension(107)
            && ie
                .payload
                .first_chunk::<2>()
                .is_some_and(|control| u16::from_le_bytes(*control).trailing_zeros() >= 3)
        {
            return Err(Error::MultiLink);
        }
    }
    Ok((id, u16::from_le_bytes([fixed[2], fixed[3]])))
}

fn advertised_map(data: &[u8]) -> Result<u16, Error> {
    let (&control, mut fields) = data.split_first().ok_or(Error::Element)?;
    if control & 3 != 2 || control & 8 != 0 {
        return Err(Error::MultiLink);
    }
    if control & 4 == 0 {
        let (&presence, rest) = fields.split_first().ok_or(Error::MultiLink)?;
        if presence != 255 {
            return Err(Error::MultiLink);
        }
        fields = rest;
    }
    if control & 16 != 0 {
        fields = fields.get(3..).ok_or(Error::MultiLink)?;
    }
    if control & 4 != 0 {
        return Ok(u16::MAX);
    }
    let width = if control & 32 != 0 { 1 } else { 2 };
    let bytes = fields.get(..8 * width).ok_or(Error::MultiLink)?;
    let first = bytes.get(..width).ok_or(Error::MultiLink)?;
    if !bytes.chunks_exact(width).all(|map| map == first) {
        return Err(Error::MultiLink);
    }
    let map = if width == 1 {
        u16::from(first[0])
    } else {
        u16::from_le_bytes([first[0], first[1]])
    };
    if map == 0 {
        return Err(Error::MultiLink);
    }
    Ok(map)
}

fn parse_profiles(
    mut rest: &[u8],
    target: &Target,
    statuses: &mut [Option<u16>; LINK_COUNT],
    scratch: &mut [u8],
) -> Result<(), Error> {
    while let Some((id, bytes)) = tlv(&mut rest)? {
        if id == 254 {
            return Err(Error::MultiLink);
        }
        if id != 0 {
            continue;
        }
        let bytes = defragment(bytes, bytes.len() == 255, &mut rest, 254, scratch)?;
        let (link, status) = profile(bytes, target)?;
        let entry = statuses
            .get_mut(usize::from(link))
            .ok_or(Error::MultiLink)?;
        if entry.replace(status).is_some() {
            return Err(Error::MultiLink);
        }
    }
    Ok(())
}

/// Interpret a successful association response against the selected topology.
///
/// Validates the Basic MLE, MLD address, each requested partner status,
/// fragmentation and advertised uniform TID-to-link mapping. The caller
/// still consumes original IEs for PHY/security negotiation and driver setup.
///
/// # Errors
/// Rejection, malformed IE, missing/duplicate profile or invalid link map.
pub fn association(
    response: AssocResponse<'_>,
    target: &Target,
    scratch: &mut Scratch<'_>,
) -> Result<Association, Error> {
    if response.status != 0 {
        return Err(Error::Element);
    }
    let mut status = [None; LINK_COUNT];
    status[usize::from(target.primary())] = Some(0);
    let mut mle_seen = false;
    let mut map = None;
    let mut rest = response.ies;
    while let Some((id, bytes)) = tlv(&mut rest)? {
        if id != 255 {
            continue;
        }
        match bytes.split_first().ok_or(Error::Element)? {
            (107, data) if target.mld() => {
                let control = data.first_chunk::<2>().ok_or(Error::MultiLink)?;
                if u16::from_le_bytes(*control) & 7 != 0 {
                    continue;
                }
                if mle_seen {
                    return Err(Error::MultiLink);
                }
                mle_seen = true;
                let data =
                    defragment(data, bytes.len() == 255, &mut rest, 242, scratch.multi_link)?;
                parse_profiles(common(data, target)?, target, &mut status, scratch.profile)?;
            }
            (109, data) if target.mld() => {
                if map.replace(advertised_map(data)?).is_some() {
                    return Err(Error::MultiLink);
                }
            }
            _ => {}
        }
    }
    if target.mld() && !mle_seen {
        return Err(Error::MultiLink);
    }
    let links = status.iter().enumerate().fold(0, |mask, (id, value)| {
        mask | if *value == Some(0) { 1 << id } else { 0 }
    });
    let result = Association {
        capability: response.capability,
        aid: response.aid,
        links,
        dormant: links & !map.unwrap_or(u16::MAX),
        status,
    };
    if !result.valid_for(target) {
        return Err(Error::MultiLink);
    }
    Ok(result)
}
