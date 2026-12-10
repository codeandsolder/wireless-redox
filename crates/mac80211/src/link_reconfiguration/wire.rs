// SPDX-License-Identifier: GPL-2.0-only
//! Reconfiguration MLE and protected EHT action body layouts from pinned
//! backports 7.2 ieee80211-eht.h, ieee80211.h and mac80211/mlme.c.
//! Parsing bytes never proves peer identity or PMF verification.

use super::{Error, LINK_MASK, Result};
use crate::mlme::{
    topology::{Address, defragment, tlv},
    wire::Error as MlmeError,
};

pub mod probe;

/// Protected EHT action category.
pub const CATEGORY: u8 = 37;
/// Link reconfiguration request.
pub const REQUEST: u8 = 11;
/// Link reconfiguration response.
pub const RESPONSE: u8 = 12;
/// Extension IE discriminator for a Multi-Link element.
pub const EXTENSION: u8 = 107;

fn wire_error(error: MlmeError) -> Error {
    if error == MlmeError::Capacity {
        Error::Capacity
    } else {
        Error::Wire
    }
}

fn word(bytes: &[u8]) -> Result<u16> {
    Ok(u16::from_le_bytes(
        *bytes.first_chunk::<2>().ok_or(Error::Wire)?,
    ))
}

fn min_len(control: u16, fields: &[(u16, usize)]) -> usize {
    1 + fields
        .iter()
        .filter(|(bit, _)| control & bit != 0)
        .map(|(_, len)| len)
        .sum::<usize>()
}

const COMMON_FIELDS: [(u16, usize); 4] = [(0x10, 6), (0x20, 2), (0x40, 2), (0x80, 2)];
const PROFILE_FIELDS: [(u16, usize); 3] = [(0x20, 6), (0x40, 2), (0x800, 2)];

fn geometry<'a>(data: &'a [u8], fields: &[(u16, usize)]) -> Result<(u16, &'a [u8], &'a [u8])> {
    let control = word(data)?;
    let rest = &data[2..];
    let len = usize::from(*rest.first().ok_or(Error::Wire)?);
    let (info, tail) = rest.split_at_checked(len).ok_or(Error::Wire)?;
    if len < min_len(control, fields) {
        return Err(Error::Wire);
    }
    Ok((control, &info[1..], tail))
}

/// Exact original reference common-info geometry check for reconfiguration.
#[must_use = "check the original MLE extent before interpreting fields"]
pub fn common_size_ok(data: &[u8]) -> bool {
    geometry(data, &COMMON_FIELDS).is_ok_and(|(control, _, _)| control & 7 == 2)
}

/// Original reference per-STA profile geometry check, independent of
/// whether the operation or optional fields are supported by this owner.
#[must_use = "check the original profile extent before interpreting fields"]
pub fn profile_size_ok(data: &[u8]) -> bool {
    geometry(data, &PROFILE_FIELDS).is_ok()
}

/// Parsed reconfiguration common information.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Common<'a> {
    /// Original presence/control word.
    pub control: u16,
    /// Optional MLD address.
    pub mld: Option<Address>,
    /// Original EML capability.
    pub eml: Option<u16>,
    /// Original MLD capabilities and operations.
    pub capability: Option<u16>,
    /// Original extended MLD capabilities and operations.
    pub extended: Option<u16>,
    /// Raw remaining common info, for explicitly qualified future extensions.
    pub extra: &'a [u8],
}

fn field<'a, const N: usize>(
    control: u16,
    bit: u16,
    bytes: &mut &'a [u8],
) -> Result<Option<&'a [u8; N]>> {
    if control & bit == 0 {
        return Ok(None);
    }
    let (value, rest) = bytes.split_first_chunk::<N>().ok_or(Error::Wire)?;
    *bytes = rest;
    Ok(Some(value))
}

fn address(control: u16, bit: u16, bytes: &mut &[u8]) -> Result<Option<Address>> {
    field::<6>(control, bit, bytes)?
        .map(|value| Address::new(*value).ok_or(Error::Wire))
        .transpose()
}

fn optional_word(control: u16, bit: u16, bytes: &mut &[u8]) -> Result<Option<u16>> {
    Ok(field::<2>(control, bit, bytes)?.map(|value| u16::from_le_bytes(*value)))
}

/// Reconfiguration element after outer fragment reassembly.
#[derive(Clone, Copy, Debug)]
pub struct Element<'a> {
    /// Common information, independent from per-link profiles.
    pub common: Common<'a>,
    profiles: &'a [u8],
}

impl<'a> Element<'a> {
    /// Parse reassembled MLE payload (without extension discriminator).
    /// # Errors
    /// Malformed length, wrong type or unknown common presence fields.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let (control, mut info, profiles) = geometry(data, &COMMON_FIELDS)?;
        if control & 7 != 2 || control & !0x00f7 != 0 {
            return Err(Error::Unsupported);
        }
        let mld = address(control, 0x10, &mut info)?;
        let eml = optional_word(control, 0x20, &mut info)?;
        let capability = optional_word(control, 0x40, &mut info)?;
        let extended = optional_word(control, 0x80, &mut info)?;
        Ok(Self {
            common: Common {
                control,
                mld,
                eml,
                capability,
                extended,
                extra: info,
            },
            profiles,
        })
    }

    /// Find a single reconfiguration MLE in an IE stream, reusing association
    /// fragment reassembly. Unknown IEs are skipped; duplicate MLEs rejected.
    /// # Errors
    /// Malformed stream, insufficient scratch or duplicate element.
    pub fn find<'b>(ies: &'a [u8], scratch: &'b mut [u8]) -> Result<Option<Element<'b>>>
    where
        'a: 'b,
    {
        locate(ies)?
            .map(|location| Element::parse(location.logical(scratch)?))
            .transpose()
    }

    /// Begin checked profile traversal.
    #[must_use = "validate each exact profile before applying a change"]
    pub const fn profiles(self) -> Profiles<'a> {
        Profiles {
            rest: self.profiles,
            seen: 0,
        }
    }
}

// Keep the original fragment geometry alongside the borrowed logical MLE.
#[derive(Clone, Copy, Debug)]
struct Located<'a> {
    offset: usize,
    data: &'a [u8],
    full: bool,
    tail: &'a [u8],
}

impl<'a> Located<'a> {
    fn logical<'b>(self, scratch: &'b mut [u8]) -> Result<&'b [u8]>
    where
        'a: 'b,
    {
        let mut tail = self.tail;
        defragment(self.data, self.full, &mut tail, 242, scratch).map_err(wire_error)
    }

    // Translate a validated logical byte index back to the original IE
    // stream, skipping outer fragment headers (including a split word).
    fn wire_offset(self, mut index: usize) -> Result<usize> {
        if index < self.data.len() {
            return Ok(self.offset + index);
        }
        index -= self.data.len();
        let mut offset = self.offset + self.data.len();
        let mut tail = self.tail;
        while tail.first() == Some(&242) {
            let (_, part) = tlv(&mut tail).map_err(wire_error)?.ok_or(Error::Wire)?;
            offset += 2;
            if index < part.len() {
                return Ok(offset + index);
            }
            index -= part.len();
            offset += part.len();
        }
        Err(Error::Wire)
    }
}

fn locate(mut ies: &[u8]) -> Result<Option<Located<'_>>> {
    let total = ies.len();
    let mut found = None;
    while let Some((tag, bytes)) = tlv(&mut ies).map_err(wire_error)? {
        if tag != 255 {
            continue;
        }
        let (&ext, data) = bytes.split_first().ok_or(Error::Wire)?;
        if ext != EXTENSION || word(data)? & 7 != 2 {
            continue;
        }
        if found.is_some() {
            return Err(Error::Wire);
        }
        let offset = total - ies.len() - data.len();
        let initial = ies;
        let mut end = ies;
        if end.first() == Some(&242) && bytes.len() != 255 {
            return Err(Error::Wire);
        }
        while end.first() == Some(&242) {
            let (_, part) = tlv(&mut end).map_err(wire_error)?.ok_or(Error::Wire)?;
            if part.len() != 255 && end.first() == Some(&242) {
                return Err(Error::Wire);
            }
        }
        found = Some(Located {
            offset,
            data,
            full: bytes.len() == 255,
            tail: initial,
        });
        ies = end;
    }
    Ok(found)
}

/// Known reconfiguration operation types.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    /// AP scheduled removal.
    ApRemoval,
    /// Operational parameter update.
    Update,
    /// Add negotiated link.
    Add,
    /// Delete negotiated link.
    Delete,
    /// NSTR status change.
    Nstr,
    /// UHR parameter update.
    Uhr,
    /// Other operation (not qualified for automatic application).
    Other(u8),
}

/// Checked reconfiguration STA profile with borrowed raw profile body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Profile<'a> {
    /// Original control word.
    pub control: u16,
    /// IEEE link ID.
    pub link: u8,
    /// Original operation.
    pub operation: Operation,
    /// Optional STA MAC address.
    pub address: Option<Address>,
    /// AP removal timer in TBTTs, absent means immediate for AP removal.
    pub timer: Option<u16>,
    /// Raw operation parameters if present.
    pub parameters: Option<u16>,
    /// Remaining STA-info extension bytes.
    pub extra: &'a [u8],
    /// Original STA profile body.
    pub body: &'a [u8],
}

impl<'a> Profile<'a> {
    /// Parse a reassembled profile; preserve known and unknown operations.
    /// # Errors
    /// Malformed geometry or invalid address/link number.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let (control, mut info, body) = geometry(data, &PROFILE_FIELDS)?;
        let link = (control & 15) as u8;
        if link == 15 {
            return Err(Error::Wire);
        }
        let operation = match (control >> 7) & 15 {
            0 => Operation::ApRemoval,
            1 => Operation::Update,
            2 => Operation::Add,
            3 => Operation::Delete,
            4 => Operation::Nstr,
            5 => Operation::Uhr,
            value => Operation::Other(value.to_le_bytes()[0]),
        };
        let address = address(control, 0x20, &mut info)?;
        let timer = optional_word(control, 0x40, &mut info)?;
        let parameters = optional_word(control, 0x800, &mut info)?;
        Ok(Self {
            control,
            link,
            operation,
            address,
            timer,
            parameters,
            extra: info,
            body,
        })
    }

    /// Whether this profile is a complete profile rather than partial update.
    #[must_use = "distinguish full link negotiation from partial updates"]
    pub const fn complete(self) -> bool {
        self.control & 0x10 != 0
    }
}

/// Lending profile cursor: nested fragment scratch is reused per profile.
#[derive(Debug)]
pub struct Profiles<'a> {
    rest: &'a [u8],
    seen: u16,
}

impl<'a> Profiles<'a> {
    /// Read one unique checked profile, skipping unknown subelements.
    /// # Errors
    /// Malformed profile, duplicate link or insufficient fragment scratch.
    pub fn read<'b>(&mut self, scratch: &'b mut [u8]) -> Result<Option<Profile<'b>>>
    where
        'a: 'b,
    {
        self.read_located(scratch)
            .map(|result| result.map(|(profile, _)| profile))
    }

    // The suffix length identifies the first profile payload in the
    // reassembled MLE, even when the profile itself is fragmented.
    fn read_located<'b>(&mut self, scratch: &'b mut [u8]) -> Result<Option<(Profile<'b>, usize)>>
    where
        'a: 'b,
    {
        let mut rest = self.rest;
        while let Some((tag, data)) = tlv(&mut rest).map_err(wire_error)? {
            if tag == 254 {
                return Err(Error::Wire);
            }
            if tag != 0 {
                continue;
            }
            let suffix = rest.len() + data.len();
            let profile = Profile::parse(
                defragment(data, data.len() == 255, &mut rest, 254, scratch).map_err(wire_error)?,
            )?;
            let bit = 1 << profile.link;
            if self.seen & bit != 0 {
                return Err(Error::Wire);
            }
            self.seen |= bit;
            self.rest = rest;
            return Ok(Some((profile, suffix)));
        }
        self.rest = rest;
        Ok(None)
    }
}

/// Checked protected EHT reconfiguration request body.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// Peer dialog token (not a local completion receipt).
    pub dialog: u8,
    /// Reassembled MLE.
    pub element: Element<'a>,
}

impl<'a> Request<'a> {
    /// Parse the action body; caller verifies actual management protection.
    /// # Errors
    /// Wrong action, missing/duplicate MLE or malformed fragment geometry.
    pub fn parse<'b>(body: &'a [u8], scratch: &'b mut [u8]) -> Result<Request<'b>>
    where
        'a: 'b,
    {
        let (&[category, action, dialog], ies) =
            body.split_first_chunk::<3>().ok_or(Error::Wire)?;
        if category != CATEGORY || action != REQUEST {
            return Err(Error::Wire);
        }
        Ok(Request {
            dialog,
            element: Element::find(ies, scratch)?.ok_or(Error::Wire)?,
        })
    }
}

/// Exact response status set, including rejected links and borrowed group keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Response<'a> {
    /// Original dialog token.
    pub dialog: u8,
    /// Raw status code per requested link; None for unrequested links.
    pub status: [Option<u16>; super::LINK_COUNT],
    /// Original group key data, interpreted only by existing key owner.
    pub group_keys: Option<&'a [u8]>,
    /// Remaining response data.
    pub extra: &'a [u8],
}

impl<'a> Response<'a> {
    /// Parse exactly one status for every requested change; successful
    /// additions require the length-prefixed group key data field.
    /// # Errors
    /// Wrong action, invalid mask, duplicate/missing status or truncation.
    pub fn parse(body: &'a [u8], add: u16, remove: u16) -> Result<Self> {
        let (&[category, action, dialog, count], rest) =
            body.split_first_chunk::<4>().ok_or(Error::Wire)?;
        let mut missing = add | remove;
        if category != CATEGORY
            || action != RESPONSE
            || missing == 0
            || missing & !LINK_MASK != 0
            || add & remove != 0
        {
            return Err(Error::Wire);
        }
        let (duples, mut extra) = rest
            .split_at_checked(usize::from(count) * 3)
            .ok_or(Error::Wire)?;
        let mut status = [None; super::LINK_COUNT];
        let mut added = false;
        for &[info, lo, hi] in duples.as_chunks::<3>().0 {
            let id = info & 15;
            let bit = 1 << id;
            if missing & bit == 0 {
                return Err(Error::Wire);
            }
            missing &= !bit;
            let value = u16::from_le_bytes([lo, hi]);
            status[usize::from(id)] = Some(value);
            added |= value == 0 && add & bit != 0;
        }
        if missing != 0 {
            return Err(Error::Wire);
        }
        let group_keys = if added {
            let (&len, rest) = extra.split_first().ok_or(Error::Wire)?;
            let (keys, tail) = rest.split_at_checked(usize::from(len)).ok_or(Error::Wire)?;
            extra = tail;
            Some(keys)
        } else {
            None
        };
        Ok(Self {
            dialog,
            status,
            group_keys,
            extra,
        })
    }
}

/// Pinned cfg80211 userspace association-MLO-reconfiguration command number.
/// Generic netlink dispatch is owned by cfg80211, not this module.
pub const NL80211_ASSOC_MLO_RECONF: u8 = 156;

/// Validate the original cfg80211 association-reconfiguration link masks.
///
/// Reserved IEEE link number 15 is never valid. The caller still checks
/// connection ownership, role, exact inventory identities and survivors.
#[must_use = "reject invalid add and remove masks before allocation"]
pub const fn change_masks_ok(valid: u16, add: u16, remove: u16) -> bool {
    (valid | add | remove) & !LINK_MASK == 0
        && add & remove == 0
        && add | remove != 0
        && valid & add == 0
        && valid & remove == remove
}
