// SPDX-License-Identifier: GPL-2.0-only
//! Apply AP removal observations to a fresh probe-response IE stream.
//!
//! The frontend owns frame construction and the original active AP links.
//! This operation changes only the already-advertised timer fields and
//! never infers an absent observation, deadline, or hardware retirement.

use super::{Element, Located, Operation, Profile, locate};
use crate::{
    link_reconfiguration::{Error, Result},
    mlme::topology::{Address, LINK_COUNT, Scratch},
};

/// A countdown for one original AP link, in the advertised IEEE namespace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timer {
    /// Local AP MLD identity.
    pub mld: Address,
    /// IEEE link identifier, not a hardware-link ID.
    pub link: u8,
    /// Local address of that AP link.
    pub address: Address,
    /// Original observed remaining TBTTs.
    pub count: u16,
}

#[derive(Clone, Copy, Debug)]
struct Patch {
    offsets: [usize; 2],
    bytes: [u8; 2],
}

fn timer_patch(
    location: Located<'_>,
    logical_len: usize,
    profile: Profile<'_>,
    suffix: usize,
    timer: Timer,
) -> Result<Option<Patch>> {
    if profile.operation != Operation::ApRemoval
        || profile
            .address
            .is_some_and(|address| address != timer.address)
    {
        return Err(Error::Stale);
    }
    if profile.timer.is_none() {
        // An omitted timer already expresses immediate removal. A
        // nonzero observation cannot be represented without changing
        // the IE geometry; the original frontend must construct it.
        return if timer.count == 0 {
            Ok(None)
        } else {
            Err(Error::Wire)
        };
    }
    // Per-STA control (2), info length (1), optional MAC (6), then
    // the two timer bytes. The field is wholly in the first nested
    // fragment but may straddle an outer fragmentation boundary.
    let index = logical_len - suffix + 3 + usize::from(profile.address.is_some()) * 6;
    Ok(Some(Patch {
        offsets: [
            location.wire_offset(index)?,
            location.wire_offset(index + 1)?,
        ],
        bytes: timer.count.to_le_bytes(),
    }))
}

fn patches(
    ies: &[u8],
    mld: Address,
    timers: &[Timer],
    scratch: Scratch<'_>,
) -> Result<[Option<Patch>; LINK_COUNT]> {
    let mut pending = 0u16;
    for timer in timers {
        if timer.mld != mld || usize::from(timer.link) >= LINK_COUNT {
            return Err(Error::Stale);
        }
        let bit = 1u16 << timer.link;
        if pending & bit != 0 {
            return Err(Error::Wire);
        }
        pending |= bit;
    }
    let location = locate(ies)?.ok_or(Error::Wire)?;
    let logical = location.logical(scratch.multi_link)?;
    let element = Element::parse(logical)?;
    if element.common.mld.is_some_and(|address| address != mld) {
        return Err(Error::Stale);
    }
    let mut profiles = element.profiles();
    let mut output = [None; LINK_COUNT];
    while let Some((profile, suffix)) = profiles.read_located(scratch.profile)? {
        let bit = 1u16 << profile.link;
        if pending & bit == 0 {
            continue;
        }
        let timer = timers
            .iter()
            .find(|timer| timer.link == profile.link)
            .ok_or(Error::Wire)?;
        output[usize::from(profile.link)] =
            timer_patch(location, logical.len(), profile, suffix, *timer)?;
        pending &= !bit;
    }
    if pending != 0 {
        return Err(Error::Wire);
    }
    Ok(output)
}

/// Update only specified original removal timer fields, preserving every
/// other byte, including unrelated profiles, IEs and fragment headers.
///
/// The caller constructs and owns the probe response and serializes
/// the original MLD/AP owners. An empty observation set is a no-op.
/// Timers are applied atomically after validating the complete stream,
/// including fragmented MLEs and nested profiles. Unspecified countdowns
/// are not synthesized; their original template fields remain unchanged.
/// The caller must omit or rebuild an unqualified advertisement if that
/// original field is no longer valid.
///
/// # Errors
/// Malformed/duplicate element or profile, missing requested profile,
/// inconsistent MLD/link identity, nonzero count without timer field,
/// or insufficient caller scratch. On failure the IE stream is unchanged.
pub fn apply(ies: &mut [u8], mld: Address, timers: &[Timer], scratch: Scratch<'_>) -> Result<()> {
    if timers.is_empty() {
        return Ok(());
    }
    for patch in patches(ies, mld, timers, scratch)?.into_iter().flatten() {
        for (offset, byte) in patch.offsets.into_iter().zip(patch.bytes) {
            ies[offset] = byte;
        }
    }
    Ok(())
}
