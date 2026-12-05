// SPDX-License-Identifier: GPL-2.0-only
//! Compact allocation-local hints; external incarnation identifiers are separate.

use core::num::NonZeroU32;

use super::{Error, LINK_COUNT, LinkNumber};

/// One-based so an optional slot occupies the same four bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Slot(NonZeroU32);

impl Slot {
    pub(super) fn new(index: usize) -> Result<Self, Error> {
        u32::try_from(index)
            .ok()
            .and_then(|n| n.checked_add(1))
            .and_then(NonZeroU32::new)
            .map(Self)
            .ok_or(Error::Storage)
    }

    pub(super) const fn index(self) -> usize {
        (self.0.get() - 1) as usize
    }
}

pub(super) const fn number_slot(number: LinkNumber) -> Option<usize> {
    match number {
        LinkNumber::Legacy => Some(LINK_COUNT as usize),
        LinkNumber::Mld(n) if n < LINK_COUNT => Some(n as usize),
        LinkNumber::Mld(_) => None,
    }
}

/// Each parent owns exactly one reservation per possible link number.
pub(super) type Children = [Option<Slot>; LINK_COUNT as usize + 1];

use super::{Link, WiphyId};

/// Rebuild a transient chain of channel-owning links, grouped by the exact
/// 64-bit regulatory context identity. Four-bit radix passes use only the
/// differing digits; no allocation, recursion or second persistent index.
/// The chain is shared by the logical and all physical admission checks.
pub(super) fn sort_contexts(
    links: &mut [Option<Link>],
    wiphy: WiphyId,
    projected: bool,
) -> Result<Option<Slot>, Error> {
    let mut head = None;
    let mut common = None;
    let mut differing = 0;
    for link in links.iter_mut().flatten() {
        if link.id.interface.wiphy != wiphy {
            continue;
        }
        let Some(channel) = link.effective(projected).channel else {
            continue;
        };
        let key = channel.context.get();
        differing |= key ^ *common.get_or_insert(key);
        link.next_context = head;
        head = Some(link.id.slot);
    }
    for shift in (0..64).step_by(4) {
        if (differing >> shift).trailing_zeros() >= 4 {
            continue;
        }
        head = radix_pass(links, head, projected, shift)?;
    }
    Ok(head)
}

fn radix_pass(
    links: &mut [Option<Link>],
    mut head: Option<Slot>,
    projected: bool,
    shift: u32,
) -> Result<Option<Slot>, Error> {
    let mut heads = [None; 16];
    let mut tails: [Option<Slot>; 16] = [None; 16];
    while let Some(slot) = head {
        let link = links[slot.index()].as_mut().ok_or(Error::Stale)?;
        head = link.next_context.take();
        let key = link
            .effective(projected)
            .channel
            .ok_or(Error::State)?
            .context
            .get();
        let bucket = ((key >> shift) & 15) as usize;
        if let Some(tail) = tails[bucket] {
            links[tail.index()]
                .as_mut()
                .ok_or(Error::Stale)?
                .next_context = Some(slot);
        } else {
            heads[bucket] = Some(slot);
        }
        tails[bucket] = Some(slot);
    }
    let mut result = None;
    let mut tail: Option<Slot> = None;
    for (first, last) in heads.into_iter().zip(tails) {
        if let Some(first) = first {
            if let Some(previous) = tail {
                links[previous.index()]
                    .as_mut()
                    .ok_or(Error::Stale)?
                    .next_context = Some(first);
            } else {
                result = Some(first);
            }
            tail = last;
        }
    }
    Ok(result)
}
