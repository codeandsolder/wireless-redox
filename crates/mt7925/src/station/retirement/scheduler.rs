// SPDX-License-Identifier: GPL-2.0-only
//! Qualified CNM scheduler membership observations, not an event fence.

use super::{
    BssObservation, Layout,
    bss::{TimerLinks, recovery_fault, timer_links, timer_observation},
};
use crate::{firmware, station::BSS_COUNT};

mod group;

const GUARDS: [(u32, u32); 8] = [
    (0x0221_bf44, 2),
    (0x0221_bf48, 0xe009_2f2e),
    (0x0221_9738, 0),
    (0x0221_973c, 0xe009_29fc),
    (0x0221_9740, 0x1a),
    (0x0221_9744, 0xe009_1d5e),
    (0x0221_4390, 0xe002_6dc2),
    (0x0221_4398, 0xe002_6dd8),
];
const RADIO_LIST: u32 = 0x2ac;
const RADIO_NODES: [u32; 3] = [0x6c, 0x12c, 0x1ec];
const REQUEST_LISTS: [u32; 2] = [0x0225_e020, 0x0225_e054];
// ROM queue 0 and the CNM state machine's secondary deferred list.
// The ROM detaches a message before calling its handler, which may
// insert it into the second list (e00441ee..e0044208).
const DEFERRED_HEADS: [u32; 2] = [0x0221_16ec, 0x0224_9d34];
// Original ROM table initialization and all six CNM state handlers.
// Mixed-kind deferred messages can operate on global station/scan
// state, so an unrelated BSS selector is not a quiescence predicate.
const DEFERRED_GUARDS: [(u32, u32); 9] = [
    (0x0221_1330, 0x0222_c5e4),
    (0x0221_132c, 0x22),
    (0x0221_128c, 0x21),
    (0x0221_5e8c, 0xe004_516e),
    (0x0221_5e98, 0xe004_50b6),
    (0x0221_5ea4, 0xe004_4f84),
    (0x0221_5eb0, 0xe004_4ea6),
    (0x0221_5ebc, 0xe004_4d94),
    (0x0221_5ec8, 0xe004_4c02),
];
const FIXED_VECTOR: u32 = 0x0225_e614;
const ROW_BASE: u32 = 0x0225_ec7c;
const ROW_STRIDE: u32 = 0x2c;
const SRAM_START: u32 = 0x0220_0000;
const SRAM_END: u32 = 0x0227_0000;

// Limit MMIO work for the heap-backed request lists. Exceeding the
// observation budget is not evidence that the target is absent.
const REQUEST_BUDGET: u32 = 16;

fn guards<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    roots: [u32; 2],
) -> Result<BssObservation, E> {
    for (address, expected) in GUARDS
        .into_iter()
        .chain([0x0223_0104, 0x0223_0108].into_iter().zip(roots))
        .chain(DEFERRED_GUARDS)
        .chain(group::guards())
    {
        match read(address)? {
            u32::MAX => return Ok(BssObservation::Unavailable),
            word if word != expected => return Ok(BssObservation::LayoutMismatch),
            _ => {}
        }
    }
    Ok(BssObservation::Clean)
}

fn valid_node(address: u32, radio: Option<u32>) -> bool {
    if let Some(root) = radio {
        return RADIO_NODES.iter().any(|offset| address == root + offset);
    }
    address.is_multiple_of(4) && (SRAM_START..=SRAM_END - 0x38).contains(&address)
}

fn node_membership(bss: u8, radio: bool, vector: u32, count: u32) -> bool {
    let selectors = vector.to_le_bytes();
    if radio {
        // e009637c walks bytes +0xc through +0xc+count-1. The
        // count itself occupies byte +0x10.
        let count = usize::from(count.to_le_bytes()[0]);
        return selectors.get(..count).is_some_and(|members| {
            !members.is_empty()
                && members
                    .iter()
                    .all(|&member| member <= BSS_COUNT && member != bss)
        });
    }
    // e0096710 and e00967aa resolve the BSS using byte +0xc.
    // e00669ae collects the BSSes sharing a token at +0xd.
    // The global lists and radio-root lists contain the same
    // request layout (e0068944 copies all 0x38 bytes).
    let selector = selectors[0];
    selector <= BSS_COUNT && selector != bss
}

fn head<E>(read: &mut impl FnMut(u32) -> Result<u32, E>, address: u32) -> Result<[u32; 3], E> {
    Ok([read(address)?, read(address + 4)?, read(address + 8)?])
}

// Observe the shared queues in the requested order. Mixed dispatch
// kinds are deliberately not interpreted as one BSS-local structure:
// e0046072 uses global BSS state and e003d2d0 walks all stations.
fn deferred_idle<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    heads: impl IntoIterator<Item = u32>,
) -> Result<BssObservation, E> {
    for sentinel in heads {
        let words = head(read, sentinel)?;
        if words.contains(&u32::MAX) {
            return Ok(BssObservation::Unavailable);
        }
        if words != [sentinel, sentinel, 0] {
            return Ok(BssObservation::Pending);
        }
    }
    Ok(BssObservation::Clean)
}

fn node<E>(read: &mut impl FnMut(u32) -> Result<u32, E>, address: u32) -> Result<[u32; 4], E> {
    Ok([
        read(address)?,
        read(address + 4)?,
        read(address + 12)?,
        read(address + 16)?,
    ])
}

fn list<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    bss: u8,
    sentinel: u32,
    radio: Option<u32>,
) -> Result<BssObservation, E> {
    let original = head(read, sentinel)?;
    let [mut next, tail, count] = original;
    if original.contains(&u32::MAX) {
        return Ok(BssObservation::Unavailable);
    }
    let budget = if radio.is_some() { 3 } else { REQUEST_BUDGET };
    if count > budget {
        return Ok(BssObservation::Pending);
    }
    let mut previous = sentinel;
    for _ in 0..count {
        if next == sentinel || !valid_node(next, radio) {
            return Ok(BssObservation::Pending);
        }
        let words = node(read, next)?;
        let [following, preceding, vector, members] = words;
        if [following, preceding, members].contains(&u32::MAX) {
            return Ok(BssObservation::Unavailable);
        }
        if preceding != previous
            || following == next
            || !node_membership(bss, radio.is_some(), vector, members)
            || node(read, next)? != words
        {
            return Ok(BssObservation::Pending);
        }
        previous = next;
        next = following;
    }
    Ok(
        if next == sentinel && previous == tail && head(read, sentinel)? == original {
            BssObservation::Clean
        } else {
            BssObservation::Pending
        },
    )
}

fn armed_timer(links: TimerLinks, address: u32) -> bool {
    links.marker == 0x89ab_cdef
        && [links.next, links.previous].into_iter().all(|link| {
            link != address && link.is_multiple_of(4) && (SRAM_START..SRAM_END).contains(&link)
        })
}

fn member_vector<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    bss: u8,
    node: u32,
) -> Result<BssObservation, E> {
    let vector = read(node + 0xc)?;
    let count = read(node + 0x10)?;
    if count == u32::MAX {
        return Ok(BssObservation::Unavailable);
    }
    Ok(
        if node_membership(bss, true, vector, count)
            && read(node + 0x10)? == count
            && read(node + 0xc)? == vector
        {
            BssObservation::Clean
        } else {
            BssObservation::Pending
        },
    )
}

// The six fixed membership nodes each own an embedded WM timer. The
// callback at e0067cc4 consumes its argument's +0xc BSS selectors and
// +0x10 count, independently of whether that node is still on a radio list.
fn member_timer<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    bss: u8,
    node: u32,
) -> Result<BssObservation, E> {
    let address = node + 0x2c;
    let original = match timer_links(read, address, node, 0xe006_7cc4)? {
        Ok(links) => links,
        Err(observation) => return Ok(observation),
    };
    let clean = if original.cancelled() {
        true
    } else if armed_timer(original, address) {
        let observation = member_vector(read, bss, node)?;
        if observation != BssObservation::Clean {
            return Ok(observation);
        }
        true
    } else {
        false
    };
    let repeated = match timer_links(read, address, node, 0xe006_7cc4)? {
        Ok(links) => links,
        Err(observation) => return Ok(observation),
    };
    Ok(if clean && repeated == original {
        BssObservation::Clean
    } else {
        BssObservation::Pending
    })
}

fn fixed<E>(read: &mut impl FnMut(u32) -> Result<u32, E>, bss: u8) -> Result<BssObservation, E> {
    let vector = read(FIXED_VECTOR)?;
    if vector == u32::MAX {
        return Ok(BssObservation::Unavailable);
    }
    if vector.to_le_bytes()[..3]
        .iter()
        .any(|&selector| selector == bss || (selector > BSS_COUNT && selector != u8::MAX))
    {
        return Ok(BssObservation::Pending);
    }
    for index in 0..=u32::from(BSS_COUNT) {
        let address = ROW_BASE + index * ROW_STRIDE;
        let identity = read(address)?;
        let state = read(address + 4)?;
        if [identity, state].contains(&u32::MAX) {
            return Ok(BssObservation::Unavailable);
        }
        let active = state.to_le_bytes()[0];
        let selector = identity.to_le_bytes()[0];
        if active > 1 || (active == 1 && (selector == bss || selector > BSS_COUNT)) {
            return Ok(BssObservation::Pending);
        }
    }
    Ok(BssObservation::Clean)
}

impl Layout {
    /// Observe retirement from both radio scheduler member lists,
    /// four channel-request lists (including both radio-root lists),
    /// six embedded member timers, two indexed scheduling queues,
    /// three fixed selectors, five fixed active rows and shared deferred
    /// queue idleness. The caller retains the original BSS and prevents reuse.
    ///
    /// The two recovery-bracketed observations check known firmware-owned
    /// references and both queues in forward/reverse order, with an idle
    /// WM timer dispatcher at each boundary. These observations cannot
    /// exclude a message detached before its handler runs, another producer
    /// or an event not yet visible to the host. They are not an event fence.
    ///
    /// # Errors
    /// A physical register access failed.
    pub fn observe_cnm_scheduler<E>(
        self,
        bss: u8,
        mut read: impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<BssObservation, E> {
        if bss >= BSS_COUNT {
            return Ok(BssObservation::InvalidBss);
        }
        if let Some(fault) = firmware::observe_recovery(&mut read)? {
            return Ok(recovery_fault(fault));
        }
        let result = self.observe_cnm_scheduler_inner(bss, &mut read)?;
        if let Some(fault) = firmware::observe_recovery(&mut read)? {
            return Ok(recovery_fault(fault));
        }
        Ok(result)
    }

    fn observe_cnm_scheduler_inner<E>(
        self,
        bss: u8,
        read: &mut impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<BssObservation, E> {
        for _ in 0..2 {
            let observation = guards(read, self.cnm_radio_roots)?;
            if observation != BssObservation::Clean {
                return Ok(observation);
            }
            let timer = timer_observation(firmware::observe_timer_dispatch(read)?);
            if timer != BssObservation::Clean {
                return Ok(timer);
            }
            let deferred = deferred_idle(read, DEFERRED_HEADS)?;
            if deferred != BssObservation::Clean {
                return Ok(deferred);
            }
            for root in self.cnm_radio_roots {
                let observation = list(read, bss, root + RADIO_LIST, Some(root))?;
                if observation != BssObservation::Clean {
                    return Ok(observation);
                }
                for offset in RADIO_NODES {
                    let observation = member_timer(read, bss, root + offset)?;
                    if observation != BssObservation::Clean {
                        return Ok(observation);
                    }
                }
            }
            let observation = group::observe(read, bss, self.cnm_radio_roots)?;
            if observation != BssObservation::Clean {
                return Ok(observation);
            }
            let observation = fixed(read, bss)?;
            if observation != BssObservation::Clean {
                return Ok(observation);
            }
            for sentinel in REQUEST_LISTS.into_iter().chain(self.cnm_radio_roots) {
                let observation = list(read, bss, sentinel, None)?;
                if observation != BssObservation::Clean {
                    return Ok(observation);
                }
            }
            let deferred = deferred_idle(read, DEFERRED_HEADS.into_iter().rev())?;
            if deferred != BssObservation::Clean {
                return Ok(deferred);
            }
            let timer = timer_observation(firmware::observe_timer_dispatch(read)?);
            if timer != BssObservation::Clean {
                return Ok(timer);
            }
        }
        guards(read, self.cnm_radio_roots)
    }
}
