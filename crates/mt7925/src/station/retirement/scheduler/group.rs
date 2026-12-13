// SPDX-License-Identifier: GPL-2.0-only
//! The independently indexed radio scheduling queues (not membership lists).

use super::{BssObservation, armed_timer, member_vector, valid_node};
use crate::station::retirement::bss::{TimerLinks, timer_links};

const BASE: u32 = 0x0225_e720;
const STRIDE: u32 = 0x290;
const SLOTS: usize = 30;
const INDEX: u32 = 0x1e8;
const COUNT: u32 = 0x208;
const TIMER: u32 = 0x210;
const DISPATCH: u32 = 0x0222_7494;

// e006c378..e006c3b0 indexes this original dispatch table using
// the active entry kind. Only 10/11/12 retain a direct member pointer;
// their enqueue sites e006c1fc, e006c2e0/ee and e006d064/72 copy it.
const HANDLERS: [u32; 15] = [
    0xe006_d0d8,
    0xe006_a952,
    0xe006_b8f2,
    0xe006_b018,
    0xe006_a8c8,
    0xe006_b75e,
    0xe006_a26a,
    0xe006_d25c,
    0xe006_a26e,
    0xe006_a1bc,
    0xe006_c046,
    0xe006_a156,
    0xe006_a124,
    0xe006_d118,
    0xe006_a01e,
];

#[derive(Clone, Copy, Eq, PartialEq)]
struct Header {
    active: u8,
    count: u32,
    indices: [u32; 8],
    callback: u32,
    timer: TimerLinks,
}

impl Header {
    fn read<E>(
        read: &mut impl FnMut(u32) -> Result<u32, E>,
        base: u32,
        radio: u32,
    ) -> Result<Result<Self, BssObservation>, E> {
        let active = read(base)?;
        let count = read(base + COUNT)?;
        let mut indices = [0; 8];
        for (i, address) in (base + INDEX..base + INDEX + 32).step_by(4).enumerate() {
            indices[i] = read(address)?;
        }
        let callback = read(base + TIMER + 0x18)?;
        if [active, count, callback].contains(&u32::MAX) || indices.contains(&u32::MAX) {
            return Ok(Err(BssObservation::Unavailable));
        }
        let (owner, expected) = match callback {
            0 => (0, 0),
            0xe006_c86c => (radio, 0xe006_c86c),
            _ => return Ok(Err(BssObservation::LayoutMismatch)),
        };
        let timer = match timer_links(read, base + TIMER, owner, expected)? {
            Ok(timer) => timer,
            Err(observation) => return Ok(Err(observation)),
        };
        Ok(Ok(Self {
            active: active.to_le_bytes()[0],
            count,
            indices,
            callback,
            timer,
        }))
    }

    const fn slot(&self, position: usize) -> u8 {
        self.indices[position / 4].to_le_bytes()[position % 4]
    }

    fn valid(&self, base: u32) -> bool {
        if self.callback == 0 {
            // The original archive and live single-link captures contain
            // never-initialized queues. The enable path initializes the
            // timer, count and full slot permutation before normal use.
            return self.active == 0
                && self.count == 0
                && self.indices == [0; 8]
                && self.timer
                    == (TimerLinks {
                        next: 0,
                        previous: 0,
                        marker: 0,
                    });
        }
        if self.active > 1
            || self.count > 30
            || !(self.timer.cancelled() || armed_timer(self.timer, base + TIMER))
        {
            return false;
        }
        let mut seen = 0_u32;
        // The entire 30-byte permutation is initialized once and updated
        // by insertion/removal; inactive entries may retain stale data.
        for position in 0..SLOTS {
            let slot = self.slot(position);
            if slot >= 30 || seen & (1 << slot) != 0 {
                return false;
            }
            seen |= 1 << slot;
        }
        true
    }
}

fn entry<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    bss: u8,
    root: u32,
    address: u32,
) -> Result<BssObservation, E> {
    let kind = read(address)?;
    if kind == u32::MAX {
        return Ok(BssObservation::Unavailable);
    }
    if kind >= 15 {
        return Ok(BssObservation::Pending);
    }
    // Other kinds carry time/radio scheduling parameters or do not use
    // this field. Do not reinterpret those scalars as station pointers.
    if matches!(kind, 10..=12) {
        let member = read(address + 12)?;
        if member == u32::MAX {
            return Ok(BssObservation::Unavailable);
        }
        // 10/11 explicitly handle null; 12 dereferences unconditionally.
        if member != 0 || kind == 12 {
            if !valid_node(member, Some(root)) {
                return Ok(BssObservation::Pending);
            }
            let observation = member_vector(read, bss, member)?;
            if observation != BssObservation::Clean {
                return Ok(observation);
            }
        }
        if read(address + 12)? != member {
            return Ok(BssObservation::Pending);
        }
    }
    Ok(if read(address)? == kind {
        BssObservation::Clean
    } else {
        BssObservation::Pending
    })
}

fn queue<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    bss: u8,
    radio: u32,
    root: u32,
) -> Result<BssObservation, E> {
    let base = BASE + radio * STRIDE;
    let original = match Header::read(read, base, radio)? {
        Ok(header) => header,
        Err(observation) => return Ok(observation),
    };
    if !original.valid(base) {
        return Ok(BssObservation::Pending);
    }
    for position in 0..original.count as usize {
        let address = base + 8 + u32::from(original.slot(position)) * 16;
        let observation = entry(read, bss, root, address)?;
        if observation != BssObservation::Clean {
            return Ok(observation);
        }
    }
    Ok(match Header::read(read, base, radio)? {
        Err(observation) => observation,
        Ok(repeated) if repeated == original => BssObservation::Clean,
        Ok(_) => BssObservation::Pending,
    })
}

pub(super) fn guards() -> impl Iterator<Item = (u32, u32)> {
    (DISPATCH..DISPATCH + 60).step_by(4).zip(HANDLERS)
}

pub(super) fn observe<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    bss: u8,
    roots: [u32; 2],
) -> Result<BssObservation, E> {
    for (radio, root) in (0..2).zip(roots) {
        let observation = queue(read, bss, radio, root)?;
        if observation != BssObservation::Clean {
            return Ok(observation);
        }
    }
    Ok(BssObservation::Clean)
}
