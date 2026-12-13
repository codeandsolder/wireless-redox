// SPDX-License-Identifier: GPL-2.0-only
//! Qualified BSS-local and MLD cleanup observations, not an event fence.

use super::Layout;
use crate::firmware;
use crate::station::BSS_COUNT;

const GUARDS: [(u32, u32); 6] = [
    (0x0221_bf44, 2),
    (0x0221_bf48, 0xe009_2f2e),
    (0x0221_9738, 0),
    (0x0221_973c, 0xe009_29fc),
    (0x0221_9740, 0x1a),
    (0x0221_9744, 0xe009_1d5e),
];
const BSS_TABLE: u32 = 0x0221_2904;
const BSS_STRIDE: u32 = 0x10c;
const GROUP_TABLE: u32 = 0x0223_2588;
const GROUP_BASE: u32 = 0x0223_0fd0;
const GROUP_STRIDE: u32 = 14;
const GROUP_COUNT: u32 = 4;

/// Observed cleanup prerequisites for an original BSS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BssObservation {
    /// The particular observed reference positions no longer retain the BSS.
    Clean,
    /// Original state or a group reference remains, or the snapshot changed.
    Pending,
    /// Live dispatch or pointer layout differs from the qualified image.
    LayoutMismatch,
    /// Firmware recovery invalidates the original runtime owner.
    Recovery,
    /// A required register returned the unavailable sentinel.
    Unavailable,
    /// The BSS index is outside the host-controlled firmware slots.
    InvalidBss,
}

fn guard<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    address: u32,
    expected: u32,
) -> Result<BssObservation, E> {
    Ok(match read(address)? {
        u32::MAX => BssObservation::Unavailable,
        actual if actual == expected => BssObservation::Clean,
        _ => BssObservation::LayoutMismatch,
    })
}

fn local<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    bss: u8,
    base: u32,
) -> Result<BssObservation, E> {
    let identity = read(base)?;
    let next = read(base + 0xc)?;
    let previous = read(base + 0x10)?;
    let count = read(base + 0x14)?;
    let active = read(base + 0x18)?;
    // All four MLD bytes being ff is a valid retired state, not a bus error.
    let mld = read(base + 0x104)?;
    if [identity, next, previous, count, active].contains(&u32::MAX) {
        return Ok(BssObservation::Unavailable);
    }
    Ok(if identity.to_le_bytes()[0] != bss {
        BssObservation::LayoutMismatch
    } else if active.to_le_bytes()[0] == 0
        && next == base + 0xc
        && previous == base + 0xc
        && count == 0
        && mld == u32::MAX
    {
        BssObservation::Clean
    } else {
        BssObservation::Pending
    })
}

fn group<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    bss: u8,
    base: u32,
) -> Result<BssObservation, E> {
    // The packed group records are 14 bytes apart. Read the count at
    // +7 and the three BSS indices at +8..+10 through aligned words.
    let start = base + 7;
    let low = read(start & !3)?;
    let high = read((start & !3) + 4)?;
    let bytes = ((u64::from(low) | (u64::from(high) << 32)) >> ((start & 3) * 8)).to_le_bytes();
    let members = &bytes[1..4];
    if bytes[0] == u8::MAX {
        return Ok(BssObservation::Unavailable);
    }
    let count = members.iter().filter(|&&member| member != u8::MAX).count();
    Ok(
        if count == usize::from(bytes[0])
            && members
                .iter()
                .all(|&member| member == u8::MAX || member <= BSS_COUNT)
            && !members.contains(&bss)
        {
            BssObservation::Clean
        } else {
            BssObservation::Pending
        },
    )
}

pub(super) const fn recovery_fault(fault: firmware::RecoveryFault) -> BssObservation {
    match fault {
        firmware::RecoveryFault::LayoutMismatch => BssObservation::LayoutMismatch,
        firmware::RecoveryFault::Unavailable => BssObservation::Unavailable,
        firmware::RecoveryFault::Active => BssObservation::Recovery,
    }
}

impl Layout {
    /// Verify that the inactive BASIC handler cleared local state, list
    /// ownership and all original MLD membership references.
    ///
    /// The caller retains the original BSS and excludes its reallocation.
    /// This does not observe dynamic scheduler references or guarantee
    /// retirement of already published RX, TX-status or CNM events.
    ///
    /// # Errors
    /// A physical register access failed.
    pub fn observe_bss<E>(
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
        let result = self.observe_bss_inner(bss, &mut read)?;
        if let Some(fault) = firmware::observe_recovery(&mut read)? {
            return Ok(recovery_fault(fault));
        }
        Ok(result)
    }

    fn observe_bss_inner<E>(
        self,
        bss: u8,
        read: &mut impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<BssObservation, E> {
        let base = self.bss_base + u32::from(bss) * BSS_STRIDE;
        // Never follow unqualified firmware pointers. Check the original
        // command/tag dispatch, all four group slots and the BSS table.
        for _ in 0..2 {
            for (address, expected) in GUARDS {
                let observation = guard(read, address, expected)?;
                if observation != BssObservation::Clean {
                    return Ok(observation);
                }
            }
            let observation = guard(read, BSS_TABLE + u32::from(bss) * 4, base)?;
            if observation != BssObservation::Clean {
                return Ok(observation);
            }
            let observation = local(read, bss, base)?;
            if observation != BssObservation::Clean {
                return Ok(observation);
            }
            for index in 0..GROUP_COUNT {
                let address = GROUP_BASE + index * GROUP_STRIDE;
                let observation = guard(read, GROUP_TABLE + index * 4, address)?;
                if observation != BssObservation::Clean {
                    return Ok(observation);
                }
                let observation = group(read, bss, address)?;
                if observation != BssObservation::Clean {
                    return Ok(observation);
                }
            }
        }
        Ok(BssObservation::Clean)
    }
}

// PM_DISABLE tag 27 calls e0048254, which cancels these embedded
// timers through e0028e58/e0028ddc. The callback and argument remain
// installed after cancellation; they are layout guards, not owners.
const PM_GUARDS: [(u32, u32); 3] = [
    (0x0221_97d0, 0x1b),
    (0x0221_97d4, 0xe00a_2796),
    (0x0223_0e98, 0xfedc_ba98),
];
const PM_PRIVATE_BASE: u32 = 0x0223_1548;
const PM_PRIVATE_STRIDE: u32 = 0x340;
const BSS_TIMERS: [(u32, u32); 3] = [
    (0x48, 0xe005_23c4),
    (0x68, 0xe004_ab86),
    (0x88, 0xe004_a976),
];
const PRIVATE_TIMERS: [(u32, u32); 9] = [
    (0x94, 0xe00a_05a6),
    (0xb0, 0xe00a_0576),
    (0xfc, 0xe004_bad8),
    (0x118, 0xe004_a1f6),
    (0x1ec, 0xe004_b9de),
    (0x208, 0xe004_b85a),
    (0x224, 0xe003_87be),
    (0x240, 0xe004_ab2e),
    (0x2c8, 0xe004_b72a),
];

pub(super) const fn timer_observation(timer: firmware::TimerDispatch) -> BssObservation {
    match timer {
        firmware::TimerDispatch::Idle => BssObservation::Clean,
        firmware::TimerDispatch::Active => BssObservation::Pending,
        firmware::TimerDispatch::LayoutMismatch => BssObservation::LayoutMismatch,
        firmware::TimerDispatch::Unavailable => BssObservation::Unavailable,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct TimerLinks {
    pub next: u32,
    pub previous: u32,
    pub marker: u32,
}

impl TimerLinks {
    pub(super) const fn cancelled(self) -> bool {
        self.next == 0 && self.previous == 0 && self.marker == 0x0123_4567
    }
}

// Read the same firmware timer object layout for every embedded owner.
pub(super) fn timer_links<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    address: u32,
    owner: u32,
    callback: u32,
) -> Result<Result<TimerLinks, BssObservation>, E> {
    let next = read(address)?;
    let previous = read(address + 4)?;
    let marker = read(address + 8)?;
    let argument = read(address + 0x14)?;
    let actual_callback = read(address + 0x18)?;
    Ok(
        if [next, previous, marker, argument, actual_callback].contains(&u32::MAX) {
            Err(BssObservation::Unavailable)
        } else if argument != owner || actual_callback != callback {
            Err(BssObservation::LayoutMismatch)
        } else {
            Ok(TimerLinks {
                next,
                previous,
                marker,
            })
        },
    )
}

fn pm_timer<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    address: u32,
    bss: u32,
    callback: u32,
) -> Result<BssObservation, E> {
    Ok(match timer_links(read, address, bss, callback)? {
        Err(observation) => observation,
        Ok(links) if links.cancelled() => BssObservation::Clean,
        Ok(_) => BssObservation::Pending,
    })
}

impl Layout {
    /// Observe the known BSS-local PM timer owners after `PM_DISABLE`.
    ///
    /// The caller retains the original BSS and its acknowledged disable.
    /// Two complete recovery-bracketed observations require every known
    /// embedded timer to be unlinked with its cancelled marker, bracketed
    /// by idle WM timer-dispatch observations. This checks the synchronous
    /// callback execution context, not other deferred work or event visibility.
    ///
    /// # Errors
    /// A physical register access failed.
    pub fn observe_bss_power<E>(
        self,
        bss: u8,
        mut read: impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<BssObservation, E> {
        if bss >= BSS_COUNT {
            return Ok(BssObservation::InvalidBss);
        }
        let base = self.bss_base + u32::from(bss) * BSS_STRIDE;
        let private = PM_PRIVATE_BASE + u32::from(bss) * PM_PRIVATE_STRIDE;
        for _ in 0..2 {
            if let Some(fault) = firmware::observe_recovery(&mut read)? {
                return Ok(recovery_fault(fault));
            }
            for (address, expected) in GUARDS.into_iter().chain(PM_GUARDS).chain([
                (BSS_TABLE + u32::from(bss) * 4, base),
                (base + 0x3c, private),
            ]) {
                let observed = guard(&mut read, address, expected)?;
                if observed != BssObservation::Clean {
                    return Ok(observed);
                }
            }
            let timer = timer_observation(firmware::observe_timer_dispatch(&mut read)?);
            if timer != BssObservation::Clean {
                return Ok(timer);
            }
            for (address, callback) in BSS_TIMERS
                .into_iter()
                .map(|(offset, callback)| (base + offset, callback))
                .chain(
                    PRIVATE_TIMERS
                        .into_iter()
                        .map(|(offset, callback)| (private + offset, callback)),
                )
            {
                let observed = pm_timer(&mut read, address, base, callback)?;
                if observed != BssObservation::Clean {
                    return Ok(observed);
                }
            }
            let observed = guard(&mut read, base + 0x3c, private)?;
            if observed != BssObservation::Clean {
                return Ok(observed);
            }
            let timer = timer_observation(firmware::observe_timer_dispatch(&mut read)?);
            if let Some(fault) = firmware::observe_recovery(&mut read)? {
                return Ok(recovery_fault(fault));
            }
            if timer != BssObservation::Clean {
                return Ok(timer);
            }
        }
        Ok(BssObservation::Clean)
    }
}
