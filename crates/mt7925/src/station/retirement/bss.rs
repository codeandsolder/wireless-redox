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

/// Observed local cleanup prerequisites for an original inactive BSS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BssObservation {
    /// Local BSS and MLD records no longer retain the original BSS.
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

const fn recovery_fault(fault: firmware::RecoveryFault) -> BssObservation {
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
