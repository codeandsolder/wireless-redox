// SPDX-License-Identifier: GPL-2.0-only
use std::collections::BTreeMap;
use wireless_mt7925::{
    board_policy::Digests,
    station::retirement::{BssObservation, Layout},
};
#[path = "support/recovery_guard.rs"]
mod recovery_guard;
#[path = "support/timer_dispatch_guard.rs"]
mod timer_dispatch_guard;

// These words were independently qualified by the physical sampler.
fn dispatch(address: u32) -> Option<u32> {
    match address {
        0x0221_bf44 => Some(2),
        0x0221_bf48 => Some(0xe009_2f2e),
        0x0221_9738 => Some(0),
        0x0221_973c => Some(0xe009_29fc),
        0x0221_9740 => Some(0x1a),
        0x0221_9744 => Some(0xe009_1d5e),
        0x0221_97d0 => Some(0x1b),
        0x0221_97d4 => Some(0xe00a_2796),
        0x0223_0e98 => Some(0xfedc_ba98),
        _ => timer_dispatch_guard::read(address).or_else(|| recovery_guard::read(address)),
    }
}

fn hex(word: Option<&str>) -> Result<u32, ()> {
    u32::from_str_radix(word.ok_or(())?, 16).map_err(|_| ())
}

fn idle() -> Result<[BTreeMap<u32, u32>; 4], ()> {
    let mut maps = std::array::from_fn(|_| BTreeMap::new());
    for line in include_str!("fixtures/bss-pm-idle-wyse.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
    {
        let mut words = line.split_whitespace();
        let bss: usize = words.next().ok_or(())?.parse().map_err(|_| ())?;
        let a = hex(words.next())?;
        let v = hex(words.next())?;
        assert_eq!(maps[bss].insert(a, v), None);
    }
    Ok(maps)
}

#[test]
fn actual_armed_bss_timer_retires_at_pm_disable() -> Result<(), ()> {
    let layout = Layout::qualify(Digests::WYSE).ok_or(())?;
    let mut phases = [
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
    ];
    for line in include_str!("fixtures/bss-pm-timers-wyse.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
    {
        let mut words = line.split_whitespace();
        let address = hex(words.next())?;
        for phase in &mut phases {
            assert_eq!(phase.insert(address, hex(words.next())?), None);
        }
    }
    for (phase, expected) in phases.iter().zip([
        BssObservation::Pending,
        BssObservation::Clean,
        BssObservation::Clean,
        BssObservation::Clean,
    ]) {
        assert_eq!(
            layout.observe_bss_power(0, |a| {
                phase
                    .get(&a)
                    .copied()
                    .or_else(|| {
                        if a == 0x0221_2904 {
                            Some(0x0223_1008)
                        } else {
                            dispatch(a)
                        }
                    })
                    .ok_or(())
            })?,
            expected
        );
    }
    Ok(())
}

#[test]
fn every_embedded_timer_blocks_only_its_original_bss() -> Result<(), ()> {
    let layout = Layout::qualify(Digests::WYSE).ok_or(())?;
    let maps = idle()?;
    for (index, registers) in maps.iter().enumerate() {
        let bss = u8::try_from(index).map_err(|_| ())?;
        let sample = |a| registers.get(&a).copied().or_else(|| dispatch(a)).ok_or(());
        assert_eq!(
            layout.observe_bss_power(bss, sample)?,
            BssObservation::Clean
        );
        // Actual inactive state words identify the captured timer records.
        // Independently retain a link, leave the armed marker set, or
        // change the callback identity, and verify retirement is denied.
        let timers: Vec<_> = registers
            .iter()
            .filter_map(|(&a, &v)| (v == 0x0123_4567).then_some(a - 8))
            .collect();
        assert_eq!(timers.len(), 12);
        for timer in timers {
            for (address, value, expected) in [
                (timer, 0x0223_0e8c, BssObservation::Pending),
                (timer + 4, 0x0223_0e8c, BssObservation::Pending),
                (timer + 8, 0x89ab_cdef, BssObservation::Pending),
                (timer + 0x14, 0, BssObservation::LayoutMismatch),
                (timer + 0x18, 0, BssObservation::LayoutMismatch),
                (timer, u32::MAX, BssObservation::Unavailable),
            ] {
                assert_eq!(
                    layout.observe_bss_power(bss, |a| if a == address {
                        Ok(value)
                    } else {
                        sample(a)
                    })?,
                    expected
                );
                let other = (index + 1) % maps.len();
                assert_eq!(
                    layout.observe_bss_power(u8::try_from(other).map_err(|_| ())?, |a| {
                        if a == address {
                            Ok(value)
                        } else {
                            maps[other]
                                .get(&a)
                                .copied()
                                .or_else(|| dispatch(a))
                                .ok_or(())
                        }
                    })?,
                    BssObservation::Clean
                );
            }
        }
        let mut seen = 0;
        assert_eq!(
            layout.observe_bss_power(bss, |a| {
                if a == 0x0223_009c {
                    seen += 1;
                    if seen == 4 {
                        return Ok(1);
                    }
                }
                sample(a)
            })?,
            BssObservation::Recovery
        );
    }
    assert_eq!(
        layout.observe_bss_power(4, |_| Err::<u32, _>(())),
        Ok(BssObservation::InvalidBss)
    );
    Ok(())
}

#[test]
fn active_timer_dispatch_prevents_bss_reuse_even_with_retired_nodes() -> Result<(), ()> {
    let layout = Layout::qualify(Digests::WYSE).ok_or(())?;
    let maps = idle()?;
    let sample = |a| maps[0].get(&a).copied().or_else(|| dispatch(a)).ok_or(());
    // Captured busy/idle values. Unrelated neighbor bytes are deliberately
    // nonzero in the second clean case.
    for (word, expected) in [
        (0x0000_0100, BssObservation::Pending),
        (0, BssObservation::Clean),
        (0x1234_00ab, BssObservation::Clean),
        (0x0000_0200, BssObservation::LayoutMismatch),
        (u32::MAX, BssObservation::Unavailable),
    ] {
        assert_eq!(
            layout.observe_bss_power(0, |a| if a == 0x0222_fdc4 {
                Ok(word)
            } else {
                sample(a)
            })?,
            expected
        );
    }
    // A callback started during any of the observations is not clean,
    // even if the embedded timer words still appear fully unlinked.
    for busy_read in 1..=4 {
        let mut seen = 0;
        assert_eq!(
            layout.observe_bss_power(0, |a| {
                if a == 0x0222_fdc4 {
                    seen += 1;
                    if seen == busy_read {
                        return Ok(0x100);
                    }
                }
                sample(a)
            })?,
            BssObservation::Pending
        );
        assert_eq!(seen, busy_read);
    }
    assert_eq!(
        layout.observe_bss_power(0, |a| if a == 0x0221_43c0 { Ok(0) } else { sample(a) })?,
        BssObservation::LayoutMismatch
    );
    assert_eq!(layout.observe_bss_power(0, sample)?, BssObservation::Clean);
    Ok(())
}
