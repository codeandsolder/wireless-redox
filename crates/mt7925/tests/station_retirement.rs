// SPDX-License-Identifier: GPL-2.0-only
#[path = "support/recovery_guard.rs"]
mod recovery_guard;
#[path = "support/timer_dispatch_guard.rs"]
mod timer_dispatch_guard;

use core::num::NonZeroU64;
use wireless_mt7925::{
    board_policy::Digests,
    session::Epoch,
    station::retirement::{Layout, Observation, PeerCleanup},
    status::Station,
};

const EPOCH: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};

// A clean private record is independent of the station active/MLD words.
// Use the observed inactive record for other tests of the station layout.
fn private_read(wlan: u16, address: u32) -> Option<u32> {
    if let Some(value) = timer_dispatch_guard::read(address) {
        return Some(value);
    }
    let station = 0x0223_3e98 + u32::from(wlan) * 0x100;
    let base = 0x0223_269c + u32::from(wlan) * 0x124;
    if address == station {
        return Some(u32::from(wlan));
    }
    if address == station + 0x14 {
        return Some(base);
    }
    if address == 0x0223_0e98 {
        return Some(0xfedc_ba98);
    }
    if (0x0223_7da0..0x0223_7ea0).contains(&address) && (address - 0x0223_7da0).is_multiple_of(8) {
        return Some(0x0000_ffff);
    }
    match address.checked_sub(base)? {
        0x0c..=0x2c => Some(u32::MAX),
        0x30..=0x40
        | 0x4c
        | 0x58
        | 0x64
        | 0x68
        | 0x6c
        | 0x84
        | 0x88
        | 0xa0
        | 0xa4
        | 0xf0
        | 0xf4 => Some(0),
        _ => None,
    }
}

#[test]
fn exact_peer_removal_and_all_access_categories() -> Result<(), ()> {
    let layout = Layout::qualify(Digests::WYSE).ok_or(())?;
    // The captured post-disconnect station slots 1 and 2 contained
    // 0x00ff0000 at +0x18 and 0xffff0000 at +0xdc. Use the actual
    // 20-record geometry to test every physical index, including the
    // last. All-ones PLE masks represent valid empty queues.
    for wlan in 0..20 {
        let station = Station {
            epoch: EPOCH,
            wlan,
            incarnation: NonZeroU64::MIN,
        };
        let base = 0x0223_3e98 + u32::from(wlan) * 256;
        let active = base + 0x18;
        let mld = base + 0xdc;
        let registers = [
            (0x0221_bf4c, 3),
            (0x0221_bf50, 0xe002_a836),
            (0x0221_9938, 0xe009_9612),
            (0x0221_99c0, 0xe009_9764),
            (0x0221_9954, 0x2d),
            (0x0221_9958, 0xe002_b256),
            (active, 0x00ff_0000),
            (mld, 0xffff_0000),
            (0x820c_0600, u32::MAX),
            (0x820c_0700, u32::MAX),
            (0x820c_0800, u32::MAX),
            (0x820c_0900, u32::MAX),
        ];
        let observe = |modified: Option<(u32, u32)>| {
            layout.observe(station, |address| {
                if let Some((changed, value)) = modified
                    && address == changed
                {
                    return Ok(value);
                }
                registers
                    .iter()
                    .find(|r| r.0 == address)
                    .map(|r| r.1)
                    .or_else(|| private_read(wlan, address))
                    .or_else(|| recovery_guard::read(address))
                    .ok_or(())
            })
        };
        assert_eq!(observe(None)?, Observation::Clean);
        for address in [0x820c_0600, 0x820c_0700, 0x820c_0800, 0x820c_0900] {
            assert_eq!(
                observe(Some((address, !(1 << wlan))))?,
                Observation::Pending
            );
            assert_eq!(observe(Some((address, 1 << wlan)))?, Observation::Clean);
        }
        assert_eq!(observe(Some((active, 0x00ff_0001)))?, Observation::Pending);
        assert_eq!(
            observe(Some((active, u32::from(wlan) << 16)))?,
            Observation::Pending
        );
        assert_eq!(observe(Some((mld, 0)))?, Observation::Pending);
        for (word, expected) in [
            (0x0000_0100, Observation::Pending),
            (0x1234_00ab, Observation::Clean),
            (0x0000_0200, Observation::LayoutMismatch),
            (u32::MAX, Observation::Unavailable),
        ] {
            assert_eq!(observe(Some((0x0222_fdc4, word)))?, expected);
        }
        assert_eq!(observe(Some((mld, u32::MAX)))?, Observation::Unavailable);
        assert_eq!(observe(Some((active, u32::MAX)))?, Observation::Unavailable);
        assert_eq!(
            observe(Some((0x0221_bf50, 0)))?,
            Observation::LayoutMismatch
        );
        assert_eq!(
            observe(Some((0x0221_99c0, u32::MAX)))?,
            Observation::Unavailable
        );
    }
    assert_eq!(
        layout.observe(
            Station {
                epoch: EPOCH,
                wlan: 20,
                incarnation: NonZeroU64::MIN
            },
            |_| Err::<u32, _>(())
        ),
        Ok(Observation::InvalidStation)
    );
    let mut foreign = Digests::WYSE;
    foreign.ram[0] ^= 1;
    assert_eq!(Layout::qualify(foreign), None);
    Ok(())
}

#[test]
fn changing_station_state_or_layout_is_not_clean() -> Result<(), ()> {
    let layout = Layout::qualify(Digests::WYSE).ok_or(())?;
    let station = Station {
        epoch: EPOCH,
        wlan: 1,
        incarnation: NonZeroU64::MIN,
    };
    // Change the second observation of one guarded register. An idle
    // queue mask cannot hide a new station or an unavailable device.
    for (changed, second, expected) in [
        (0x0223_3fb0, 0x0001_0001, Observation::Pending),
        (0x0223_4074, 0, Observation::Pending),
        (0x0221_bf50, 0, Observation::LayoutMismatch),
        (0x0221_bf4c, u32::MAX, Observation::Unavailable),
        (0x0221_9954, 0, Observation::LayoutMismatch),
        (0x0221_9958, 0, Observation::LayoutMismatch),
        (0x0221_9958, u32::MAX, Observation::Unavailable),
        (0x0221_bfc0, 0, Observation::LayoutMismatch),
        (0x0222_fdc4, 0x100, Observation::Pending),
        (0x0221_43c0, 0, Observation::LayoutMismatch),
        (0x0223_009c, 1, Observation::Recovery),
        (0x0223_009c, 0x100, Observation::Recovery),
        (0x0223_00c8, 3, Observation::Recovery),
    ] {
        let mut seen = 0;
        let result = layout.observe(station, |addr| {
            if addr == changed {
                seen += 1;
                if seen == 2 {
                    return Ok(second);
                }
            }
            match addr {
                0x0221_bf4c => Ok(3),
                0x0221_bf50 => Ok(0xe002_a836),
                0x0221_9938 => Ok(0xe009_9612),
                0x0221_99c0 => Ok(0xe009_9764),
                0x0221_9954 => Ok(0x2d),
                0x0221_9958 => Ok(0xe002_b256),
                0x0223_3fb0 => Ok(0x00ff_0000),
                0x0223_4074 => Ok(0xffff_0000),
                0x820c_0600 | 0x820c_0700 | 0x820c_0800 | 0x820c_0900 => Ok(u32::MAX),
                _ => private_read(1, addr)
                    .or_else(|| recovery_guard::read(addr))
                    .ok_or(()),
            }
        })?;
        assert_eq!(seen, 2);
        assert_eq!(result, expected);
    }
    Ok(())
}

#[test]
fn captured_mlo_traffic_and_retired_registers() -> Result<(), ()> {
    let layout = Layout::qualify(Digests::WYSE).ok_or(())?;
    // Literal observations from the 2026-12-10 physical stock trace:
    // timestamps 61847585902015 (traffic) and 61843028954631 (retired).
    // Both MLD members have live station state during traffic; only
    // WCID 1 has a queued access-category packet at this observation.
    for (state, expected) in [
        (
            [0x0001_0201, 0, 0x0002_0201, 0, 0xffff_fffd],
            Observation::Pending,
        ),
        (
            [0x00ff_0000, 0xffff_0000, 0x00ff_0000, 0xffff_0000, u32::MAX],
            Observation::Clean,
        ),
    ] {
        for wlan in [1, 2] {
            let station = Station {
                epoch: EPOCH,
                wlan,
                incarnation: NonZeroU64::MIN,
            };
            assert_eq!(
                layout.observe(station, |address| match address {
                    0x0221_bf4c => Ok(3),
                    0x0221_bf50 => Ok(0xe002_a836),
                    0x0221_9938 => Ok(0xe009_9612),
                    0x0221_99c0 => Ok(0xe009_9764),
                    0x0221_9954 => Ok(0x2d),
                    0x0221_9958 => Ok(0xe002_b256),
                    0x0223_3fb0 => Ok(state[0]),
                    0x0223_4074 => Ok(state[1]),
                    0x0223_40b0 => Ok(state[2]),
                    0x0223_4174 => Ok(state[3]),
                    0x820c_0700 => Ok(state[4]),
                    0x820c_0600 | 0x820c_0800 | 0x820c_0900 => Ok(u32::MAX),
                    _ => private_read(wlan, address)
                        .or_else(|| recovery_guard::read(address))
                        .ok_or(()),
                })?,
                expected
            );
        }
    }
    Ok(())
}

mod bss {
    use super::*;
    use wireless_mt7925::station::retirement::BssObservation;

    // Columns are original stock samples: connected, disconnected,
    // interface down. Both links and their exact group were observed.
    fn fixture() -> Result<Vec<(u32, [u32; 3])>, ()> {
        include_str!("fixtures/bss-retirement-wyse.txt")
            .lines()
            .map(|line| {
                let mut words = line.split_whitespace();
                let mut word = || u32::from_str_radix(words.next().ok_or(())?, 16).map_err(|_| ());
                Ok((word()?, [word()?, word()?, word()?]))
            })
            .collect()
    }

    #[test]
    fn actual_bss_and_mld_retirement() -> Result<(), ()> {
        let layout = Layout::qualify(Digests::WYSE).ok_or(())?;
        let registers = fixture()?;
        for (sample, expected) in [
            (0, [false, false, true, true]),
            (1, [false, true, true, true]),
            (2, [true; 4]),
        ] {
            for (bss, retired) in (0..4).zip(expected) {
                let actual = layout.observe_bss(bss, |address| {
                    registers
                        .iter()
                        .find(|r| r.0 == address)
                        .map(|r| r.1[sample])
                        .or_else(|| recovery_guard::read(address))
                        .ok_or(())
                })?;
                assert_eq!(
                    actual,
                    if retired {
                        BssObservation::Clean
                    } else {
                        BssObservation::Pending
                    }
                );
            }
        }
        assert_eq!(
            layout.observe_bss(4, |_| Err::<u32, _>(())),
            Ok(BssObservation::InvalidBss)
        );
        Ok(())
    }

    #[test]
    fn captured_basic_deactivation_retires_bss_before_peer() -> Result<(), ()> {
        let layout = Layout::qualify(Digests::WYSE).ok_or(())?;
        let registers: Vec<(u32, [u32; 3])> = include_str!("fixtures/bss-deactivation-wyse.txt")
            .lines()
            .filter(|line| !line.starts_with('#'))
            .map(|line| {
                let mut words = line.split_whitespace();
                let mut word = || u32::from_str_radix(words.next().ok_or(())?, 16).map_err(|_| ());
                Ok((word()?, [word()?, word()?, word()?]))
            })
            .collect::<Result<_, ()>>()?;
        for (sample, expected, peer) in [
            (0, BssObservation::Pending, 0x0001_0201),
            (1, BssObservation::Clean, 0x0001_0201),
            (2, BssObservation::Clean, 0x00ff_0000),
        ] {
            let read = |address| {
                registers
                    .iter()
                    .find(|r| r.0 == address)
                    .map(|r| r.1[sample])
                    .or_else(|| recovery_guard::read(address))
                    .ok_or(())
            };
            assert_eq!(layout.observe_bss(0, read)?, expected);
            // The BSS observation is not a peer retirement or event fence.
            assert_eq!(read(0x0223_3fb0)?, peer);
        }
        Ok(())
    }

    #[test]
    fn stale_local_owners_and_group_references_block_retirement() -> Result<(), ()> {
        let layout = Layout::qualify(Digests::WYSE).ok_or(())?;
        let registers = fixture()?;
        let sample = |address| {
            registers
                .iter()
                .find(|r| r.0 == address)
                .map(|r| r.1[2])
                .or_else(|| recovery_guard::read(address))
                .ok_or(())
        };
        // BSS 0: empty local list, inactive flag, MLD sentinel.
        for (address, value, expected) in [
            (0x0223_1008, 1, BssObservation::LayoutMismatch),
            (0x0223_1014, 0x0223_1114, BssObservation::Pending),
            (0x0223_1018, 0x0223_1114, BssObservation::Pending),
            (0x0223_101c, 1, BssObservation::Pending),
            (0x0223_1020, 1, BssObservation::Pending),
            (0x0223_110c, 0x0100_ff20, BssObservation::Pending),
            (0x0221_2904, 0x0223_1114, BssObservation::LayoutMismatch),
            (0x0221_9744, u32::MAX, BssObservation::Unavailable),
            (0x0223_2588, 0, BssObservation::LayoutMismatch),
            (0x0221_bfc0, 0, BssObservation::LayoutMismatch),
            (0x0223_009c, 2, BssObservation::Recovery),
            (0x0223_009c, 0x100, BssObservation::Recovery),
            (0x0223_00c8, 3, BssObservation::Recovery),
        ] {
            let mut seen = 0;
            assert_eq!(
                layout.observe_bss(0, |addr| {
                    if addr == address {
                        seen += 1;
                        if seen == 2 {
                            return Ok(value);
                        }
                    }
                    sample(addr)
                })?,
                expected
            );
        }
        // Both actual packed alignments and each of the three member slots.
        for group in 0..4_u32 {
            let start = 0x0223_0fd0 + group * 14 + 7;
            let aligned = start & !3;
            let shift = (start & 3) * 8;
            for member in 0..3 {
                let packed = (0xffff_ff01_u64 & !(0xff << ((member + 1) * 8))) << shift;
                let bytes = packed.to_le_bytes();
                let low = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                let high = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
                assert_eq!(
                    layout.observe_bss(0, |addr| {
                        if addr == aligned {
                            Ok(low)
                        } else if addr == aligned + 4 {
                            Ok(high)
                        } else {
                            sample(addr)
                        }
                    })?,
                    BssObservation::Pending
                );
                // The same group can retain a different BSS; it is not
                // necessary to retire unrelated associations.
                assert_eq!(
                    layout.observe_bss(1, |addr| {
                        if addr == aligned {
                            Ok(low)
                        } else if addr == aligned + 4 {
                            Ok(high)
                        } else {
                            sample(addr)
                        }
                    })?,
                    BssObservation::Clean
                );
            }
        }
        Ok(())
    }
}

#[test]
fn retirement_requires_three_uninterrupted_qualified_samples() -> Result<(), ()> {
    let layout = Layout::qualify(Digests::WYSE).ok_or(())?;
    let station = Station {
        epoch: EPOCH,
        wlan: 1,
        incarnation: NonZeroU64::MIN,
    };
    let mut cleanup = PeerCleanup::new(layout, station);
    let sample = |addr| match addr {
        0x0221_bf4c => Ok(3),
        0x0221_bf50 => Ok(0xe002_a836),
        0x0221_9938 => Ok(0xe009_9612),
        0x0221_99c0 => Ok(0xe009_9764),
        0x0221_9954 => Ok(0x2d),
        0x0221_9958 => Ok(0xe002_b256),
        0x0223_3fb0 => Ok(0x00ff_0000),
        0x0223_4074 => Ok(0xffff_0000),
        0x820c_0600 | 0x820c_0700 | 0x820c_0800 | 0x820c_0900 => Ok(u32::MAX),
        _ => private_read(1, addr)
            .or_else(|| recovery_guard::read(addr))
            .ok_or(()),
    };
    for address in [0x820c_0600, 0x820c_0700, 0x820c_0800, 0x820c_0900] {
        assert_eq!(cleanup.observe(sample)?, Observation::Pending);
        assert_eq!(cleanup.observe(sample)?, Observation::Pending);
        assert_eq!(
            cleanup.observe(|addr| if addr == address {
                Ok(!2)
            } else {
                sample(addr)
            })?,
            Observation::Pending
        );
    }
    for (address, value, expected) in [
        (0x0223_3fb0, 0x0001_0001, Observation::Pending),
        (0x0222_fdc4, 0x100, Observation::Pending),
        (0x0221_bf50, 0, Observation::LayoutMismatch),
        (0x0223_009c, 1, Observation::Recovery),
        (0x0223_4074, u32::MAX, Observation::Unavailable),
    ] {
        assert_eq!(cleanup.observe(sample)?, Observation::Pending);
        assert_eq!(cleanup.observe(sample)?, Observation::Pending);
        assert_eq!(
            cleanup.observe(|addr| if addr == address {
                Ok(value)
            } else {
                sample(addr)
            })?,
            expected
        );
    }
    assert_eq!(cleanup.observe(sample)?, Observation::Pending);
    assert_eq!(cleanup.observe(sample)?, Observation::Pending);
    assert_eq!(cleanup.observe(|_| Err::<u32, _>(())), Err(()));
    assert_eq!(cleanup.observe(sample)?, Observation::Pending);
    assert_eq!(cleanup.observe(sample)?, Observation::Pending);
    assert_eq!(cleanup.observe(sample)?, Observation::Clean);
    assert_eq!(cleanup.observe(sample)?, Observation::Clean);
    Ok(())
}

#[test]
fn hardware_table_query_requires_live_dispatch_and_original_epoch() -> Result<(), ()> {
    let station = Station {
        epoch: EPOCH,
        wlan: 1,
        incarnation: NonZeroU64::MIN,
    };
    let layout = Layout::qualify(Digests::WYSE).ok_or(())?;
    let wtbl = layout.wtbl(station).ok_or(())?;
    assert_eq!(wtbl.station(), station);
    let read = |address| match address {
        0x0221_bf94 => Ok(0x0d),
        0x0221_bf98 => Ok(0xe002_f768),
        _ => recovery_guard::read(address).ok_or(()),
    };
    assert_eq!(wtbl.guard(read)?, Observation::Clean);
    for (address, value, expected) in [
        (0x0221_bf94, 0x0c, Observation::LayoutMismatch),
        (0x0221_bf98, 0xe002_f770, Observation::LayoutMismatch),
        (0x0221_bf98, u32::MAX, Observation::Unavailable),
        (0x0223_009c, 1, Observation::Recovery),
    ] {
        assert_eq!(
            wtbl.guard(|a| if a == address { Ok(value) } else { read(a) })?,
            expected
        );
    }
    let invalid = Station {
        wlan: 20,
        ..station
    };
    assert!(layout.wtbl(invalid).is_none());
    Ok(())
}

fn captured_private_sample(row: &[u32], addr: u32) -> Result<u32, ()> {
    let base = 0x0223_27c0;
    let value = match addr {
        0x0221_bf4c => Some(3),
        0x0221_bf50 => Some(0xe002_a836),
        0x0221_9938 => Some(0xe009_9612),
        0x0221_99c0 => Some(0xe009_9764),
        0x0221_9954 => Some(0x2d),
        0x0221_9958 => Some(0xe002_b256),
        0x0223_3f98 => Some(row[0]),
        0x0223_3fac => Some(row[1]),
        0x0223_3fb0 => Some(row[2]),
        0x0223_4074 => Some(0xffff_0000),
        0x0223_0e98 => Some(0xfedc_ba98),
        a if (0x0223_7da0..0x0223_7ea0).contains(&a) && (a - 0x0223_7da0).is_multiple_of(8) => {
            Some(row[32 + ((a - 0x0223_7da0) / 8) as usize])
        }
        0x820c_0600 | 0x820c_0700 | 0x820c_0800 | 0x820c_0900 => Some(u32::MAX),
        _ => {
            let offset = addr.checked_sub(base);
            match offset {
                Some(o @ 0x0c..=0x40) => Some(row[3 + ((o - 0x0c) / 4) as usize]),
                Some(0x4c) => Some(row[17]),
                Some(0x58) => Some(row[18]),
                Some(0x64) => Some(row[19]),
                Some(0x68) => Some(row[20]),
                Some(0x6c) => Some(row[21]),
                Some(0x84) => Some(row[23]),
                Some(0x88) => Some(row[24]),
                Some(0xa0) => Some(row[26]),
                Some(0xa4) => Some(row[27]),
                Some(0xf0) => Some(row[30]),
                Some(0xf4) => Some(row[31]),
                _ => private_read(1, addr).or_else(|| recovery_guard::read(addr)),
            }
        }
    };
    value.ok_or(())
}

#[test]
fn captured_private_owners_and_residual_ownership() -> Result<(), ()> {
    let layout = Layout::qualify(Digests::WYSE).ok_or(())?;
    let station = Station {
        epoch: EPOCH,
        wlan: 1,
        incarnation: NonZeroU64::MIN,
    };
    let base = 0x0223_27c0;
    for line in include_str!("fixtures/station-private-wyse.txt").lines() {
        let mut words = line.split_whitespace();
        let phase = words.next().ok_or(())?;
        let row: Vec<u32> = words
            .map(|w| u32::from_str_radix(w, 16).map_err(|_| ()))
            .collect::<Result<_, _>>()?;
        // Live 2026-12-12 capture: 32 private words and the keys of all
        // 32 deferred table entries. MLD/PLE values are independent inputs.
        assert_eq!(row.len(), 64);
        assert_eq!(row[1], row[29]);
        let sample = |addr| captured_private_sample(&row, addr);
        assert_eq!(
            layout.observe(station, sample)?,
            if phase == "REMOVED" {
                Observation::Clean
            } else {
                Observation::Pending
            }
        );
        if phase == "ASSOCIATED" {
            // Even if the active word has already been cleared, the
            // physically observed retained flag prevents retirement.
            assert_eq!(
                layout.observe(station, |addr| if addr == 0x0223_3fb0 {
                    Ok(0x00ff_0000)
                } else {
                    sample(addr)
                })?,
                Observation::Pending
            );
            continue;
        }
        if phase == "MLR_ENABLED" {
            // The live occupied MLR entry prevents reuse independently
            // of both the active station word and the private flag.
            assert_eq!(
                layout.observe(station, |addr| match addr {
                    0x0223_3fb0 => Ok(0x00ff_0000),
                    a if a == base + 0xf0 => Ok(0),
                    _ => sample(addr),
                })?,
                Observation::Pending
            );
            continue;
        }
        assert_eq!(phase, "REMOVED");
        // Every individual retained index, flag, handle or link blocks cleanup.
        for offset in (0x0c..0x30)
            .step_by(4)
            .chain((0x30..=0x40).step_by(4))
            .chain([0x4c, 0x58, 0x64, 0x68, 0x6c, 0x84, 0x88, 0xa0, 0xa4])
        {
            let value = if offset < 0x30 { 0xffff_0000 } else { 1 };
            assert_eq!(
                layout.observe(station, |addr| if addr == base + offset {
                    Ok(value)
                } else {
                    sample(addr)
                })?,
                Observation::Pending
            );
        }
        // Neighboring bytes of the final partial word are not station flags.
        assert_eq!(
            layout.observe(station, |addr| if addr == base + 0x40 {
                Ok(0xabcd_0000)
            } else {
                sample(addr)
            })?,
            Observation::Clean
        );
        for (addr, value, expected) in [
            (0x0223_3fac, 0x0223_28e4, Observation::LayoutMismatch),
            (0x0223_3f98, 2, Observation::LayoutMismatch),
            (0x0223_0e98, 0, Observation::LayoutMismatch),
            (base + 0x68, u32::MAX, Observation::Unavailable),
        ] {
            assert_eq!(
                layout.observe(station, |a| if a == addr { Ok(value) } else { sample(a) })?,
                expected
            );
        }
    }
    Ok(())
}

#[test]
fn station_deferred_event_table_requires_exact_peer_absence() -> Result<(), ()> {
    let layout = Layout::qualify(Digests::WYSE).ok_or(())?;
    let captured: Vec<(u32, u32)> = include_str!("fixtures/station-deferred-wyse.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let (address, value) = line.split_once(' ').ok_or(())?;
            Ok((
                u32::from_str_radix(address, 16).map_err(|_| ())?,
                u32::from_str_radix(value, 16).map_err(|_| ())?,
            ))
        })
        .collect::<Result<_, ()>>()?;
    assert_eq!(captured.len(), 72);
    for wlan in 0..20 {
        let station = Station {
            epoch: EPOCH,
            wlan,
            incarnation: NonZeroU64::MIN,
        };
        let base = 0x0223_3e98 + u32::from(wlan) * 0x100;
        let private = 0x0223_269c + u32::from(wlan) * 0x124;
        let sample = |address| match address {
            0x0221_bf4c => Ok(3),
            0x0221_bf50 => Ok(0xe002_a836),
            0x0221_9938 => Ok(0xe009_9612),
            0x0221_99c0 => Ok(0xe009_9764),
            0x0221_9954 => Ok(0x2d),
            0x0221_9958 => Ok(0xe002_b256),
            0x820c_0600 | 0x820c_0700 | 0x820c_0800 | 0x820c_0900 => Ok(u32::MAX),
            a if a == base + 0x18 => Ok(0x00ff_0000),
            a if a == base + 0xdc => Ok(0xffff_0000),
            _ => captured
                .iter()
                .find(|(a, _)| *a == address)
                .map(|(_, value)| *value)
                .or_else(|| private_read(wlan, address))
                .or_else(|| recovery_guard::read(address))
                .ok_or(()),
        };
        assert_eq!(layout.observe(station, sample)?, Observation::Clean);
        for slot in 0..32 {
            let address = 0x0223_7da0 + slot * 8;
            let other = u32::from((wlan + 1) % 20);
            for (value, expected) in [
                (0x0001_0000 | u32::from(wlan), Observation::Pending),
                (0x0001_0000 | other, Observation::Clean),
                (u32::MAX, Observation::Unavailable),
            ] {
                assert_eq!(
                    layout.observe(station, |a| if a == address {
                        Ok(value)
                    } else {
                        sample(a)
                    })?,
                    expected
                );
            }
        }
        for (address, value, expected) in [
            (private + 0xf0, 0x0001_0000, Observation::Pending),
            (private + 0xf4, 0x0000_0100, Observation::Pending),
            (private + 0xf0, 0xff00_ffff, Observation::Clean),
            (private + 0xf4, 0xffff_00ff, Observation::Clean),
            (private + 0xf0, u32::MAX, Observation::Unavailable),
            (private + 0xf4, u32::MAX, Observation::Unavailable),
        ] {
            assert_eq!(
                layout.observe(station, |a| if a == address {
                    Ok(value)
                } else {
                    sample(a)
                })?,
                expected
            );
        }
    }
    Ok(())
}
