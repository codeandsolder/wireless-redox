// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_mt7925::{
    board_policy::Digests,
    session::Epoch,
    station::retirement::{Layout, Observation},
    status::Station,
};

const EPOCH: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};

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
                0x0223_3fb0 => Ok(0x00ff_0000),
                0x0223_4074 => Ok(0xffff_0000),
                0x820c_0600 | 0x820c_0700 | 0x820c_0800 | 0x820c_0900 => Ok(u32::MAX),
                _ => Err(()),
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
                    0x0223_3fb0 => Ok(state[0]),
                    0x0223_4074 => Ok(state[1]),
                    0x0223_40b0 => Ok(state[2]),
                    0x0223_4174 => Ok(state[3]),
                    0x820c_0700 => Ok(state[4]),
                    0x820c_0600 | 0x820c_0800 | 0x820c_0900 => Ok(u32::MAX),
                    _ => Err(()),
                })?,
                expected
            );
        }
    }
    Ok(())
}
