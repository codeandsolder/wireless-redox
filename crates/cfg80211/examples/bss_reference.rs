// SPDX-License-Identifier: GPL-2.0-only
//! Differential replay of the actual native BSS cache against scan.c.
#[path = "../tests/bss/fixture.rs"]
mod fixture;

use fixture::{FREQ, OTHER, PEER, TestResult, cache, checked, frame, meta, wiphys};
use wireless_cfg80211::{dispatch::bss, inventory::WiphyId};

fn name(code: usize) -> Option<&'static [u8]> {
    const HIDDEN: [u8; 32] = [0; 32];
    const VISIBLE: [u8; 32] = [b'a'; 32];
    match code {
        0 => None,
        1..=33 => Some(&HIDDEN[..code - 1]),
        _ => Some(&VISIBLE[..code - 33]),
    }
}

fn name_cases(wiphy: WiphyId) -> TestResult {
    for root in 0..66 {
        for probe in 0..66 {
            for address in [PEER, OTHER] {
                for frequency in [FREQ, 2_437_000] {
                    for reverse in [false, true] {
                        let mut cache = cache(wiphy, 2)?;
                        let root_frame = frame(PEER, name(root), false, 1)?;
                        let probe_frame = frame(address, name(probe), true, 2)?;
                        let (root, probe) = if reverse {
                            let probe = checked(cache.inform(probe_frame, meta(2, frequency)))?.id;
                            let root = checked(cache.inform(root_frame, meta(1, FREQ)))?.id;
                            (root, probe)
                        } else {
                            let root = checked(cache.inform(root_frame, meta(1, FREQ)))?.id;
                            let probe = checked(cache.inform(probe_frame, meta(2, frequency)))?.id;
                            (root, probe)
                        };
                        let value = if root == probe {
                            1
                        } else if cache.view(probe, 2).ok_or("probe")?.hidden_beacon == Some(root) {
                            2
                        } else {
                            0
                        };
                        println!("{value}");
                    }
                }
            }
        }
    }
    Ok(())
}

const ORDERS: [[usize; 3]; 6] = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
];

fn owners(
    wiphy: WiphyId,
    order: [usize; 3],
    times: [u64; 3],
    holds: u8,
    mode: u8,
) -> TestResult<u8> {
    let mut cache = cache(wiphy, 3)?;
    let base = if mode == 3 { u64::MAX - 1 } else { 10 };
    let mut ids = [None; 3];
    for i in order {
        let (address, name, probe) = match i {
            0 => (PEER, &b""[..], false),
            1 => (PEER, &b"a"[..], true),
            _ => (OTHER, &b"a"[..], false),
        };
        ids[i] = Some(
            checked(cache.inform(
                frame(address, Some(name), probe, 0)?,
                meta(base.wrapping_add(times[i]), FREQ),
            ))?
            .id,
        );
    }
    let [Some(root), Some(child), Some(other)] = ids else {
        return Err("ids".into());
    };
    let ids = [root, child, other];
    let mut retained = [None, None, None];
    let now = base.wrapping_add(3);
    for (i, id) in ids.into_iter().enumerate() {
        if holds & (1 << i) != 0 {
            retained[i] = Some(checked(cache.hold(id, now))?);
        }
    }
    if mode == 0 {
        // A new unrelated observation forces the exact oldest eligible record out.
        let _result = cache.inform(frame(OTHER, Some(b"new"), false, 0)?, meta(now, FREQ));
    } else {
        let cutoff = base.wrapping_add(if mode == 1 { 1 } else { 3 });
        let expiry_now = cutoff.wrapping_add(bss::MAX_AGE_MS);
        while cache.expire(expiry_now, None).is_some() {}
    }
    let mut result = 0;
    for (i, id) in ids.into_iter().enumerate() {
        if cache.view(id, now).is_some() {
            result |= 1 << i;
        }
    }
    for hold in retained.into_iter().flatten() {
        checked(cache.release(hold))?;
    }
    Ok(result)
}

fn main() -> TestResult {
    let [wiphy, _] = wiphys()?;
    name_cases(wiphy)?;
    for order in ORDERS {
        for t0 in 0..3 {
            for t1 in 0..3 {
                for t2 in 0..3 {
                    for holds in 0..8 {
                        for mode in 0..4 {
                            println!("{}", owners(wiphy, order, [t0, t1, t2], holds, mode)?);
                        }
                    }
                }
            }
        }
    }
    Ok(())
}
