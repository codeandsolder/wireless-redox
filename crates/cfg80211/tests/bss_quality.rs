// SPDX-License-Identifier: GPL-2.0-only
#[path = "bss/fixture.rs"]
mod fixture;

use core::cell::Cell;
use fixture::{FREQ, OTHER, PEER, TestResult, cache, checked, frame, meta, wiphys};
use std::{rc::Rc, time::Instant};
use wireless_cfg80211::dispatch::{bss, station::BssSelection};

const fn address(n: u16) -> [u8; 6] {
    let [high, low] = n.to_be_bytes();
    [2, 1, 0, 0, high, low]
}

struct CountedFrame {
    bytes: Vec<u8>,
    accesses: Rc<Cell<usize>>,
}

impl AsRef<[u8]> for CountedFrame {
    fn as_ref(&self) -> &[u8] {
        self.accesses.set(self.accesses.get() + 1);
        &self.bytes
    }
}

impl core::fmt::Debug for CountedFrame {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("CountedFrame")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

#[test]
fn shared_beacon_selection_and_dump_scale_linearly() -> TestResult {
    let [wiphy, _] = wiphys()?;
    for count in [512u16, 1024, 2048] {
        let accesses = Rc::new(Cell::new(0));
        let slots = (0..usize::from(count) * 2)
            .map(|_| bss::Slot::empty())
            .collect::<Vec<_>>();
        let mut cache = checked(bss::Cache::new(wiphy, slots))?;
        let mut expected = Vec::new();
        let mut winner = None;
        for n in 0..count {
            let peer = address(n);
            let root = CountedFrame {
                bytes: frame(peer, Some(b""), false, u64::from(n))?,
                accesses: accesses.clone(),
            };
            let root = checked(cache.inform(root, meta(10, FREQ)))?.id;
            expected.push(root);
            let probe = CountedFrame {
                bytes: frame(peer, Some(b"ess"), true, u64::from(n))?,
                accesses: accesses.clone(),
            };
            let member = checked(cache.inform(probe, meta(11, FREQ)))?.id;
            expected.push(member);
            if n == count / 2 {
                winner = Some(member);
            }
        }
        let selector = BssSelection {
            ssid: b"ess",
            bssid: None,
            bssid_hint: Some(address(count / 2)),
            frequency_khz: None,
            frequency_hint_khz: Some(FREQ),
            mld: None,
            link: None,
            links: None,
        };
        accesses.set(0);
        let visits = Cell::new(0);
        let start = Instant::now();
        let hold = checked(cache.select(selector, 11, |view| {
            visits.set(visits.get() + 1);
            view.hidden_beacon.is_some() && view.beacon.is_some()
        }))?;
        let select_time = start.elapsed();
        assert_eq!(Some(hold.id()), winner);
        assert_eq!(visits.get(), usize::from(count));
        assert_eq!(accesses.get(), usize::from(count) * 2);
        checked(cache.release(hold))?;
        let mut cursor = None;
        let start = Instant::now();
        for id in &expected {
            cursor = cache.next(cursor, 11);
            assert_eq!(cursor, Some(*id));
        }
        assert_eq!(cache.next(cursor, 11), None);
        let dump_time = start.elapsed();
        assert_eq!(
            accesses.get(),
            usize::from(count) * 2,
            "cursor traversal must never reparse frames"
        );
        eprintln!(
            "{count} shared-beacon candidates, {} records: selection {select_time:?}, dump {dump_time:?}",
            expected.len()
        );
    }
    Ok(())
}

#[test]
fn dump_continues_across_eviction_reuse_visibility_and_foreign_cursor() -> TestResult {
    let [wiphy, foreign] = wiphys()?;
    let mut store = cache(wiphy, 3)?;
    let first = checked(store.inform(frame(PEER, Some(b"ess"), true, 1)?, meta(1, FREQ)))?.id;
    let second = checked(store.inform(frame(OTHER, Some(b"ess"), true, 2)?, meta(2, FREQ)))?.id;
    let third = checked(store.inform(frame(address(3), Some(b"ess"), true, 3)?, meta(3, FREQ)))?.id;
    let hold = checked(store.hold(second, 3))?;
    assert_eq!(store.next(None, 3), Some(first));
    let new = checked(store.inform(frame(address(4), Some(b"ess"), true, 4)?, meta(4, FREQ)))?.id;
    assert!(store.view(first, 4).is_none());
    assert_eq!(store.next(Some(first), 4), Some(second));
    assert_eq!(store.next(Some(second), 4), Some(third));
    assert_eq!(store.next(Some(third), 4), Some(new));
    assert_eq!(store.next(Some(new), 4), None);
    // Updating an old identity must not reorder the serial chain.
    let updated = checked(store.inform(frame(OTHER, Some(b"ess"), true, 5)?, meta(5, FREQ)))?.id;
    assert_eq!(updated, second);
    assert_eq!(store.next(None, 5), Some(second));
    let later = 5 + bss::MAX_AGE_MS + 1;
    assert_eq!(store.next(None, later), Some(second));
    assert_eq!(store.next(Some(second), later), None);
    checked(store.release(hold))?;
    assert_eq!(store.next(None, later), None);
    assert!(store.expire(later, None).is_some());
    let mut foreign_cache = cache(foreign, 1)?;
    let foreign_id =
        checked(foreign_cache.inform(frame(PEER, Some(b"ess"), true, 6)?, meta(6, FREQ)))?.id;
    assert_eq!(store.next(Some(foreign_id), 6), None);
    store.close();
    while store.drain().is_some() {}
    assert!(store.drained());
    let (counters, slots) = checked(store.into_empty())?;
    let mut store = checked(bss::Cache::resume(counters, slots))?;
    let resumed = checked(store.inform(frame(PEER, Some(b"ess"), true, 7)?, meta(7, FREQ)))?.id;
    assert_eq!(store.next(Some(new), 7), Some(resumed));
    assert_eq!(store.next(None, 7), Some(resumed));
    Ok(())
}
