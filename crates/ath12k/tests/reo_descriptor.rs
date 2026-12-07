// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::{
    reo::{Replay, Tid},
    reo_descriptor::{Error, Initial},
};
use wireless_ieee80211::sequence::Sequence;

#[test]
fn fresh_queues_have_correct_wire_type_and_zero_ownership() -> Result<(), &'static str> {
    for tid in 0..=16 {
        let tid = Tid::new(tid).ok_or("TID")?;
        let initial = Initial::unaggregated(tid);
        let words: Vec<_> = initial.words().collect();
        let non_qos = tid == Tid::NON_QOS;
        assert_eq!(initial.tid(), tid);
        assert_eq!(words.len() * 4, if non_qos { 128 } else { 1536 });
        assert_eq!(words[0], 0xddbe_ef84);
        assert_eq!(words[1], u32::from(tid.get()));
        assert_eq!(words[2] & 7, 3);
        assert_eq!((words[2] >> 11) & 1023, u32::from(!non_qos));
        assert_eq!((words[2] >> 8) & 1, u32::from(non_qos));
        assert_eq!(words[2] & ((1 << 21) | (3 << 25)), 0);
        let ac = [0, 1, 1, 0, 2, 2, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3];
        assert_eq!((words[2] >> 5) & 3, ac[usize::from(tid.get())]);
        assert!(words[3..32].iter().all(|word| *word == 0));
        if !non_qos {
            assert_eq!(words[32], 0xadbe_efa4);
            assert_eq!(words[64], 0xbdbe_efa4);
            assert_eq!(words[96], 0xcdbe_efa4);
            assert!(words[128..].iter().all(|word| *word == 0));
            for extension in words[32..128].as_chunks::<32>().0 {
                assert!(extension[1..].iter().all(|word| *word == 0));
            }
        }
    }
    Ok(())
}

#[test]
fn all_legal_ba_windows_fit_and_bitmap_precedes_extensions() -> Result<(), &'static str> {
    let tid = Tid::new(5).ok_or("TID")?;
    for window in 1..=1024 {
        let initial = Initial::new(tid, window, Some(Sequence::new(0xfff)), Replay::Enable48)
            .map_err(|_| "valid window")?;
        let words: Vec<_> = initial.words().collect();
        assert_eq!(words.len(), 384);
        assert_eq!(((words[2] >> 11) & 1023) + 1, u32::from(window.max(2)));
        assert_eq!(words[3], 0x1ffe); // SSN hint, sequence-valid clear.
        assert_eq!(words[2] & ((1 << 21) | (3 << 25)), (1 << 21) | (1 << 25));
        assert_eq!(words[2] & (1 << 8), 0);
        if window > 256 {
            assert_eq!(words[32], 0x94);
            assert!(words[33..64].iter().all(|word| *word == 0));
            for extension in words[64..].as_chunks::<32>().0 {
                assert_eq!(extension[0] & 0xff, 0xa4);
                assert!(extension[1..].iter().all(|word| *word == 0));
            }
        } else {
            assert_eq!(words[32] & 0xff, 0xa4);
            assert!(words[128..].iter().all(|word| *word == 0));
        }
    }
    assert_eq!(
        Initial::new(tid, 0, None, Replay::Disable),
        Err(Error::Window)
    );
    assert_eq!(
        Initial::new(tid, 1025, None, Replay::Disable),
        Err(Error::Window)
    );
    assert_eq!(
        Initial::new(Tid::NON_QOS, 2, None, Replay::Disable),
        Err(Error::Window)
    );
    Ok(())
}
