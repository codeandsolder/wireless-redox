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

struct Memory {
    words: Vec<u32>,
    writes: usize,
}

impl wireless_ath12k::ring_io::Words for Memory {
    type Error = &'static str;

    fn words(&self) -> u32 {
        u32::try_from(self.words.len()).unwrap_or_default()
    }

    fn read_word(&mut self, index: u32) -> Result<u32, Self::Error> {
        self.words.get(index as usize).copied().ok_or("read")
    }

    fn write_word(&mut self, index: u32, value: u32) -> Result<(), Self::Error> {
        *self.words.get_mut(index as usize).ok_or("write")? = value;
        self.writes += 1;
        Ok(())
    }
}

#[test]
fn reset_preserves_original_configuration_counters_and_uninitialized_capacity()
-> Result<(), &'static str> {
    use wireless_ath12k::reo_descriptor::{ResetError, reset_qos};
    let tid = Tid::new(3).ok_or("tid")?;
    let initial = Initial::new(tid, 64, Some(Sequence::new(0xabc)), Replay::Enable48)
        .map_err(|_| "initial")?;
    // A nonzero aligned offset detects accidental writes to another queue.
    let mut memory = Memory {
        words: vec![0xfeed_face; 32],
        writes: 0,
    };
    memory.words.extend(initial.words());
    memory.words.extend([0xcafe_babe; 32]);
    let queue = &mut memory.words[32..416];
    // These are populated device-owned sequence, PN, aging, bitmap,
    // occupancy, counters and link pointer words, not fresh zeros.
    for (i, word) in queue[3..32].iter_mut().enumerate() {
        *word = 0xfff0_0000 | u32::try_from(i + 1).map_err(|_| "index")? | 0x7fff;
    }
    for extension in queue[32..128].as_chunks_mut::<32>().0 {
        extension[1] = 0x9abc_def0;
        extension[2..].fill(0xaabb_ccdd);
    }
    queue[128..].fill(0x1357_2468);
    let before = memory.words.clone();
    assert_eq!(
        reset_qos(&mut memory, 32, tid, Some(256)),
        Err(ResetError::Layout)
    );
    assert_eq!(memory.writes, 0);
    assert_eq!(memory.words, before);
    reset_qos(&mut memory, 32, tid, Some(64)).map_err(|_| "reset")?;
    let queue = &memory.words[32..416];
    let old = &before[32..416];
    assert_eq!(&memory.words[..32], &before[..32]);
    assert_eq!(&memory.words[416..], &before[416..]);
    assert_eq!(&queue[..3], &old[..3]);
    // Independent generated-field masks: sequence valid, SSN, index,
    // PN valid; the unrelated error/state fields remain unchanged.
    assert_eq!(queue[3] & 0x807f_ffff, 0);
    assert_eq!(queue[3] & 0x7f80_0000, old[3] & 0x7f80_0000);
    assert!(queue[4..11].iter().all(|word| *word == 0));
    assert_eq!(queue[11], old[11] & 0xffff_ff00);
    assert_eq!(queue[12], 0);
    assert_eq!(queue[13], old[13] & 0xffff_ff00);
    assert!(queue[14..24].iter().all(|word| *word == 0));
    assert_eq!(queue[24], old[24] & 0xffff_fff0);
    assert_eq!(&queue[25..32], &old[25..32]);
    for (line, previous) in queue[32..128]
        .as_chunks::<32>()
        .0
        .iter()
        .zip(old[32..128].as_chunks::<32>().0)
    {
        assert_eq!(&line[..2], &previous[..2]);
        assert!(line[2..].iter().all(|word| *word == 0));
    }
    assert_eq!(&queue[128..], &old[128..]);
    Ok(())
}

#[test]
fn reset_rejects_non_qos_large_or_corrupted_layout_before_writes() -> Result<(), &'static str> {
    use wireless_ath12k::reo_descriptor::{ResetError, reset_qos};
    let tid = Tid::new(5).ok_or("tid")?;
    for (spec, requested, corrupt) in [
        (Initial::unaggregated(Tid::NON_QOS), Tid::NON_QOS, false),
        (
            Initial::new(tid, 1024, None, Replay::Disable).map_err(|_| "large")?,
            tid,
            false,
        ),
        (Initial::unaggregated(tid), tid, true),
    ] {
        let mut memory = Memory {
            words: spec.words().collect(),
            writes: 0,
        };
        if corrupt {
            memory.words[96] = 0x94;
        }
        let before = memory.words.clone();
        assert_eq!(
            reset_qos(&mut memory, 0, requested, None),
            Err(ResetError::Layout)
        );
        assert_eq!(memory.writes, 0);
        assert_eq!(memory.words, before);
    }
    Ok(())
}
