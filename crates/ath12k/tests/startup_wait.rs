// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU32;
use wireless_ath12k::startup_wait::{Expired, Wait, Waiting};

#[test]
fn irrelevant_wakeups_never_extend_an_unsatisfied_firmware_phase() {
    let budget = NonZeroU32::new(60_000).unwrap_or(NonZeroU32::MIN);
    let mut wait = Wait::new(budget);
    assert_eq!(wait.deadline(), None);
    assert_eq!(wait.observe(Some(Waiting::Service), 100), Ok(()));
    assert_eq!(wait.deadline(), Some(60_100));
    for now in [101, 10_000, 30_000, 60_099] {
        assert_eq!(wait.observe(Some(Waiting::Service), now), Ok(()));
        assert_eq!(wait.deadline(), Some(60_100));
    }
    assert_eq!(
        wait.observe(Some(Waiting::Service), 60_100),
        Err(Expired {
            waiting: Waiting::Service,
            deadline_ms: 60_100,
        })
    );
}

#[test]
fn actual_progress_replaces_the_previous_wait() {
    let mut wait = Wait::new(NonZeroU32::new(500).unwrap_or(NonZeroU32::MIN));
    assert_eq!(wait.observe(Some(Waiting::MemoryRequest), 400), Ok(()));
    assert_eq!(wait.deadline(), Some(900));
    assert_eq!(wait.observe(None, 500), Ok(()));
    // A real split-memory negotiation can leave and reenter the same
    // phase. The old timer cannot expire a new wait.
    assert_eq!(wait.observe(Some(Waiting::MemoryRequest), 600), Ok(()));
    assert_eq!(wait.observe(Some(Waiting::MemoryRequest), 900), Ok(()));
    assert_eq!(wait.deadline(), Some(1100));
    assert_eq!(wait.observe(Some(Waiting::MemoryReady), 1000), Ok(()));
    assert_eq!(wait.deadline(), Some(1500));
    assert_eq!(wait.observe(None, 1200), Ok(()));
    assert_eq!(wait.deadline(), None);
}

#[test]
fn independent_hif_barriers_receive_their_own_budget() {
    let mut wait = Wait::new(NonZeroU32::new(100).unwrap_or(NonZeroU32::MIN));
    for (index, phase) in [
        Waiting::CookieTables,
        Waiting::PeerRegistry,
        Waiting::SharedPools,
        Waiting::RuntimeBound,
        Waiting::RuntimePublished,
        Waiting::RuntimeEnabled,
    ]
    .into_iter()
    .enumerate()
    {
        let start = index as u64 * 100;
        assert_eq!(wait.observe(Some(phase), start), Ok(()));
        assert_eq!(wait.deadline(), Some(start + 100));
        assert_eq!(wait.observe(Some(phase), start + 99), Ok(()));
        assert_eq!(wait.observe(None, start + 99), Ok(()));
    }
    assert_eq!(wait.observe(Some(Waiting::RuntimeEnabled), 1000), Ok(()));
    assert_eq!(
        wait.observe(Some(Waiting::RuntimeEnabled), 1100),
        Err(Expired {
            waiting: Waiting::RuntimeEnabled,
            deadline_ms: 1100,
        })
    );
}
