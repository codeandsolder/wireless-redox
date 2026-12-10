// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU32;
use wireless_ath12k::{
    firmware_boot::Phase,
    startup_wait::{Expired, Wait, Waiting},
};

#[test]
fn irrelevant_wakeups_never_extend_an_unsatisfied_firmware_phase() {
    let budget = NonZeroU32::new(60_000).unwrap_or(NonZeroU32::MIN);
    let mut wait = Wait::new(budget);
    assert_eq!(wait.deadline(), None);
    assert_eq!(wait.observe(Waiting::wlfw(None, false), 100), Ok(()));
    assert_eq!(wait.deadline(), Some(60_100));
    for now in [101, 10_000, 30_000, 60_099] {
        assert_eq!(wait.observe(Waiting::wlfw(None, false), now), Ok(()));
        assert_eq!(wait.deadline(), Some(60_100));
    }
    assert_eq!(
        wait.observe(Waiting::wlfw(None, false), 60_100),
        Err(Expired {
            waiting: Waiting::Service,
            deadline_ms: 60_100,
        })
    );
}

#[test]
fn actual_progress_replaces_old_deadline_and_command_flights_keep_their_own_clock() {
    let mut wait = Wait::new(NonZeroU32::new(500).unwrap_or(NonZeroU32::MIN));
    assert_eq!(wait.observe(Waiting::wlfw(None, false), 1), Ok(()));
    assert_eq!(
        wait.observe(Waiting::wlfw(Some(Phase::Phy), true), 200),
        Ok(())
    );
    assert_eq!(wait.deadline(), None);
    assert_eq!(
        wait.observe(Waiting::wlfw(Some(Phase::Group), false), 400),
        Ok(())
    );
    assert_eq!(wait.deadline(), Some(900));
    // A previous lookup timer cannot fault this new group wait.
    assert_eq!(
        wait.observe(Waiting::wlfw(Some(Phase::Group), false), 501),
        Ok(())
    );
    assert_eq!(
        wait.observe(Waiting::wlfw(Some(Phase::Group), true), 899),
        Ok(())
    );
    assert_eq!(wait.deadline(), None);
    assert_eq!(
        wait.observe(Waiting::wlfw(Some(Phase::AwaitMemory), false), 901),
        Ok(())
    );
    assert_eq!(wait.deadline(), Some(1401));
    // A valid split-memory negotiation can actually leave and reenter
    // AwaitMemory. Only that phase progress grants a new interval.
    assert_eq!(
        wait.observe(Waiting::wlfw(Some(Phase::MemoryRequested), true), 1000),
        Ok(())
    );
    assert_eq!(
        wait.observe(Waiting::wlfw(Some(Phase::AwaitMemory), false), 1100),
        Ok(())
    );
    assert_eq!(wait.deadline(), Some(1600));
    assert_eq!(
        wait.observe(Waiting::wlfw(Some(Phase::AwaitMemoryReady), false), 1200),
        Ok(())
    );
    assert_eq!(wait.deadline(), Some(1700));
    assert_eq!(
        wait.observe(Waiting::wlfw(Some(Phase::AwaitFirmwareReady), false), 1500),
        Ok(())
    );
    assert_eq!(wait.deadline(), Some(2000));
    assert_eq!(
        wait.observe(Waiting::wlfw(Some(Phase::Running), false), 1999),
        Ok(())
    );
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
