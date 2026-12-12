// SPDX-License-Identifier: GPL-2.0-only

use wireless_cfg80211::runtime::work::{Gate, ResumeError, Schedule};

#[test]
fn queued_pause_joins_without_producer_execution_and_replays_wake() {
    let mut gate = Gate::new();
    assert_eq!(gate.request(false), Schedule::Immediate);
    assert_eq!(gate.request(false), Schedule::None);
    assert!(!gate.joined());
    assert!(gate.pause());
    assert_eq!(gate.resume(), Err(ResumeError::Unjoined));
    assert_eq!(gate.request(false), Schedule::None);
    assert!(!gate.begin());
    assert!(gate.joined());
    assert_eq!(gate.resume(), Ok(Schedule::Immediate));
    assert_eq!(gate.resume(), Ok(Schedule::None));
    assert!(gate.begin());
    assert_eq!(gate.finish(false), Schedule::None);
    assert!(gate.joined());
}

#[test]
fn running_pause_never_rearms_until_original_callback_joins() {
    let mut gate = Gate::new();
    assert_eq!(gate.request(false), Schedule::Immediate);
    assert!(gate.begin());
    assert!(gate.pause());
    assert_eq!(gate.request(true), Schedule::None);
    assert_eq!(gate.resume(), Err(ResumeError::Unjoined));
    assert_eq!(gate.finish(true), Schedule::None);
    assert!(gate.joined());
    assert_eq!(gate.resume(), Ok(Schedule::Immediate));
    assert!(gate.begin());
    assert_eq!(gate.finish(true), Schedule::Delayed);
    assert_eq!(gate.request(true), Schedule::Immediate);
    assert!(gate.begin());
    assert_eq!(gate.request(false), Schedule::None);
    assert_eq!(gate.finish(true), Schedule::Immediate);
    assert!(gate.begin());
    assert_eq!(gate.finish(false), Schedule::None);
    assert!(gate.joined());
}

#[test]
fn terminal_close_supersedes_pause_and_retains_queued_callback_until_flush() {
    let mut gate = Gate::new();
    assert_eq!(gate.request(false), Schedule::Immediate);
    assert!(gate.pause());
    gate.seal();
    assert!(gate.sealed());
    assert!(!gate.joined());
    assert_eq!(gate.resume(), Err(ResumeError::Sealed));
    assert_eq!(gate.request(true), Schedule::None);
    assert!(!gate.begin());
    assert!(gate.joined());
    assert!(!gate.pause());
    assert_eq!(gate.resume(), Err(ResumeError::Sealed));
    assert_eq!(gate.request(false), Schedule::None);
}

#[test]
fn terminal_close_during_execution_excludes_every_later_wake() {
    let mut gate = Gate::new();
    assert_eq!(gate.request(false), Schedule::Immediate);
    assert!(gate.begin());
    gate.seal();
    assert!(!gate.joined());
    assert_eq!(gate.request(false), Schedule::None);
    assert_eq!(gate.finish(true), Schedule::None);
    assert!(gate.joined());
    assert_eq!(gate.resume(), Err(ResumeError::Sealed));
}

#[test]
fn ordered_fifo_pause_preserves_entries_and_drains_on_seal() {
    use std::collections::VecDeque;
    use wireless_cfg80211::runtime::work::DrainGate;
    let mut gate = DrainGate::new();
    let mut fifo = VecDeque::from([1, 2]);
    assert_eq!(gate.schedule(!fifo.is_empty()), Schedule::Immediate);
    assert!(gate.begin());
    assert!(gate.consuming());
    assert_eq!(fifo.pop_front(), Some(1));
    assert!(gate.pause());
    assert!(!gate.consuming());
    assert!(gate.accepting());
    fifo.push_back(3);
    assert_eq!(gate.finish(!fifo.is_empty()), Schedule::None);
    assert!(gate.joined());
    assert_eq!(gate.resume(), Ok(()));
    assert_eq!(gate.schedule(!fifo.is_empty()), Schedule::Immediate);
    assert!(gate.pause());
    assert!(!gate.begin());
    assert_eq!(fifo, [2, 3]);
    gate.seal();
    assert!(!gate.accepting());
    assert_eq!(gate.resume(), Err(ResumeError::Sealed));
    assert_eq!(gate.schedule(!fifo.is_empty()), Schedule::Immediate);
    assert!(gate.begin());
    assert!(gate.consuming());
    assert_eq!(fifo.pop_front(), Some(2));
    assert_eq!(gate.finish(!fifo.is_empty()), Schedule::Immediate);
    assert!(gate.begin());
    assert_eq!(fifo.pop_front(), Some(3));
    assert_eq!(gate.finish(!fifo.is_empty()), Schedule::None);
    assert!(gate.joined());
    assert!(!gate.pause());
}
