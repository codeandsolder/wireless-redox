// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_cfg80211::scan::{Error, Owner};

#[test]
fn rejected_and_reused_requests_never_complete_twice() -> Result<(), Error> {
    let mut lane = Owner::new(NonZeroU64::MIN);
    let rejected = lane.begin(1, 42).map_err(|(error, _)| error)?;
    assert_eq!(lane.reject(rejected)?, 42);
    let accepted = lane.begin(1, 42).map_err(|(error, _)| error)?;
    assert_ne!(accepted, rejected);
    assert_eq!(lane.begin(2, 43), Err((Error::Busy, 43)));
    assert!(matches!(lane.complete(rejected, false), Err(Error::Stale)));
    assert!(lane.running(accepted));
    let done = lane.complete(accepted, false)?;
    assert_eq!(done.request, 42);
    assert!(!done.aborted);
    assert!(matches!(lane.complete(accepted, false), Err(Error::Stale)));
    Ok(())
}

#[test]
fn abort_and_close_retain_exact_request_until_completion() -> Result<(), Error> {
    let mut lane = Owner::new(NonZeroU64::MIN);
    let ticket = lane.begin(7, 81).map_err(|(error, _)| error)?;
    assert_eq!(lane.abort(8), None);
    assert_eq!(lane.abort(7), Some(ticket));
    assert_eq!(lane.abort(7), None);
    assert_eq!(lane.close(), None);
    assert!(!lane.running(ticket));
    assert_eq!(lane.active(), Some(ticket));
    assert_eq!(lane.begin(7, 82), Err((Error::Closed, 82)));
    let done = lane.complete(ticket, false)?;
    assert_eq!(done.request, 81);
    assert!(done.aborted);
    assert_eq!(lane.active(), None);
    Ok(())
}

#[test]
fn different_radio_tickets_are_not_interchangeable() -> Result<(), Error> {
    let mut left = Owner::new(NonZeroU64::MIN);
    let mut right = Owner::new(NonZeroU64::MIN.saturating_add(1));
    let a = left.begin(0, 0).map_err(|(error, _)| error)?;
    let b = right.begin(0, 0).map_err(|(error, _)| error)?;
    assert!(matches!(left.complete(b, false), Err(Error::Stale)));
    assert_eq!(right.close(), Some(b));
    assert!(right.complete(b, false)?.aborted);
    assert!(!left.complete(a, false)?.aborted);
    Ok(())
}

#[test]
fn producer_handoff_retains_exact_ticket_through_cancel() -> Result<(), Error> {
    use wireless_cfg80211::scan::Producer;
    let mut lane = Owner::new(NonZeroU64::MIN);
    let mut producer = Producer::new();
    let first = lane.begin(1, 42).map_err(|(error, _)| error)?;
    producer.submit(first, 7).map_err(|(error, _)| error)?;
    assert_eq!(producer.active(), Some(first));
    assert_eq!(producer.take(first), Some(7));
    assert_eq!(producer.take(first), None);
    assert_eq!(producer.submit(first, 9), Err((Error::Busy, 9)));
    assert!(producer.running(first));
    assert!(producer.abort(first));
    assert!(!producer.abort(first));
    assert!(!producer.running(first));
    assert!(producer.finish(first, false)?);
    assert!(lane.complete(first, true)?.aborted);

    let second = lane.begin(1, 42).map_err(|(error, _)| error)?;
    producer.submit(second, 8).map_err(|(error, _)| error)?;
    assert!(!producer.abort(first));
    assert_eq!(producer.take(first), None);
    assert_eq!(producer.finish(first, false), Err(Error::Stale));
    assert!(producer.running(second));
    assert_eq!(producer.take(second), Some(8));
    assert!(!producer.finish(second, false)?);
    assert!(!lane.complete(second, false)?.aborted);
    Ok(())
}

#[test]
fn producer_close_cancels_both_queued_and_claimed_work() -> Result<(), Error> {
    use wireless_cfg80211::scan::Producer;
    for claimed in [false, true] {
        let mut lane = Owner::new(NonZeroU64::MIN);
        let mut producer = Producer::new();
        let ticket = lane.begin(1, 42).map_err(|(error, _)| error)?;
        producer.submit(ticket, 7).map_err(|(error, _)| error)?;
        if claimed {
            assert_eq!(producer.take(ticket), Some(7));
        }
        producer.close();
        assert!(!producer.open());
        assert!(!producer.running(ticket));
        assert_eq!(producer.active(), Some(ticket));
        assert_eq!(producer.submit(ticket, 8), Err((Error::Closed, 8)));
        assert!(producer.finish(ticket, false)?);
        assert!(lane.complete(ticket, true)?.aborted);
        assert_eq!(producer.active(), None);
    }
    Ok(())
}

#[test]
fn netdev_down_detaches_host_without_releasing_native_producer() -> Result<(), Error> {
    use wireless_cfg80211::scan::Producer;
    let mut lane = Owner::new(NonZeroU64::MIN);
    let mut producer = Producer::new();
    for claimed in [false, true] {
        let first = lane.begin(1, 42).map_err(|(error, _)| error)?;
        producer.submit(first, 7).map_err(|(error, _)| error)?;
        if claimed {
            assert_eq!(producer.take(first), Some(7));
        }
        assert!(lane.detach_interface(2).is_none());
        assert_eq!(lane.abort(1), Some(first));
        let (ticket, done) = lane.detach_interface(1).ok_or(Error::Stale)?;
        assert_eq!(ticket, first);
        assert!(done.aborted);
        assert_eq!(done.request, 42);
        assert!(producer.abort(ticket));
        assert!(lane.detach_interface(1).is_none());
        assert!(!lane.running(ticket));

        let next = lane.begin(1, 42).map_err(|(error, _)| error)?;
        assert_ne!(next, first);
        assert_eq!(producer.submit(next, 8), Err((Error::Busy, 8)));
        assert_eq!(lane.reject(next)?, 42);
        assert!(matches!(lane.complete(first, false), Err(Error::Stale)));
        assert!(producer.finish(first, false)?);
        let next = lane.begin(1, 42).map_err(|(error, _)| error)?;
        producer.submit(next, 9).map_err(|(error, _)| error)?;
        assert!(matches!(lane.complete(first, false), Err(Error::Stale)));
        assert!(lane.running(next));
        assert!(!producer.finish(next, false)?);
        assert!(!lane.complete(next, false)?.aborted);
    }
    Ok(())
}

#[test]
fn owned_scan_request_and_producer_payload_retire_exactly_once() -> Result<(), Error> {
    use std::{cell::Cell, rc::Rc};
    use wireless_cfg80211::scan::Producer;
    #[derive(Debug)]
    struct Payload {
        id: u8,
        drops: Rc<Cell<usize>>,
    }
    impl Drop for Payload {
        fn drop(&mut self) {
            self.drops.set(self.drops.get() + 1);
        }
    }
    let request_drops = Rc::new(Cell::new(0));
    let work_drops = Rc::new(Cell::new(0));
    let mut lane = Owner::new(NonZeroU64::MIN);
    let mut producer = Producer::new();
    let ticket = lane
        .begin(
            1,
            Payload {
                id: 1,
                drops: Rc::clone(&request_drops),
            },
        )
        .map_err(|(error, _)| error)?;
    producer
        .submit(
            ticket,
            Payload {
                id: 2,
                drops: Rc::clone(&work_drops),
            },
        )
        .map_err(|(error, _)| error)?;
    let input = producer.take(ticket).ok_or(Error::Stale)?;
    assert_eq!(input.id, 2);
    assert_eq!(lane.request(ticket).map(|p| p.id), Some(1));
    assert_eq!(request_drops.get(), 0);
    assert_eq!(work_drops.get(), 0);
    let (detached, completion) = lane.detach_interface(1).ok_or(Error::Stale)?;
    assert_eq!(detached, ticket);
    assert!(completion.aborted);
    assert_eq!(completion.request.id, 1);
    assert_eq!(request_drops.get(), 0);
    assert!(producer.abort(detached));
    drop(completion);
    assert_eq!(request_drops.get(), 1);
    assert_eq!(work_drops.get(), 0);
    assert_eq!(producer.active(), Some(ticket));
    assert!(matches!(lane.complete(ticket, false), Err(Error::Stale)));
    assert!(producer.finish(ticket, false)?);
    drop(input);
    assert_eq!(work_drops.get(), 1);
    assert!(matches!(producer.finish(ticket, false), Err(Error::Stale)));
    assert_eq!(request_drops.get(), 1);
    assert_eq!(work_drops.get(), 1);
    Ok(())
}
