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
