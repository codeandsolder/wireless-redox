// SPDX-License-Identifier: GPL-2.0-only

use wireless_ath12k::rx_delivery::{Queue, Rejected};

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

#[test]
fn whole_receive_owner_survives_overflow_and_fifo_wrap() -> Result<(), String> {
    let mut fifo = check(Queue::new(vec![None, None].into_boxed_slice()))?;
    let first = Box::new([1, 2]);
    let first_ptr = first.as_ptr();
    check(fifo.push(first))?;
    check(fifo.push(Box::new([3, 4])))?;
    let third = Box::new([5, 6]);
    let third_ptr = third.as_ptr();
    let Err(Rejected::Full(third)) = fifo.push(third) else {
        return Err("overflow consumed a whole MPDU".into());
    };
    assert_eq!(third.as_ptr(), third_ptr);
    let first = fifo.pop().ok_or("missing first owner")?;
    assert_eq!(first.as_ptr(), first_ptr);
    assert_eq!(*first, [1, 2]);
    check(fifo.push(third))?;
    assert_eq!(*fifo.pop().ok_or("missing second owner")?, [3, 4]);
    let last = fifo.pop().ok_or("missing retained overflow owner")?;
    assert_eq!(last.as_ptr(), third_ptr);
    assert_eq!(*last, [5, 6]);
    assert!(fifo.is_empty());
    assert!(fifo.pop().is_none());
    Ok(())
}

#[test]
fn close_joins_pending_without_delivering_them() -> Result<(), String> {
    let mut fifo = check(Queue::new(vec![None, None].into_boxed_slice()))?;
    check(fifo.push(11))?;
    check(fifo.push(12))?;
    let checked_out = fifo.pop().ok_or("missing checked-out owner")?;
    fifo.close();
    assert!(fifo.closed());
    assert_eq!(checked_out, 11);
    assert!(fifo.pop().is_none());
    assert!(matches!(fifo.push(13), Err(Rejected::Closed(13))));
    assert_eq!(fifo.discard(), Some(12));
    assert!(fifo.discard().is_none());
    assert!(fifo.is_empty());
    Ok(())
}

#[test]
fn malformed_storage_returns_its_original_owners() -> Result<(), String> {
    let Err(rejected) = Queue::new(vec![Some(Box::new(21)), None].into_boxed_slice()) else {
        return Err("accepted occupied storage".into());
    };
    assert_eq!(rejected[0].as_deref(), Some(&21));
    let empty: Box<[Option<u8>]> = Vec::new().into_boxed_slice();
    let Err(rejected) = Queue::new(empty) else {
        return Err("accepted empty storage".into());
    };
    assert!(rejected.is_empty());
    Ok(())
}
