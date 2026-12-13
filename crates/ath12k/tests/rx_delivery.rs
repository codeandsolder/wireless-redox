// SPDX-License-Identifier: GPL-2.0-only

use wireless_ath12k::rx_delivery::{Queue, Rejected};

#[test]
fn whole_receive_owner_survives_overflow_and_fifo_wrap() -> Result<(), &'static str> {
    let mut fifo = Queue::new(vec![None, None].into_boxed_slice())
        .map_err(|_| "valid empty storage rejected")?;
    let first = Box::new([1, 2]);
    let first_ptr = first.as_ptr();
    fifo.push(first).map_err(|_| "open FIFO rejected owner")?;
    fifo.push(Box::new([3, 4]))
        .map_err(|_| "open FIFO rejected owner")?;
    let third = Box::new([5, 6]);
    let third_ptr = third.as_ptr();
    let Err(Rejected::Full(third)) = fifo.push(third) else {
        return Err("overflow consumed a whole MPDU");
    };
    assert_eq!(third.as_ptr(), third_ptr);
    let first = fifo.pop().ok_or("missing queued owner")?;
    assert_eq!(first.as_ptr(), first_ptr);
    assert_eq!(*first, [1, 2]);
    fifo.push(third).map_err(|_| "open FIFO rejected owner")?;
    assert_eq!(*fifo.pop().ok_or("missing queued owner")?, [3, 4]);
    let last = fifo.pop().ok_or("missing queued owner")?;
    assert_eq!(last.as_ptr(), third_ptr);
    assert_eq!(*last, [5, 6]);
    assert!(fifo.is_empty());
    assert!(fifo.pop().is_none());
    Ok(())
}

#[test]
fn close_joins_pending_without_delivering_them() -> Result<(), &'static str> {
    let mut fifo = Queue::new(vec![None, None].into_boxed_slice())
        .map_err(|_| "valid empty storage rejected")?;
    fifo.push(11).map_err(|_| "open FIFO rejected owner")?;
    fifo.push(12).map_err(|_| "open FIFO rejected owner")?;
    let checked_out = fifo.pop().ok_or("missing queued owner")?;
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
fn malformed_storage_returns_its_original_owners() -> Result<(), &'static str> {
    let Err(rejected) = Queue::new(vec![Some(Box::new(21)), None].into_boxed_slice()) else {
        return Err("occupied storage accepted");
    };
    assert_eq!(rejected[0].as_deref(), Some(&21));
    let empty: Box<[Option<u8>]> = Vec::new().into_boxed_slice();
    let Err(empty) = Queue::new(empty) else {
        return Err("empty allocation accepted");
    };
    assert!(empty.is_empty());
    Ok(())
}

#[test]
fn same_boot_pause_discards_old_whole_mpdus_and_reuses_original_storage() -> Result<(), &'static str>
{
    let mut fifo = Queue::new(vec![None, None].into_boxed_slice())
        .map_err(|_| "valid empty storage rejected")?;
    fifo.push(Box::new(1))
        .map_err(|_| "open FIFO rejected owner")?;
    fifo.push(Box::new(2))
        .map_err(|_| "open FIFO rejected owner")?;
    let checked_out = fifo.pop().ok_or("missing queued owner")?;
    assert!(fifo.pause());
    assert!(!fifo.pause());
    assert!(fifo.pop().is_none());
    let refused = Box::new(3);
    let addr = core::ptr::from_ref(refused.as_ref());
    let Err(Rejected::Closed(refused)) = fifo.push(refused) else {
        return Err("paused queue accepted new owner");
    };
    assert_eq!(core::ptr::from_ref(refused.as_ref()), addr);
    assert!(!fifo.resume());
    assert_eq!(*fifo.discard().ok_or("missing paused owner")?, 2);
    assert_eq!(*checked_out, 1);
    drop(checked_out);
    assert!(fifo.resume());
    assert!(!fifo.resume());
    fifo.push(refused).map_err(|_| "open FIFO rejected owner")?;
    assert_eq!(*fifo.pop().ok_or("missing queued owner")?, 3);
    assert!(fifo.pause());
    fifo.close();
    assert!(!fifo.resume());
    assert!(fifo.closed());
    Ok(())
}
