// SPDX-License-Identifier: GPL-2.0-only

use wireless_ath12k::rx_delivery::{Queue, Rejected};

#[test]
fn whole_receive_owner_survives_overflow_and_fifo_wrap() {
    let mut fifo = Queue::new(vec![None, None].into_boxed_slice()).unwrap();
    let first = Box::new([1, 2]);
    let first_ptr = first.as_ptr();
    fifo.push(first).unwrap();
    fifo.push(Box::new([3, 4])).unwrap();
    let third = Box::new([5, 6]);
    let third_ptr = third.as_ptr();
    let Err(Rejected::Full(third)) = fifo.push(third) else {
        panic!("overflow consumed a whole MPDU");
    };
    assert_eq!(third.as_ptr(), third_ptr);
    let first = fifo.pop().unwrap();
    assert_eq!(first.as_ptr(), first_ptr);
    assert_eq!(*first, [1, 2]);
    fifo.push(third).unwrap();
    assert_eq!(*fifo.pop().unwrap(), [3, 4]);
    let last = fifo.pop().unwrap();
    assert_eq!(last.as_ptr(), third_ptr);
    assert_eq!(*last, [5, 6]);
    assert!(fifo.is_empty());
    assert!(fifo.pop().is_none());
}

#[test]
fn close_joins_pending_without_delivering_them() {
    let mut fifo = Queue::new(vec![None, None].into_boxed_slice()).unwrap();
    fifo.push(11).unwrap();
    fifo.push(12).unwrap();
    let checked_out = fifo.pop().unwrap();
    fifo.close();
    assert!(fifo.closed());
    assert_eq!(checked_out, 11);
    assert!(fifo.pop().is_none());
    assert!(matches!(fifo.push(13), Err(Rejected::Closed(13))));
    assert_eq!(fifo.discard(), Some(12));
    assert!(fifo.discard().is_none());
    assert!(fifo.is_empty());
}

#[test]
fn malformed_storage_returns_its_original_owners() {
    let rejected = Queue::new(vec![Some(Box::new(21)), None].into_boxed_slice()).unwrap_err();
    assert_eq!(rejected[0].as_deref(), Some(&21));
    let empty: Box<[Option<u8>]> = Vec::new().into_boxed_slice();
    assert!(Queue::new(empty).unwrap_err().is_empty());
}
