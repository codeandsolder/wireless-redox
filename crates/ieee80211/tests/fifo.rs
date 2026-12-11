// SPDX-License-Identifier: GPL-2.0-only
use wireless_ieee80211::fifo::{Fifo, Serial};

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

#[test]
fn fifo_preserves_owners_and_order_for_non_power_of_two_capacity() -> Result<(), String> {
    let mut fifo = check(Fifo::new([None; 3]))?;
    for cycle in 0..100 {
        let start = cycle * 3;
        assert!(fifo.is_empty());
        assert_eq!(fifo.available(), 3);
        for i in start..start + 3 {
            check(fifo.push(i))?;
        }
        assert_eq!(fifo.len(), 3);
        assert_eq!(fifo.push(999), Err(999));
        assert_eq!(fifo.pop(), Some(start));
        check(fifo.push(start + 3))?;
        assert_eq!(fifo.pop(), Some(start + 1));
        assert_eq!(fifo.pop(), Some(start + 2));
        assert_eq!(fifo.pop(), Some(start + 3));
        assert_eq!(fifo.pop(), None);
    }
    assert!(Fifo::new([Some(5), None]).is_err());
    assert!(Fifo::new([] as [Option<u8>; 0]).is_err());
    Ok(())
}

#[test]
fn active_drainer_keeps_original_order_and_handoff_across_empty_queue() -> Result<(), String> {
    let mut queue = check(Serial::new([None, None]))?;
    assert!(queue.joined());
    let first = vec![1];
    let pointer = first.as_ptr();
    assert!(check(queue.push(first))?);
    assert!(!queue.joined());
    let current = queue.take_next().ok_or("first original")?;
    assert_eq!(current.as_ptr(), pointer);
    // Another producer arrives while the first callback owns the item.
    assert!(!check(queue.push(vec![2]))?);
    assert!(!check(queue.push(vec![3]))?);
    let rejected = vec![4];
    let ptr = rejected.as_ptr();
    let rejected = queue.push(rejected).err().ok_or("overflow")?;
    assert_eq!(rejected.as_ptr(), ptr);
    assert_eq!(queue.available(), 0);
    assert_eq!(queue.take_next(), Some(vec![2]));
    assert!(!check(queue.push(rejected))?);
    assert_eq!(queue.take_next(), Some(vec![3]));
    assert_eq!(queue.take_next(), Some(vec![4]));
    // An empty queue is not yet a joined callback owner.
    assert!(!queue.joined());
    assert!(!check(queue.push(vec![5]))?);
    assert_eq!(queue.take_next(), Some(vec![5]));
    assert_eq!(queue.take_next(), None);
    assert!(queue.joined());
    assert!(check(queue.push(vec![6]))?);
    assert_eq!(queue.take_next(), Some(vec![6]));
    assert_eq!(queue.take_next(), None);
    assert!(queue.joined());
    Ok(())
}

#[test]
fn full_delivery_queue_does_not_consume_original_physical_owner() -> Result<(), String> {
    let mut queue = check(Serial::new([None]))?;
    assert!(check(queue.push(vec![1]))?);
    let original = vec![2, 3];
    let pointer = original.as_ptr();
    let mut terminal = false;
    let rejected = queue
        .push_from(original, |packet| {
            terminal = true;
            packet
        })
        .err()
        .ok_or("full queue consumed owner")?;
    assert!(!terminal);
    assert_eq!(rejected.as_ptr(), pointer);
    assert_eq!(queue.take_next(), Some(vec![1]));
    assert!(!check(queue.push_from(rejected, |packet| {
        terminal = true;
        packet
    }))?);
    assert!(terminal);
    let delivered = queue.take_next().ok_or("original")?;
    assert_eq!(delivered.as_ptr(), pointer);
    assert_eq!(queue.take_next(), None);
    assert!(queue.joined());
    Ok(())
}
