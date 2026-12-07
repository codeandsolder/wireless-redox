// SPDX-License-Identifier: GPL-2.0-only

use core::num::NonZeroU64;
use wireless_ath12k::{
    transport::BootIdentity,
    tx_terminal::{Error, Pool, Slot},
};

fn boot(generation: u64) -> BootIdentity {
    BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::new(generation).unwrap(),
    }
}

#[test]
fn original_capacity_survives_checkout_and_retry() {
    let mut pool = Pool::new(
        boot(1),
        Vec::from([Slot::EMPTY, Slot::EMPTY, Slot::EMPTY]).into_boxed_slice(),
    )
    .unwrap();
    let a = pool.reserve().unwrap();
    let b = pool.reserve().unwrap();
    let c = pool.reserve().unwrap();
    assert_eq!(pool.reserve(), Err(Error::Busy));
    // Actual completion order is independent of descriptor allocation.
    pool.ready(b, Box::new(2u32)).unwrap();
    pool.ready(a, Box::new(1)).unwrap();
    let mut head = pool.take().unwrap().unwrap();
    let address = core::ptr::from_ref(&**head.owner_mut());
    assert_eq!(**head.owner_mut(), 2);
    assert_eq!(pool.reserve(), Err(Error::Busy));
    assert!(matches!(pool.take(), Err(Error::Busy)));
    pool.ready(c, Box::new(3)).unwrap();
    pool.retry(head).unwrap();
    let mut head = pool.take().unwrap().unwrap();
    assert_eq!(core::ptr::from_ref(&**head.owner_mut()), address);
    assert_eq!(*pool.finish(head).unwrap(), 2);
    let next = pool.reserve().unwrap();
    assert_ne!(next, b);
    assert_eq!(pool.cancel(b), Err(Error::Stale));
    assert_eq!(pool.ready(b, Box::new(22)).unwrap_err().owner.as_ref(), &22);
    pool.ready(next, Box::new(4)).unwrap();
    for expected in [1, 3, 4] {
        let head = pool.take().unwrap().unwrap();
        assert_eq!(*pool.finish(head).unwrap(), expected);
    }
    assert!(pool.take().unwrap().is_none());
    pool.seal();
    assert!(pool.drained());
}

#[test]
fn sealed_pool_keeps_private_and_physical_owners_until_exact_join() {
    let mut pool = Pool::new(
        boot(2),
        Vec::from([Slot::EMPTY, Slot::EMPTY]).into_boxed_slice(),
    )
    .unwrap();
    let private = pool.reserve().unwrap();
    let physical = pool.reserve().unwrap();
    pool.seal();
    assert_eq!(pool.reserve(), Err(Error::Busy));
    assert!(!pool.drained());
    pool.cancel(private).unwrap();
    pool.ready(physical, String::from("original")).unwrap();
    assert!(pool.cancel(physical).is_err());
    let duplicate = pool.ready(physical, String::from("duplicate")).unwrap_err();
    assert_eq!(duplicate.owner, "duplicate");
    let head = pool.take().unwrap().unwrap();
    assert!(!pool.drained());
    pool.retry(head).unwrap();
    let head = pool.take().unwrap().unwrap();
    assert_eq!(pool.finish(head).unwrap(), "original");
    assert!(pool.drained());
}

#[test]
fn foreign_boot_cannot_claim_or_finish_reused_slot() {
    let mut old = Pool::new(boot(3), Vec::from([Slot::EMPTY]).into_boxed_slice()).unwrap();
    let mut new = Pool::new(boot(4), Vec::from([Slot::EMPTY]).into_boxed_slice()).unwrap();
    let a = old.reserve().unwrap();
    let b = new.reserve().unwrap();
    assert!(!new.reserved(a));
    let rejected = new.ready(a, Box::new(1u32)).unwrap_err();
    old.ready(a, rejected.owner).unwrap();
    new.ready(b, Box::new(2u32)).unwrap();
    let old_head = old.take().unwrap().unwrap();
    let new_head = new.take().unwrap().unwrap();
    let rejected = new.finish(old_head).unwrap_err();
    assert_eq!(rejected.reason, Error::Stale);
    assert_eq!(*old.finish(rejected.owner).unwrap(), 1);
    assert_eq!(*new.finish(new_head).unwrap(), 2);
}
