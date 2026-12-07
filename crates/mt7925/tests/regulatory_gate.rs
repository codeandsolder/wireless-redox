// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use std::{sync::Barrier, thread};
use wireless_mt7925::{
    regulatory_gate::{Gate, Latest},
    session::Epoch,
};

const EPOCH: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};

#[test]
fn old_revisions_never_reopen() -> Result<(), &'static str> {
    let gate = Gate::new(EPOCH);
    assert!(!gate.allowed());
    assert_eq!(gate.admitted(), None);
    let first = gate.revoke().ok_or("first revision")?;
    assert!(gate.pending(first));
    assert!(gate.publish(first));
    assert_eq!(gate.admitted(), Some(first));
    let second = gate.revoke().ok_or("second revision")?;
    assert!(!gate.current(first));
    assert!(!gate.publish(first));
    assert!(gate.pending(second));
    assert!(gate.publish(second));
    assert!(!gate.current(first));
    assert!(gate.current(second));
    gate.seal();
    assert!(!gate.allowed());
    assert_eq!(gate.revoke(), None);
    assert!(!gate.publish(second));
    Ok(())
}

#[test]
fn queue_retains_only_the_latest_snapshot_including_failure() -> Result<(), &'static str> {
    let gate = Gate::new(EPOCH);
    let mut latest = Latest::<Result<u8, u8>>::new();
    let first_ticket = latest.revoke(&gate).ok_or("first revision")?;
    assert!(latest.submit(&gate, first_ticket, Ok(1)));
    let first = latest.take(&gate).ok_or("first snapshot")?;
    let second_ticket = latest.revoke(&gate).ok_or("second revision")?;
    assert!(!latest.retry(&gate, first));
    assert!(latest.submit(&gate, second_ticket, Err(2)));
    let second = latest.take(&gate).ok_or("failed snapshot")?;
    assert_eq!(second.value, Err(2));
    assert!(latest.retry(&gate, second));
    let third_ticket = latest.revoke(&gate).ok_or("third revision")?;
    assert!(latest.submit(&gate, third_ticket, Ok(3)));
    let third = latest.take(&gate).ok_or("latest snapshot")?;
    assert_eq!(third.value, Ok(3));
    latest.close(&gate);
    assert!(!gate.publish(third.ticket));
    assert!(!latest.retry(&gate, third));
    assert!(!latest.submit(&gate, third_ticket, Ok(4)));
    Ok(())
}

#[test]
fn racing_publication_cannot_defeat_revocation_or_shutdown() -> Result<(), &'static str> {
    for _ in 0..128 {
        let gate = Gate::new(EPOCH);
        let old = gate.revoke().ok_or("initial revision")?;
        let barrier = Barrier::new(2);
        let newer = thread::scope(|scope| {
            let publish = scope.spawn(|| {
                barrier.wait();
                gate.publish(old)
            });
            barrier.wait();
            let newer = gate.revoke();
            publish.join().map_err(|_| "publish thread")?;
            newer.ok_or("new revision")
        })?;
        assert!(!gate.allowed());
        assert!(!gate.current(old));
        assert!(gate.pending(newer));
        thread::scope(|scope| {
            let publish = scope.spawn(|| {
                barrier.wait();
                gate.publish(newer)
            });
            barrier.wait();
            gate.seal();
            publish.join().map_err(|_| "publish thread")
        })?;
        assert_eq!(gate.admitted(), None);
        assert_eq!(gate.revoke(), None);
    }
    Ok(())
}

#[test]
fn tickets_are_epoch_scoped() -> Result<(), &'static str> {
    let a = Gate::new(EPOCH);
    let b = Gate::new(Epoch {
        generation: NonZeroU64::new(2).ok_or("generation")?,
        ..EPOCH
    });
    let ta = a.revoke().ok_or("first")?;
    let tb = b.revoke().ok_or("second")?;
    assert!(!a.pending(tb));
    assert!(!b.publish(ta));
    assert!(b.publish(tb));
    assert!(!b.current(ta));
    Ok(())
}

#[test]
fn out_of_order_snapshot_delivery_cannot_steal_newer_revision() -> Result<(), &'static str> {
    let gate = Gate::new(EPOCH);
    let mut latest = Latest::<Result<u8, u8>>::new();
    let old = latest.revoke(&gate).ok_or("old revision")?;
    let new = latest.revoke(&gate).ok_or("new revision")?;
    assert!(!latest.submit(&gate, old, Ok(1)));
    assert!(latest.take(&gate).is_none());
    assert!(latest.submit(&gate, new, Err(2)));
    assert!(!latest.submit(&gate, old, Ok(3)));
    let snapshot = latest.take(&gate).ok_or("new snapshot")?;
    assert_eq!(snapshot.ticket, new);
    assert_eq!(snapshot.value, Err(2));
    assert!(!latest.submit(&gate, new, Ok(4)));
    Ok(())
}
