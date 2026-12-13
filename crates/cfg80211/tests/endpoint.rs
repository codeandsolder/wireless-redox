// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_cfg80211::endpoint::{AssociationOwner, Error, Queue, Rejected, RetryWhen, State};

#[test]
fn bounded_fifo_wrap_and_exact_completion() -> Result<(), Error> {
    for capacity in 1..=16 {
        let mut queue = Queue::new(
            NonZeroU64::MIN,
            (0..capacity).map(|_| None).collect::<Vec<_>>(),
        )?;
        queue.up()?;
        let active = queue.prepare_activation(42)?.commit();
        let mut serial = None;
        let mut next = 0;
        for _ in 0..128 {
            while queue.writable() {
                queue.push(next).map_err(|_| Error::Storage)?;
                next += 1;
            }
            assert!(matches!(queue.push(next), Err(Rejected::Full(owner)) if owner == next));
            let (ticket, packet) = queue.dispatch()?.ok_or(Error::Storage)?;
            assert_eq!(packet.into_parts(), (active, next - capacity));
            assert!(!queue.writable());
            if let Some(old) = serial {
                assert_eq!(queue.complete(old), Err(Error::Dispatch));
            }
            queue.complete(ticket)?;
            assert!(queue.writable());
            assert_eq!(queue.complete(ticket), Err(Error::Dispatch));
            serial = Some(ticket);
        }
        queue.deactivate();
        while queue.discard().is_some() {}
        assert!(queue.drained());
    }
    Ok(())
}

#[test]
fn no_reactivation_until_original_queue_and_dispatch_drained() -> Result<(), Error> {
    let mut queue = Queue::new(NonZeroU64::MIN, [None, None])?;
    assert_eq!(queue.prepare_activation(10).err(), Some(Error::State));
    queue.up()?;
    let old = queue.prepare_activation(10)?.commit();
    assert_eq!(queue.prepare_activation(10).err(), Some(Error::Busy));
    queue.push(1).map_err(|_| Error::Storage)?;
    queue.push(2).map_err(|_| Error::Storage)?;
    let (ticket, first) = queue.dispatch()?.ok_or(Error::Storage)?;
    assert_eq!(first.into_parts(), (old, 1));
    queue.deactivate();
    assert!(matches!(queue.push(3), Err(Rejected::Closed(3))));
    assert!(queue.dispatch()?.is_none());
    assert_eq!(queue.prepare_activation(10).err(), Some(Error::Busy));
    assert_eq!(
        queue.discard().ok_or(Error::Storage)?.into_parts(),
        (old, 2)
    );
    assert_eq!(queue.prepare_activation(10).err(), Some(Error::Busy));
    queue.complete(ticket)?;
    let new = queue.prepare_activation(10)?.commit();
    assert_ne!(old, new);
    assert_eq!(old.route(), new.route());
    assert_ne!(new.serial(), old.serial());
    queue.remove();
    queue.down();
    assert_eq!(queue.state(), State::Removed);
    assert_eq!(queue.up(), Err(Error::State));
    assert_eq!(queue.prepare_activation(11).err(), Some(Error::State));
    Ok(())
}

#[test]
fn admin_down_does_not_restore_association_on_up() -> Result<(), Error> {
    let mut queue = Queue::new(NonZeroU64::MIN, [None])?;
    queue.up()?;
    let old = queue.prepare_activation(1)?.commit();
    queue.push(9).map_err(|_| Error::Storage)?;
    queue.down();
    assert_eq!(queue.up(), Err(Error::Busy));
    assert_eq!(
        queue.discard().ok_or(Error::Storage)?.into_parts(),
        (old, 9)
    );
    queue.up()?;
    assert!(queue.active().is_none());
    assert!(!queue.writable());
    assert!(matches!(queue.push(10), Err(Rejected::Closed(10))));
    assert_ne!(queue.prepare_activation(1)?.commit(), old);
    Ok(())
}

#[test]
fn same_route_on_other_endpoint_is_not_the_same_owner() -> Result<(), Error> {
    let second = NonZeroU64::new(2).ok_or(Error::Storage)?;
    let mut a = Queue::new(NonZeroU64::MIN, [None])?;
    let mut b = Queue::new(second, [None])?;
    a.up()?;
    b.up()?;
    let left = a.prepare_activation(7)?.commit();
    let right = b.prepare_activation(7)?.commit();
    assert_ne!(left, right);
    assert_eq!(left.route(), right.route());
    assert_ne!(left.endpoint(), right.endpoint());
    a.push(8).map_err(|_| Error::Storage)?;
    b.push(9).map_err(|_| Error::Storage)?;
    let (a_ticket, _) = a.dispatch()?.ok_or(Error::Storage)?;
    let (b_ticket, _) = b.dispatch()?.ok_or(Error::Storage)?;
    assert_eq!(a.complete(b_ticket), Err(Error::Dispatch));
    assert_eq!(b.complete(a_ticket), Err(Error::Dispatch));
    a.complete(a_ticket)?;
    b.complete(b_ticket)?;
    assert!(a.drained());
    assert!(b.drained());
    Ok(())
}

#[test]
fn retry_reserves_fifo_capacity_and_never_crosses_close() -> Result<(), Error> {
    let mut queue = Queue::new(NonZeroU64::MIN, [None, None, None])?;
    queue.up()?;
    let active = queue.prepare_activation(4)?.commit();
    queue.push(1).map_err(|_| Error::Storage)?;
    let (ticket, first) = queue.dispatch()?.ok_or(Error::Storage)?;
    let (_, owner) = first.into_parts();
    queue.push(2).map_err(|_| Error::Storage)?;
    queue.push(3).map_err(|_| Error::Storage)?;
    assert!(matches!(queue.push(4), Err(Rejected::Full(4))));
    queue
        .retry(ticket, owner, RetryWhen::Ready)
        .map_err(|error| error.reason)?;
    for expected in [1, 2] {
        let (ticket, packet) = queue.dispatch()?.ok_or(Error::Storage)?;
        assert_eq!(packet.into_parts(), (active, expected));
        queue.complete(ticket)?;
    }
    let (ticket, packet) = queue.dispatch()?.ok_or(Error::Storage)?;
    let (_, owner) = packet.into_parts();
    queue.deactivate();
    let error = queue
        .retry(ticket, owner, RetryWhen::Ready)
        .err()
        .ok_or(Error::Dispatch)?;
    assert_eq!(error.reason, Error::State);
    assert_eq!(error.owner, 3);
    assert!(queue.drained());
    let new = queue.prepare_activation(4)?.commit();
    assert_ne!(new, active);
    assert_eq!(
        queue
            .retry(ticket, 5, RetryWhen::Ready)
            .err()
            .ok_or(Error::Dispatch)?
            .owner,
        5
    );
    assert_eq!(queue.active(), Some(new));
    Ok(())
}

#[test]
fn shared_close_retains_original_host_dispatch_until_real_join() -> Result<(), Error> {
    let endpoint = NonZeroU64::MIN;
    let mut queue = Queue::new(endpoint, [None, None])?;
    let mut owner = AssociationOwner::new(endpoint);
    queue.up()?;
    let original = queue.prepare_activation(7)?.commit();
    owner.install(original)?;
    queue.push(1).map_err(|_| Error::Storage)?;
    queue.push(2).map_err(|_| Error::Storage)?;
    let (dispatch, packet) = queue.dispatch()?.ok_or(Error::Storage)?;

    // MLME may close shared data before the sleepable host close starts.
    // The original admission identity remains, not the current endpoint
    // snapshot (which becomes None when an ndo_stop races this operation).
    owner.close();
    assert_eq!(owner.active(), None);
    assert_eq!(owner.close_target()?, Some(original));
    assert!(owner.pending());
    assert_eq!(owner.retire(), Err(Error::Busy));
    assert_eq!(queue.closed(Some(original)), Err(Error::Busy));
    queue.down();
    assert_eq!(queue.active(), None);
    assert!(queue.matches_close(Some(original)));
    assert_eq!(queue.closed(Some(original)), Err(Error::Busy));
    assert_eq!(
        queue.discard().ok_or(Error::Storage)?.into_parts(),
        (original, 2)
    );
    assert_eq!(queue.closed(Some(original)), Err(Error::Busy));
    assert_eq!(packet.into_parts(), (original, 1));
    queue.complete(dispatch)?;
    let receipt = queue.closed(Some(original))?;
    assert_eq!(owner.install(original), Err(Error::Busy));
    owner.join(receipt)?;
    assert!(!owner.pending());
    owner.join(receipt)?;
    assert_eq!(owner.close_target()?, Some(original));
    assert_eq!(owner.install(original), Err(Error::Dispatch));
    owner.retire()?;
    assert_eq!(owner.close_target()?, None);
    assert_eq!(owner.install(original), Err(Error::Dispatch));
    assert_eq!(owner.join(receipt), Err(Error::Dispatch));
    owner.join(queue.closed(None)?)?;

    // Reusing the route after a new activation cannot let an old join
    // close the replacement, even after the replacement itself closes.
    queue.up()?;
    let replacement = queue.prepare_activation(7)?.commit();
    owner.install(replacement)?;
    assert_ne!(replacement, original);
    assert_eq!(owner.join(receipt), Err(Error::Busy));
    assert!(!queue.matches_close(Some(original)));
    owner.close();
    queue.deactivate();
    assert_eq!(owner.join(receipt), Err(Error::Dispatch));
    assert_eq!(queue.closed(Some(original)), Err(Error::Dispatch));
    owner.join(queue.closed(Some(replacement))?)?;
    assert_eq!(owner.close_target()?, Some(replacement));
    Ok(())
}

#[test]
fn private_association_join_requires_original_endpoint() -> Result<(), Error> {
    let first = NonZeroU64::MIN;
    let second = NonZeroU64::new(2).ok_or(Error::Storage)?;
    let queue = Queue::<u8, u8, _>::new(first, [None])?;
    let foreign = Queue::<u8, u8, _>::new(second, [None])?;
    let mut owner = AssociationOwner::new(first);
    assert_eq!(owner.join(foreign.closed(None)?), Err(Error::Dispatch));
    owner.join(queue.closed(None)?)?;
    Ok(())
}

#[test]
fn pause_preserves_fifo_and_original_retry_without_faking_association_close() -> Result<(), Error> {
    let mut queue = Queue::new(NonZeroU64::MIN, [None, None, None])?;
    queue.up()?;
    let active = queue.prepare_activation(42)?.commit();
    queue.push(1).map_err(|_| Error::Storage)?;
    queue.push(2).map_err(|_| Error::Storage)?;
    let (ticket, packet) = queue.dispatch()?.ok_or(Error::Storage)?;
    let pause = queue.pause()?;
    assert_eq!(queue.paused_joined(pause), Err(Error::Busy));
    assert_eq!(queue.resume(pause), Err(Error::Busy));
    assert_eq!(queue.active(), None);
    assert!(!queue.writable());
    assert!(matches!(queue.push(3), Err(Rejected::Paused(3))));
    assert!(queue.dispatch()?.is_none());
    assert!(queue.discard().is_none());
    assert_eq!(queue.closed(Some(active)), Err(Error::Busy));
    queue
        .retry(ticket, packet.into_parts().1, RetryWhen::Ready)
        .map_err(|e| e.reason)?;
    queue.paused_joined(pause)?;
    assert_eq!(queue.pending(), 2);
    queue.resume(pause)?;
    assert_eq!(queue.active(), Some(active));
    for owner in [1, 2] {
        let (ticket, packet) = queue.dispatch()?.ok_or(Error::Storage)?;
        assert_eq!(packet.into_parts(), (active, owner));
        queue.complete(ticket)?;
    }
    let next = queue.pause()?;
    assert_ne!(pause, next);
    assert_eq!(queue.resume(pause), Err(Error::Dispatch));
    queue.resume(next)?;
    Ok(())
}

#[test]
fn downstream_credit_parks_fifo_without_losing_racing_notification() -> Result<(), Error> {
    for racing in [false, true] {
        let mut queue = Queue::new(NonZeroU64::MIN, [None, None, None])?;
        queue.up()?;
        let active = queue.prepare_activation(4)?.commit();
        queue.push(1).map_err(|_| Error::Storage)?;
        let (ticket, packet) = queue.dispatch()?.ok_or(Error::Storage)?;
        let (_, owner) = packet.into_parts();
        if racing {
            assert!(!queue.credit());
        }
        queue
            .retry(ticket, owner, RetryWhen::Credit)
            .map_err(|error| error.reason)?;
        queue.push(2).map_err(|_| Error::Storage)?;
        assert_eq!(queue.ready(), racing);
        if !racing {
            assert!(queue.dispatch()?.is_none());
            assert!(queue.credit());
        }
        assert!(!queue.credit());
        for expected in [1, 2] {
            let (ticket, packet) = queue.dispatch()?.ok_or(Error::Storage)?;
            assert_eq!(packet.into_parts(), (active, expected));
            queue.complete(ticket)?;
        }
        assert!(!queue.credit());
        queue.push(3).map_err(|_| Error::Storage)?;
        let (ticket, packet) = queue.dispatch()?.ok_or(Error::Storage)?;
        queue
            .retry(ticket, packet.into_parts().1, RetryWhen::Credit)
            .map_err(|error| error.reason)?;
        queue.deactivate();
        assert!(!queue.credit());
        assert_eq!(
            queue.discard().ok_or(Error::Storage)?.into_parts(),
            (active, 3)
        );
        assert!(queue.drained());
        let next = queue.prepare_activation(4)?.commit();
        assert_ne!(next, active);
        queue.push(4).map_err(|_| Error::Storage)?;
        assert!(queue.ready());
        let (ticket, packet) = queue.dispatch()?.ok_or(Error::Storage)?;
        assert_eq!(packet.into_parts(), (next, 4));
        queue.complete(ticket)?;
    }
    Ok(())
}

#[test]
fn pause_does_not_resurrect_stopped_or_removed_endpoint() -> Result<(), Error> {
    let mut queue = Queue::<u8, u8, _>::new(NonZeroU64::MIN, [None])?;
    queue.up()?;
    let old = queue.prepare_activation(1)?.commit();
    let pause = queue.pause()?;
    queue.down();
    assert_eq!(queue.up(), Err(Error::Busy));
    let _ = queue.closed(Some(old))?;
    queue.resume(pause)?;
    assert_eq!(queue.state(), State::Down);
    assert_eq!(queue.active(), None);
    queue.up()?;
    assert_ne!(queue.prepare_activation(1)?.commit(), old);
    let next = queue.pause()?;
    queue.remove();
    assert_eq!(queue.resume(next), Err(Error::Dispatch));
    assert_eq!(queue.up(), Err(Error::State));
    Ok(())
}

#[test]
fn foreign_pause_cannot_join_or_reopen_an_endpoint_with_pending_dispatch() -> Result<(), Error> {
    let mut first = Queue::new(NonZeroU64::MIN, [None, None])?;
    let mut second = Queue::new(NonZeroU64::new(2).ok_or(Error::Storage)?, [None])?;
    first.up()?;
    second.up()?;
    let original = first.prepare_activation(11)?.commit();
    let other = second.prepare_activation(22)?.commit();
    first.push(1).map_err(|_| Error::Storage)?;
    second.push(2).map_err(|_| Error::Storage)?;
    let (ticket, packet) = first.dispatch()?.ok_or(Error::Storage)?;
    let original_pause = first.pause()?;
    let other_pause = second.pause()?;
    assert_eq!(first.paused_joined(other_pause), Err(Error::Dispatch));
    assert_eq!(first.resume(other_pause), Err(Error::Dispatch));
    assert_eq!(first.paused_joined(original_pause), Err(Error::Busy));
    first
        .retry(ticket, packet.into_parts().1, RetryWhen::Ready)
        .map_err(|error| error.reason)?;
    first.resume(original_pause)?;
    let (ticket, packet) = first.dispatch()?.ok_or(Error::Storage)?;
    assert_eq!(packet.into_parts(), (original, 1));
    first.complete(ticket)?;
    assert_eq!(second.active(), None);
    second.resume(other_pause)?;
    let (ticket, packet) = second.dispatch()?.ok_or(Error::Storage)?;
    assert_eq!(packet.into_parts(), (other, 2));
    second.complete(ticket)?;
    Ok(())
}

#[test]
fn rejected_shared_association_never_opens_host_fifo() -> Result<(), Error> {
    let mut queue = Queue::new(NonZeroU64::MIN, [None])?;
    queue.up()?;
    // The shared join rejects the private receipt. No host packet or RX
    // activation may observe it, and its identity can never be reused.
    let rejected = queue.prepare_activation(42)?.activation();
    assert!(queue.active().is_none());
    assert!(!queue.writable());
    assert!(matches!(queue.push(10), Err(Rejected::Closed(10))));
    let prepared = queue.prepare_activation(42)?;
    assert_ne!(prepared.activation(), rejected);
    let joined = prepared.commit();
    assert_eq!(queue.active(), Some(joined));
    queue.push(11).map_err(|_| Error::Storage)?;
    let (ticket, packet) = queue.dispatch()?.ok_or(Error::Storage)?;
    assert_eq!(packet.into_parts(), (joined, 11));
    queue.complete(ticket)?;
    Ok(())
}

#[test]
fn credit_arriving_during_pause_is_retained_without_running_fifo() -> Result<(), Error> {
    let mut queue = Queue::new(NonZeroU64::MIN, [None, None])?;
    queue.up()?;
    let active = queue.prepare_activation(3)?.commit();
    queue.push(17).map_err(|_| Error::Storage)?;
    let (ticket, packet) = queue.dispatch()?.ok_or(Error::Storage)?;
    queue
        .retry(ticket, packet.into_parts().1, RetryWhen::Credit)
        .map_err(|error| error.reason)?;
    let pause = queue.pause()?;
    assert!(!queue.credit());
    assert!(!queue.ready());
    assert!(queue.dispatch()?.is_none());
    queue.resume(pause)?;
    assert!(queue.ready());
    let (ticket, packet) = queue.dispatch()?.ok_or(Error::Storage)?;
    assert_eq!(packet.into_parts(), (active, 17));
    queue.complete(ticket)?;
    Ok(())
}
