// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    ce_owner::Identity,
    ce_refill::{Error, Retry},
    transport::BootIdentity,
};

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const fn pipe(pipe: u8) -> Identity {
    Identity { boot: BOOT, pipe }
}

#[test]
fn one_timer_coalesces_all_receive_debt_including_updates_during_pass() -> Result<(), Error> {
    let mut retry = Retry::new(BOOT);
    let ticket = retry.update(pipe(1), 32)?.ok_or(Error::State)?;
    assert!(retry.update(pipe(5), 10)?.is_none());
    assert!(retry.update(pipe(4), 1).is_err());
    let pass = retry
        .begin(ticket)
        .map_err(|error| error.reason)?
        .ok_or(Error::State)?;
    assert_eq!(pass.pipes().collect::<Vec<_>>(), [1, 5]);
    assert!(retry.update(pipe(1), 0)?.is_none());
    assert!(retry.update(pipe(5), 2)?.is_none());
    assert!(retry.update(pipe(9), 4)?.is_none());
    let ticket = retry
        .finish(pass)
        .map_err(|error| error.reason)?
        .ok_or(Error::State)?;
    let pass = retry
        .begin(ticket)
        .map_err(|error| error.reason)?
        .ok_or(Error::State)?;
    assert_eq!(pass.pipes().collect::<Vec<_>>(), [5, 9]);
    assert!(retry.update(pipe(5), 0)?.is_none());
    assert!(retry.update(pipe(9), 0)?.is_none());
    assert!(retry.finish(pass).map_err(|error| error.reason)?.is_none());
    let ticket = retry.update(pipe(2), 1)?.ok_or(Error::State)?;
    assert!(retry.update(pipe(2), 0)?.is_none());
    assert!(retry.begin(ticket).map_err(|error| error.reason)?.is_none());
    retry.close();
    assert!(retry.drained());
    Ok(())
}

#[test]
fn stale_and_closed_retry_callbacks_preserve_ticket_and_never_reschedule() -> Result<(), Error> {
    let mut retry = Retry::new(BOOT);
    let mut stale = Retry::new(BootIdentity {
        generation: BOOT.generation.saturating_add(1),
        ..BOOT
    });
    let ticket = retry.update(pipe(1), 1)?.ok_or(Error::State)?;
    let rejected = stale.begin(ticket).err().ok_or(Error::State)?;
    assert_eq!(rejected.reason, Error::WrongBoot);
    let rejected = retry.cancel(rejected.owner).err().ok_or(Error::State)?;
    assert_eq!(rejected.reason, Error::State);
    retry.close();
    assert!(!retry.drained());
    retry.cancel(rejected.owner).map_err(|error| error.reason)?;
    assert!(retry.drained());
    assert!(matches!(retry.update(pipe(1), 1), Err(Error::State)));

    let mut retry = Retry::new(BOOT);
    let ticket = retry.update(pipe(5), 1)?.ok_or(Error::State)?;
    let pass = retry
        .begin(ticket)
        .map_err(|error| error.reason)?
        .ok_or(Error::State)?;
    retry.close();
    assert!(!retry.drained());
    assert!(retry.finish(pass).map_err(|error| error.reason)?.is_none());
    assert!(retry.drained());
    Ok(())
}
