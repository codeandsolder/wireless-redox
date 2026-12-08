// SPDX-License-Identifier: GPL-2.0-only
//! Read-only Linux time-quality ABI.
#![expect(unsafe_code, reason = "Read-only libc clock and credential ABI")]

use std::mem::MaybeUninit;
use wireless_cfg80211::regulatory::{ClockBounds, dfs_io::ClockSample};

fn monotonic_ms() -> Option<u64> {
    let mut time = MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: the kernel initializes the entire timespec on success.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, time.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: successful clock_gettime initialized the output.
    let time = unsafe { time.assume_init() };
    u64::try_from(time.tv_sec)
        .ok()?
        .checked_mul(1000)?
        .checked_add(u64::try_from(time.tv_nsec).ok()? / 1_000_000)
}

pub fn uid() -> u32 {
    // SAFETY: geteuid has no memory or resource preconditions.
    unsafe { libc::geteuid() }
}

pub fn sample() -> Option<ClockSample> {
    let before = monotonic_ms()?;
    // SAFETY: timex is a C integer aggregate, for which zero is valid.
    let mut tx: libc::timex = unsafe { std::mem::zeroed() };
    // SAFETY: tx is writable and modes=0 requests only a read.
    let result = unsafe { libc::adjtimex(&raw mut tx) };
    let after = monotonic_ms()?;
    if result < 0
        || result == libc::TIME_ERROR
        || tx.status & (libc::STA_UNSYNC | libc::STA_CLOCKERR) != 0
    {
        return None;
    }
    let fraction = u64::try_from(tx.time.tv_usec).ok()?;
    let units = if tx.status & libc::STA_NANO != 0 {
        1_000_000_000
    } else {
        1_000_000
    };
    if fraction >= units {
        return None;
    }
    let center = u64::try_from(tx.time.tv_sec)
        .ok()?
        .checked_mul(1000)?
        .checked_add(fraction / (units / 1000))?;
    let margin = u64::try_from(tx.maxerror)
        .ok()?
        .div_ceil(1000)
        .checked_add(after.checked_sub(before)?)?
        // Leap transition and clock sample rounding.
        .checked_add(if result == libc::TIME_OK { 2 } else { 1002 })?;
    Some(ClockSample {
        monotonic_ms: after,
        bounds: ClockBounds::new(center.checked_sub(margin)?, center.checked_add(margin)?)?,
    })
}
