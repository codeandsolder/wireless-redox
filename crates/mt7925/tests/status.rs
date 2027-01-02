// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_mt7925::{
    mac_txs::{ReportFormat, Status},
    session::Epoch,
    status::{
        self, ArrivalOrder, Error, Observation, Outcome, Pool, ReportTiming, Slot, Station, Ticket,
    },
};

fn epoch(generation: u64) -> Result<Epoch, Error> {
    Ok(Epoch {
        device: NonZeroU64::new(1).ok_or(Error::Geometry)?,
        generation: NonZeroU64::new(generation).ok_or(Error::Geometry)?,
    })
}

fn station(wlan: u16, generation: u64, incarnation: u64) -> Result<Station, Error> {
    Ok(Station {
        epoch: epoch(generation)?,
        wlan,
        incarnation: NonZeroU64::new(incarnation).ok_or(Error::Geometry)?,
    })
}

fn pool<const N: usize>(key: Station) -> Result<Pool<[Slot<u32>; N]>, Error> {
    Pool::new(key, core::array::from_fn(|_| Slot::vacant())).map_err(|(error, _)| error)
}

fn report(wlan: u16, pid: u8, format: u8, failed: bool) -> Status {
    let mut raw = [0; 12];
    raw[0] = (u32::from(format) << 23) | (u32::from(failed) << 16) | (1 << 15);
    raw[2] = u32::from(wlan) << 16;
    raw[3] = u32::from(pid) << 24;
    Status::decode(raw)
}

fn wire(ticket: Ticket, failed: bool) -> Status {
    report(
        ticket.station().wlan,
        ticket.pid(),
        ticket.format() as u8,
        failed,
    )
}

#[test]
fn complete_inventory_independent_station_namespaces_and_stale_tickets() -> Result<(), Error> {
    let key = station(2, 1, 1)?;
    let mut first = pool::<{ status::PID_COUNT }>(key)?;
    let mut second = pool::<{ status::PID_COUNT }>(station(3, 1, 2)?)?;
    let mut tickets = Vec::new();
    for pid in status::FIRST_PID..status::END_PID {
        let ticket = first.reserve(ReportFormat::Packet)?;
        let other = second.reserve(ReportFormat::Packet)?;
        assert_eq!(ticket.pid(), pid);
        assert_eq!(other.pid(), pid);
        assert_eq!(first.cancel_unpublished(other), Err(Error::WrongStation));
        tickets.push(ticket);
    }
    assert_eq!(first.available(), 0);
    assert_eq!(first.reserve(ReportFormat::Packet), Err(Error::Full));
    for ticket in &tickets {
        first.cancel_unpublished(*ticket)?;
    }
    assert_eq!(first.available() as usize, status::PID_COUNT);
    for old in tickets {
        let replacement = first.reserve(ReportFormat::Packet)?;
        assert_eq!(replacement.pid(), old.pid());
        assert_ne!(replacement, old);
        assert_eq!(first.cancel_unpublished(old), Err(Error::Stale));
        first.cancel_unpublished(replacement)?;
    }
    Ok(())
}

#[test]
fn both_completion_orders_preserve_original_owner_and_ack_evidence() -> Result<(), Error> {
    let key = station(4, 1, 1)?;
    let mut pool = pool::<2>(key)?;
    for failed in [false, true] {
        let ticket = pool.reserve(ReportFormat::Packet)?;
        let status = wire(ticket, failed);
        assert_eq!(pool.report(key.epoch, status, 1), Observation::Unknown);
        pool.publish(ticket)?;
        assert_eq!(pool.report(key.epoch, status, 2), Observation::Stored);
        assert_eq!(pool.report(key.epoch, status, 3), Observation::Duplicate);
        assert_eq!(pool.next_deadline(), None);
        assert!(pool.expire_one(u64::MAX).is_none());
        let completion = pool
            .retire(ticket, 17, 1000)
            .map_err(|failure| failure.reason)?
            .ok_or(Error::State)?;
        assert_eq!(completion.receipt().ticket(), ticket);
        assert_eq!(*completion.owner(), 17);
        assert_eq!(
            *completion.receipt().outcome(),
            Outcome::Reported {
                status,
                timing: ReportTiming {
                    report_ms: 2,
                    retirement_ms: 1000,
                    order: ArrivalOrder::StatusFirst
                },
            }
        );
        assert_eq!(status.acknowledged(), Some(!failed));
        assert_eq!(pool.report(key.epoch, status, 1001), Observation::Unknown);

        let ticket = pool.reserve(ReportFormat::Packet)?;
        let status = wire(ticket, failed);
        pool.publish(ticket)?;
        assert_eq!(
            pool.retire(ticket, 29, 1002)
                .map_err(|failure| failure.reason)?,
            None
        );
        assert_eq!(pool.next_deadline(), Some(1252));
        let Observation::Complete(completion) = pool.report(key.epoch, status, 1251) else {
            return Err(Error::State);
        };
        assert_eq!(*completion.owner(), 29);
        assert_eq!(
            *completion.receipt().outcome(),
            Outcome::Reported {
                status,
                timing: ReportTiming {
                    report_ms: 1251,
                    retirement_ms: 1002,
                    order: ArrivalOrder::RetirementFirst
                },
            }
        );
        assert_eq!(pool.next_deadline(), None);
    }
    assert_eq!(pool.available(), 2);
    Ok(())
}

#[test]
fn timeout_is_not_ack_and_quarantine_prevents_misattribution() -> Result<(), Error> {
    let key = station(1, 1, 1)?;
    let mut pool = pool::<1>(key)?;
    let ticket = pool.reserve(ReportFormat::Packet)?;
    pool.publish(ticket)?;
    assert!(pool.expire_one(u64::MAX).is_none());
    assert_eq!(
        pool.retire(ticket, 19, 800)
            .map_err(|failure| failure.reason)?,
        None
    );
    assert_eq!(pool.next_deadline(), Some(1050));
    assert!(pool.expire_one(1049).is_none());
    let completion = pool.expire_one(1050).ok_or(Error::State)?;
    assert_eq!(*completion.owner(), 19);
    assert_eq!(completion.receipt().ticket(), ticket);
    assert_eq!(*completion.receipt().outcome(), Outcome::Timeout);
    assert!(pool.expire_one(u64::MAX).is_none());
    assert_eq!(pool.next_deadline(), None);
    assert_eq!(pool.reserve(ReportFormat::Packet), Err(Error::Full));
    assert_eq!(
        pool.pressure(),
        status::Pressure {
            available: 0,
            live: 0,
            waiting: 0,
            quarantined: 1,
            untracked: 0
        }
    );
    assert_eq!(
        pool.report(epoch(2)?, wire(ticket, false), 1051),
        Observation::Unknown
    );
    assert_eq!(
        pool.report(key.epoch, report(2, ticket.pid(), 0, false), 1051),
        Observation::Unknown
    );
    assert_eq!(
        pool.report(key.epoch, wire(ticket, false), 1051),
        Observation::Late
    );
    assert_eq!(
        pool.report(key.epoch, wire(ticket, false), 1052),
        Observation::Unknown
    );
    let next = pool.reserve(ReportFormat::Packet)?;
    assert_eq!(next.pid(), ticket.pid());
    assert_ne!(next, ticket);
    assert_eq!(
        pool.retire(ticket, 55, 1053)
            .err()
            .ok_or(Error::State)?
            .owner,
        55
    );
    Ok(())
}

#[test]
fn late_report_before_timer_obeys_same_deadline() -> Result<(), Error> {
    let key = station(1, 1, 1)?;
    for elapsed in [249, 250, 251] {
        let mut pool = pool::<1>(key)?;
        let ticket = pool.reserve(ReportFormat::Packet)?;
        pool.publish(ticket)?;
        assert_eq!(
            pool.retire(ticket, 9, 100)
                .map_err(|failure| failure.reason)?,
            None
        );
        let wire = wire(ticket, false);
        let Observation::Complete(completion) = pool.report(key.epoch, wire, 100 + elapsed) else {
            return Err(Error::State);
        };
        assert_eq!(*completion.owner(), 9);
        assert_eq!(
            *completion.receipt().outcome(),
            if elapsed < 250 {
                Outcome::Reported {
                    status: wire,
                    timing: ReportTiming {
                        report_ms: 100 + elapsed,
                        retirement_ms: 100,
                        order: ArrivalOrder::RetirementFirst,
                    },
                }
            } else {
                Outcome::Timeout
            }
        );
        assert_eq!(pool.available(), 1);
        assert_eq!(pool.next_deadline(), None);
    }
    Ok(())
}

#[test]
fn invalid_report_and_publication_rollback() -> Result<(), Error> {
    let key = station(0, 1, 1)?;
    let mut pool = pool::<1>(key)?;
    let ticket = pool.reserve(ReportFormat::Packet)?;
    pool.check_prepared(ticket)?;
    pool.publish(ticket)?;
    assert_eq!(pool.publish(ticket), Err(Error::State));
    for pid in [0, 1, 2, 4, 127, 128, 255] {
        assert_eq!(
            pool.report(key.epoch, report(0, pid, 0, false), 5),
            Observation::Unknown
        );
    }
    for format in [2, 3] {
        assert_eq!(
            pool.report(key.epoch, report(0, ticket.pid(), format, false), 5),
            Observation::Unknown
        );
    }
    pool.unpublish(ticket)?;
    assert_eq!(
        pool.report(key.epoch, wire(ticket, false), 6),
        Observation::Unknown
    );
    let failure = pool.retire(ticket, 11, 6).err().ok_or(Error::State)?;
    assert_eq!((failure.reason, failure.owner), (Error::State, 11));
    pool.publish(ticket)?;
    assert_eq!(pool.cancel_unpublished(ticket), Err(Error::State));
    assert_eq!(
        pool.report(key.epoch, wire(ticket, false), 7),
        Observation::Stored
    );
    assert_eq!(pool.unpublish(ticket), Err(Error::State));
    Ok(())
}

#[test]
fn rejected_cleanup_keeps_exact_owner_until_fenced_retry() -> Result<(), Error> {
    let key = station(2, 1, 3)?;
    let mut pool = pool::<2>(key)?;
    let ticket = pool.reserve(ReportFormat::Packet)?;
    let waiter = pool.reserve(ReportFormat::Packet)?;
    pool.publish(ticket)?;
    pool.publish(waiter)?;
    assert_eq!(
        pool.retire(waiter, 21, 100)
            .map_err(|failure| failure.reason)?,
        None
    );

    // A native cancellation that was thought unpublished encounters a
    // published PID. The caller must retain the CPU owner and its ticket.
    assert_eq!(pool.cancel_unpublished(ticket), Err(Error::State));
    assert_eq!(pool.pressure().live, 2);
    assert_eq!(pool.cancel_after_fence(ticket), Err(Error::State));
    assert_eq!(
        pool.report(key.epoch, wire(ticket, false), 101),
        Observation::Stored
    );
    pool.close();
    assert_eq!(pool.reserve(ReportFormat::Packet), Err(Error::Closed));
    assert_eq!(pool.reopen_quiesced(), Err(Error::Busy));
    // The device fence permits cancellation without inventing a report,
    // including when a firmware report arrived during the failed cleanup.
    pool.cancel_after_fence(ticket)?;
    assert_eq!(pool.cancel_after_fence(ticket), Err(Error::Stale));
    assert_eq!(pool.pressure().live, 1);
    let canceled = pool.drain_one_after_fence()?.ok_or(Error::State)?;
    assert_eq!(*canceled.owner(), 21);
    assert_eq!(*canceled.receipt().outcome(), Outcome::Canceled);
    pool.finish_after_fence()?;
    Ok(())
}

#[test]
fn fence_closes_admission_and_drains_only_cpu_owners() -> Result<(), Error> {
    let key = station(7, 1, 9)?;
    let mut pool = pool::<4>(key)?;
    let cpu = pool.reserve(ReportFormat::Packet)?;
    let dma = pool.reserve(ReportFormat::Packet)?;
    let quarantined = pool.reserve(ReportFormat::Packet)?;
    let staged = pool.reserve(ReportFormat::Packet)?;
    for ticket in [cpu, dma, quarantined] {
        pool.publish(ticket)?;
    }
    assert_eq!(
        pool.retire(cpu, 5, 600).map_err(|failure| failure.reason)?,
        None
    );
    assert_eq!(
        pool.retire(quarantined, 6, 100)
            .map_err(|failure| failure.reason)?,
        None
    );
    assert_eq!(pool.next_deadline(), Some(350));
    assert_eq!(*pool.expire_one(350).ok_or(Error::State)?.owner(), 6);
    assert_eq!(pool.next_deadline(), Some(850));
    assert_eq!(pool.cancel_after_fence(dma), Err(Error::State));
    assert_eq!(pool.drain_one_after_fence(), Err(Error::State));
    pool.close();
    assert_eq!(pool.reserve(ReportFormat::Packet), Err(Error::Closed));
    assert_eq!(pool.publish(staged), Err(Error::Closed));
    assert_eq!(pool.finish_after_fence(), Err(Error::Busy));
    pool.cancel_unpublished(staged)?;
    pool.cancel_after_fence(dma)?;
    let completion = pool.drain_one_after_fence()?.ok_or(Error::State)?;
    assert_eq!(*completion.owner(), 5);
    assert_eq!(*completion.receipt().outcome(), Outcome::Canceled);
    assert_eq!(pool.drain_one_after_fence()?, None);
    assert_eq!(pool.next_deadline(), None);
    pool.finish_after_fence()?;
    let mut replacement = self::pool::<1>(station(7, 1, 10)?)?;
    let new = replacement.reserve(ReportFormat::Packet)?;
    assert_eq!(new.pid(), cpu.pid());
    assert_eq!(
        replacement.cancel_unpublished(cpu),
        Err(Error::WrongStation)
    );
    Ok(())
}

#[test]
fn all_pid_slots_and_deadlines_under_mixed_completion_orders() -> Result<(), Error> {
    let key = station(19, 1, 1)?;
    let mut pool = pool::<{ status::PID_COUNT }>(key)?;
    for value in 0..u32::from(status::END_PID - status::FIRST_PID) {
        let ticket = pool.reserve(ReportFormat::Packet)?;
        pool.publish(ticket)?;
        assert_eq!(
            pool.retire(ticket, value, u64::from(value))
                .map_err(|failure| failure.reason)?,
            None
        );
    }
    assert_eq!(pool.available(), 0);
    for value in 0..u32::from(status::END_PID - status::FIRST_PID) {
        assert_eq!(
            pool.next_deadline(),
            Some(u64::from(value) + status::TIMEOUT_MS)
        );
        let completion = pool
            .expire_one(u64::from(value) + status::TIMEOUT_MS)
            .ok_or(Error::State)?;
        assert_eq!(*completion.owner(), value);
        assert_eq!(*completion.receipt().outcome(), Outcome::Timeout);
        assert_eq!(
            pool.report(
                key.epoch,
                wire(completion.receipt().ticket(), false),
                u64::from(value) + status::TIMEOUT_MS
            ),
            Observation::Late
        );
    }
    assert_eq!(pool.available() as usize, status::PID_COUNT);
    assert_eq!(pool.next_deadline(), None);
    Ok(())
}

#[test]
fn untracked_packets_also_hold_station_incarnation_until_retirement() -> Result<(), Error> {
    let key = station(3, 1, 1)?;
    let mut first = pool::<1>(key)?;
    let mut second = pool::<1>(station(3, 1, 2)?)?;
    let lease = first.admit_untracked()?;
    let another = first.admit_untracked()?;
    assert_eq!(lease.station(), key);
    assert_eq!(first.pressure().untracked, 2);
    first.check_untracked(&lease)?;
    assert_eq!(second.check_untracked(&lease), Err(Error::WrongStation));
    let (error, lease) = second.release_untracked(lease).err().ok_or(Error::State)?;
    assert_eq!(error, Error::WrongStation);
    first.close();
    assert_eq!(first.admit_untracked(), Err(Error::Closed));
    assert_eq!(first.check_untracked(&lease), Err(Error::Closed));
    assert_eq!(first.finish_after_fence(), Err(Error::Busy));
    first.release_untracked(lease).map_err(|(error, _)| error)?;
    assert_eq!(first.pressure().untracked, 1);
    assert_eq!(first.finish_after_fence(), Err(Error::Busy));
    first
        .release_untracked(another)
        .map_err(|(error, _)| error)?;
    first.finish_after_fence()?;
    Ok(())
}

#[test]
fn quiesced_reopen_retains_pid_quarantine() -> Result<(), Error> {
    let key = station(1, 1, 1)?;
    let mut pool = pool::<1>(key)?;
    let ticket = pool.reserve(ReportFormat::Packet)?;
    pool.publish(ticket)?;
    pool.close();
    assert_eq!(pool.reopen_quiesced(), Err(Error::Busy));
    pool.retire(ticket, 1, 0)
        .map_err(|failure| failure.reason)?;
    assert!(pool.expire_one(status::TIMEOUT_MS).is_some());
    pool.reopen_quiesced()?;
    assert_eq!(pool.reserve(ReportFormat::Packet), Err(Error::Full));
    assert_eq!(
        pool.report(key.epoch, wire(ticket, false), status::TIMEOUT_MS + 1),
        Observation::Late
    );
    assert_ne!(pool.reserve(ReportFormat::Packet)?, ticket);
    Ok(())
}

#[test]
fn recycled_client_accepts_late_reports_without_completing_the_successor() -> Result<(), Error> {
    let first = station(2, 1, 3)?;
    let next = station(2, 1, 4)?;
    let mut pool = pool::<2>(first)?;
    let old = pool.reserve(ReportFormat::Packet)?;
    pool.publish(old)?;
    pool.close();
    assert_eq!(pool.reassign_client(next), Err(Error::Busy));
    pool.retire(old, 19, 0).map_err(|failure| failure.reason)?;
    assert_eq!(pool.reassign_client(next), Err(Error::Busy));
    let lost = pool.expire_one(status::TIMEOUT_MS).ok_or(Error::State)?;
    assert_eq!(*lost.owner(), 19);
    for wrong in [
        first,
        station(2, 1, 2)?,
        station(2, 2, 4)?,
        station(1, 1, 4)?,
    ] {
        assert_eq!(pool.reassign_client(wrong), Err(Error::WrongStation));
    }
    pool.reassign_client(next)?;
    let current = pool.reserve(ReportFormat::Packet)?;
    assert_ne!(current.pid(), old.pid());
    pool.publish(current)?;
    assert_eq!(pool.reserve(ReportFormat::Packet), Err(Error::Full));
    assert_eq!(
        pool.report(first.epoch, wire(old, false), status::TIMEOUT_MS + 1),
        Observation::Late
    );
    assert_eq!(pool.available(), 1);
    assert_eq!(pool.pressure().live, 1);
    assert_eq!(pool.station(), next);
    assert!(pool.publish(old).is_err());
    Ok(())
}

#[test]
fn ordinary_samples_preserve_mandatory_capacity_and_quarantine_only_one_pid() -> Result<(), Error> {
    let key = station(2, 1, 1)?;
    let mut pool = pool::<3>(key)?;
    let sample = pool
        .reserve_sample(ReportFormat::Packet, 0)?
        .ok_or(Error::State)?;
    assert_eq!(pool.reserve_sample(ReportFormat::Packet, 1)?, None);
    let mandatory_a = pool.reserve(ReportFormat::Packet)?;
    let mandatory_b = pool.reserve(ReportFormat::Packet)?;
    assert_eq!(pool.available(), 0);
    pool.cancel_unpublished(mandatory_a)?;
    pool.cancel_unpublished(mandatory_b)?;

    pool.publish(sample)?;
    assert_eq!(
        pool.retire(sample, 17, 1).map_err(|error| error.reason)?,
        None
    );
    let completion = pool.expire_one(251).ok_or(Error::State)?;
    assert_eq!(*completion.owner(), 17);
    assert_eq!(completion.receipt().ticket(), sample);
    assert_eq!(*completion.receipt().outcome(), Outcome::Timeout);
    assert_eq!(pool.pressure().quarantined, 1);
    // Repeated optional requests cannot exhaust the remaining slots.
    for now in [252, 1000, 100_000, u64::MAX] {
        assert_eq!(pool.reserve_sample(ReportFormat::Packet, now)?, None);
        let untracked = pool.admit_untracked()?;
        pool.release_untracked(untracked)
            .map_err(|(error, _)| error)?;
    }
    let control = pool.reserve(ReportFormat::Packet)?;
    pool.cancel_unpublished(control)?;
    assert_eq!(
        pool.report(key.epoch, wire(sample, false), 300),
        Observation::Late
    );
    assert_eq!(pool.pressure().quarantined, 0);
    let next = pool
        .reserve_sample(ReportFormat::Packet, 300)?
        .ok_or(Error::State)?;
    assert_ne!(sample, next);
    pool.cancel_unpublished(next)?;
    assert_eq!(pool.available(), 3);
    Ok(())
}

#[test]
fn sample_cadence_respects_private_cancellation_and_required_pressure() -> Result<(), Error> {
    let key = station(3, 1, 1)?;
    let mut one = pool::<1>(key)?;
    assert_eq!(one.reserve_sample(ReportFormat::Packet, 0)?, None);
    let required = one.reserve(ReportFormat::Packet)?;
    assert_eq!(one.reserve_sample(ReportFormat::Packet, 0)?, None);
    one.cancel_unpublished(required)?;
    one.close();
    assert_eq!(
        one.reserve_sample(ReportFormat::Packet, 1000),
        Err(Error::Closed)
    );

    let mut pool = pool::<2>(key)?;
    let required = pool.reserve(ReportFormat::Packet)?;
    assert_eq!(pool.reserve_sample(ReportFormat::Packet, 10)?, None);
    pool.cancel_unpublished(required)?;
    let sample = pool
        .reserve_sample(ReportFormat::Packet, 10)?
        .ok_or(Error::State)?;
    pool.publish(sample)?;
    pool.unpublish(sample)?;
    pool.cancel_unpublished(sample)?;
    assert_eq!(pool.reserve_sample(ReportFormat::Packet, 259)?, None);
    let next = pool
        .reserve_sample(ReportFormat::Packet, 260)?
        .ok_or(Error::State)?;
    pool.publish(next)?;
    assert_eq!(
        pool.report(key.epoch, wire(next, false), 261),
        Observation::Stored
    );
    let completion = pool
        .retire(next, 21, 262)
        .map_err(|error| error.reason)?
        .ok_or(Error::State)?;
    assert_eq!(*completion.owner(), 21);
    assert_eq!(completion.receipt().ticket(), next);
    assert_eq!(pool.reserve_sample(ReportFormat::Packet, 509)?, None);
    let next = pool
        .reserve_sample(ReportFormat::Packet, 510)?
        .ok_or(Error::State)?;
    pool.cancel_unpublished(next)?;
    Ok(())
}

#[test]
fn sample_quarantine_survives_quiesced_station_update_and_late_report() -> Result<(), Error> {
    let key = station(5, 1, 1)?;
    let mut pool = pool::<2>(key)?;
    let sample = pool
        .reserve_sample(ReportFormat::Packet, 100)?
        .ok_or(Error::State)?;
    pool.publish(sample)?;
    assert_eq!(
        pool.retire(sample, 5, 101).map_err(|error| error.reason)?,
        None
    );
    assert!(pool.expire_one(351).is_some());
    pool.close();
    pool.reopen_quiesced()?;
    assert_eq!(pool.reserve_sample(ReportFormat::Packet, 1000)?, None);
    assert_eq!(
        pool.report(key.epoch, wire(sample, false), 1001),
        Observation::Late
    );
    let next = pool
        .reserve_sample(ReportFormat::Packet, 1001)?
        .ok_or(Error::State)?;
    pool.publish(next)?;
    assert_eq!(
        pool.retire(next, 6, 1002).map_err(|error| error.reason)?,
        None
    );
    pool.close();
    let canceled = pool.drain_one_after_fence()?.ok_or(Error::State)?;
    assert_eq!(*canceled.owner(), 6);
    assert_eq!(*canceled.receipt().outcome(), Outcome::Canceled);
    pool.reopen_quiesced()?;
    let new = pool
        .reserve_sample(ReportFormat::Packet, 1251)?
        .ok_or(Error::State)?;
    pool.cancel_unpublished(new)?;
    Ok(())
}

#[test]
fn report_sequence_is_original_observation_order_not_pid_or_retirement_order() -> Result<(), Error>
{
    let key = station(4, 1, 1)?;
    let mut pool = pool::<3>(key)?;
    let first = pool.reserve(ReportFormat::Packet)?;
    let second = pool.reserve(ReportFormat::Packet)?;
    let timeout = pool.reserve(ReportFormat::Packet)?;
    for ticket in [first, second, timeout] {
        pool.publish(ticket)?;
    }
    assert_eq!(
        pool.report(key.epoch, wire(second, false), 1),
        Observation::Stored
    );
    assert_eq!(
        pool.report(key.epoch, wire(second, false), 2),
        Observation::Duplicate
    );
    assert_eq!(
        pool.report(key.epoch, wire(first, false), 3),
        Observation::Stored
    );
    let first = pool
        .retire(first, 10, 4)
        .map_err(|error| error.reason)?
        .ok_or(Error::State)?;
    let second = pool
        .retire(second, 20, 5)
        .map_err(|error| error.reason)?
        .ok_or(Error::State)?;
    assert_eq!(first.receipt().report_sequence(), NonZeroU64::new(2));
    assert_eq!(second.receipt().report_sequence(), NonZeroU64::new(1));
    assert_eq!(
        pool.retire(timeout, 30, 6).map_err(|error| error.reason)?,
        None
    );
    let expired = pool.expire_one(256).ok_or(Error::State)?;
    assert_eq!(expired.receipt().report_sequence(), None);
    assert_eq!(
        pool.report(key.epoch, wire(timeout, false), 257),
        Observation::Late
    );
    let next = pool.reserve(ReportFormat::Packet)?;
    pool.publish(next)?;
    assert_eq!(
        pool.retire(next, 40, 258).map_err(|error| error.reason)?,
        None
    );
    let Observation::Complete(next) = pool.report(key.epoch, wire(next, false), 259) else {
        return Err(Error::State);
    };
    assert_eq!(next.receipt().report_sequence(), NonZeroU64::new(3));
    Ok(())
}

#[test]
fn latest_report_order_rejects_replay_regression_and_incomparable_ties() -> Result<(), Error> {
    fn observe(pool: &mut Pool<[Slot<u32>; 2]>, at: u64) -> Result<status::Receipt, Error> {
        let ticket = pool.reserve(ReportFormat::Packet)?;
        pool.publish(ticket)?;
        assert_eq!(
            pool.report(ticket.station().epoch, wire(ticket, false), at),
            Observation::Stored
        );
        let done = pool
            .retire(ticket, 1, at)
            .map_err(|error| error.reason)?
            .ok_or(Error::State)?;
        Ok(*done.receipt())
    }
    let mut a = pool::<2>(station(1, 1, 1)?)?;
    let mut b = pool::<2>(station(2, 1, 2)?)?;
    let mut foreign = pool::<2>(station(1, 2, 1)?)?;
    let first = observe(&mut a, 10)?;
    let next = observe(&mut a, 10)?;
    let regression = observe(&mut a, 9)?;
    let tie = observe(&mut b, 10)?;
    let later = observe(&mut b, 11)?;
    let foreign = observe(&mut foreign, 12)?;
    assert!(next.report_newer_than(&first));
    assert!(!first.report_newer_than(&next));
    assert!(!next.report_newer_than(&next));
    assert!(!regression.report_newer_than(&next));
    assert!(!tie.report_newer_than(&next));
    assert!(!next.report_newer_than(&tie));
    assert!(later.report_newer_than(&next));
    assert!(!foreign.report_newer_than(&later));
    Ok(())
}

#[test]
fn report_format_qualifies_live_and_quarantined_pid_in_both_arrival_orders() -> Result<(), Error> {
    let key = station(2, 1, 1)?;
    for (expected, foreign) in [
        (ReportFormat::Packet, ReportFormat::FormatOne),
        (ReportFormat::FormatOne, ReportFormat::Packet),
    ] {
        for retirement_first in [false, true] {
            let mut pool = pool::<1>(key)?;
            let ticket = pool.reserve(expected)?;
            pool.publish(ticket)?;
            let wrong = report(key.wlan, ticket.pid(), foreign as u8, false);
            let right = wire(ticket, false);
            if retirement_first {
                assert_eq!(pool.retire(ticket, 17, 1).map_err(|e| e.reason)?, None);
            }
            assert_eq!(pool.report(key.epoch, wrong, 2), Observation::Unknown);
            let completion = if retirement_first {
                let Observation::Complete(completion) = pool.report(key.epoch, right, 3) else {
                    return Err(Error::State);
                };
                completion
            } else {
                assert_eq!(pool.report(key.epoch, right, 3), Observation::Stored);
                assert_eq!(pool.report(key.epoch, wrong, 4), Observation::Unknown);
                pool.retire(ticket, 17, 5)
                    .map_err(|e| e.reason)?
                    .ok_or(Error::State)?
            };
            assert_eq!(*completion.owner(), 17);
            assert_eq!(completion.receipt().ticket(), ticket);
            assert!(
                matches!(completion.receipt().outcome(), Outcome::Reported { status, .. } if *status == right)
            );
            let next = pool.reserve(expected)?;
            pool.publish(next)?;
            assert_eq!(pool.retire(next, 18, 10).map_err(|e| e.reason)?, None);
            let expired = pool.expire_one(260).ok_or(Error::State)?;
            assert_eq!(expired.receipt().ticket(), next);
            assert_eq!(pool.report(key.epoch, wrong, 261), Observation::Unknown);
            assert_eq!(pool.reserve(foreign), Err(Error::Full));
            assert_eq!(
                pool.report(key.epoch, wire(next, false), 262),
                Observation::Late
            );
            assert!(pool.reserve(foreign).is_ok());
        }
    }
    Ok(())
}
