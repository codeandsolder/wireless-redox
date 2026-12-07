// SPDX-License-Identifier: GPL-2.0-only

use core::num::{NonZeroU32, NonZeroU64};
use wireless_ieee80211::qos::Tid;
use wireless_mac80211::{
    service_policy::{
        Advice, Authority, Capacity, Contract, Delegation, Error, Flow, Install, Observation,
        Operation, OperationKind, Phase, Policy, Pressure, Removal, Resource, Slot, Targets,
        Ticket,
    },
    telemetry::{Clock, Stamp},
};

type Test<T = ()> = Result<T, String>;
type Owner = Authority<Vec<Slot>>;

const RESOURCE: Resource = Resource {
    device: NonZeroU64::MIN,
    domain: NonZeroU64::MIN,
};

fn nz(value: u64) -> Test<NonZeroU64> {
    NonZeroU64::new(value).ok_or_else(|| "zero identity".into())
}

fn nz32(value: u32) -> Test<NonZeroU32> {
    NonZeroU32::new(value).ok_or_else(|| "zero extent".into())
}

fn clock() -> Test<Clock> {
    Ok(Clock {
        domain: nz(2)?,
        hz: nz(1_000_000)?,
    })
}

fn stamp(ticks: u64) -> Test<Stamp> {
    Ok(Stamp {
        clock: clock()?,
        ticks,
    })
}

fn flow(peer: u64) -> Test<Flow> {
    Ok(Flow {
        interface: nz(3)?,
        peer: nz(peer)?,
        tid: Tid::new(5).ok_or("TID")?,
    })
}

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Test<T> {
    result.map_err(|error| format!("{error:?}"))
}

fn contract(load: u64) -> Test<Contract> {
    Contract::new(
        nz(load)?,
        Targets {
            minimum_bps: load,
            interval_us: Some(nz32(10_000)?),
            burst_bytes: Some(nz32(1500)?),
            delay_us: Some(nz32(20_000)?),
        },
    )
    .ok_or_else(|| "contract".into())
}

fn owner(epoch: u64, slots: usize) -> Test<Owner> {
    let policy =
        Policy::new(nz32(1000)?, nz32(1_000_000)?, 250, 200, nz32(5000)?).ok_or("policy")?;
    check(Authority::new(
        RESOURCE,
        nz(epoch)?,
        clock()?,
        policy,
        (0..slots).map(|_| Slot::default()).collect::<Vec<_>>(),
    ))
}

fn capacity(owner: &mut Owner, at: u64, available: u32) -> Test {
    check(owner.capacity(
        Capacity {
            resource: RESOURCE,
            at: stamp(at)?,
            available_us_per_second: Some(available),
        },
        stamp(at)?,
    ))
}

// A 100 ms interval; 125,000 ACKed bytes over 10 ms airtime = 100 Mbit/s
// per full airtime, 10 Mbit/s wall-clock goodput.
fn sample(peer: u64, end: u64) -> Test<Observation> {
    Ok(Observation {
        resource: RESOURCE,
        flow: flow(peer)?,
        start: stamp(end.wrapping_sub(100_000))?,
        end: stamp(end)?,
        acked_bytes: Some(125_000),
        airtime_us: Some(10_000),
        queued_bytes: 12_000,
        oldest: Some(stamp(end.wrapping_sub(40_000))?),
        last_service: Some(stamp(end.wrapping_sub(50_000))?),
    })
}

fn request(owner: &mut Owner, peer: u64, load: u64, mode: Delegation, end: u64) -> Test<Operation> {
    check(owner.request(
        flow(peer)?,
        contract(load)?,
        mode,
        sample(peer, end)?,
        stamp(end)?,
    ))
}

fn hint(owner: &mut Owner, ticket: Ticket, at: u64) -> Test<Advice> {
    let mut result = None;
    check(owner.advise_round(stamp(at)?, |entry, advice| {
        if entry.ticket == ticket {
            result = Some(advice);
        }
    }))?;
    result.ok_or_else(|| "missing advice".into())
}

#[test]
fn admits_measured_airtime_with_explicit_headroom_and_no_unqualified_capacity() -> Test {
    let mut owner = owner(1, 4)?;
    assert_eq!(
        owner.request(
            flow(1)?,
            contract(20_000_000)?,
            Delegation::Host,
            sample(1, 100_000)?,
            stamp(100_000)?
        ),
        Err(Error::Unqualified)
    );
    capacity(&mut owner, 100_000, 800_000)?;
    let first = request(&mut owner, 1, 20_000_000, Delegation::Host, 100_000)?;
    assert_eq!(first.kind(), OperationKind::Install);
    let assessment = check(owner.assessment(stamp(100_000)?))?;
    assert_eq!(assessment.limit_us_per_second, Some(640_000));
    assert_eq!(assessment.known_demand_us_per_second, 250_000);
    assert_eq!(check(owner.view(first.ticket()))?.phase, Phase::Installing);
    assert_eq!(
        hint(&mut owner, first.ticket(), 100_000)?.extra_airtime_us,
        0
    );
    let second = request(&mut owner, 2, 20_000_000, Delegation::Host, 100_000)?;
    assert_eq!(
        owner.request(
            flow(3)?,
            contract(20_000_000)?,
            Delegation::Host,
            sample(3, 100_000)?,
            stamp(100_000)?
        ),
        Err(Error::Overloaded)
    );
    assert_eq!(
        owner.request(
            flow(2)?,
            contract(1)?,
            Delegation::Host,
            sample(2, 100_000)?,
            stamp(100_000)?
        ),
        Err(Error::Busy)
    );
    check(owner.finish_install(second, Install::Rejected, stamp(100_001)?))?;
    assert_eq!(owner.view(second.ticket()), Err(Error::Stale));
    assert_eq!(
        check(owner.assessment(stamp(100_001)?))?.known_demand_us_per_second,
        250_000
    );
    let first_view = check(owner.view(first.ticket()))?;
    assert_eq!(first_view.desired, contract(20_000_000)?);
    assert_eq!(first_view.accepted, None);
    Ok(())
}

#[test]
fn issues_at_most_one_bounded_host_hint_per_window() -> Test {
    let mut owner = owner(1, 2)?;
    capacity(&mut owner, 100_000, 1_000_000)?;
    let op = request(&mut owner, 1, 20_000_000, Delegation::Host, 100_000)?;
    check(owner.finish_install(
        op,
        Install::Accepted(contract(20_000_000)?),
        stamp(100_001)?,
    ))?;
    let first = hint(&mut owner, op.ticket(), 100_001)?;
    let measured = first.measured.ok_or("metrics")?;
    assert_eq!(measured.goodput_bps, Some(10_000_000));
    assert_eq!(measured.airtime_us_per_second, Some(100_000));
    assert_eq!(measured.oldest_us, Some(40_000));
    assert_eq!(measured.service_gap_us, Some(50_000));
    assert_eq!(first.urgency_permille, 1000);
    // Backlogged, eligible host traffic must receive useful advice, but
    // never exceed 1500 bytes at 125,000 bytes / 10,000 us efficiency.
    assert!((1..=120).contains(&first.extra_airtime_us));
    assert_eq!(hint(&mut owner, op.ticket(), 100_001)?.extra_airtime_us, 0);
    check(owner.observe(op.ticket(), sample(1, 200_000)?, stamp(200_000)?))?;
    assert!((1..=120).contains(&hint(&mut owner, op.ticket(), 200_000)?.extra_airtime_us));
    assert_eq!(
        owner.observe(op.ticket(), sample(1, 250_000)?, stamp(250_000)?),
        Err(Error::Stale)
    );
    capacity(&mut owner, 250_000, 250_000)?;
    let overloaded = hint(&mut owner, op.ticket(), 250_000)?;
    assert_eq!(overloaded.pressure, Pressure::Overloaded);
    assert_eq!(overloaded.extra_airtime_us, 0);
    Ok(())
}

#[test]
fn firmware_outcomes_retain_actual_ownership_and_block_competing_host() -> Test {
    let mut owner = owner(1, 3)?;
    capacity(&mut owner, 100_000, 1_000_000)?;
    let mode = Delegation::Firmware { class: nz32(19)? };
    let op = request(&mut owner, 1, 10_000_000, mode, 100_000)?;
    check(owner.finish_install(
        op,
        Install::Accepted(contract(70_000_000)?),
        stamp(100_001)?,
    ))?;
    let view = check(owner.view(op.ticket()))?;
    assert_eq!(view.desired, contract(10_000_000)?);
    assert_eq!(view.accepted, Some(contract(70_000_000)?));
    assert_eq!(
        hint(&mut owner, op.ticket(), 100_001)?.pressure,
        Pressure::Overloaded
    );
    assert_eq!(hint(&mut owner, op.ticket(), 100_001)?.extra_airtime_us, 0);
    let remove = check(owner.remove(op.ticket(), stamp(100_002)?))?;
    assert_eq!(remove.kind(), OperationKind::Remove);
    check(owner.finish_remove(remove, Removal::Rejected, stamp(100_003)?))?;
    assert_eq!(check(owner.view(op.ticket()))?.phase, Phase::Active);
    let retry = check(owner.remove(op.ticket(), stamp(100_004)?))?;
    assert_ne!(remove, retry);
    assert_eq!(
        owner.finish_remove(remove, Removal::Removed, stamp(100_004)?),
        Err(Error::Stale)
    );
    check(owner.finish_remove(retry, Removal::Removed, stamp(100_005)?))?;
    let firmware = request(&mut owner, 2, 10_000_000, mode, 200_000)?;
    check(owner.finish_install(
        firmware,
        Install::Accepted(contract(10_000_000)?),
        stamp(200_001)?,
    ))?;
    let current = hint(&mut owner, firmware.ticket(), 200_001)?;
    assert_eq!(current.pressure, Pressure::WithinBudget);
    assert!(current.urgency_permille > 0);
    assert_eq!(current.extra_airtime_us, 0);
    let remove = check(owner.remove(firmware.ticket(), stamp(200_002)?))?;
    check(owner.finish_remove(remove, Removal::Unknown, stamp(200_003)?))?;
    assert_eq!(
        check(owner.view(firmware.ticket()))?.phase,
        Phase::Uncertain
    );
    assert_eq!(
        check(owner.assessment(stamp(200_003)?))?.pressure,
        Pressure::Unqualified
    );
    assert_eq!(
        owner.request(
            flow(3)?,
            contract(1_000_000)?,
            Delegation::Host,
            sample(3, 200_003)?,
            stamp(200_003)?
        ),
        Err(Error::Unqualified)
    );
    check(owner.retire_after_fence(firmware.ticket(), stamp(200_004)?))?;
    assert_eq!(
        owner.finish_remove(remove, Removal::Removed, stamp(200_005)?),
        Err(Error::Stale)
    );
    Ok(())
}

#[test]
fn idle_is_not_zero_efficiency_and_actual_failed_service_invalidates_rate() -> Test {
    let mut owner = owner(1, 2)?;
    capacity(&mut owner, 100_000, 1_000_000)?;
    let op = request(&mut owner, 1, 20_000_000, Delegation::Host, 100_000)?;
    check(owner.finish_install(
        op,
        Install::Accepted(contract(20_000_000)?),
        stamp(100_001)?,
    ))?;
    let idle = Observation {
        acked_bytes: Some(0),
        airtime_us: Some(0),
        queued_bytes: 0,
        oldest: None,
        last_service: None,
        ..sample(1, 200_000)?
    };
    check(owner.observe(op.ticket(), idle, stamp(200_000)?))?;
    let advice = hint(&mut owner, op.ticket(), 200_000)?;
    assert_eq!(advice.pressure, Pressure::WithinBudget);
    assert_eq!(advice.measured.ok_or("idle metrics")?.goodput_bps, Some(0));
    assert_eq!(advice.extra_airtime_us, 0);
    let missing = Observation {
        acked_bytes: None,
        airtime_us: None,
        ..sample(1, 300_000)?
    };
    check(owner.observe(op.ticket(), missing, stamp(300_000)?))?;
    let advice = hint(&mut owner, op.ticket(), 300_000)?;
    assert_eq!(advice.measured.ok_or("missing metrics")?.goodput_bps, None);
    assert_eq!(advice.extra_airtime_us, 0);
    let failed = Observation {
        acked_bytes: Some(0),
        ..sample(1, 400_000)?
    };
    check(owner.observe(op.ticket(), failed, stamp(400_000)?))?;
    assert_eq!(
        hint(&mut owner, op.ticket(), 400_000)?.pressure,
        Pressure::Unqualified
    );
    check(owner.observe(op.ticket(), sample(1, 500_000)?, stamp(500_000)?))?;
    assert_eq!(
        hint(&mut owner, op.ticket(), 500_000)?.pressure,
        Pressure::WithinBudget
    );
    capacity(&mut owner, 1_500_001, 1_000_000)?;
    assert_eq!(
        hint(&mut owner, op.ticket(), 1_500_001)?.pressure,
        Pressure::Unqualified
    );
    assert_eq!(hint(&mut owner, op.ticket(), 1_500_001)?.measured, None);
    Ok(())
}

#[test]
fn exact_incarnations_fence_pending_install_and_prevent_replay_after_reset() -> Test {
    let mut first = owner(1, 1)?;
    capacity(&mut first, 100_000, 1_000_000)?;
    let op = request(&mut first, 1, 10_000_000, Delegation::Host, 100_000)?;
    assert_eq!(first.remove(op.ticket(), stamp(100_001)?), Err(Error::Busy));
    assert_eq!(
        first.observe(op.ticket(), sample(2, 200_000)?, stamp(200_000)?),
        Err(Error::Invalid)
    );
    let mut slot = Some(first);
    assert!(matches!(Authority::take_empty(&mut slot), Err(Error::Busy)));
    let first = slot.as_mut().ok_or("owner retained")?;
    check(first.finish_install(op, Install::Unknown, stamp(100_002)?))?;
    assert_eq!(
        hint(first, op.ticket(), 100_002)?.pressure,
        Pressure::Unqualified
    );
    check(first.retire_after_fence(op.ticket(), stamp(100_003)?))?;
    let replacement = request(first, 1, 10_000_000, Delegation::Host, 200_000)?;
    assert_ne!(replacement.ticket(), op.ticket());
    assert_eq!(
        first.finish_install(
            op,
            Install::Accepted(contract(10_000_000)?),
            stamp(200_001)?
        ),
        Err(Error::Stale)
    );
    check(first.retire_after_fence(replacement.ticket(), stamp(200_001)?))?;
    let storage = check(Authority::take_empty(&mut slot))?;
    assert!(slot.is_none());
    let policy =
        Policy::new(nz32(1000)?, nz32(1_000_000)?, 250, 200, nz32(5000)?).ok_or("policy")?;
    let mut second = check(Authority::new(RESOURCE, nz(2)?, clock()?, policy, storage))?;
    capacity(&mut second, 100_000, 1_000_000)?;
    let new = request(&mut second, 1, 10_000_000, Delegation::Host, 100_000)?;
    assert_ne!(new.ticket(), op.ticket());
    assert_eq!(
        second.finish_install(op, Install::Rejected, stamp(100_001)?),
        Err(Error::Stale)
    );
    Ok(())
}

#[test]
fn wrap_and_bad_evidence_are_distinct_from_unknown_or_overload() -> Test {
    let mut owner = owner(1, 2)?;
    let end = u64::MAX - 10;
    capacity(&mut owner, end, 1_000_000)?;
    let op = request(&mut owner, 1, 10_000_000, Delegation::Host, end)?;
    check(owner.finish_install(op, Install::Accepted(contract(10_000_000)?), stamp(5)?))?;
    let next = sample(1, 100_000)?;
    check(owner.observe(op.ticket(), next, stamp(100_000)?))?;
    assert_eq!(
        check(owner.assessment(stamp(100_000)?))?.pressure,
        Pressure::WithinBudget
    );
    assert_eq!(owner.assessment(stamp(4)?), Err(Error::Invalid));
    let invalid = Observation {
        airtime_us: Some(100_001),
        ..sample(1, 200_000)?
    };
    assert_eq!(invalid.metrics(), None);
    assert_eq!(
        owner.observe(op.ticket(), invalid, stamp(200_000)?),
        Err(Error::Invalid)
    );
    let future = Observation {
        oldest: Some(stamp(200_001)?),
        ..sample(1, 200_000)?
    };
    assert_eq!(
        owner.observe(op.ticket(), future, stamp(200_000)?),
        Err(Error::Invalid)
    );
    let foreign = Stamp {
        clock: Clock {
            domain: nz(8)?,
            ..clock()?
        },
        ticks: 200_000,
    };
    assert_eq!(
        owner.observe(op.ticket(), sample(1, 200_000)?, foreign),
        Err(Error::Invalid)
    );
    assert_eq!(
        owner.capacity(
            Capacity {
                resource: RESOURCE,
                at: stamp(200_000)?,
                available_us_per_second: Some(1_000_001),
            },
            stamp(200_000)?
        ),
        Err(Error::Invalid)
    );
    let huge = Observation {
        acked_bytes: Some(1),
        airtime_us: Some(100_000),
        ..sample(2, 200_000)?
    };
    assert_eq!(
        owner.request(
            flow(2)?,
            contract(u64::MAX)?,
            Delegation::Host,
            huge,
            stamp(200_000)?
        ),
        Err(Error::Overloaded)
    );
    Ok(())
}

#[test]
fn explicit_loss_of_capacity_cannot_be_undone_by_delayed_measurement() -> Test {
    let mut owner = owner(1, 2)?;
    capacity(&mut owner, 100_000, 1_000_000)?;
    let op = request(&mut owner, 1, 20_000_000, Delegation::Host, 100_000)?;
    check(owner.finish_install(
        op,
        Install::Accepted(contract(20_000_000)?),
        stamp(100_001)?,
    ))?;
    check(owner.capacity(
        Capacity {
            resource: RESOURCE,
            at: stamp(100_002)?,
            available_us_per_second: None,
        },
        stamp(100_002)?,
    ))?;
    let advice = hint(&mut owner, op.ticket(), 100_003)?;
    assert_eq!(advice.pressure, Pressure::Unqualified);
    assert_eq!(advice.extra_airtime_us, 0);
    assert_eq!(
        owner.capacity(
            Capacity {
                resource: RESOURCE,
                at: stamp(100_001)?,
                available_us_per_second: Some(1_000_000),
            },
            stamp(100_003)?,
        ),
        Err(Error::Stale)
    );
    capacity(&mut owner, 100_004, 0)?;
    assert_eq!(
        hint(&mut owner, op.ticket(), 100_004)?.pressure,
        Pressure::Overloaded
    );
    capacity(&mut owner, 100_005, 1_000_000)?;
    assert!((1..=120).contains(&hint(&mut owner, op.ticket(), 100_005)?.extra_airtime_us));
    Ok(())
}

#[test]
fn advisory_airtime_is_bounded_by_remaining_share_burst_and_policy() -> Test {
    // All observations span 100 ms. Vary which independent constraint is
    // binding; the scheduler may choose any useful hint inside the envelope.
    for (acked_bytes, airtime_us, load, bound) in [
        (125_000, 10_000, 8_000_000, 0),    // entire 10 ms share already used
        (125_000, 10_000, 8_040_000, 50),   // 10050 us share minus 10000
        (125_000, 10_000, 20_000_000, 120), // 1500-byte burst
        (1_000, 10_000, 100_000, 5_000),    // 5625 us remain, 15000 us burst, cap 5000
    ] {
        let mut owner = owner(1, 1)?;
        capacity(&mut owner, 100_000, 1_000_000)?;
        let observation = Observation {
            acked_bytes: Some(acked_bytes),
            airtime_us: Some(airtime_us),
            ..sample(1, 100_000)?
        };
        let contract = contract(load)?;
        let op = check(owner.request(
            flow(1)?,
            contract,
            Delegation::Host,
            observation,
            stamp(100_000)?,
        ))?;
        check(owner.finish_install(op, Install::Accepted(contract), stamp(100_001)?))?;
        let advice = hint(&mut owner, op.ticket(), 100_001)?;
        assert_eq!(advice.pressure, Pressure::WithinBudget);
        if bound == 0 {
            assert_eq!(advice.extra_airtime_us, 0);
        } else {
            assert!((1..=bound).contains(&advice.extra_airtime_us));
        }
        assert_eq!(hint(&mut owner, op.ticket(), 100_001)?.extra_airtime_us, 0);
    }
    Ok(())
}

#[test]
fn admission_rounds_fractional_airtime_up_and_enforces_exact_boundary() -> Test {
    for acked_bytes in [7_u64, 13, 61, 512, 16_384, 125_000] {
        for airtime_us in [1_u64, 57, 1000, 100_000] {
            for demand in [1_u64, 19, 1000, 10_000, 1_000_000] {
                let mut owner = owner(1, 1)?;
                capacity(&mut owner, 100_000, 1_000_000)?;
                let expected = (u128::from(demand) * u128::from(airtime_us) * 1250)
                    .div_ceil(u128::from(acked_bytes) * 8000);
                let observation = Observation {
                    acked_bytes: Some(acked_bytes),
                    airtime_us: Some(airtime_us),
                    ..sample(1, 100_000)?
                };
                let result = owner.request(
                    flow(1)?,
                    contract(demand)?,
                    Delegation::Host,
                    observation,
                    stamp(100_000)?,
                );
                if expected > 800_000 {
                    assert_eq!(result, Err(Error::Overloaded));
                } else {
                    check(result)?;
                    assert_eq!(
                        u128::from(
                            check(owner.assessment(stamp(100_000)?))?.known_demand_us_per_second
                        ),
                        expected
                    );
                }
            }
        }
    }
    let mut owner = owner(1, 3)?;
    capacity(&mut owner, 100_000, 1_000_000)?;
    request(&mut owner, 1, 32_000_000, Delegation::Host, 100_000)?;
    request(&mut owner, 2, 32_000_000, Delegation::Host, 100_000)?;
    assert_eq!(
        check(owner.assessment(stamp(100_000)?))?.known_demand_us_per_second,
        800_000
    );
    assert_eq!(
        owner.request(
            flow(3)?,
            contract(1)?,
            Delegation::Host,
            sample(3, 100_000)?,
            stamp(100_000)?
        ),
        Err(Error::Overloaded)
    );
    Ok(())
}
