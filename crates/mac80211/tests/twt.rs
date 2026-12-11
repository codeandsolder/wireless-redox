// SPDX-License-Identifier: GPL-2.0-only
//! TWT schedule, negotiation receipts, uncertainty and lifetime regressions.

use core::num::NonZeroU64;
use wireless_mac80211::{
    telemetry::{Clock, Scope, Stamp},
    twt::{self, *},
};

type TestResult<T = ()> = core::result::Result<T, String>;

fn checked<T, E: core::fmt::Debug>(result: core::result::Result<T, E>) -> TestResult<T> {
    result.map_err(|error| format!("{error:?}"))
}

const fn nz(value: u64) -> NonZeroU64 {
    match NonZeroU64::new(value) {
        Some(value) => value,
        None => NonZeroU64::MIN,
    }
}

const TSF: Clock = Clock {
    domain: nz(1),
    hz: nz(1_000_000),
};
const HOST: Clock = Clock {
    domain: nz(2),
    hz: nz(1_000_000_000),
};
const EPOCH: NonZeroU64 = nz(3);
const BASE: Features = Features::INDIVIDUAL
    .union(Features::IMPLICIT)
    .union(Features::ANNOUNCED)
    .union(Features::HOST)
    .union(Features::TERMINATE);
const SUPPORT: Features = BASE
    .union(Features::BROADCAST)
    .union(Features::EXPLICIT)
    .union(Features::UNANNOUNCED)
    .union(Features::TRIGGER)
    .union(Features::PROTECTED)
    .union(Features::FIRMWARE)
    .union(Features::PAUSE)
    .union(Features::RESUME)
    .union(Features::NUDGE);

const fn at(clock: Clock, ticks: u64) -> Stamp {
    Stamp { clock, ticks }
}

const fn scope(peer: Option<NonZeroU64>, link: u64) -> Scope {
    Scope {
        device: nz(11),
        radio: nz(12),
        interface: Some(nz(13)),
        link: Some(nz(link)),
        peer,
    }
}

fn key(peer: u64, flow: u8) -> TestResult<Key> {
    checked(Key::new(scope(Some(nz(peer)), 14), Flow::Individual(flow)))
}

fn agreement(start: u64, owner: Owner) -> TestResult<Agreement> {
    Ok(Agreement {
        schedule: checked(Schedule::new(
            at(TSF, start),
            nz(1000),
            nz(250),
            Recurrence::Implicit,
        ))?,
        owner,
        announcement: Announcement::Announced,
        triggered: true,
        protected: false,
    })
}

fn install<S: AsRef<[Slot]> + AsMut<[Slot]>>(
    authority: &mut Authority<S>,
    key: Key,
    agreement: Agreement,
    now: u64,
) -> TestResult<Id> {
    let pending = checked(authority.setup(key, agreement, SUPPORT, at(HOST, now), nz(10)))?;
    checked(authority.complete(
        pending.ticket,
        Completion::Applied(Applied::Setup {
            flow: key.flow(),
            agreement,
        }),
    ))?;
    Ok(pending.ticket.id())
}

#[test]
fn periodic_windows_match_integer_oracle_across_wrap_and_uncertainty() -> TestResult {
    let start = u64::MAX - 17;
    for interval in 1_u64..=12 {
        for duration in 1..=interval {
            for recurrence in [Recurrence::Implicit, Recurrence::Explicit] {
                let schedule = checked(Schedule::new(
                    at(TSF, start),
                    nz(interval),
                    nz(duration),
                    recurrence,
                ))?;
                for earliest in -15_i64..=35 {
                    for width in 0_i64..=15 {
                        let latest = earliest + width;
                        let range = checked(TimeRange::new(
                            at(TSF, start.wrapping_add_signed(earliest)),
                            at(TSF, start.wrapping_add_signed(latest)),
                        ))?;
                        let period = |time: i64| -> Option<u64> {
                            let time = u64::try_from(time).ok()?;
                            let period = match recurrence {
                                Recurrence::Implicit => time / interval * interval,
                                Recurrence::Explicit => 0,
                            };
                            (time < period + duration).then_some(period)
                        };
                        let first = period(earliest);
                        let actual = checked(schedule.position(range))?;
                        if let Some(window_start) = first
                            && (earliest..=latest).all(|time| period(time) == first)
                        {
                            let window_end = window_start + duration;
                            let end =
                                u64::try_from(latest).map_err(|error| format!("{error:?}"))?;
                            assert_eq!(
                                actual,
                                Position::Inside(Window {
                                    start: at(TSF, start.wrapping_add(window_start)),
                                    end: at(TSF, start.wrapping_add(window_end)),
                                    remaining_us: window_end - end,
                                })
                            );
                        } else if (earliest..=latest).all(|time| period(time).is_none()) {
                            let next = if latest < 0 {
                                Some(at(TSF, start))
                            } else if recurrence == Recurrence::Explicit {
                                None
                            } else {
                                let end =
                                    u64::try_from(latest).map_err(|error| format!("{error:?}"))?;
                                Some(at(TSF, start.wrapping_add((end / interval + 1) * interval)))
                            };
                            assert_eq!(actual, Position::Outside { next });
                        } else {
                            assert_eq!(actual, Position::Uncertain);
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn clock_geometry_rejects_foreign_epoch_half_range_and_bad_intervals() -> TestResult {
    assert_eq!(
        Schedule::new(at(HOST, 0), nz(1000), nz(250), Recurrence::Implicit),
        Err(Error::Clock)
    );
    assert_eq!(
        Schedule::new(at(TSF, 0), nz(10), nz(11), Recurrence::Implicit),
        Err(Error::Invalid)
    );
    assert_eq!(
        Schedule::new(at(TSF, 0), nz(1 << 63), nz(1), Recurrence::Implicit),
        Err(Error::Invalid)
    );
    assert_eq!(TimeRange::new(at(TSF, 1), at(TSF, 0)), Err(Error::Invalid));
    assert_eq!(
        TimeRange::new(at(TSF, 0), at(TSF, 1 << 63)),
        Err(Error::Ambiguous)
    );
    let schedule = agreement(0, Owner::Host)?.schedule;
    assert_eq!(
        schedule.position(TimeRange::point(at(HOST, 0))),
        Err(Error::Clock)
    );
    assert_eq!(
        schedule.position(TimeRange::point(at(TSF, 1 << 63))),
        Err(Error::Ambiguous)
    );
    let crossing = checked(TimeRange::new(
        at(TSF, (1 << 63) - 1),
        at(TSF, (1 << 63) + 1),
    ))?;
    assert_eq!(schedule.position(crossing), Err(Error::Ambiguous));
    assert_eq!(
        schedule.retime(at(
            Clock {
                domain: nz(23),
                ..TSF
            },
            0
        )),
        Err(Error::Clock)
    );
    Ok(())
}

#[test]
fn negotiation_accepts_assigned_flow_without_aliasing_and_rejects_unsupported_actions() -> TestResult
{
    let mut authority = checked(Authority::new(EPOCH, HOST, [Slot::EMPTY; 3]))?;
    let proposal = agreement(1000, Owner::Host)?;
    let first = key(20, 1)?;
    let second = key(20, 2)?;
    assert_eq!(
        authority.setup(first, proposal, BASE, at(HOST, 0), nz(10)),
        Err(Error::Unsupported)
    );
    let basic = Agreement {
        triggered: false,
        ..proposal
    };
    let original = checked(authority.setup(first, basic, BASE, at(HOST, 0), nz(10)))?;
    let id = original.ticket.id();
    let time = TimeRange::point(at(TSF, 1000));
    assert_eq!(
        authority.availability(id, time),
        Ok(Availability::Unavailable)
    );
    assert_eq!(
        authority.setup(first, basic, BASE, at(HOST, 0), nz(10)),
        Err(Error::Busy)
    );
    let other = install(&mut authority, second, proposal, 1)?;
    let before = authority.view(id);
    assert_eq!(
        authority.complete(
            original.ticket,
            Completion::Applied(Applied::Setup {
                flow: second.flow(),
                agreement: basic,
            })
        ),
        Err(Error::Busy)
    );
    assert_eq!(authority.view(id), before);
    assert_eq!(
        authority.complete(original.ticket, Completion::Applied(Applied::Paused)),
        Err(Error::Completion)
    );
    assert_eq!(
        authority.complete(
            original.ticket,
            Completion::Applied(Applied::Setup {
                flow: Flow::Broadcast(1),
                agreement: basic,
            })
        ),
        Err(Error::Completion)
    );
    let accepted = Agreement {
        schedule: checked(basic.schedule.retime(at(TSF, 1200)))?,
        ..basic
    };
    checked(authority.complete(
        original.ticket,
        Completion::Applied(Applied::Setup {
            flow: Flow::Individual(3),
            agreement: accepted,
        }),
    ))?;
    let current = authority.view(id).ok_or("accepted")?;
    assert_eq!(current.key, key(20, 3)?);
    assert_eq!(current.agreement, accepted);
    assert_eq!(current.state, State::Active);
    assert_eq!(authority.view(other).ok_or("other")?.key, second);
    assert_eq!(
        authority.begin(id, Action::Pause, at(HOST, 2), nz(10)),
        Err(Error::Unsupported)
    );
    assert_eq!(
        authority.complete(original.ticket, Completion::NoEffect),
        Err(Error::Stale)
    );
    let retry = install(&mut authority, first, proposal, 2)?;
    assert_ne!(retry, id);
    assert_eq!(
        authority.setup(key(20, 4)?, basic, BASE, at(HOST, 2), nz(10)),
        Err(Error::Capacity)
    );
    Ok(())
}

#[test]
fn late_completion_timeout_and_fence_preserve_exact_ownership() -> TestResult {
    let mut authority = checked(Authority::new(EPOCH, HOST, [Slot::EMPTY; 2]))?;
    let key = key(21, 0)?;
    let params = agreement(0, Owner::Host)?;
    let original = checked(authority.setup(key, params, SUPPORT, at(HOST, u64::MAX - 4), nz(10)))?;
    let id = original.ticket.id();
    assert_eq!(original.deadline, at(HOST, 5));
    assert_eq!(authority.expire(at(HOST, 4)), Ok(0));
    assert_eq!(authority.expire(at(HOST, 5)), Ok(1));
    assert!(
        authority
            .view(id)
            .and_then(|view| view.pending)
            .ok_or("pending")?
            .uncertain
    );
    assert_eq!(authority.expire(at(HOST, 4)), Err(Error::OutOfOrder));
    assert_eq!(authority.expire(at(TSF, 6)), Err(Error::Clock));
    assert_eq!(
        authority.setup(key, params, SUPPORT, at(HOST, 6), nz(10)),
        Err(Error::Busy)
    );
    assert_eq!(authority.fenced(id), Err(Error::State));
    authority.close_peer(nz(11), nz(21));
    checked(authority.complete(
        original.ticket,
        Completion::Applied(Applied::Setup {
            flow: key.flow(),
            agreement: params,
        }),
    ))?;
    assert_eq!(
        authority.availability(id, TimeRange::point(at(TSF, 0))),
        Ok(Availability::Unavailable)
    );
    let removal = checked(authority.begin(id, Action::Terminate, at(HOST, 6), nz(10)))?;
    checked(authority.complete(removal.ticket, Completion::NoEffect))?;
    assert!(!authority.drained());
    let retry = checked(authority.begin(id, Action::Terminate, at(HOST, 7), nz(10)))?;
    assert_eq!(
        authority.complete(removal.ticket, Completion::Applied(Applied::Terminated)),
        Err(Error::Stale)
    );
    checked(authority.complete(retry.ticket, Completion::Unknown))?;
    assert_eq!(
        authority.begin(id, Action::Terminate, at(HOST, 8), nz(10)),
        Err(Error::Busy)
    );
    checked(authority.fenced(id))?;
    assert!(authority.drained());
    let replacement_key = checked(Key::new(scope(Some(nz(22)), 14), key.flow()))?;
    let replacement = install(&mut authority, replacement_key, params, 9)?;
    assert_ne!(replacement, id);
    assert_eq!(
        authority.complete(retry.ticket, Completion::Applied(Applied::Terminated)),
        Err(Error::Stale)
    );
    authority.close();
    checked(authority.fenced(replacement))?;
    let slots = checked(authority.into_empty())?;
    let mut authority = checked(Authority::new(nz(4), HOST, slots))?;
    let new_id = install(&mut authority, replacement_key, params, 0)?;
    assert_ne!(new_id, replacement);
    assert_eq!(
        authority.complete(retry.ticket, Completion::NoEffect),
        Err(Error::Stale)
    );
    Ok(())
}

#[test]
fn clock_advance_via_other_agreement_expires_old_deadlines_without_wrap_alias() -> TestResult {
    let mut authority = checked(Authority::new(EPOCH, HOST, [Slot::EMPTY; 3]))?;
    let params = agreement(0, Owner::Host)?;
    let first = checked(authority.setup(key(23, 0)?, params, SUPPORT, at(HOST, 0), nz(10)))?;
    let second = install(&mut authority, key(23, 1)?, params, (1 << 63) - 1)?;
    assert!(
        authority
            .view(first.ticket.id())
            .and_then(|view| view.pending)
            .ok_or("pending")?
            .uncertain
    );
    let next = checked(authority.begin(second, Action::Pause, at(HOST, u64::MAX - 2), nz(10)))?;
    assert_eq!(authority.expire(at(HOST, 7)), Ok(1));
    assert!(
        authority
            .view(second)
            .and_then(|view| view.pending)
            .ok_or("pending")?
            .uncertain
    );
    checked(authority.complete(first.ticket, Completion::NoEffect))?;
    checked(authority.complete(next.ticket, Completion::Applied(Applied::Paused)))?;
    assert_eq!(authority.view(second).ok_or("paused")?.state, State::Paused);
    Ok(())
}

fn evidence<S: AsRef<[Slot]> + AsMut<[Slot]>>(
    authority: &Authority<S>,
    id: Id,
    time: TimeRange,
) -> TestResult<Evidence> {
    let Availability::Inside { id, .. } = checked(authority.availability(id, time))? else {
        return Err("not inside".into());
    };
    Ok(Evidence {
        window: id,
        awake: true,
        announced: true,
        triggered: true,
    })
}

#[test]
fn actual_host_evidence_is_revision_bound_and_firmware_windows_are_advisory() -> TestResult {
    let mut authority = checked(Authority::new(EPOCH, HOST, [Slot::EMPTY; 3]))?;
    let host = install(
        &mut authority,
        key(24, 0)?,
        agreement(1000, Owner::Host)?,
        0,
    )?;
    let broadcast = checked(Key::new(scope(None, 14), Flow::Broadcast(31)))?;
    let firmware = install(
        &mut authority,
        broadcast,
        agreement(1000, Owner::Firmware)?,
        1,
    )?;
    let now = checked(TimeRange::new(at(TSF, 1010), at(TSF, 1020)))?;
    let host_evidence = evidence(&authority, host, now)?;
    let fw_evidence = evidence(&authority, firmware, now)?;
    assert_eq!(authority.host_service(firmware, now, fw_evidence), Ok(None));
    for missing in [
        Evidence {
            awake: false,
            ..host_evidence
        },
        Evidence {
            announced: false,
            ..host_evidence
        },
        Evidence {
            triggered: false,
            ..host_evidence
        },
        fw_evidence,
    ] {
        assert_eq!(authority.host_service(host, now, missing), Ok(None));
    }
    assert_eq!(
        checked(authority.host_service(host, now, host_evidence))?
            .ok_or("eligible")?
            .remaining_us,
        230
    );
    let next = TimeRange::point(at(TSF, 2010));
    assert_eq!(authority.host_service(host, next, host_evidence), Ok(None));
    let boundary = checked(TimeRange::new(at(TSF, 1249), at(TSF, 1250)))?;
    assert_eq!(
        authority.availability(host, boundary),
        Ok(Availability::Uncertain)
    );
    let pause = checked(authority.begin(host, Action::Pause, at(HOST, 2), nz(10)))?;
    assert_eq!(authority.host_service(host, now, host_evidence), Ok(None));
    checked(authority.complete(pause.ticket, Completion::NoEffect))?;
    assert!(checked(authority.host_service(host, now, host_evidence))?.is_some());
    let pause = checked(authority.begin(host, Action::Pause, at(HOST, 3), nz(10)))?;
    checked(authority.complete(pause.ticket, Completion::Applied(Applied::Paused)))?;
    let resume =
        checked(authority.begin(host, Action::Resume(at(TSF, 1000)), at(HOST, 4), nz(10)))?;
    checked(authority.complete(
        resume.ticket,
        Completion::Applied(Applied::Resumed(at(TSF, 1000))),
    ))?;
    assert_eq!(authority.host_service(host, now, host_evidence), Ok(None));
    let fresh = evidence(&authority, host, now)?;
    assert_ne!(fresh.window, host_evidence.window);
    let nudge = checked(authority.begin(host, Action::Nudge(at(TSF, 1010)), at(HOST, 5), nz(10)))?;
    checked(authority.complete(
        nudge.ticket,
        Completion::Applied(Applied::Nudged(at(TSF, 1015))),
    ))?;
    assert_eq!(
        authority.availability(host, now),
        Ok(Availability::Uncertain)
    );
    assert!(matches!(
        authority.availability(firmware, now),
        Ok(Availability::Inside {
            owner: Owner::Firmware,
            ..
        })
    ));
    Ok(())
}

#[test]
fn exact_peer_and_clock_reset_scope_retirement() -> TestResult {
    let mut authority = checked(Authority::new(EPOCH, HOST, [Slot::EMPTY; 4]))?;
    let params = agreement(0, Owner::Host)?;
    let first = install(&mut authority, key(25, 1)?, params, 0)?;
    let second_key = checked(Key::new(scope(Some(nz(25)), 15), Flow::Individual(1)))?;
    let other_clock = Clock {
        domain: nz(5),
        ..TSF
    };
    let second = install(
        &mut authority,
        second_key,
        Agreement {
            schedule: checked(Schedule::new(
                at(other_clock, 0),
                nz(1000),
                nz(250),
                Recurrence::Implicit,
            ))?,
            ..params
        },
        1,
    )?;
    let other = install(&mut authority, key(26, 1)?, params, 2)?;
    let group = install(
        &mut authority,
        checked(Key::new(scope(None, 14), Flow::Broadcast(0)))?,
        params,
        3,
    )?;
    authority.close_peer(nz(11), nz(25));
    assert!(authority.view(first).ok_or("first")?.closing);
    assert!(authority.view(second).ok_or("second")?.closing);
    assert!(!authority.view(other).ok_or("other")?.closing);
    assert!(!authority.view(group).ok_or("group")?.closing);
    authority.lose_clock(TSF);
    assert!(authority.view(first).ok_or("first")?.clock_lost);
    assert!(authority.view(other).ok_or("other")?.clock_lost);
    assert!(authority.view(group).ok_or("group")?.clock_lost);
    assert!(!authority.view(second).ok_or("second")?.clock_lost);
    assert_eq!(
        authority.begin(other, Action::Nudge(at(TSF, 0)), at(HOST, 4), nz(10)),
        Err(Error::Closed)
    );
    assert_eq!(authority.views().count(), 4);
    for id in [first, second, other, group] {
        let remove = checked(authority.begin(id, Action::Terminate, at(HOST, 4), nz(10)))?;
        checked(authority.complete(remove.ticket, Completion::Applied(Applied::Terminated)))?;
    }
    assert!(authority.drained());
    Ok(())
}

#[test]
fn exact_individual_wire_fields_and_qualified_acceptance() -> TestResult {
    use twt::wire::{Command, Individual, RequestType, Setup};
    let raw = 8 | (1 << 4) | (1 << 5) | (1 << 6) | (5 << 7) | (7 << 10) | (1 << 15);
    let params = checked(Individual::new(
        0x30,
        RequestType::from_raw(raw),
        0x1122_3344_5566_7788,
        3,
        33,
        0,
    ))?;
    let body = Setup {
        token: 0x42,
        individual: params,
    }
    .encode();
    let fixture = [
        22, 6, 0x42, 216, 15, 0x30, 0xf8, 0x9e, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 3,
        33, 0, 0,
    ];
    assert_eq!(body, fixture);
    let mut extended = fixture.to_vec();
    extended.extend([0xab, 0xcd]);
    let (decoded, tail) = checked(Setup::parse(&extended))?;
    assert_eq!(decoded.token, 0x42);
    assert_eq!(decoded.individual.control(), 0x30);
    assert_eq!(decoded.individual.request.raw(), 0x9ef8);
    assert_eq!(decoded.individual.target, 0x1122_3344_5566_7788);
    assert_eq!(decoded.individual.min_duration, 3);
    assert_eq!(decoded.individual.mantissa, 33);
    assert_eq!(decoded.individual.channel, 0);
    assert_eq!(tail, [0xab, 0xcd]);
    let decoded = decoded.individual;
    assert_eq!(decoded.request.command(), Command::Accept);
    assert_eq!(decoded.request.flow(), Flow::Individual(5));
    assert!(decoded.information_disabled());
    let accepted = checked(decoded.accepted(TSF, Owner::Firmware))?;
    assert_eq!(accepted.schedule.start(), at(TSF, 0x1122_3344_5566_7788));
    assert_eq!(accepted.schedule.recurrence(), Recurrence::Implicit);
    assert_eq!(accepted.schedule.interval_us().get(), 4224);
    assert_eq!(accepted.schedule.duration_us().get(), 3072);
    assert_eq!(accepted.owner, Owner::Firmware);
    assert_eq!(accepted.announcement, Announcement::Unannounced);
    assert!(accepted.triggered && accepted.protected);
    for len in 0..fixture.len() {
        assert!(Setup::parse(&fixture[..len]).is_err());
    }
    for control in [4, 8, 12] {
        assert_eq!(
            Individual::new(control, params.request, 0, 0, 0, 0),
            Err(Error::Unsupported)
        );
    }
    let alternate = checked(Individual::new(
        params.control(),
        RequestType::from_raw((raw & !0x000e) | 0x000a),
        params.target,
        params.min_duration,
        params.mantissa,
        params.channel,
    ))?;
    assert_eq!(alternate.accepted(TSF, Owner::Host), Err(Error::State));
    let request = checked(Individual::new(
        params.control(),
        RequestType::from_raw(raw | 1),
        params.target,
        params.min_duration,
        params.mantissa,
        params.channel,
    ))?;
    assert_eq!(request.accepted(TSF, Owner::Host), Err(Error::State));
    let bad_duration = checked(Individual::new(
        params.control(),
        params.request,
        params.target,
        0,
        params.mantissa,
        params.channel,
    ))?;
    assert_eq!(bad_duration.accepted(TSF, Owner::Host), Err(Error::Invalid));
    for id in 0..8 {
        assert_eq!(twt::wire::teardown(Flow::Individual(id)), Ok([22, 7, id]));
        assert_eq!(
            twt::wire::parse_teardown(&[22, 7, id]),
            Ok(Flow::Individual(id))
        );
    }
    assert_eq!(
        twt::wire::parse_teardown(&[22, 7, 0x80]),
        Err(Error::Unsupported)
    );
    assert_eq!(
        twt::wire::teardown(Flow::Broadcast(1)),
        Err(Error::Unsupported)
    );
    Ok(())
}

#[test]
fn peer_acceptance_atomically_reserves_assigned_flow_without_installing() -> TestResult {
    let mut authority = checked(Authority::new(EPOCH, HOST, [Slot::EMPTY; 3]))?;
    let proposal = agreement(1000, Owner::Host)?;
    let accepted = agreement(2000, Owner::Host)?;
    let original = checked(authority.setup(key(20, 1)?, proposal, SUPPORT, at(HOST, 0), nz(10)))?;
    let token = checked(authority.setup_dialog(original.ticket))?;
    checked(authority.management_packet(original.ticket, PacketEvent::Bind(nz(1))))?;
    checked(authority.management_packet(original.ticket, PacketEvent::Arm(nz(1))))?;
    checked(authority.management_packet(original.ticket, PacketEvent::Retired(nz(1))))?;
    let flow = Flow::Individual(2);
    let id = original.ticket.id();
    checked(authority.accept_setup(original.ticket, flow, accepted))?;
    let view = authority.view(id).ok_or("lost acceptance")?;
    assert_eq!(view.key, key(20, 2)?);
    assert_eq!(view.agreement, accepted);
    assert_eq!(view.state, State::Negotiating);
    let pending = view.pending.ok_or("lost pending action")?;
    assert_eq!(pending.action, Action::Setup(proposal));
    assert!(pending.setup_accepted);
    assert_eq!(pending.dialog_token, Some(token));
    assert_eq!(
        authority.availability(id, TimeRange::point(at(TSF, 2000))),
        Ok(Availability::Unavailable)
    );
    assert_eq!(
        authority.setup(key(20, 2)?, proposal, SUPPORT, at(HOST, 0), nz(10)),
        Err(Error::Busy)
    );
    // The superseded proposed flow, not the accepted flow, is free again.
    checked(authority.setup(key(20, 1)?, proposal, SUPPORT, at(HOST, 0), nz(10)))?;
    assert_eq!(
        authority.complete(
            original.ticket,
            Completion::Applied(Applied::Setup {
                flow,
                agreement: proposal
            })
        ),
        Err(Error::Completion)
    );
    assert_eq!(
        authority.accept_setup(original.ticket, flow, proposal),
        Err(Error::Completion)
    );
    checked(authority.expire(at(HOST, 10)))?;
    assert_eq!(
        authority.complete(original.ticket, Completion::NoEffect),
        Err(Error::State)
    );
    assert!(
        authority
            .view(id)
            .and_then(|view| view.pending)
            .is_some_and(|pending| pending.uncertain)
    );
    assert_eq!(
        authority.setup(key(20, 2)?, proposal, SUPPORT, at(HOST, 10), nz(10)),
        Err(Error::Busy)
    );
    checked(authority.complete(
        original.ticket,
        Completion::Applied(Applied::Setup {
            flow,
            agreement: accepted,
        }),
    ))?;
    assert_eq!(
        authority.view(id).ok_or("lost installation")?.state,
        State::Active
    );
    Ok(())
}

#[test]
fn dialog_tokens_wrap_without_reusing_a_retained_uncertain_dialogue() -> TestResult {
    let mut authority = checked(Authority::new(EPOCH, HOST, [Slot::EMPTY; 2]))?;
    let proposal = agreement(1000, Owner::Host)?;
    let first = checked(authority.setup(key(20, 0)?, proposal, SUPPORT, at(HOST, 0), nz(1)))?;
    let first_token = checked(authority.setup_dialog(first.ticket))?;
    checked(authority.management_packet(first.ticket, PacketEvent::Bind(nz(1))))?;
    checked(authority.management_packet(first.ticket, PacketEvent::Arm(nz(1))))?;
    assert_eq!(authority.setup_dialog(first.ticket), Err(Error::Busy));
    checked(authority.expire(at(HOST, 1)))?;
    for _ in 0..512 {
        let next = checked(authority.setup(key(20, 1)?, proposal, SUPPORT, at(HOST, 1), nz(10)))?;
        let token = checked(authority.setup_dialog(next.ticket))?;
        assert_ne!(token, first_token);
        checked(authority.complete(next.ticket, Completion::NoEffect))?;
    }
    let pending = authority
        .view(first.ticket.id())
        .and_then(|view| view.pending)
        .ok_or("lost unknown")?;
    assert!(pending.uncertain);
    assert_eq!(pending.dialog_token, Some(first_token));
    // A real late acceptance reserves the peer-assigned flow but does not
    // magically undo deadline uncertainty or install the agreement.
    checked(authority.accept_setup(first.ticket, Flow::Individual(1), proposal))?;
    let view = authority.view(first.ticket.id()).ok_or("lost acceptance")?;
    assert_eq!(view.key.flow(), Flow::Individual(1));
    assert!(
        view.pending
            .is_some_and(|pending| pending.setup_accepted && pending.uncertain)
    );
    assert_eq!(
        authority.setup(key(20, 1)?, proposal, SUPPORT, at(HOST, 1), nz(10)),
        Err(Error::Busy)
    );
    Ok(())
}

#[test]
fn conflicting_observed_peer_flow_blocks_reuse_and_existing_service_until_reconciled() -> TestResult
{
    let mut authority = checked(Authority::new(EPOCH, HOST, [Slot::EMPTY; 3]))?;
    let params = agreement(1000, Owner::Host)?;
    let active = install(&mut authority, key(20, 2)?, params, 0)?;
    let time = TimeRange::point(at(TSF, 1000));
    assert!(matches!(
        authority.availability(active, time),
        Ok(Availability::Inside { .. })
    ));
    let proposal = checked(authority.setup(key(20, 1)?, params, SUPPORT, at(HOST, 0), nz(10)))?;
    checked(authority.observe_setup_flow(proposal.ticket, Flow::Individual(2)))?;
    assert_eq!(
        authority.accept_setup(proposal.ticket, Flow::Individual(2), params),
        Err(Error::Busy)
    );
    checked(authority.complete(proposal.ticket, Completion::Unknown))?;
    assert_eq!(
        authority.availability(active, time),
        Ok(Availability::Unavailable)
    );
    let terminate = checked(authority.begin(active, Action::Terminate, at(HOST, 1), nz(10)))?;
    checked(authority.complete(terminate.ticket, Completion::Applied(Applied::Terminated)))?;
    assert_eq!(
        authority.setup(key(20, 2)?, params, SUPPORT, at(HOST, 1), nz(10)),
        Err(Error::Busy)
    );
    assert_eq!(
        authority.setup(key(20, 1)?, params, SUPPORT, at(HOST, 1), nz(10)),
        Err(Error::Busy)
    );
    assert_eq!(
        authority.complete(proposal.ticket, Completion::NoEffect),
        Err(Error::State)
    );
    // The test supplies independent peer and local firmware cleanup and
    // producer fence evidence, not merely a failed installation.
    assert_eq!(authority.close_flow(key(20, 2)?), 1);
    checked(authority.fenced(proposal.ticket.id()))?;
    checked(authority.setup(key(20, 2)?, params, SUPPORT, at(HOST, 1), nz(10)))?;
    Ok(())
}

#[test]
fn exact_flow_close_retains_pending_conflicts_and_leaves_other_scopes_available() -> TestResult {
    let mut authority = checked(Authority::new(EPOCH, HOST, [Slot::EMPTY; 6]))?;
    let params = agreement(1000, Owner::Host)?;
    let active = install(&mut authority, key(20, 2)?, params, 0)?;
    let sibling = install(&mut authority, key(20, 3)?, params, 0)?;
    let other_peer = install(&mut authority, key(21, 2)?, params, 0)?;
    let other_link = install(
        &mut authority,
        checked(Key::new(scope(Some(nz(20)), 15), Flow::Individual(2)))?,
        params,
        0,
    )?;
    let pending = checked(authority.setup(key(20, 1)?, params, SUPPORT, at(HOST, 0), nz(10)))?;
    checked(authority.observe_setup_flow(pending.ticket, Flow::Individual(2)))?;
    checked(authority.complete(pending.ticket, Completion::Unknown))?;
    let time = TimeRange::point(at(TSF, 1000));
    assert_eq!(authority.close_flow(key(20, 2)?), 2);
    assert_eq!(authority.close_flow(key(20, 2)?), 0);
    for id in [active, pending.ticket.id()] {
        assert!(authority.view(id).is_some_and(|view| view.closing));
        assert_eq!(
            authority.availability(id, time),
            Ok(Availability::Unavailable)
        );
    }
    assert_eq!(
        authority
            .view(pending.ticket.id())
            .and_then(|view| view.pending),
        Some(twt::Pending {
            uncertain: true,
            peer_flow: Some(Flow::Individual(2)),
            ..pending
        })
    );
    for id in [sibling, other_peer, other_link] {
        assert!(matches!(
            authority.availability(id, time),
            Ok(Availability::Inside { .. })
        ));
        assert!(
            !authority
                .view(id)
                .ok_or("lost unrelated agreement")?
                .closing
        );
    }
    // Completing actual local removal of one owner cannot free a flow
    // also retained by the unresolved accepted setup.
    let terminate = checked(authority.begin(active, Action::Terminate, at(HOST, 1), nz(10)))?;
    checked(authority.complete(terminate.ticket, Completion::Applied(Applied::Terminated)))?;
    assert_eq!(
        authority.setup(key(20, 2)?, params, SUPPORT, at(HOST, 1), nz(10)),
        Err(Error::Busy)
    );
    // The test supplies independent producer/firmware fence evidence.
    checked(authority.fenced(pending.ticket.id()))?;
    checked(authority.setup(key(20, 2)?, params, SUPPORT, at(HOST, 1), nz(10)))?;
    Ok(())
}

#[test]
fn original_teardown_packet_stage_survives_timeout_and_blocks_premature_completion() -> TestResult {
    let mut authority = checked(Authority::new(EPOCH, HOST, [Slot::EMPTY; 2]))?;
    let params = agreement(1000, Owner::Host)?;
    let id = install(&mut authority, key(20, 2)?, params, 0)?;
    let time = TimeRange::point(at(TSF, 1000));
    let first = checked(authority.begin(id, Action::Terminate, at(HOST, 0), nz(10)))?;
    checked(authority.management_packet(first.ticket, PacketEvent::Reserve))?;
    assert_eq!(
        authority.management_packet(first.ticket, PacketEvent::Reserve),
        Err(Error::State)
    );
    assert_eq!(
        authority.complete(first.ticket, Completion::Applied(Applied::Terminated)),
        Err(Error::State)
    );
    checked(authority.management_packet(first.ticket, PacketEvent::Bind(nz(1))))?;
    checked(authority.management_packet(first.ticket, PacketEvent::Arm(nz(1))))?;
    assert_eq!(
        authority.complete(first.ticket, Completion::NoEffect),
        Err(Error::State)
    );
    assert_eq!(
        authority.management_packet(first.ticket, PacketEvent::Rollback(nz(2))),
        Err(Error::State)
    );
    assert_eq!(
        authority.management_packet(first.ticket, PacketEvent::Retired(nz(2))),
        Err(Error::State)
    );
    checked(authority.management_packet(first.ticket, PacketEvent::Rollback(nz(1))))?;
    // Rollback alone retains the native packet; cancellation and replacing
    // it are not permitted until the original slot actually returns.
    assert_eq!(
        authority.complete(first.ticket, Completion::NoEffect),
        Err(Error::State)
    );
    assert_eq!(
        authority.management_packet(first.ticket, PacketEvent::Bind(nz(2))),
        Err(Error::State)
    );
    assert_eq!(
        authority.management_packet(first.ticket, PacketEvent::Discard(nz(2))),
        Err(Error::State)
    );
    checked(authority.management_packet(first.ticket, PacketEvent::Discard(nz(1))))?;
    // The actual private return permits a newly reserved physical packet.
    checked(authority.management_packet(first.ticket, PacketEvent::Bind(nz(2))))?;
    checked(authority.management_packet(first.ticket, PacketEvent::Arm(nz(2))))?;
    assert_eq!(
        authority.management_packet(first.ticket, PacketEvent::Retired(nz(1))),
        Err(Error::State)
    );
    assert_eq!(
        authority.management_packet(first.ticket, PacketEvent::Rollback(nz(1))),
        Err(Error::State)
    );
    assert_eq!(
        authority
            .view(id)
            .and_then(|view| view.pending)
            .and_then(|pending| pending.packet),
        Some(PacketStage::Visible(nz(2)))
    );
    checked(authority.management_packet(first.ticket, PacketEvent::Rollback(nz(2))))?;
    checked(authority.management_packet(first.ticket, PacketEvent::Discard(nz(2))))?;
    checked(authority.complete(first.ticket, Completion::NoEffect))?;
    assert!(matches!(
        authority.availability(id, time),
        Ok(Availability::Inside { .. })
    ));
    let second = checked(authority.begin(id, Action::Terminate, at(HOST, 1), nz(10)))?;
    assert_eq!(
        authority.management_packet(first.ticket, PacketEvent::Retired(nz(1))),
        Err(Error::Stale)
    );
    checked(authority.management_packet(second.ticket, PacketEvent::Reserve))?;
    checked(authority.management_packet(second.ticket, PacketEvent::Bind(nz(1))))?;
    checked(authority.management_packet(second.ticket, PacketEvent::Arm(nz(1))))?;
    checked(authority.expire(at(HOST, 11)))?;
    checked(authority.management_packet(second.ticket, PacketEvent::Retired(nz(1))))?;
    let view = authority.view(id).ok_or("lost original")?;
    assert!(view.closing);
    let pending = view.pending.ok_or("lost command")?;
    assert!(pending.uncertain);
    assert_eq!(pending.packet, Some(PacketStage::Retired(nz(1))));
    assert_eq!(
        authority.management_packet(second.ticket, PacketEvent::Rollback(nz(1))),
        Err(Error::State)
    );
    assert_eq!(
        authority.management_packet(second.ticket, PacketEvent::Retired(nz(1))),
        Err(Error::State)
    );
    assert_eq!(
        authority.complete(second.ticket, Completion::NoEffect),
        Err(Error::State)
    );
    assert_eq!(
        authority.availability(id, time),
        Ok(Availability::Unavailable)
    );
    // Independent full termination evidence can resolve the timed-out action.
    checked(authority.complete(second.ticket, Completion::Applied(Applied::Terminated)))?;
    assert!(authority.view(id).is_none());
    Ok(())
}

#[test]
fn physically_retired_setup_without_reply_retains_token_and_flow_until_fence() -> TestResult {
    let mut authority = checked(Authority::new(EPOCH, HOST, [Slot::EMPTY; 2]))?;
    let params = agreement(1000, Owner::Host)?;
    let key = key(20, 2)?;
    let pending = checked(authority.setup(key, params, SUPPORT, at(HOST, 0), nz(10)))?;
    let id = pending.ticket.id();
    let token = checked(authority.setup_dialog(pending.ticket))?;
    checked(authority.management_packet(pending.ticket, PacketEvent::Bind(nz(1))))?;
    checked(authority.management_packet(pending.ticket, PacketEvent::Arm(nz(1))))?;
    // Neither a deadline nor physical packet retirement establishes peer nonacceptance.
    checked(authority.expire(at(HOST, 10)))?;
    checked(authority.management_packet(pending.ticket, PacketEvent::Retired(nz(1))))?;
    assert_eq!(
        authority.complete(pending.ticket, Completion::NoEffect),
        Err(Error::State)
    );
    let retained = authority
        .view(id)
        .and_then(|view| view.pending)
        .ok_or("lost dialogue")?;
    assert_eq!(retained.dialog_token, Some(token));
    assert_eq!(retained.packet, Some(PacketStage::Retired(nz(1))));
    assert!(retained.uncertain);
    assert_eq!(
        authority.setup(key, params, SUPPORT, at(HOST, 10), nz(10)),
        Err(Error::Busy)
    );
    // The actual producer/peer/firmware fence must be independently established.
    assert_eq!(authority.fenced(id), Err(Error::State));
    assert_eq!(authority.close_flow(key), 1);
    checked(authority.fenced(id))?;
    let replacement = checked(authority.setup(key, params, SUPPORT, at(HOST, 10), nz(10)))?;
    assert_ne!(replacement.ticket.id(), id);
    assert_eq!(
        authority.complete(pending.ticket, Completion::NoEffect),
        Err(Error::Stale)
    );
    Ok(())
}

#[test]
fn closed_flow_fence_cannot_discard_original_native_packet() -> TestResult {
    let params = agreement(1000, Owner::Host)?;
    for visible in [false, true] {
        let mut authority = checked(Authority::new(EPOCH, HOST, [Slot::EMPTY; 1]))?;
        let key = key(20, 2)?;
        let pending = checked(authority.setup(key, params, SUPPORT, at(HOST, 0), nz(10)))?;
        let id = pending.ticket.id();
        checked(authority.setup_dialog(pending.ticket))?;
        checked(authority.management_packet(pending.ticket, PacketEvent::Bind(nz(1))))?;
        if visible {
            checked(authority.management_packet(pending.ticket, PacketEvent::Arm(nz(1))))?;
        }
        authority.close();
        assert_eq!(authority.fenced(id), Err(Error::State));
        assert!(!authority.drained());
        // The native producer explicitly returns the original physical receipt.
        let terminal = if visible {
            PacketEvent::Retired(nz(1))
        } else {
            PacketEvent::Discard(nz(1))
        };
        checked(authority.management_packet(pending.ticket, terminal))?;
        checked(authority.fenced(id))?;
        assert!(authority.drained());
        checked(authority.into_empty())?;
    }
    Ok(())
}

#[test]
fn guarded_firmware_exchange_retains_original_action_until_join() -> TestResult {
    use twt::{CommandOutcome, CommandStage};
    let mut authority = checked(Authority::new(EPOCH, HOST, [Slot::EMPTY; 1]))?;
    let params = agreement(1000, Owner::Firmware)?;
    let key = key(20, 2)?;
    let pending = checked(authority.setup(key, params, SUPPORT, at(HOST, 0), nz(10)))?;
    let ticket = pending.ticket;
    let id = ticket.id();
    let applied = Applied::Setup {
        flow: key.flow(),
        agreement: params,
    };
    checked(authority.arm_command(ticket, at(HOST, 0)))?;
    assert_eq!(
        authority.arm_command(ticket, at(HOST, 0)),
        Err(Error::State)
    );
    assert_eq!(authority.setup_dialog(ticket), Err(Error::State));
    assert_eq!(
        authority.complete(ticket, Completion::NoEffect),
        Err(Error::State)
    );
    assert_eq!(
        authority.complete(ticket, Completion::Applied(applied)),
        Err(Error::State)
    );
    assert_eq!(authority.close_flow(key), 1);
    assert_eq!(authority.fenced(id), Err(Error::State));
    checked(authority.join_command(ticket, CommandOutcome::PossiblyVisible))?;
    let view = authority.view(id).ok_or("lost original")?;
    assert!(view.closing);
    assert!(
        view.pending
            .is_some_and(|p| p.uncertain && p.command == Some(CommandStage::AwaitingProof))
    );
    assert_eq!(
        authority.join_command(ticket, CommandOutcome::Unpublished),
        Err(Error::State)
    );
    // Independent installation can still arrive late, without reopening service.
    checked(authority.complete(ticket, Completion::Applied(applied)))?;
    assert_eq!(
        authority.availability(id, TimeRange::point(at(TSF, 1000))),
        Ok(Availability::Unavailable)
    );
    checked(authority.fenced(id))?;
    assert!(authority.drained());
    Ok(())
}

#[test]
fn unpublished_firmware_rollback_never_erases_an_independent_deadline() -> TestResult {
    use twt::CommandOutcome;
    let mut authority = checked(Authority::new(EPOCH, HOST, [Slot::EMPTY; 1]))?;
    let params = agreement(1000, Owner::Firmware)?;
    let pending = checked(authority.setup(key(20, 2)?, params, SUPPORT, at(HOST, 0), nz(10)))?;
    let ticket = pending.ticket;
    checked(authority.arm_command(ticket, at(HOST, 0)))?;
    checked(authority.join_command(ticket, CommandOutcome::Unpublished))?;
    checked(authority.arm_command(ticket, at(HOST, 1)))?;
    checked(authority.expire(at(HOST, 10)))?;
    checked(authority.join_command(ticket, CommandOutcome::Unpublished))?;
    let retained = authority
        .view(ticket.id())
        .and_then(|view| view.pending)
        .ok_or("lost action")?;
    assert!(retained.uncertain);
    assert_eq!(retained.command, None);
    assert_eq!(
        authority.arm_command(ticket, at(HOST, 10)),
        Err(Error::State)
    );
    // No peer acceptance was observed and the actual producer proved no effect.
    checked(authority.complete(ticket, Completion::NoEffect))?;
    assert!(authority.drained());
    Ok(())
}
