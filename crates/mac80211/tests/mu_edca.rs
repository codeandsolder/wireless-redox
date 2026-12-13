// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU8, NonZeroU64};
use wireless_ieee80211::element::Elements;
use wireless_mac80211::{
    mu_edca::{self as mu, Control, Error, Identity, Outcome, Parameters, Record, ap, station},
    telemetry::{Clock, Scope, Stamp},
    tx_scheduler::Ac,
};

type Test<T = ()> = Result<T, Error>;

const fn nz(n: u64) -> NonZeroU64 {
    match NonZeroU64::new(n) {
        Some(n) => n,
        None => NonZeroU64::MIN,
    }
}

const fn timer(n: u8) -> NonZeroU8 {
    match NonZeroU8::new(n) {
        Some(n) => n,
        None => NonZeroU8::MIN,
    }
}

const fn at(ticks: u64) -> Stamp {
    Stamp {
        clock: Clock {
            domain: nz(5),
            hz: nz(1_000_000),
        },
        ticks,
    }
}

const fn id(peer: Option<NonZeroU64>) -> Identity {
    Identity {
        scope: Scope {
            device: nz(1),
            radio: nz(2),
            interface: Some(nz(3)),
            link: Some(nz(4)),
            peer,
        },
        epoch: nz(6),
    }
}

const STA: Identity = id(Some(nz(7)));
const AP: Identity = id(None);

fn legacy() -> Test<[station::Legacy; 4]> {
    Ok([station::Legacy::new(2, 3, 5, 0, false)?; 4])
}

fn records(n: u8) -> Test<[Record; 4]> {
    Ok([
        Record::new(0, 3, 5, false, timer(n))?,
        Record::new(2, 4, 6, true, timer(n))?,
        Record::new(3, 5, 7, false, timer(n))?,
        Record::new(7, 6, 8, false, timer(n))?,
    ])
}

fn config(n: u8) -> Test<ap::Config> {
    Ok(ap::Config {
        local: legacy()?,
        qos_flags: 0x80,
        mu: Some(records(n)?),
    })
}

fn advertise(serial: u64, ticks: u64, params: Option<Parameters>) -> Test<station::Advertisement> {
    Ok(station::Advertisement {
        identity: STA,
        serial,
        at: at(ticks),
        legacy: legacy()?,
        mu: params,
    })
}

const fn success(serial: u64, ticks: u64, acs: u8) -> station::TriggerSuccess {
    station::TriggerSuccess {
        identity: STA,
        serial,
        at: at(ticks),
        acs,
    }
}

#[test]
fn exact_ie_codec_and_scheduler_order() -> Test {
    let params = Parameters::new(0x9f, records(8)?);
    let mut bytes = [0xaa; mu::IE_LEN + 1];
    assert_eq!(params.encode_ie(&mut bytes), Ok(mu::IE_LEN));
    assert_eq!(
        bytes,
        [
            255, 14, 38, 0x9f, 3, 0x75, 8, 0x27, 0x86, 8, 0x52, 0x64, 8, 0x60, 0x53, 8, 0xaa
        ]
    );
    let fixture = [
        255, 14, 38, 0x9f, 3, 0x75, 8, 0x27, 0x86, 8, 0x52, 0x64, 8, 0x60, 0x53, 8,
    ];
    let element = Elements::new(&fixture)
        .next()
        .ok_or(Error::Wire)?
        .map_err(|_| Error::Wire)?;
    assert_eq!(Parameters::from_ie(element), Ok(params));
    assert_eq!(params.record(Ac::Voice).cw_min(), 7);
    assert_eq!(params.record(Ac::Voice).cw_max(), 31);
    assert_eq!(params.count(), 15);
    let mut short = [0xaa; mu::IE_LEN - 1];
    for capacity in 0..mu::IE_LEN {
        assert_eq!(params.encode_ie(&mut short[..capacity]), Err(Error::Space));
        assert_eq!(short, [0xaa; mu::IE_LEN - 1]);
    }
    let payload = [
        0x9f, 3, 0x75, 8, 0x27, 0x86, 8, 0x52, 0x64, 8, 0x60, 0x53, 8,
    ];
    for length in 0..mu::PAYLOAD_LEN {
        assert_eq!(Parameters::decode(&payload[..length]), Err(Error::Wire));
    }
    let mut malformed = payload;
    for offset in [1, 4, 7, 10] {
        malformed[offset] ^= 0x20;
        assert_eq!(Parameters::decode(&malformed), Err(Error::Invalid));
        malformed[offset] ^= 0x20;
        malformed[offset] |= 0x80;
        assert_eq!(Parameters::decode(&malformed), Err(Error::Invalid));
        malformed[offset] &= !0x80;
        malformed[offset + 2] = 0;
        assert_eq!(Parameters::decode(&malformed), Err(Error::Invalid));
        malformed[offset + 2] = 8;
    }
    Ok(())
}

#[test]
fn exhaustive_record_wire_validation() -> Test {
    // A valid four-AC wire table, independent of Record::new and payload().
    const BASE: [u8; 13] = [0, 3, 0x75, 1, 0x27, 0x86, 1, 0x52, 0x64, 1, 0x60, 0x53, 1];
    for aifsn in 0_u8..16 {
        for min in 0_u8..16 {
            for max in 0_u8..16 {
                for acm in [false, true] {
                    let mut raw = BASE;
                    raw[1] = aifsn | (u8::from(acm) * 16);
                    raw[2] = min | max << 4;
                    let actual = Parameters::decode(&raw);
                    let constructed = Record::new(aifsn, min, max, acm, timer(1));
                    if aifsn == 1 || min > max {
                        assert_eq!(actual, Err(Error::Invalid));
                        assert_eq!(constructed, Err(Error::Invalid));
                    } else {
                        let decoded = actual?;
                        let record = decoded.record(Ac::BestEffort);
                        assert_eq!(
                            (
                                record.aifsn(),
                                record.ecw_min(),
                                record.ecw_max(),
                                record.acm(),
                                record.timer().get()
                            ),
                            (aifsn, min, max, acm, 1)
                        );
                        assert_eq!(record.cw_min(), (1 << min) - 1);
                        assert_eq!(record.cw_max(), (1 << max) - 1);
                        assert_eq!(record.duration_ns(), 8_192_000);
                        assert_eq!(constructed, Ok(record));
                        assert_eq!(decoded.payload(), raw);
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn trigger_only_starts_successful_acs_and_restores_latest_legacy() -> Test {
    let mut owner = station::Authority::new(STA, Control::Host, at(0), legacy()?)?;
    let table = Parameters::new(15, records(1)?);
    owner.advertise(advertise(1, 1, Some(table))?)?;
    let first = owner.begin_apply(STA, at(1))?;
    owner.finish_apply(first, Outcome::Applied)?;
    assert!(owner.confirmed(STA, at(1))?.is_some());
    owner.triggered(success(1, 2, 1 << Ac::Voice.index()))?;
    assert_eq!(owner.confirmed(STA, at(2))?, None);
    let active = owner.desired();
    assert!(
        matches!(active.modes[Ac::Voice.index()],station::Mode::Mu{record,..} if record.aifsn()==0)
    );
    assert!(matches!(
        active.modes[Ac::Video.index()],
        station::Mode::Legacy(_)
    ));
    assert_eq!(owner.remaining(at(2))?, Some(8_192_000));
    let mut report = advertise(2, 100, Some(Parameters::new(0, records(2)?)))?;
    report.legacy[Ac::Voice.index()] = station::Legacy::new(4, 4, 6, 9, true)?;
    owner.advertise(report)?;
    assert!(
        matches!(owner.desired().modes[0],station::Mode::Mu{record,legacy,..}
        if record.timer()==timer(1) && legacy.txop()==9)
    );
    assert_eq!(owner.triggered(success(1, 101, 1)), Err(Error::Stale));
    owner.advance(STA, at(8193))?;
    assert!(matches!(owner.desired().modes[0], station::Mode::Mu { .. }));
    owner.advance(STA, at(8194))?;
    assert_eq!(
        owner.desired().modes[0],
        station::Mode::Legacy(report.legacy[0])
    );
    owner.triggered(success(2, 8200, 3))?;
    assert_eq!(owner.remaining(at(8200))?, Some(16_384_000));
    owner.advertise(advertise(3, 8201, None)?)?;
    assert_eq!(owner.remaining(at(8201))?, None);
    Ok(())
}

#[test]
fn wrap_duplicate_and_application_receipts_never_alias() -> Test {
    let mut owner = station::Authority::new(STA, Control::Host, at(u64::MAX - 100), legacy()?)?;
    owner.advertise(advertise(
        1,
        u64::MAX - 99,
        Some(Parameters::new(0, records(1)?)),
    )?)?;
    owner.triggered(success(1, u64::MAX - 98, 1))?;
    let first = owner.begin_apply(STA, at(u64::MAX - 97))?;
    owner.finish_apply(first, Outcome::Rejected)?;
    let retry = owner.begin_apply(STA, at(u64::MAX - 96))?;
    assert_ne!(first, retry);
    assert_eq!(
        owner.finish_apply(first, Outcome::Applied),
        Err(Error::Stale)
    );
    owner.finish_apply(retry, Outcome::Applied)?;
    assert!(owner.confirmed(STA, at(8092))?.is_some());
    assert_eq!(owner.confirmed(STA, at(8093))?, None);
    let next = owner.begin_apply(STA, at(8093))?;
    owner.finish_apply(next, Outcome::Unknown)?;
    assert_eq!(owner.begin_apply(STA, at(8093)), Err(Error::Busy));
    owner.fenced()?;
    let post = owner.begin_apply(STA, at(8094))?;
    assert_ne!(post.snapshot.generation, next.snapshot.generation);
    owner.close();
    owner.finish_apply(post, Outcome::Applied)?;
    assert_eq!(owner.confirmed(STA, at(8095))?, None);
    assert_eq!(owner.triggered(success(2, 8096, 1)), Err(Error::Stale));
    Ok(())
}

#[test]
fn device_timer_mode_cannot_be_host_programmed() -> Test {
    let mut owner = station::Authority::new(STA, Control::Device, at(0), legacy()?)?;
    assert_eq!(owner.begin_apply(STA, at(0)), Err(Error::Busy));
    let old = owner.desired();
    owner.report_device(old, at(0))?;
    assert_eq!(owner.confirmed(STA, at(0))?, Some(old));
    owner.advertise(advertise(1, 1, Some(Parameters::new(1, records(1)?)))?)?;
    assert_eq!(owner.report_device(old, at(1)), Err(Error::Stale));
    let current = owner.desired();
    owner.report_device(current, at(1))?;
    owner.fenced()?;
    assert_eq!(owner.report_device(current, at(2)), Err(Error::Stale));
    Ok(())
}

#[test]
fn ap_beacon_count_wrap_and_atomic_rejection() -> Test {
    let mut owner = ap::Authority::new(AP, Control::Host, config(1)?, at(0))?;
    let first = owner.begin_host(config(1)?, at(1))?;
    assert_eq!(first.advertised.map(Parameters::count), Some(0));
    assert_eq!(owner.confirmed(), None);
    owner.finish(first, Outcome::Applied, at(2))?;
    let rejected = owner.begin_host(config(2)?, at(3))?;
    assert_eq!(rejected.advertised.map(Parameters::count), Some(1));
    owner.finish(rejected, Outcome::Rejected, at(4))?;
    assert_eq!(owner.confirmed(), Some((first, at(2))));
    for n in 2..=17 {
        let ticks = 10 * u64::from(n);
        let update = owner.begin_host(config(n)?, at(ticks))?;
        assert_eq!(update.advertised.map(Parameters::count), Some((n - 1) & 15));
        assert_eq!(
            owner.finish(rejected, Outcome::Applied, at(ticks)),
            Err(Error::Stale)
        );
        owner.finish(update, Outcome::Applied, at(ticks + 1))?;
    }
    let local = ap::Config {
        local: [station::Legacy::new(1, 3, 5, 0, false)?; 4],
        ..owner.config()
    };
    let update = owner.begin_host(local, at(200))?;
    assert_eq!(update.advertised.map(Parameters::count), Some(0));
    owner.finish(update, Outcome::Unknown, at(201))?;
    assert_eq!(owner.confirmed(), None);
    assert_eq!(owner.begin_host(local, at(202)), Err(Error::Busy));
    owner.fenced();
    assert_eq!(owner.begin_host(local, at(203)), Err(Error::Busy));
    Ok(())
}

#[test]
fn device_suggestions_bound_to_original_generation() -> Test {
    let mut owner = ap::Authority::new(AP, Control::Device, config(1)?, at(0))?;
    assert_eq!(owner.begin_host(config(1)?, at(0)), Err(Error::Busy));
    let suggestion = ap::Suggestion {
        identity: AP,
        base: None,
        serial: 1,
        at: at(1),
        config: config(1)?,
    };
    let first = owner
        .begin_device(suggestion, at(2), nz(10_000))?
        .ok_or(Error::Invalid)?;
    owner.finish(first, Outcome::Applied, at(3))?;
    assert_eq!(
        owner.begin_device(suggestion, at(4), nz(10_000)),
        Err(Error::Stale)
    );
    let suggestion = ap::Suggestion {
        base: Some(first.generation),
        serial: 2,
        at: at(4),
        config: config(2)?,
        ..suggestion
    };
    assert_eq!(
        owner.begin_device(suggestion, at(5), nz(999)),
        Err(Error::Stale)
    );
    let next = owner
        .begin_device(suggestion, at(5), nz(10_000))?
        .ok_or(Error::Invalid)?;
    owner.finish(next, Outcome::Rejected, at(6))?;
    assert_eq!(
        owner.begin_device(suggestion, at(7), nz(10_000)),
        Err(Error::Stale)
    );
    Ok(())
}

#[test]
fn adaptation_bounded_by_real_service_and_publication_dwell() -> Test {
    use ap::adaptation::{Envelope, Load, Observation, Policy};
    let mut owner = ap::Authority::new(AP, Control::Host, config(5)?, at(0))?;
    let first = owner.begin_host(config(5)?, at(0))?;
    owner.finish(first, Outcome::Applied, at(1))?;
    let envelope = Envelope {
        min_timer: timer(3),
        max_timer: timer(6),
        relax_below: 400,
        tighten_above: 800,
        min_uplink: 500,
        min_downlink_mu: 200,
        min_legacy: 100,
        max_he_p99_us: 1000,
        max_he_gap_us: 2000,
    };
    let policy = Policy {
        max_age_ns: nz(100_000),
        min_window_ns: nz(100_000),
        min_dwell_ns: nz(500_000),
        envelopes: [Some(envelope); 4],
    };
    let load = Load {
        uplink_permille: 700,
        triggered_permille: 900,
        downlink_mu_permille: 400,
        legacy_permille: 300,
        he_p99_us: 200,
        he_gap_us: 500,
    };
    let report = Observation {
        identity: AP,
        generation: first.generation,
        serial: 1,
        start: at(100),
        end: at(300),
        load: [
            Some(load),
            Some(Load {
                he_gap_us: 3000,
                ..load
            }),
            None,
            Some(Load {
                triggered_permille: 600,
                ..load
            }),
        ],
    };
    assert_eq!(owner.adapt(&policy, &report, at(300))?, None);
    let report = Observation {
        start: at(300),
        end: at(500),
        ..report
    };
    let change = owner
        .adapt(&policy, &report, at(501))?
        .ok_or(Error::Invalid)?;
    let proposed = change.advertised.ok_or(Error::Invalid)?;
    assert_eq!(proposed.records().map(|r| r.timer().get()), [6, 4, 5, 5]);
    assert_eq!(change.local, first.local);
    owner.finish(change, Outcome::Rejected, at(502))?;
    assert_eq!(owner.adapt(&policy, &report, at(503)), Err(Error::Stale));
    let report = Observation {
        serial: 2,
        ..report
    };
    let change = owner
        .adapt(&policy, &report, at(503))?
        .ok_or(Error::Invalid)?;
    owner.finish(change, Outcome::Applied, at(504))?;
    assert_eq!(owner.adapt(&policy, &report, at(505)), Err(Error::Stale));
    let report = Observation {
        generation: change.generation,
        serial: 3,
        start: at(1000),
        end: at(1200),
        ..report
    };
    let second = owner
        .adapt(&policy, &report, at(1201))?
        .ok_or(Error::Invalid)?;
    assert_eq!(
        second
            .advertised
            .ok_or(Error::Invalid)?
            .records()
            .map(|r| r.timer().get()),
        [6, 3, 5, 5]
    );
    Ok(())
}

#[test]
fn deferred_application_must_recheck_timer_and_link_at_publication() -> Test {
    let mut owner = station::Authority::new(STA, Control::Host, at(0), legacy()?)?;
    owner.advertise(advertise(1, 1, Some(Parameters::new(0, records(1)?)))?)?;
    owner.triggered(success(1, 2, 1))?;
    let pending = owner.begin_apply(STA, at(3))?;
    owner.validate_apply(pending, at(8193))?;
    assert_eq!(owner.validate_apply(pending, at(8194)), Err(Error::Stale));
    owner.finish_apply(pending, Outcome::Rejected)?;
    let legacy = owner.begin_apply(STA, at(8194))?;
    owner.validate_apply(legacy, at(8194))?;
    owner.close();
    assert_eq!(owner.validate_apply(legacy, at(8195)), Err(Error::Stale));
    owner.finish_apply(legacy, Outcome::Rejected)?;
    let mut ap = ap::Authority::new(AP, Control::Host, config(1)?, at(0))?;
    let publication = ap.begin_host(config(1)?, at(1))?;
    ap.validate(publication, at(2))?;
    ap.close();
    assert_eq!(ap.validate(publication, at(3)), Err(Error::Stale));
    ap.finish(publication, Outcome::Rejected, at(3))?;
    Ok(())
}

#[test]
fn same_count_snapshot_and_independent_ac_expiry_do_not_restart_other_timers() -> Test {
    let mut owner = station::Authority::new(STA, Control::Host, at(0), legacy()?)?;
    // No MU advertisement: a qualified trigger cannot start a timer.
    owner.triggered(success(1, 1, 1))?;
    assert_eq!(owner.remaining(at(1))?, None);
    let mut table = records(1)?;
    table[Ac::Video.index()] = records(2)?[Ac::Video.index()];
    let first = Parameters::new(0, table);
    owner.advertise(advertise(1, 2, Some(first))?)?;
    owner.triggered(success(2, 3, 1))?;
    owner.triggered(success(3, 5, 2))?;
    let old = owner.desired();
    owner.advertise(advertise(2, 6, Some(first))?)?;
    assert_eq!(owner.desired(), old);
    assert_eq!(
        owner.advertise(advertise(2, 7, Some(first))?),
        Err(Error::Stale)
    );
    // Fresh complete wire snapshots remain authoritative even across 16
    // missed updates that leave the same four-bit count.
    let replacement = Parameters::new(0, records(3)?);
    owner.advertise(advertise(3, 8, Some(replacement))?)?;
    assert_ne!(owner.desired().generation, old.generation);
    owner.advance(STA, at(8195))?;
    assert!(matches!(owner.desired().modes[0], station::Mode::Legacy(_)));
    assert!(
        matches!(owner.desired().modes[1],station::Mode::Mu{record,..} if record.timer()==timer(2))
    );
    owner.triggered(success(4, 8196, 1))?;
    assert!(
        matches!(owner.desired().modes[0],station::Mode::Mu{record,..} if record.timer()==timer(3))
    );
    let foreign = Identity {
        epoch: nz(99),
        ..STA
    };
    assert_eq!(
        owner.triggered(station::TriggerSuccess {
            identity: foreign,
            ..success(5, 8197, 1)
        }),
        Err(Error::Stale)
    );
    owner.advance(STA, at(16389))?;
    assert!(matches!(owner.desired().modes[1], station::Mode::Legacy(_)));
    assert!(matches!(owner.desired().modes[0], station::Mode::Mu { .. }));
    Ok(())
}

#[test]
fn device_noop_observations_obey_the_shared_transaction_clock() -> Test {
    let mut owner = ap::Authority::new(AP, Control::Device, config(1)?, at(0))?;
    let initial = owner.begin_initial(at(1))?;
    owner.finish(initial, Outcome::Applied, at(2))?;
    assert_eq!(owner.begin_initial(at(3)), Err(Error::Busy));
    let same = ap::Suggestion {
        identity: AP,
        base: Some(initial.generation),
        serial: 1,
        at: at(4),
        config: config(1)?,
    };
    assert_eq!(owner.begin_device(same, at(5), nz(10_000)), Ok(None));
    assert_eq!(owner.confirmed(), Some((initial, at(2))));
    assert_eq!(
        owner.begin_device(same, at(6), nz(10_000)),
        Err(Error::Stale)
    );
    let changed = ap::Suggestion {
        serial: 2,
        at: at(6),
        config: config(2)?,
        ..same
    };
    let pending = owner
        .begin_device(changed, at(7), nz(10_000))?
        .ok_or(Error::Invalid)?;
    assert_eq!(pending.generation, initial.generation + 1);
    let subsequent = ap::Suggestion {
        serial: 3,
        at: at(8),
        ..same
    };
    assert_eq!(
        owner.begin_device(subsequent, at(9), nz(10_000)),
        Err(Error::Busy)
    );
    owner.finish(pending, Outcome::Rejected, at(10))?;
    // A no-op cannot bypass the clock of the rejected physical transaction.
    assert_eq!(
        owner.begin_device(subsequent, at(9), nz(10_000)),
        Err(Error::Clock)
    );
    assert_eq!(owner.begin_device(subsequent, at(11), nz(10_000)), Ok(None));
    assert_eq!(owner.confirmed(), Some((initial, at(2))));
    let reordered = ap::Suggestion {
        serial: 4,
        at: at(7),
        ..same
    };
    assert_eq!(
        owner.begin_device(reordered, at(12), nz(10_000)),
        Err(Error::Clock)
    );
    owner.close();
    assert_eq!(
        owner.begin_device(
            ap::Suggestion {
                serial: 4,
                at: at(12),
                ..same
            },
            at(13),
            nz(10_000)
        ),
        Err(Error::Busy)
    );
    Ok(())
}
