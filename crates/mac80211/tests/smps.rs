// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU16, NonZeroU64};
use wireless_mac80211::{
    smps::{
        Authority, Capabilities, Capacity, Chains, Constraints, Error, Feature, Features, Hardware,
        He, HeTx, Identity, Mode, Operation, Outcome, Peer, PeerReport, Request, Signal, Smps,
        Streams, Vht, Width, Work,
    },
    telemetry::{Clock, Scope, Stamp},
};

fn check<T>(r: Result<T, Error>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}
fn nz(n: u64) -> Result<NonZeroU64, String> {
    NonZeroU64::new(n).ok_or_else(|| "zero".to_owned())
}
fn mask(n: u16) -> Result<NonZeroU16, String> {
    NonZeroU16::new(n).ok_or_else(|| "zero mask".to_owned())
}
fn count(n: u8) -> Result<Streams, String> {
    Streams::new(n).ok_or_else(|| "invalid count".to_owned())
}
fn identity(peer: bool) -> Result<Identity, String> {
    Ok(Identity {
        scope: Scope {
            device: nz(1)?,
            radio: nz(2)?,
            interface: Some(nz(3)?),
            link: Some(nz(4)?),
            peer: if peer { Some(nz(5)?) } else { None },
        },
        epoch: nz(6)?,
    })
}
fn stamp(ticks: u64) -> Result<Stamp, String> {
    Ok(Stamp {
        clock: Clock {
            domain: nz(10)?,
            hz: nz(1_000_000_000)?,
        },
        ticks,
    })
}
fn caps() -> Capabilities {
    let capacity = Capacity {
        max: [4, 4, 4, 2],
        wide: [1, 1, 2, 2, 0, 0, 0, 0],
    };
    Capabilities {
        features: Features::NONE
            .with(Feature::Smps)
            .with(Feature::HtWidth)
            .with(Feature::Vht)
            .with(Feature::VhtExtended)
            .with(Feature::He)
            .with(Feature::UlMuDataDisable)
            .with(Feature::ErSuDisable)
            .with(Feature::Resound),
        rx: capacity,
        tx_nsts: capacity,
    }
}
fn mode(smps: Smps, width: Width, rx: u8) -> Result<Mode, String> {
    Ok(Mode {
        smps,
        width,
        rx: count(rx)?,
        no_ldpc: false,
        he: None,
    })
}
fn chains(
    idle: u16,
    ready: u16,
    tx: u16,
    width: Width,
    dynamic_wake: bool,
) -> Result<Chains, String> {
    Ok(Chains {
        idle_rx: mask(idle)?,
        ready_rx: mask(ready)?,
        tx: mask(tx)?,
        width,
        dynamic_wake,
    })
}
fn hw() -> Result<Hardware, String> {
    Ok(Hardware {
        rx: mask(15)?,
        tx: mask(15)?,
        width: Width::Wide,
        dynamic_wake: true,
    })
}
fn gate() -> Result<Constraints, String> {
    Ok(Constraints {
        identity: identity(false)?,
        revision: nz(7)?,
        awake: true,
        rf_ready: true,
        service_ready: true,
    })
}
fn owner(m: Mode, c: Chains) -> Result<Authority, String> {
    check(Authority::new(
        identity(false)?,
        caps(),
        hw()?,
        m,
        c,
        stamp(0)?,
    ))
}
fn work(w: Option<Work>) -> Result<Work, String> {
    w.ok_or_else(|| "missing work".to_owned())
}

#[test]
fn exhaustive_wire_roundtrips() -> Result<(), String> {
    for octet in 0..=u8::MAX {
        let vht = Vht::decode(octet);
        assert_eq!(vht.is_some(), matches!(octet & 7, 0..=3 | 6));
        if let Some(vht) = vht {
            assert_eq!(vht.encode(octet & 7 == 3), octet);
            assert_eq!(Signal::action_body(&[21, 2, octet]), Some(Signal::Vht(vht)));
        }
        let smps = Smps::from_action(octet);
        assert_eq!(smps.is_some(), matches!(octet, 0 | 1 | 3));
        if let Some(smps) = smps {
            assert_eq!(smps.action(), octet);
            assert_eq!(
                Signal::action_body(&[7, 1, octet]),
                Some(Signal::Smps(smps))
            );
            assert_eq!(Smps::from_nl80211(smps.nl80211()), Some(smps));
        }
    }
    for raw in 0..=u16::MAX {
        let he = He::decode(raw);
        assert_eq!(he.is_some(), raw <= 0xfff);
        if let Some(he) = he {
            assert_eq!(he.encode(), raw);
        }
    }
    assert_eq!(
        He::decode(0xa6b),
        Some(He {
            rx: count(4)?,
            width: Width::W40,
            tx: HeTx {
                nsts: count(2)?,
                ul_mu_disable: true,
                er_su_disable: true,
                ul_mu_data_disable: true
            },
            resound: false,
        })
    );
    assert_eq!(Signal::action_body(&[7, 1, 3, 0]), None);
    assert_eq!(Signal::action_body(&[7, 0, 2]), None);
    assert_eq!(Signal::action_body(&[7, 0, 1]), Some(Signal::HtWidth(true)));
    assert_eq!(Smps::from_capability(2), None);
    Ok(())
}

#[test]
fn expand_before_notify_and_shrink_after_ack() -> Result<(), String> {
    let single = chains(1, 1, 3, Width::W80, false)?;
    let full = chains(3, 3, 3, Width::W80, false)?;
    let mut a = owner(mode(Smps::Static, Width::W80, 2)?, single)?;
    let expand = Request {
        signal: Some(Signal::Smps(Smps::Off)),
        prepare: full,
        target: full,
    };
    let p = work(check(a.begin(expand, gate()?, stamp(1)?, nz(100)?))?)?;
    assert_eq!(p.operation, Operation::Apply(full));
    assert_eq!(a.snapshot().advertised.smps, Smps::Static);
    assert_eq!(a.snapshot().applied, single);
    assert_eq!(
        a.begin(expand, gate()?, stamp(2)?, nz(100)?),
        Err(Error::Busy)
    );
    check(a.validate(p, gate()?, stamp(3)?))?;
    let n = work(check(a.finish(p, Outcome::Confirmed, gate()?, stamp(4)?))?)?;
    assert_eq!(n.operation, Operation::Notify(Signal::Smps(Smps::Off)));
    assert_eq!(a.snapshot().applied, full);
    assert_eq!(a.snapshot().applied_generation, p.serial);
    assert_eq!(a.snapshot().advertised.smps, Smps::Static);
    assert_eq!(
        a.finish(p, Outcome::Confirmed, gate()?, stamp(5)?),
        Err(Error::Stale)
    );
    assert_eq!(
        check(a.finish(n, Outcome::Confirmed, gate()?, stamp(6)?))?,
        None
    );
    assert_eq!(a.snapshot().advertised.smps, Smps::Off);
    assert_eq!(a.snapshot().advertised_generation, n.serial);

    let shrink = Request {
        signal: Some(Signal::Smps(Smps::Static)),
        prepare: full,
        target: single,
    };
    let n = work(check(a.begin(shrink, gate()?, stamp(7)?, nz(100)?))?)?;
    assert_eq!(n.operation, Operation::Notify(Signal::Smps(Smps::Static)));
    let p = work(check(a.finish(n, Outcome::Confirmed, gate()?, stamp(8)?))?)?;
    assert_eq!(a.snapshot().advertised.smps, Smps::Static);
    assert_eq!(a.snapshot().applied, full);
    assert_eq!(p.operation, Operation::Apply(single));
    assert_eq!(
        check(a.finish(p, Outcome::Confirmed, gate()?, stamp(9)?))?,
        None
    );
    assert_eq!(a.snapshot().applied, single);
    Ok(())
}

#[test]
fn mixed_he_change_bridge_covers_both_directions() -> Result<(), String> {
    let mut m = mode(Smps::Off, Width::W80, 2)?;
    m.he = Some(HeTx {
        nsts: count(4)?,
        ul_mu_disable: false,
        ul_mu_data_disable: false,
        er_su_disable: false,
    });
    let old = chains(3, 3, 15, Width::W80, false)?;
    let bridge = chains(15, 15, 15, Width::W80, false)?;
    let target = chains(15, 15, 3, Width::W80, false)?;
    let mut a = owner(m, old)?;
    let signal = Signal::He(He {
        width: Width::W80,
        rx: count(4)?,
        tx: HeTx {
            nsts: count(2)?,
            ul_mu_disable: false,
            ul_mu_data_disable: true,
            er_su_disable: false,
        },
        resound: false,
    });
    let mut request = Request {
        signal: Some(signal),
        prepare: target,
        target,
    };
    assert_eq!(
        a.begin(request, gate()?, stamp(1)?, nz(100)?),
        Err(Error::Unsupported)
    );
    request.prepare = bridge;
    let p = work(check(a.begin(request, gate()?, stamp(2)?, nz(100)?))?)?;
    assert_eq!(p.operation, Operation::Apply(bridge));
    let n = work(check(a.finish(p, Outcome::Confirmed, gate()?, stamp(3)?))?)?;
    assert_eq!(n.operation, Operation::Notify(signal));
    let f = work(check(a.finish(n, Outcome::Confirmed, gate()?, stamp(4)?))?)?;
    assert_eq!(f.operation, Operation::Apply(target));
    check(a.finish(f, Outcome::NeverVisible, gate()?, stamp(5)?))?;
    assert_eq!(a.snapshot().applied, bridge);
    assert_eq!(a.snapshot().advertised.rx, count(4)?);
    let retry = Request {
        signal: None,
        prepare: bridge,
        target,
    };
    let f = work(check(a.begin(retry, gate()?, stamp(6)?, nz(100)?))?)?;
    check(a.finish(f, Outcome::Confirmed, gate()?, stamp(7)?))?;
    assert_eq!(a.snapshot().applied, target);
    Ok(())
}

#[test]
fn rollback_only_when_never_visible_and_unknown_requires_fence() -> Result<(), String> {
    let old = chains(1, 1, 3, Width::W80, false)?;
    let full = chains(3, 3, 3, Width::W80, false)?;
    let mut a = owner(mode(Smps::Static, Width::W80, 2)?, old)?;
    let request = Request {
        signal: Some(Signal::Smps(Smps::Off)),
        prepare: full,
        target: full,
    };
    let p = work(check(a.begin(request, gate()?, stamp(1)?, nz(100)?))?)?;
    let n = work(check(a.finish(p, Outcome::Confirmed, gate()?, stamp(2)?))?)?;
    let r = work(check(a.finish(
        n,
        Outcome::NeverVisible,
        gate()?,
        stamp(3)?,
    ))?)?;
    assert_eq!(r.operation, Operation::Apply(old));
    check(a.finish(r, Outcome::Confirmed, gate()?, stamp(4)?))?;
    assert_eq!(a.snapshot().applied, old);
    let p = work(check(a.begin(request, gate()?, stamp(5)?, nz(100)?))?)?;
    let n = work(check(a.finish(p, Outcome::Confirmed, gate()?, stamp(6)?))?)?;
    check(a.finish(n, Outcome::Unknown, gate()?, stamp(7)?))?;
    assert!(a.snapshot().closed);
    assert_eq!(a.snapshot().applied, full);
    assert!(a.snapshot().requested.is_some());
    assert_eq!(
        a.finish(n, Outcome::Confirmed, gate()?, stamp(8)?),
        Err(Error::Closed)
    );
    check(a.fenced())?;
    assert!(a.snapshot().requested.is_none());
    assert_eq!(
        a.begin(request, gate()?, stamp(9)?, nz(100)?),
        Err(Error::Closed)
    );
    Ok(())
}

#[test]
fn sleep_service_timeout_retune_and_replacement() -> Result<(), String> {
    let old = chains(1, 1, 3, Width::W80, false)?;
    let full = chains(3, 3, 3, Width::W80, false)?;
    let m = mode(Smps::Static, Width::W80, 2)?;
    let mut a = owner(m, old)?;
    let request = Request {
        signal: Some(Signal::Smps(Smps::Off)),
        prepare: full,
        target: full,
    };
    let sleeping = Constraints {
        awake: false,
        ..gate()?
    };
    let blocked = Constraints {
        service_ready: false,
        ..gate()?
    };
    assert_eq!(
        a.begin(request, sleeping, stamp(1)?, nz(100)?),
        Err(Error::Blocked)
    );
    assert_eq!(
        a.begin(request, blocked, stamp(1)?, nz(100)?),
        Err(Error::Blocked)
    );
    let p = work(check(a.begin(request, gate()?, stamp(2)?, nz(100)?))?)?;
    let n = work(check(a.finish(p, Outcome::Confirmed, sleeping, stamp(3)?))?)?;
    assert_eq!(a.validate(n, sleeping, stamp(4)?), Err(Error::Blocked));
    assert_eq!(check(a.remaining(stamp(101)?))?, Some(1));
    assert_eq!(a.remaining(stamp(102)?), Err(Error::Time));
    assert_eq!(a.pending_work(), Some(n));
    assert!(a.snapshot().closed);
    let mut a = owner(m, old)?;
    let p = work(check(a.begin(request, gate()?, stamp(1)?, nz(100)?))?)?;
    let foreign = Constraints {
        identity: Identity {
            epoch: nz(99)?,
            ..identity(false)?
        },
        ..gate()?
    };
    assert_eq!(a.validate(p, foreign, stamp(2)?), Err(Error::Stale));
    assert!(!a.snapshot().closed);
    let retuned = Constraints {
        revision: nz(8)?,
        ..gate()?
    };
    assert_eq!(a.validate(p, retuned, stamp(3)?), Err(Error::Stale));
    assert!(a.snapshot().closed);
    Ok(())
}

#[test]
fn peer_dynamic_wide_and_he_trigger_limits() -> Result<(), String> {
    let mut peer = check(Peer::new(
        identity(true)?,
        caps(),
        mode(Smps::Dynamic, Width::Wide, 4)?,
        stamp(0)?,
    ))?;
    let limit = peer
        .limit(Width::Wide, count(4)?, true)
        .ok_or("wide limit")?;
    assert_eq!(limit.nss, count(2)?);
    assert!(!peer.current(limit, count(4)?, false));
    assert!(!peer.current(limit, count(1)?, true));
    assert_eq!(
        peer.limit(Width::W80, count(4)?, false)
            .ok_or("wake limit")?
            .nss,
        count(1)?
    );
    let he = He {
        width: Width::Wide,
        rx: count(4)?,
        tx: HeTx {
            nsts: count(3)?,
            ul_mu_disable: false,
            ul_mu_data_disable: true,
            er_su_disable: false,
        },
        resound: true,
    };
    let report = PeerReport {
        identity: identity(true)?,
        serial: 1,
        stamp: stamp(1)?,
        signal: Signal::He(he),
    };
    assert!(check(peer.report(report))?);
    assert!(!peer.current(limit, count(4)?, true));
    assert_eq!(peer.report(report), Err(Error::Stale));
    let limit = peer.limit(Width::Wide, count(4)?, true).ok_or("HE limit")?;
    let he_limit = limit.he.ok_or("HE trigger limit")?;
    assert_eq!(he_limit.trigger_nsts, count(2)?);
    assert!(!he_limit.ul_mu_data);
    assert!(he_limit.ul_mu_non_data);
    assert!(he_limit.er_su_allowed);
    let foreign = PeerReport {
        identity: Identity {
            epoch: nz(7)?,
            ..identity(true)?
        },
        serial: 2,
        ..report
    };
    assert_eq!(peer.report(foreign), Err(Error::Stale));
    let vht = Vht {
        width: Width::W80,
        rx: count(4)?,
        no_ldpc: false,
        beamforming: true,
    };
    assert_eq!(
        peer.report(PeerReport {
            serial: 2,
            signal: Signal::Vht(vht),
            ..report
        }),
        Err(Error::Unsupported)
    );
    peer.close();
    assert!(!peer.current(limit, count(4)?, true));
    assert_eq!(peer.limit(Width::W80, count(4)?, true), None);
    Ok(())
}

#[test]
fn invalid_hardware_and_capabilities_are_rejected() -> Result<(), String> {
    let m = mode(Smps::Dynamic, Width::Wide, 4)?;
    assert!(owner(m, chains(1, 3, 3, Width::Wide, true)?).is_err()); // four streams at 80 MHz
    assert!(owner(m, chains(1, 15, 3, Width::Wide, false)?).is_err());
    assert!(owner(m, chains(1, 15, 3, Width::Wide, true)?).is_ok());
    let mut cap = caps();
    cap.rx.wide[3] = 5;
    assert!(!cap.supports(m));
    let mut cap = caps();
    cap.features = cap.features.without(Feature::VhtExtended);
    let vht = Vht {
        width: Width::W80,
        rx: count(2)?,
        no_ldpc: true,
        beamforming: false,
    };
    assert_eq!(cap.update(m, Signal::Vht(vht)), Err(Error::Unsupported));
    Ok(())
}

#[test]
fn power_advice_requires_comparable_actual_service_and_power() -> Result<(), String> {
    use core::num::NonZeroU32;
    use wireless_mac80211::{
        link_policy::Metrics,
        smps::power::{Candidate, Choice, Observation, Policy, Service},
    };
    let full = chains(3, 3, 3, Width::W80, false)?;
    let single = chains(1, 1, 3, Width::W80, false)?;
    let mode = mode(Smps::Off, Width::W80, 2)?;
    let a = owner(mode, full)?;
    let service = Service {
        min_goodput_bps: nz(1_000_000)?,
        max_p99_delay_us: nz(500)?,
    };
    let policy = Policy {
        max_age_ns: nz(100)?,
        min_window_ns: nz(20)?,
        min_dwell_ns: nz(50)?,
        min_saving_mw: NonZeroU32::new(25).ok_or("saving")?,
        service: [Some(service); 4],
    };
    let baseline = Observation {
        identity: identity(false)?,
        constraints: gate()?.revision,
        workload: nz(81)?,
        mode,
        chains: full,
        start: stamp(0)?,
        end: stamp(40)?,
        power_mw: 300,
        metrics: [Metrics {
            goodput_bps: Some(2_000_000),
            p99_delay_us: Some(100),
            ..Metrics::default()
        }; 4],
    };
    let request = Request {
        signal: Some(Signal::Smps(Smps::Static)),
        prepare: full,
        target: single,
    };
    let mut observation = Observation {
        mode: Mode {
            smps: Smps::Static,
            ..mode
        },
        chains: single,
        power_mw: 200,
        ..baseline
    };
    let qualified = Candidate {
        request,
        observed: observation,
    };
    observation.metrics[0].p99_delay_us = None;
    let unknown = Candidate {
        request,
        observed: Observation {
            power_mw: 20,
            ..observation
        },
    };
    let foreign = Candidate {
        request,
        observed: Observation {
            workload: nz(82)?,
            power_mw: 10,
            ..qualified.observed
        },
    };
    let slow = Candidate {
        request,
        observed: Observation {
            metrics: [Metrics {
                goodput_bps: Some(1000),
                ..baseline.metrics[0]
            }; 4],
            power_mw: 10,
            ..qualified.observed
        },
    };
    let candidates = [unknown, foreign, slow, qualified];
    assert_eq!(
        check(policy.choose(&a, gate()?, stamp(49)?, &baseline, &candidates))?,
        None
    );
    assert_eq!(
        check(policy.choose(&a, gate()?, stamp(60)?, &baseline, &candidates))?,
        Some(Choice {
            index: 3,
            saved_mw: 100
        })
    );
    assert_eq!(
        check(policy.choose(&a, gate()?, stamp(141)?, &baseline, &candidates))?,
        None
    );
    assert_eq!(
        policy.choose(
            &a,
            Constraints {
                service_ready: false,
                ..gate()?
            },
            stamp(60)?,
            &baseline,
            &candidates
        ),
        Err(Error::Blocked)
    );
    Ok(())
}
