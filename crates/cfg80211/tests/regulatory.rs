// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_cfg80211::regulatory::{
    Afc, Authority, CacOutcome, ChannelDef, Classes, ClockBounds, DfsRegion, DfsRegions, DfsSlot,
    DfsState, Edca, Environment, Error, GrantSlot, History, InstallationId, Limits,
    NetworkEvidence, NetworkSlot, Operation, OwnedPolicy, Phy, Policy, PolicyProvider, PowerClass,
    PowerEvidence, RadioChannel, RadioFeatures, Request, Resources, Restrictions, Rule, Source,
    Width, Wmm,
};
use wireless_ieee80211::channel::{Band, Channel};

fn authority<P: wireless_cfg80211::regulatory::PolicyProvider, D, G, N>(
    policy: P,
    dfs: D,
    grants: G,
    networks: N,
) -> Result<Authority<P, D, G, N>, Error>
where
    D: AsRef<[DfsSlot]> + AsMut<[DfsSlot]>,
    G: AsRef<[GrantSlot]> + AsMut<[GrantSlot]>,
    N: AsRef<[NetworkSlot]> + AsMut<[NetworkSlot]>,
{
    let history = History::fresh(NonZeroU64::MIN, 0, dfs).map_err(|(error, _)| error)?;
    Authority::start(
        Resources {
            history,
            policy,
            grants,
            networks,
        },
        0,
    )
    .map_err(|(error, _)| error)
}

fn installation() -> Result<InstallationId, Error> {
    InstallationId::new([1; 16]).ok_or(Error::Evidence)
}

fn checkpoint<P: PolicyProvider>(
    owner: &mut wireless_cfg80211::regulatory::Owner<'_, P>,
    now: u64,
    clock: Option<ClockBounds>,
) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![0; owner.dfs_checkpoint_capacity()];
    let snapshot = owner.begin_dfs_checkpoint(installation()?, now, clock, &mut bytes)?;
    bytes.truncate(snapshot.encoded_len());
    owner.confirm_dfs_checkpoint(snapshot)?;
    Ok(bytes)
}

const DAY: u64 = 86_400_000;
const NOP: u64 = 1_800_000;
const CAC: u32 = 60_000;
const GAIN: i32 = 600;
const POWER: PowerEvidence = PowerEvidence::Measured {
    eirp_gain: GAIN,
    antenna_gain: 400,
    spectral_spreading: 1000,
};

const fn ch(band: Band, number: u16) -> Channel {
    Channel { band, number }
}

const fn entry(channel: Channel) -> RadioChannel {
    RadioChannel {
        channel,
        max_bw_khz: 320_000,
        ofdm_bw_khz: 160_000,
        he_bw_khz: 160_000,
        eht_bw_khz: 320_000,
        restrictions: Restrictions::NONE,
        features: RadioFeatures::RADAR
            .union(RadioFeatures::PUNCTURING)
            .union(RadioFeatures::NONCONTIGUOUS)
            .union(RadioFeatures::CCK),
        radar_regions: DfsRegions::one(DfsRegion::Etsi),
    }
}

const fn rule(start_khz: u32, end_khz: u32, max_bw_khz: u32) -> Rule {
    Rule {
        start_khz,
        end_khz,
        max_bw_khz,
        auto_bw: false,
        classes: Classes::ALL,
        restrictions: Restrictions::NONE,
        limits: Limits {
            eirp_mbm: Some(3000),
            psd_mbm_mhz: None,
            antenna_gain_mbi: Some(600),
            conducted_mbm: Some(2300),
        },
        cac_ms: 0,
        wmm: None,
    }
}

const fn policy<'a>(channels: &'a [RadioChannel], rules: &'a [Rule]) -> Policy<'a> {
    Policy {
        channels,
        kernel: wireless_cfg80211::regulatory::HostDomain::Managed(Source::constraints(rules)),
        firmware: Source::constraints(rules),
        board: Source::constraints(rules),
        environment: Environment::Indoor,
        expires_ms: DAY,
        dfs_region: DfsRegion::Etsi,
        nop_ms: NOP,
        pre_cac_ms: 1000,
        afc: None,
    }
}

fn def(band: Band, number: u16) -> Result<ChannelDef, Error> {
    let primary = ch(band, number);
    ChannelDef::new(
        primary,
        Width::Mhz20,
        primary.frequency_khz().ok_or(Error::Geometry)?,
        None,
        0,
    )
}

const fn tx(channel: ChannelDef, operation: Operation, expires_ms: u64) -> Request {
    Request {
        channel,
        operation,
        phy: Phy::Eht,
        power: Some(POWER),
        expires_ms,
    }
}

const fn dfs_rule(start: u32, end: u32, bw: u32) -> Rule {
    Rule {
        restrictions: Restrictions::DFS,
        cac_ms: CAC,
        ..rule(start, end, bw)
    }
}

#[test]
fn channel_geometry_and_subchannel_order() -> Result<(), Error> {
    let primary = ch(Band::Ghz6, 1);
    let wide = ChannelDef::new(primary, Width::Mhz320, 6_105_000, None, 0x3000)?;
    assert_eq!(wide.subchannels().count(), 14);
    assert_eq!(
        wide.subchannels()
            .next()
            .map(|sub| (sub.center_khz, sub.primary)),
        Some((5_955_000, true))
    );
    assert!(ChannelDef::new(primary, Width::Mhz320, 6_115_000, None, 0).is_err());
    assert!(ChannelDef::new(primary, Width::Mhz320, 6_105_000, None, 3).is_err());
    assert!(ChannelDef::new(primary, Width::Mhz80, 5_985_000, Some(6_145_000), 0).is_err());
    assert!(ChannelDef::new(primary, Width::Mhz80P80, 5_985_000, Some(6_065_000), 0).is_err());
    let split = ChannelDef::new(primary, Width::Mhz80P80, 5_985_000, Some(6_145_000), 0)?;
    assert_eq!(
        split
            .subchannels()
            .map(|sub| sub.center_khz)
            .collect::<Vec<_>>(),
        [
            5_955_000, 5_975_000, 5_995_000, 6_015_000, 6_115_000, 6_135_000, 6_155_000, 6_175_000
        ]
    );
    assert!(def(Band::Ghz6, 2).is_ok());
    assert!(def(Band::Ghz6, 3).is_err());
    assert!(def(Band::Ghz2, 14).is_err());
    assert!(ChannelDef::new(ch(Band::Ghz2, 14), Width::Legacy20, 2_484_000, None, 0).is_ok());
    assert!(ChannelDef::new(ch(Band::Ghz5, 36), Width::Mhz80, u32::MAX, None, 0).is_err());
    Ok(())
}

#[test]
fn rule_intersection_keeps_independent_ceilings() -> Result<(), Error> {
    let a_edca = Edca {
        cw_min: 7,
        cw_max: 63,
        cot: 20,
        aifsn: 2,
    };
    let b_edca = Edca {
        cw_min: 15,
        cw_max: 31,
        cot: 10,
        aifsn: 4,
    };
    let a = Rule {
        restrictions: Restrictions::DFS,
        cac_ms: 60_000,
        wmm: Some(Wmm {
            ap: [a_edca; 4],
            client: [a_edca; 4],
        }),
        ..rule(5_150_000, 5_350_000, 160_000)
    };
    let b = Rule {
        restrictions: Restrictions::NO_IR,
        classes: Classes::one(PowerClass::Legacy),
        cac_ms: 120_000,
        limits: Limits {
            eirp_mbm: Some(2000),
            psd_mbm_mhz: Some(-100),
            antenna_gain_mbi: None,
            conducted_mbm: None,
        },
        wmm: Some(Wmm {
            ap: [b_edca; 4],
            client: [b_edca; 4],
        }),
        ..rule(5_250_000, 5_450_000, 80_000)
    };
    let c = a.intersection(b).ok_or(Error::Policy)?;
    assert_eq!(
        (c.start_khz, c.end_khz, c.max_bw_khz),
        (5_250_000, 5_350_000, 80_000)
    );
    assert_eq!(c.limits.eirp_mbm, Some(2000));
    assert_eq!(c.limits.psd_mbm_mhz, Some(-100));
    assert_eq!(c.limits.antenna_gain_mbi, Some(600));
    assert_eq!(c.limits.conducted_mbm, Some(2300));
    assert_eq!(c.cac_ms, 120_000);
    assert!(c.restrictions.intersects(Restrictions::DFS));
    assert!(c.restrictions.intersects(Restrictions::NO_IR));
    assert_eq!(
        c.wmm.ok_or(Error::Policy)?.ap,
        [Edca {
            cw_min: 15,
            cw_max: 63,
            cot: 10,
            aifsn: 4
        }; 4]
    );
    assert_eq!(c, b.intersection(a).ok_or(Error::Policy)?);
    assert_eq!(a.intersection(rule(5_350_000, 5_400_000, 20_000)), None);
    Ok(())
}

#[test]
fn automatic_bandwidth_connects_only_same_class_and_without_gaps() {
    let auto = Rule {
        auto_bw: true,
        ..rule(5_150_000, 5_190_000, 40_000)
    };
    let adjacent = rule(5_190_000, 5_230_000, 40_000);
    let separate = rule(5_231_000, 5_270_000, 20_000);
    let class_other = Rule {
        classes: Classes::one(PowerClass::Vlp),
        ..rule(5_110_000, 5_150_000, 40_000)
    };
    let rules = [separate, auto, class_other, adjacent];
    assert_eq!(
        Source::constraints(&rules).effective_bandwidth(1, PowerClass::Legacy),
        Some(80_000)
    );
    assert_eq!(
        Source::constraints(&rules).effective_bandwidth(1, PowerClass::Vlp),
        Some(120_000)
    );
    let limited = [
        Rule {
            restrictions: Restrictions::NO_80,
            ..auto
        },
        adjacent,
    ];
    assert_eq!(
        Source::constraints(&limited).effective_bandwidth(0, PowerClass::Legacy),
        Some(40_000)
    );
}

#[test]
fn independent_sources_and_partial_spectral_constraints() -> Result<(), Error> {
    let channels = [entry(ch(Band::Ghz5, 36))];
    let broad = [rule(5_150_000, 5_250_000, 80_000)];
    let narrower = [
        rule(5_150_000, 5_180_000, 20_000),
        Rule {
            limits: Limits {
                eirp_mbm: Some(1500),
                ..Limits::default()
            },
            ..rule(5_180_000, 5_230_000, 20_000)
        },
    ];
    let p = Policy {
        kernel: wireless_cfg80211::regulatory::HostDomain::Managed(Source::constraints(&narrower)),
        ..policy(&channels, &broad)
    };
    let dfs = [DfsSlot::empty(); 1];
    let grants = [GrantSlot::empty(); 2];
    let networks = [NetworkSlot::empty(); 1];
    let mut authority = authority(p, dfs, grants, networks)?;
    let mut owner = authority.owner();
    let request = tx(
        def(Band::Ghz5, 36)?,
        Operation::Initiate(PowerClass::Legacy),
        5000,
    );
    let grant = owner.request(request, 0)?;
    assert_eq!(grant.admission.conducted_mbm, Some(900));
    owner.release_after_drain(grant.ticket, None, 1)?;
    let gap = [
        narrower[0],
        Rule {
            start_khz: 5_180_001,
            ..narrower[1]
        },
    ];
    owner
        .replace_policy(
            Policy {
                kernel: wireless_cfg80211::regulatory::HostDomain::Managed(Source::constraints(
                    &gap,
                )),
                ..p
            },
            1,
        )
        .map_err(|(err, _)| err)?;
    assert_eq!(owner.request(request, 2), Err(Error::Prohibited));
    Ok(())
}

#[test]
fn puncturing_does_not_authorize_unsupported_nominal_width() -> Result<(), Error> {
    let channels = [
        entry(ch(Band::Ghz6, 1)),
        entry(ch(Band::Ghz6, 9)),
        entry(ch(Band::Ghz6, 13)),
    ];
    let rules = [rule(5_945_000, 6_025_000, 80_000)];
    let dfs = [DfsSlot::empty(); 3];
    let grants = [GrantSlot::empty(); 1];
    let networks = [];
    let p = policy(&channels, &rules);
    let mut authority = authority(p, dfs, grants, networks)?;
    let mut owner = authority.owner();
    let channel = ChannelDef::new(ch(Band::Ghz6, 1), Width::Mhz80, 5_985_000, None, 2)?;
    let request = tx(channel, Operation::Initiate(PowerClass::Lpi), 1000);
    let g = owner.request(request, 1)?;
    owner.release_after_drain(g.ticket, None, 2)?;
    let narrower = [Rule {
        max_bw_khz: 40_000,
        ..rules[0]
    }];
    owner
        .replace_policy(
            Policy {
                firmware: Source::constraints(&narrower),
                ..p
            },
            2,
        )
        .map_err(|(err, _)| err)?;
    assert_eq!(owner.request(request, 3), Err(Error::Prohibited));
    Ok(())
}

#[test]
fn client_network_qualifies_narrower_primary_emissions_without_wide_power_credit()
-> Result<(), Error> {
    let channels = [36, 40, 44, 48].map(|n| entry(ch(Band::Ghz5, n)));
    let rules = [Rule {
        restrictions: Restrictions::NO_IR,
        limits: Limits {
            psd_mbm_mhz: Some(0),
            ..rule(5_150_000, 5_250_000, 80_000).limits
        },
        ..rule(5_150_000, 5_250_000, 80_000)
    }];
    let mut authority = authority(
        policy(&channels, &rules),
        [DfsSlot::empty(); 4],
        [GrantSlot::empty(); 4],
        [NetworkSlot::empty(); 1],
    )?;
    let mut owner = authority.owner();
    let primary = ch(Band::Ghz5, 48);
    let wide = ChannelDef::new(primary, Width::Mhz80, 5_210_000, None, 0)?;
    let network = owner.authorize_network(
        NetworkEvidence {
            bssid: [2, 0, 0, 0, 0, 1],
            channel: wide,
            class: PowerClass::Legacy,
            limits: Limits::default(),
            expires_ms: 100,
        },
        1,
    )?;
    let operation = Operation::Client(network);
    let full = owner.request(tx(wide, operation, 1000), 2)?;
    let narrow = ChannelDef::new(primary, Width::Mhz40, 5_230_000, None, 0)?;
    let fallback = owner.request(
        Request {
            power: Some(PowerEvidence::Measured {
                spectral_spreading: 500,
                eirp_gain: GAIN,
                antenna_gain: 400,
            }),
            ..tx(narrow, operation, 1000)
        },
        3,
    )?;
    assert_eq!(fallback.context, full.context);
    assert_eq!(fallback.admission.expires_ms, 100);
    assert_eq!(fallback.admission.conducted_mbm, Some(500 - GAIN));
    assert_eq!(full.admission.conducted_mbm, Some(1000 - GAIN));
    let legacy = ChannelDef::new(primary, Width::Legacy20, 5_240_000, None, 0)?;
    let basic = owner.request(
        Request {
            phy: Phy::Ofdm,
            power: Some(PowerEvidence::Measured {
                spectral_spreading: 0,
                eirp_gain: GAIN,
                antenna_gain: 400,
            }),
            ..tx(legacy, operation, 1000)
        },
        4,
    )?;
    assert_eq!(basic.context, full.context);
    assert_eq!(basic.admission.conducted_mbm, Some(-GAIN));
    assert_eq!(
        owner.request(tx(def(Band::Ghz5, 44)?, operation, 1000), 5),
        Err(Error::Evidence)
    );
    let wrong_center = ChannelDef::new(primary, Width::Mhz40, 5_250_000, None, 0)?;
    assert_eq!(
        owner.request(tx(wrong_center, operation, 1000), 6),
        Err(Error::Evidence)
    );
    owner.withdraw_network(network, 7)?;
    for g in [full, fallback, basic] {
        assert_eq!(owner.validate(g.ticket, true, 7), Err(Error::Stale));
        owner.release_after_drain(g.ticket, None, 7)?;
    }
    assert!(owner.drained());
    Ok(())
}

#[test]
fn client_authority_is_bound_to_network_and_revoked_before_drain() -> Result<(), Error> {
    let channels = [entry(ch(Band::Ghz5, 36)), entry(ch(Band::Ghz5, 40))];
    let rules = [Rule {
        restrictions: Restrictions::NO_IR,
        ..rule(5_150_000, 5_250_000, 80_000)
    }];
    let dfs = [DfsSlot::empty(); 2];
    let grants = [GrantSlot::empty(); 2];
    let networks = [NetworkSlot::empty(); 1];
    let p = policy(&channels, &rules);
    let mut authority = authority(p, dfs, grants, networks)?;
    let mut owner = authority.owner();
    let channel = def(Band::Ghz5, 36)?;
    assert_eq!(
        owner.request(
            tx(channel, Operation::Initiate(PowerClass::Legacy), 1000),
            0
        ),
        Err(Error::Prohibited)
    );
    let evidence = NetworkEvidence {
        bssid: [2, 0, 0, 0, 0, 1],
        channel,
        class: PowerClass::Legacy,
        limits: Limits {
            eirp_mbm: Some(1800),
            ..Limits::default()
        },
        expires_ms: 100,
    };
    let network = owner.authorize_network(evidence, 1)?;
    let request = tx(channel, Operation::Client(network), 1000);
    let g = owner.request(request, 2)?;
    assert_eq!(g.admission.expires_ms, 100);
    assert_eq!(g.admission.conducted_mbm, Some(1200));
    assert_eq!(
        owner.request(
            tx(def(Band::Ghz5, 40)?, Operation::Client(network), 1000),
            3
        ),
        Err(Error::Evidence)
    );
    owner.withdraw_network(network, 4)?;
    assert_eq!(owner.validate(g.ticket, true, 4), Err(Error::Stale));
    assert_eq!(owner.retiring(4)?.collect::<Vec<_>>(), [g.ticket]);
    assert_eq!(owner.request(request, 5), Err(Error::Stale));
    let new = owner.authorize_network(evidence, 6)?;
    assert_ne!(network, new);
    assert_eq!(
        owner.request(tx(channel, Operation::Client(new), 100), 7),
        Err(Error::Busy)
    );
    owner.release_after_drain(g.ticket, None, 8)?;
    let new_grant = owner.request(tx(channel, Operation::Client(new), 100), 9)?;
    assert_ne!(g.ticket, new_grant.ticket);
    assert_eq!(
        owner.release_after_drain(g.ticket, None, 10),
        Err(Error::Stale)
    );
    assert_eq!(owner.next_deadline(), Some(100));
    assert_eq!(owner.retiring(100)?.collect::<Vec<_>>(), [new_grant.ticket]);
    assert_eq!(owner.validate(new_grant.ticket, true, 99), Err(Error::Time));
    let renewed = owner.authorize_network(
        NetworkEvidence {
            expires_ms: 200,
            ..evidence
        },
        100,
    )?;
    assert_ne!(renewed, new);
    owner.release_after_drain(new_grant.ticket, None, 101)?;
    Ok(())
}

#[test]
fn dfs_cac_requires_real_start_and_monitor_handoff() -> Result<(), Error> {
    let channels = [entry(ch(Band::Ghz5, 52))];
    let rules = [dfs_rule(5_250_000, 5_350_000, 80_000)];
    let dfs = [DfsSlot::empty(); 1];
    let grants = [GrantSlot::empty(); 3];
    let networks = [];
    let mut authority = authority(policy(&channels, &rules), dfs, grants, networks)?;
    let mut owner = authority.owner();
    let channel = def(Band::Ghz5, 52)?;
    let initiate = tx(channel, Operation::Initiate(PowerClass::Legacy), DAY);
    let cac = tx(channel, Operation::Cac(PowerClass::Legacy), DAY);
    assert_eq!(owner.request(initiate, 0), Err(Error::Dfs));
    let first = owner.request(cac, 0)?;
    assert_eq!(
        owner.cac_completed(first.ticket, CacOutcome::Continuous, 100),
        Err(Error::Stale)
    );
    assert_eq!(owner.cac_started(first.ticket, 100), Err(Error::Dfs));
    checkpoint(&mut owner, 100, None)?;
    owner.cac_started(first.ticket, 100)?;
    assert_eq!(
        owner.cac_completed(first.ticket, CacOutcome::Continuous, u64::from(CAC)),
        Err(Error::Dfs)
    );
    assert_eq!(
        owner.validate(first.ticket, false, u64::from(CAC)),
        Err(Error::Stale)
    );
    owner.release_after_drain(first.ticket, None, 61_000)?;
    let second = owner.request(cac, 61_000)?;
    checkpoint(&mut owner, 62_000, None)?;
    owner.cac_started(second.ticket, 62_000)?;
    owner.cac_completed(second.ticket, CacOutcome::Continuous, 122_000)?;
    assert_eq!(
        owner.dfs_state(channels[0].channel, 122_000)?,
        DfsState::Monitoring
    );
    let ap = owner.request(initiate, 125_000)?;
    assert_eq!(owner.validate(ap.ticket, true, 125_000), Err(Error::Dfs));
    checkpoint(&mut owner, 125_000, None)?;
    owner.monitor_started(ap.ticket, 125_000)?;
    owner.release_after_drain(second.ticket, Some(125_000), 125_001)?;
    assert_eq!(owner.validate(ap.ticket, true, 126_000)?.ticket, ap.ticket);
    owner.radar(ap.ticket, 126_100)?;
    assert_eq!(owner.retiring(126_100)?.collect::<Vec<_>>(), [ap.ticket]);
    assert_eq!(
        owner.dfs_state(channels[0].channel, 126_100)?,
        DfsState::NonOccupancy {
            until_ms: 126_100 + NOP
        }
    );
    owner.release_after_drain(ap.ticket, None, 126_101)?;
    assert_eq!(owner.request(initiate, 126_102), Err(Error::Dfs));
    let end = 126_100 + NOP;
    let next = owner.request(cac, end - u64::from(CAC))?;
    checkpoint(&mut owner, end - u64::from(CAC), None)?;
    owner.cac_started(next.ticket, end - u64::from(CAC))?;
    assert_eq!(
        owner.validate(next.ticket, true, end - 1),
        Err(Error::Prohibited)
    );
    owner.cac_completed(next.ticket, CacOutcome::Complete, end)?;
    owner.release_after_drain(next.ticket, None, end)?;
    assert!(owner.request(initiate, end).is_ok());
    Ok(())
}

#[test]
fn radar_history_survives_replacement_and_recovery() -> Result<(), Error> {
    let channels = [entry(ch(Band::Ghz5, 52))];
    let shifted = [entry(ch(Band::Ghz5, 53))];
    let rules = [dfs_rule(5_250_000, 5_350_000, 80_000)];
    let p = policy(&channels, &rules);
    let dfs = [DfsSlot::empty(); 2];
    let grants = [GrantSlot::empty(); 1];
    let networks = [];
    let mut authority = authority(p, dfs, grants, networks)?;
    let mut owner = authority.owner();
    let request = tx(
        def(Band::Ghz5, 52)?,
        Operation::Cac(PowerClass::Legacy),
        DAY,
    );
    let cac = owner.request(request, 0)?;
    checkpoint(&mut owner, 1, None)?;
    owner.cac_started(cac.ticket, 1)?;
    owner.close(2)?;
    owner.radar(cac.ticket, 3)?;
    owner.release_after_drain(cac.ticket, None, 4)?;
    assert!(owner.drained());
    let mut resources = authority.into_resources().map_err(|_| Error::Busy)?;
    resources.policy = policy(&shifted, &rules);
    let mut recovered_authority = Authority::start(resources, 5).map_err(|(error, _)| error)?;
    let mut recovered = recovered_authority.owner();
    let shifted_request = tx(
        def(Band::Ghz5, 53)?,
        Operation::Cac(PowerClass::Legacy),
        DAY,
    );
    assert_eq!(
        recovered.dfs_state(shifted[0].channel, 5)?,
        DfsState::NonOccupancy { until_ms: 3 + NOP }
    );
    assert_eq!(
        recovered.request(
            tx(
                def(Band::Ghz5, 53)?,
                Operation::Initiate(PowerClass::Legacy),
                DAY
            ),
            5
        ),
        Err(Error::Dfs)
    );
    assert_eq!(recovered.radar(cac.ticket, 5), Err(Error::Stale));
    recovered
        .replace_policy(
            Policy {
                dfs_region: DfsRegion::Fcc,
                ..policy(&shifted, &rules)
            },
            6,
        )
        .map_err(|(err, _)| err)?;
    assert_eq!(
        recovered.request(shifted_request, 3 + NOP),
        Err(Error::Evidence)
    );
    Ok(())
}

#[test]
fn afc_class_and_lifetime_are_explicit() -> Result<(), Error> {
    let channels = [entry(ch(Band::Ghz6, 1))];
    let rules = [rule(5_945_000, 6_025_000, 80_000)];
    let p = policy(&channels, &rules);
    let dfs = [DfsSlot::empty(); 1];
    let grants = [GrantSlot::empty(); 2];
    let networks = [];
    let mut authority = authority(p, dfs, grants, networks)?;
    let mut owner = authority.owner();
    let channel = def(Band::Ghz6, 1)?;
    let request = tx(channel, Operation::Initiate(PowerClass::Standard), 1000);
    assert_eq!(owner.request(request, 0), Err(Error::Evidence));
    let afc_rules = [Rule {
        classes: Classes::one(PowerClass::Standard),
        limits: Limits {
            psd_mbm_mhz: Some(-200),
            ..Limits::default()
        },
        ..rules[0]
    }];
    let afc = Afc {
        rules: &afc_rules,
        expires_ms: 50,
    };
    owner
        .replace_policy(
            Policy {
                afc: Some(afc),
                environment: Environment::Outdoor,
                ..p
            },
            1,
        )
        .map_err(|(err, _)| err)?;
    assert_eq!(
        owner.request(tx(channel, Operation::Initiate(PowerClass::Lpi), 1000), 2),
        Err(Error::Prohibited)
    );
    let grant = owner.request(request, 2)?;
    assert_eq!(grant.admission.expires_ms, 50);
    assert_eq!(grant.admission.conducted_mbm, Some(200));
    assert_eq!(owner.renew(grant.ticket, 5000, 3)?.admission.expires_ms, 50);
    assert_eq!(owner.validate(grant.ticket, true, 50), Err(Error::Stale));
    assert_eq!(owner.retiring(50)?.collect::<Vec<_>>(), [grant.ticket]);
    owner.release_after_drain(grant.ticket, None, 51)?;
    assert_eq!(owner.request(request, 52), Err(Error::Evidence));
    Ok(())
}

#[test]
fn policy_invalidation_before_async_replacement_retains_original_producers() -> Result<(), Error> {
    let channels = [entry(ch(Band::Ghz5, 36))];
    let rules = [Rule {
        restrictions: Restrictions::NO_IR,
        ..rule(5_150_000, 5_250_000, 80_000)
    }];
    let p = policy(&channels, &rules);
    let mut authority = authority(
        p,
        [DfsSlot::empty(); 1],
        [GrantSlot::empty(); 2],
        [NetworkSlot::empty(); 1],
    )?;
    let mut owner = authority.owner();
    let channel = def(Band::Ghz5, 36)?;
    let evidence = NetworkEvidence {
        bssid: [2, 0, 0, 0, 0, 1],
        channel,
        class: PowerClass::Legacy,
        limits: Limits {
            eirp_mbm: Some(1800),
            ..Limits::default()
        },
        expires_ms: 100,
    };
    let network = owner.authorize_network(evidence, 1)?;
    let request = tx(channel, Operation::Client(network), 1000);
    let grant = owner.request(request, 2)?;
    owner.invalidate_policy();
    owner.invalidate_policy();
    assert_eq!(owner.validate(grant.ticket, true, 3), Err(Error::Stale));
    assert_eq!(owner.request(request, 3), Err(Error::Policy));
    assert_eq!(owner.authorize_network(evidence, 3), Err(Error::Policy));
    assert_eq!(owner.retiring(3)?.collect::<Vec<_>>(), [grant.ticket]);
    owner.replace_policy(p, 4).map_err(|(err, _)| err)?;
    assert_eq!(owner.request(request, 4), Err(Error::Stale));
    let new = owner.authorize_network(evidence, 4)?;
    assert_ne!(network, new);
    let request = tx(channel, Operation::Client(new), 1000);
    assert_eq!(owner.request(request, 4), Err(Error::Busy));
    owner.release_after_drain(grant.ticket, None, 5)?;
    assert_ne!(owner.request(request, 6)?.ticket, grant.ticket);
    Ok(())
}

#[test]
fn malformed_policy_replacement_closes_all_grants() -> Result<(), Error> {
    let channels = [entry(ch(Band::Ghz5, 36)), entry(ch(Band::Ghz5, 40))];
    let rules = [rule(5_150_000, 5_250_000, 80_000)];
    let p = policy(&channels, &rules);
    let dfs = [DfsSlot::empty(); 2];
    let grants = [GrantSlot::empty(); 2];
    let networks = [];
    let mut authority = authority(p, dfs, grants, networks)?;
    let mut owner = authority.owner();
    let request = tx(
        def(Band::Ghz5, 36)?,
        Operation::Initiate(PowerClass::Legacy),
        1000,
    );
    let first = owner.request(request, 1)?;
    let second = owner.request(request, 2)?;
    assert_eq!(owner.request(request, 3), Err(Error::Capacity));
    assert_eq!(
        owner.request(tx(def(Band::Ghz5, 40)?, request.operation, 1000), 3),
        Err(Error::Busy)
    );
    assert!(matches!(
        owner.replace_policy(Policy { channels: &[], ..p }, 4),
        Err((Error::Policy, _))
    ));
    assert_eq!(
        owner.retiring(4)?.collect::<Vec<_>>(),
        [first.ticket, second.ticket]
    );
    assert_eq!(owner.validate(first.ticket, true, 4), Err(Error::Stale));
    assert_eq!(owner.request(request, 4), Err(Error::Policy));
    owner.replace_policy(p, 5).map_err(|(err, _)| err)?;
    assert_eq!(owner.request(request, 5), Err(Error::Busy));
    owner.release_after_drain(first.ticket, None, 6)?;
    owner.release_after_drain(second.ticket, None, 6)?;
    assert!(owner.drained());
    let third = owner.request(request, 7)?;
    assert_ne!(first.ticket, third.ticket);
    Ok(())
}

#[test]
fn shared_context_is_stable_until_every_compatible_producer_drains() -> Result<(), Error> {
    let channels = [
        entry(ch(Band::Ghz5, 36)),
        entry(ch(Band::Ghz5, 40)),
        entry(ch(Band::Ghz5, 44)),
        entry(ch(Band::Ghz5, 48)),
    ];
    let rules = [rule(5_150_000, 5_250_000, 80_000)];
    let dfs = [DfsSlot::empty(); 4];
    let grants = [GrantSlot::empty(); 3];
    let networks = [];
    let mut authority = authority(policy(&channels, &rules), dfs, grants, networks)?;
    let mut owner = authority.owner();
    let primary = channels[0].channel;
    let narrow = def(Band::Ghz5, 36)?;
    let wide = ChannelDef::new(primary, Width::Mhz80, 5_210_000, None, 0)?;
    let wide_request = tx(wide, Operation::Initiate(PowerClass::Legacy), 5000);
    let narrow_request = tx(narrow, Operation::Initiate(PowerClass::Legacy), 5000);
    let first = owner.request(wide_request, 1)?;
    let second = owner.request(narrow_request, 2)?;
    assert_eq!(first.context, second.context);
    assert_eq!(second.context.channel, wide);
    assert_eq!(second.request.channel, narrow);
    owner.release_after_drain(first.ticket, None, 3)?;
    let third = owner.request(wide_request, 4)?;
    assert_eq!(second.context, third.context);
    owner.release_after_drain(third.ticket, None, 5)?;
    owner.release_after_drain(second.ticket, None, 6)?;
    let fourth = owner.request(narrow_request, 7)?;
    assert_ne!(fourth.context.id, first.context.id);
    assert_eq!(owner.request(wide_request, 8), Err(Error::Busy));
    Ok(())
}

#[test]
fn kernel_order_preserves_overlapping_alternatives_and_adjacent_rules() -> Result<(), Error> {
    let channels = [entry(ch(Band::Ghz2, 13)), entry(ch(Band::Ghz2, 14))];
    let main = rule(2_400_000, 2_483_500, 40_000);
    let channel14 = Rule {
        restrictions: Restrictions::NO_OFDM,
        limits: Limits {
            eirp_mbm: Some(1000),
            ..main.limits
        },
        ..rule(2_474_000, 2_494_000, 20_000)
    };
    let kernel = [main, channel14];
    let broad = [rule(2_400_000, 2_494_000, 40_000)];
    let p = Policy {
        kernel: wireless_cfg80211::regulatory::HostDomain::Managed(Source::ordered(&kernel)),
        ..policy(&channels, &broad)
    };
    let dfs = [DfsSlot::empty(); 2];
    let grants = [GrantSlot::empty(); 2];
    let networks = [];
    let mut authority = authority(p, dfs, grants, networks)?;
    let mut owner = authority.owner();
    let request = tx(
        def(Band::Ghz2, 13)?,
        Operation::Initiate(PowerClass::Legacy),
        1000,
    );
    let g = owner.request(request, 0)?;
    assert_eq!(g.admission.conducted_mbm, Some(2300));
    owner.release_after_drain(g.ticket, None, 1)?;
    let adjacent = [
        rule(2_400_000, 2_470_000, 20_000),
        Rule {
            limits: channel14.limits,
            ..rule(2_470_000, 2_510_000, 20_000)
        },
    ];
    owner
        .replace_policy(
            Policy {
                kernel: wireless_cfg80211::regulatory::HostDomain::Managed(Source::ordered(
                    &adjacent,
                )),
                ..p
            },
            2,
        )
        .map_err(|(err, _)| err)?;
    let g = owner.request(request, 3)?;
    assert_eq!(g.admission.conducted_mbm, Some(400));
    owner.release_after_drain(g.ticket, None, 4)?;
    owner
        .replace_policy(
            Policy {
                kernel: wireless_cfg80211::regulatory::HostDomain::Managed(Source::constraints(
                    &kernel,
                )),
                ..p
            },
            5,
        )
        .map_err(|(err, _)| err)?;
    assert_eq!(owner.request(request, 6), Err(Error::Prohibited));
    Ok(())
}

#[test]
fn dfs_slots_can_be_reclaimed_only_after_nop_and_producer_drain() -> Result<(), Error> {
    let old = [entry(ch(Band::Ghz5, 52))];
    let next = [entry(ch(Band::Ghz5, 56))];
    let rules = [Rule {
        cac_ms: 0,
        ..dfs_rule(5_250_000, 5_350_000, 80_000)
    }];
    let p = policy(&old, &rules);
    let replacement = policy(&next, &rules);
    let dfs = [DfsSlot::empty(); 1];
    let grants = [GrantSlot::empty(); 1];
    let networks = [];
    let mut authority = authority(p, dfs, grants, networks)?;
    let mut owner = authority.owner();
    let request = tx(
        def(Band::Ghz5, 52)?,
        Operation::Cac(PowerClass::Legacy),
        DAY,
    );
    let g = owner.request(request, 0)?;
    assert_eq!(g.admission.cac_ms, CAC);
    assert_eq!(g.admission.dfs_region, DfsRegion::Etsi);
    checkpoint(&mut owner, 1, None)?;
    owner.cac_started(g.ticket, 1)?;
    assert!(matches!(
        owner.replace_policy(replacement, 2),
        Err((Error::Capacity, _))
    ));
    owner.radar(g.ticket, 3)?;
    owner.release_after_drain(g.ticket, None, 4)?;
    assert!(matches!(
        owner.replace_policy(replacement, 5),
        Err((Error::Capacity, _))
    ));
    owner
        .replace_policy(replacement, 3 + NOP)
        .map_err(|(err, _)| err)?;
    assert_eq!(owner.dfs_state(next[0].channel, 3 + NOP)?, DfsState::Usable);
    Ok(())
}

fn owned_policy(
    channels: &[RadioChannel],
    rules: &[Rule],
) -> Result<OwnedPolicy<Vec<RadioChannel>, Vec<Rule>>, Error> {
    OwnedPolicy::try_copy(
        policy(channels, rules),
        |channels| Ok(channels.to_vec()),
        |rules| Ok(rules.to_vec()),
    )
}

#[test]
fn heap_authority_relocates_and_returns_exact_owners() -> Result<(), Error> {
    let p = owned_policy(
        &[entry(ch(Band::Ghz5, 36))],
        &[rule(5_150_000, 5_250_000, 80_000)],
    )?;
    let policy_ptr = p.policy().channels.as_ptr();
    let dfs = vec![DfsSlot::empty(); 1].into_boxed_slice();
    let grants = vec![GrantSlot::empty(); 2].into_boxed_slice();
    let networks = vec![NetworkSlot::empty(); 1].into_boxed_slice();
    let dfs_ptr = dfs.as_ptr();
    let grant_ptr = grants.as_ptr();
    let network_ptr = networks.as_ptr();
    let mut rf = authority(p, dfs, grants, networks)?;
    // Empty but open authority cannot discard its identity or admission state.
    rf = rf.into_resources().err().ok_or(Error::Busy)?;
    let channel = def(Band::Ghz5, 36)?;
    let evidence = NetworkEvidence {
        bssid: [2, 0, 0, 0, 0, 1],
        channel,
        class: PowerClass::Legacy,
        limits: Limits::default(),
        expires_ms: 1000,
    };
    let network = rf.owner().authorize_network(evidence, 1)?;
    let request = tx(channel, Operation::Client(network), 1000);
    let grant = rf.owner().request(request, 2)?;
    // Move the entire state into and out of a separate heap allocation.
    let mut moved = Box::new(rf);
    assert_eq!(
        moved.owner().validate(grant.ticket, true, 3)?.ticket,
        grant.ticket
    );
    moved.owner().close(4)?;
    assert_eq!(
        moved.owner().validate(grant.ticket, true, 4),
        Err(Error::Stale)
    );
    assert_eq!(
        moved.owner().withdraw_network(network, 4),
        Err(Error::Stale)
    );
    assert_eq!(
        moved.owner().retiring(4)?.collect::<Vec<_>>(),
        [grant.ticket]
    );
    let mut recovered = *moved;
    recovered = recovered.into_resources().err().ok_or(Error::Busy)?;
    recovered
        .owner()
        .release_after_drain(grant.ticket, None, 5)?;
    let resources = recovered.into_resources().map_err(|_| Error::Busy)?;
    assert_eq!(resources.policy.policy().channels.as_ptr(), policy_ptr);
    assert_eq!(resources.history.dfs().as_ptr(), dfs_ptr);
    assert_eq!(resources.grants.as_ptr(), grant_ptr);
    assert_eq!(resources.networks.as_ptr(), network_ptr);
    assert_eq!(resources.history.last_time(), 5);
    let (error, resources) = Authority::start(resources, 4).err().ok_or(Error::Time)?;
    assert_eq!(error, Error::Time);
    let mut recovered = Authority::start(resources, 6).map_err(|(error, _)| error)?;
    assert_eq!(recovered.radio(), grant.context.id.radio());
    assert_eq!(recovered.owner().request(request, 6), Err(Error::Stale));
    let new_network = recovered.owner().authorize_network(evidence, 7)?;
    assert_ne!(network, new_network);
    let next = recovered
        .owner()
        .request(tx(channel, Operation::Client(new_network), 1000), 8)?;
    assert!(next.context.id.serial() > grant.context.id.serial());
    assert_eq!(
        recovered.owner().release_after_drain(grant.ticket, None, 8),
        Err(Error::Stale)
    );
    assert_eq!(
        recovered.owner().validate(next.ticket, true, 8)?.ticket,
        next.ticket
    );
    Ok(())
}

#[test]
fn recovery_resizes_history_without_dropping_radar_or_identity() -> Result<(), Error> {
    let old = [entry(ch(Band::Ghz5, 52))];
    let new = [entry(ch(Band::Ghz5, 53))];
    let rules = [dfs_rule(5_250_000, 5_350_000, 80_000)];
    let mut rf = authority(
        policy(&old, &rules),
        vec![DfsSlot::empty(); 1],
        vec![GrantSlot::empty(); 1],
        [],
    )?;
    let cac = rf.owner().request(
        tx(
            def(Band::Ghz5, 52)?,
            Operation::Cac(PowerClass::Legacy),
            DAY,
        ),
        1,
    )?;
    checkpoint(&mut rf.owner(), 2, None)?;
    rf.owner().cac_started(cac.ticket, 2)?;
    rf.owner().close(3)?;
    rf.owner().radar(cac.ticket, 4)?;
    assert_eq!(rf.owner().retiring(4)?.collect::<Vec<_>>(), [cac.ticket]);
    rf.owner().release_after_drain(cac.ticket, None, 5)?;
    let mut resources = rf.into_resources().map_err(|_| Error::Busy)?;
    resources.policy = policy(&new, &rules);
    let (error, resources) = Authority::start(resources, 6)
        .err()
        .ok_or(Error::Capacity)?;
    assert_eq!(error, Error::Capacity);
    let Resources {
        history,
        policy,
        grants,
        networks,
    } = resources;
    let (error, history, _) = history.resize([]).err().ok_or(Error::Capacity)?;
    assert_eq!(error, Error::Capacity);
    let copied_history = history.dfs().to_vec();
    let (error, occupied) = History::fresh(NonZeroU64::MIN, 6, copied_history)
        .err()
        .ok_or(Error::Busy)?;
    assert_eq!(error, Error::Busy);
    let (error, history, _) = history.resize(occupied).err().ok_or(Error::Busy)?;
    assert_eq!(error, Error::Busy);
    let old_ptr = history.dfs().as_ptr();
    let (history, old_slots) = history
        .resize(vec![DfsSlot::empty(); 2])
        .map_err(|(error, _, _)| error)?;
    assert_eq!(old_slots.as_ptr(), old_ptr);
    assert!(old_slots.iter().all(|slot| slot.state().is_none()));
    let mut recovered = Authority::start(
        Resources {
            history,
            policy,
            grants,
            networks,
        },
        6,
    )
    .map_err(|(error, _)| error)?;
    let channel = new[0].channel;
    let request = tx(
        def(Band::Ghz5, 53)?,
        Operation::Cac(PowerClass::Legacy),
        DAY,
    );
    assert_eq!(
        recovered.owner().dfs_state(channel, 6)?,
        DfsState::NonOccupancy { until_ms: 4 + NOP }
    );
    assert_eq!(
        recovered.owner().request(
            tx(
                def(Band::Ghz5, 53)?,
                Operation::Initiate(PowerClass::Legacy),
                DAY
            ),
            6
        ),
        Err(Error::Dfs)
    );
    assert_eq!(recovered.owner().radar(cac.ticket, 7), Err(Error::Stale));
    let next = recovered.owner().request(request, 4 + NOP)?;
    assert_eq!(next.context.id.radio(), cac.context.id.radio());
    assert!(next.context.id.serial() > cac.context.id.serial());
    Ok(())
}

#[test]
fn failed_policy_install_returns_allocations_and_preserves_history() -> Result<(), Error> {
    let channels = vec![entry(ch(Band::Ghz5, 36))];
    let rules = vec![rule(5_150_000, 5_250_000, 80_000)];
    let p = owned_policy(&channels, &rules)?;
    let mut rf = authority(
        p,
        vec![DfsSlot::empty(); 1],
        vec![GrantSlot::empty(); 1],
        [],
    )?;
    let original = rf.owner().request(
        tx(
            def(Band::Ghz5, 36)?,
            Operation::Initiate(PowerClass::Legacy),
            1000,
        ),
        1,
    )?;
    let replacement = owned_policy(&[], &[rule(5_150_000, 5_250_000, 80_000)])?;
    let replacement_ptr = replacement
        .policy()
        .kernel
        .source()
        .ok_or(Error::Policy)?
        .rules
        .as_ptr();
    let (error, rejected) = rf
        .owner()
        .replace_policy(replacement, 2)
        .err()
        .ok_or(Error::Policy)?;
    assert_eq!(error, Error::Policy);
    assert_eq!(
        rejected
            .policy()
            .kernel
            .source()
            .ok_or(Error::Policy)?
            .rules
            .as_ptr(),
        replacement_ptr
    );
    assert_eq!(
        rf.owner().validate(original.ticket, true, 2),
        Err(Error::Stale)
    );
    rf.owner().release_after_drain(original.ticket, None, 3)?;
    rf.owner().close(4)?;
    let mut resources = rf.into_resources().map_err(|_| Error::Busy)?;
    let old = core::mem::replace(&mut resources.policy, rejected);
    let (error, mut resources) = Authority::start(resources, 5).err().ok_or(Error::Policy)?;
    assert_eq!(error, Error::Policy);
    assert_eq!(
        resources
            .policy
            .policy()
            .kernel
            .source()
            .ok_or(Error::Policy)?
            .rules
            .as_ptr(),
        replacement_ptr
    );
    let old_ptr = old
        .policy()
        .kernel
        .source()
        .ok_or(Error::Policy)?
        .rules
        .as_ptr();
    resources.policy = old;
    let mut recovered = Authority::start(resources, 6).map_err(|(error, _)| error)?;
    let replacement = owned_policy(
        &[entry(ch(Band::Ghz5, 36))],
        &[rule(5_150_000, 5_250_000, 80_000)],
    )?;
    let old = recovered
        .owner()
        .replace_policy(replacement, 7)
        .map_err(|(error, _)| error)?;
    assert_eq!(
        old.policy()
            .kernel
            .source()
            .ok_or(Error::Policy)?
            .rules
            .as_ptr(),
        old_ptr
    );
    Ok(())
}

#[path = "regulatory/dfs_persistence.rs"]
mod dfs_persistence;
#[path = "regulatory/retune.rs"]
mod retune;

#[path = "regulatory/interference_policy.rs"]
mod interference_policy;

#[path = "spatial_reuse/authority.rs"]
mod spatial_reuse;

#[test]
fn owned_policy_preserves_independent_source_semantics_after_input_drops() -> Result<(), Error> {
    let captured = {
        let channels = [entry(ch(Band::Ghz5, 36))];
        let broad = rule(5_150_000, 5_250_000, 80_000);
        let narrower = Rule {
            limits: Limits {
                eirp_mbm: Some(1700),
                ..Limits::default()
            },
            ..broad
        };
        let kernel = [
            broad,
            Rule {
                restrictions: Restrictions::NO_IR,
                ..broad
            },
        ];
        let firmware = [broad, narrower];
        let board = [broad];
        OwnedPolicy::try_copy(
            Policy {
                kernel: wireless_cfg80211::regulatory::HostDomain::Managed(Source::ordered(
                    &kernel,
                )),
                firmware: Source::constraints(&firmware),
                ..policy(&channels, &board)
            },
            |channels| Ok::<_, Error>(channels.to_vec()),
            |rules| Ok(rules.to_vec()),
        )?
    };
    let mut rf = authority(captured, [DfsSlot::empty(); 1], [GrantSlot::empty(); 1], [])?;
    let request = tx(
        def(Band::Ghz5, 36)?,
        Operation::Initiate(PowerClass::Legacy),
        5000,
    );
    let grant = rf.owner().request(request, 0)?;
    assert_eq!(grant.admission.conducted_mbm, Some(1100));
    let replacement = {
        let channels = [entry(ch(Band::Ghz5, 36))];
        let rules = [Rule {
            restrictions: Restrictions::NO_IR,
            ..rule(5_150_000, 5_250_000, 80_000)
        }];
        OwnedPolicy::try_copy(
            policy(&channels, &rules),
            |channels| Ok::<_, Error>(channels.to_vec()),
            |rules| Ok(rules.to_vec()),
        )?
    };
    let mut owner = rf.owner();
    owner
        .replace_policy(replacement, 1)
        .map_err(|(error, _)| error)?;
    assert_eq!(owner.validate(grant.ticket, true, 1), Err(Error::Stale));
    owner.release_after_drain(grant.ticket, None, 2)?;
    assert_eq!(owner.request(request, 2), Err(Error::Prohibited));
    Ok(())
}

#[test]
fn private_client_waveform_set_rolls_back_all_partial_reservations() -> Result<(), Error> {
    use wireless_cfg80211::regulatory::ClientWaveform;
    let channels = [entry(ch(Band::Ghz5, 36)), entry(ch(Band::Ghz5, 40))];
    let rules = [rule(5_150_000, 5_250_000, 80_000)];
    let mut authority = authority(
        policy(&channels, &rules),
        [DfsSlot::empty(); 2],
        [GrantSlot::empty(); 2],
        [NetworkSlot::empty(); 1],
    )?;
    let mut owner = authority.owner();
    let channel = def(Band::Ghz5, 36)?;
    let evidence = NetworkEvidence {
        bssid: [2, 0, 0, 0, 0, 1],
        channel,
        class: PowerClass::Legacy,
        limits: Limits::default(),
        expires_ms: 100,
    };
    let ofdm = ClientWaveform {
        channel,
        phy: Phy::Ofdm,
        power: POWER,
        expires_ms: 90,
    };
    let he = ClientWaveform {
        phy: Phy::He,
        ..ofdm
    };
    let eht = ClientWaveform {
        phy: Phy::Eht,
        ..ofdm
    };
    let mut overfull = [None; 3];
    assert_eq!(
        owner.reserve_client_set(evidence, &[ofdm, he, eht], &mut overfull, 1),
        Err(Error::Capacity)
    );
    assert_eq!(overfull, [None; 3]);
    let mut output = [None; 2];
    let invalid = ClientWaveform {
        channel: def(Band::Ghz5, 40)?,
        ..he
    };
    assert_eq!(
        owner.reserve_client_set(evidence, &[ofdm, invalid], &mut output, 2),
        Err(Error::Evidence)
    );
    assert_eq!(output, [None; 2]);
    assert_eq!(
        owner.reserve_client_set(evidence, &[ofdm, ofdm], &mut output, 3),
        Err(Error::Evidence)
    );
    let network = owner.reserve_client_set(evidence, &[ofdm, he], &mut output, 4)?;
    let [Some(a), Some(b)] = output else {
        return Err(Error::Stale);
    };
    assert_eq!(a.context, b.context);
    assert_ne!(a.ticket, b.ticket);
    assert_eq!(owner.validate(a.ticket, true, 5)?, &a);
    assert_eq!(owner.validate(b.ticket, true, 5)?, &b);
    assert_eq!(
        owner.revoke_client_set(network, &[Some(a)], 6),
        Err(Error::Busy)
    );
    assert_eq!(owner.validate(a.ticket, true, 6)?, &a);
    assert_eq!(owner.validate(b.ticket, true, 6)?, &b);
    owner.revoke_client_set(network, &output, 6)?;
    owner.revoke_client_set(network, &output, 6)?;
    assert_eq!(owner.validate(a.ticket, true, 6), Err(Error::Stale));
    assert_eq!(owner.validate(b.ticket, true, 6), Err(Error::Stale));
    // Reject a foreign/duplicate/incomplete receipt before freeing anything.
    let mut duplicate = [Some(a), Some(a)];
    assert_eq!(
        owner.release_client_set_after_drain(network, &mut duplicate, 7),
        Err(Error::Stale)
    );
    assert_eq!(duplicate, [Some(a), Some(a)]);
    let mut partial = [Some(a)];
    assert_eq!(
        owner.release_client_set_after_drain(network, &mut partial, 7),
        Err(Error::Busy)
    );
    assert_eq!(partial, [Some(a)]);
    let new = owner.authorize_network(evidence, 8)?;
    assert_ne!(network, new);
    owner.revoke_client_set(network, &output, 8)?;
    assert_eq!(
        owner.request(tx(channel, Operation::Client(new), 90), 8),
        Err(Error::Busy)
    );
    owner.release_client_set_after_drain(network, &mut output, 9)?;
    assert_eq!(output, [None; 2]);
    // The old release did not withdraw a replacement using the same slot.
    let replacement = owner.request(tx(channel, Operation::Client(new), 90), 10)?;
    assert_ne!(replacement.ticket, a.ticket);
    assert_ne!(replacement.ticket, b.ticket);
    assert_eq!(
        owner.release_client_set_after_drain(network, &mut [Some(a), Some(b)], 11),
        Err(Error::Stale)
    );
    assert_eq!(owner.validate(replacement.ticket, true, 12)?, &replacement);
    Ok(())
}

#[test]
fn failed_client_set_does_not_change_existing_radio_owner() -> Result<(), Error> {
    use wireless_cfg80211::regulatory::ClientWaveform;
    let channels = [entry(ch(Band::Ghz5, 36)), entry(ch(Band::Ghz5, 40))];
    let rules = [rule(5_150_000, 5_250_000, 80_000)];
    let mut authority = authority(
        policy(&channels, &rules),
        [DfsSlot::empty(); 2],
        [GrantSlot::empty(); 2],
        [NetworkSlot::empty(); 1],
    )?;
    let mut owner = authority.owner();
    let channel = def(Band::Ghz5, 36)?;
    let listener = owner.request(
        Request {
            channel,
            operation: Operation::Listen(PowerClass::Legacy),
            phy: Phy::Ofdm,
            power: None,
            expires_ms: 100,
        },
        0,
    )?;
    let evidence = NetworkEvidence {
        bssid: [2, 1, 2, 3, 4, 5],
        channel,
        class: PowerClass::Legacy,
        limits: Limits::default(),
        expires_ms: 100,
    };
    let ofdm = ClientWaveform {
        channel,
        phy: Phy::Ofdm,
        power: POWER,
        expires_ms: 90,
    };
    let he = ClientWaveform {
        phy: Phy::He,
        ..ofdm
    };
    let mut output = [None; 2];
    assert_eq!(
        owner.reserve_client_set(evidence, &[ofdm, he], &mut output, 1),
        Err(Error::Capacity)
    );
    assert_eq!(output, [None; 2]);
    assert_eq!(owner.validate(listener.ticket, false, 2)?, &listener);
    let mut one = [None];
    let network = owner.reserve_client_set(evidence, &[ofdm], &mut one, 3)?;
    assert_eq!(one[0].ok_or(Error::Stale)?.context, listener.context);
    owner.release_client_set_after_drain(network, &mut one, 4)?;
    assert_eq!(owner.validate(listener.ticket, false, 5)?, &listener);
    Ok(())
}

#[test]
fn failed_client_set_restores_expired_network_receipt() -> Result<(), Error> {
    use wireless_cfg80211::regulatory::ClientWaveform;
    let channels = [entry(ch(Band::Ghz5, 36)), entry(ch(Band::Ghz5, 40))];
    let rules = [rule(5_150_000, 5_250_000, 80_000)];
    let mut authority = authority(
        policy(&channels, &rules),
        [DfsSlot::empty(); 2],
        [GrantSlot::empty(); 1],
        [NetworkSlot::empty(); 1],
    )?;
    let mut owner = authority.owner();
    let channel = def(Band::Ghz5, 36)?;
    let evidence = NetworkEvidence {
        bssid: [2, 1, 2, 3, 4, 5],
        channel,
        class: PowerClass::Legacy,
        limits: Limits::default(),
        expires_ms: 10,
    };
    let original = owner.authorize_network(evidence, 0)?;
    let waveform = ClientWaveform {
        channel,
        phy: Phy::Ofdm,
        power: POWER,
        expires_ms: 90,
    };
    let mut output = [None; 2];
    let replacement = NetworkEvidence {
        expires_ms: 100,
        ..evidence
    };
    assert_eq!(
        owner.reserve_client_set(
            replacement,
            &[
                waveform,
                ClientWaveform {
                    phy: Phy::He,
                    ..waveform
                }
            ],
            &mut output,
            10
        ),
        Err(Error::Capacity)
    );
    assert_eq!(output, [None; 2]);
    // Expiration closes admission, not the owner's ability to withdraw its receipt.
    owner.withdraw_network(original, 10)?;
    let mut one = [None];
    let new = owner.reserve_client_set(replacement, &[waveform], &mut one, 11)?;
    assert_ne!(new, original);
    assert_eq!(
        owner
            .validate(one[0].ok_or(Error::Stale)?.ticket, true, 11)?
            .request
            .operation,
        Operation::Client(new)
    );
    owner.release_client_set_after_drain(new, &mut one, 12)?;
    Ok(())
}

#[test]
fn candidate_preview_does_not_allocate_or_extend_network_authority() -> Result<(), Error> {
    use wireless_cfg80211::regulatory::ClientWaveform;
    let channels = [entry(ch(Band::Ghz5, 36))];
    let rules = [rule(5_150_000, 5_250_000, 80_000)];
    let mut authority = authority(
        policy(&channels, &rules),
        [DfsSlot::empty(); 1],
        [GrantSlot::empty(); 1],
        [NetworkSlot::empty(); 1],
    )?;
    let mut owner = authority.owner();
    let channel = def(Band::Ghz5, 36)?;
    let evidence = NetworkEvidence {
        bssid: [2, 0, 0, 0, 0, 1],
        channel,
        class: PowerClass::Legacy,
        limits: Limits::default(),
        expires_ms: 100,
    };
    let waveform = ClientWaveform {
        channel,
        phy: Phy::Ofdm,
        power: POWER,
        expires_ms: 90,
    };
    let preview = owner.preview_client(evidence, waveform, 1)?;
    for _ in 0..8 {
        assert_eq!(owner.preview_client(evidence, waveform, 1)?, preview);
    }
    let mut output = [None; 1];
    let network = owner.reserve_client_set(evidence, &[waveform], &mut output, 2)?;
    let grant = output[0].ok_or(Error::Stale)?;
    assert_eq!(grant.admission, preview);
    assert_eq!(grant.context.id.serial().get(), 2);
    assert_eq!(
        owner.preview_client(evidence, waveform, 3),
        Err(Error::Capacity)
    );
    owner.revoke_client_set(network, &output, 4)?;
    owner.release_client_set_after_drain(network, &mut output, 5)?;
    assert_eq!(
        owner.preview_client(evidence, waveform, 90),
        Err(Error::Evidence)
    );
    Ok(())
}

#[test]
fn live_client_renewal_updates_every_waveform_without_reallocating_producers() -> Result<(), Error>
{
    use wireless_cfg80211::regulatory::ClientWaveform;
    let channels = [entry(ch(Band::Ghz5, 36))];
    let rules = [rule(5_150_000, 5_250_000, 80_000)];
    let mut authority = authority(
        Policy {
            expires_ms: 150,
            ..policy(&channels, &rules)
        },
        [DfsSlot::empty(); 1],
        [GrantSlot::empty(); 2],
        [NetworkSlot::empty(); 1],
    )?;
    let mut owner = authority.owner();
    let channel = def(Band::Ghz5, 36)?;
    let evidence = NetworkEvidence {
        bssid: [2, 0, 0, 0, 0, 1],
        channel,
        class: PowerClass::Legacy,
        limits: Limits::default(),
        expires_ms: 50,
    };
    let ofdm = ClientWaveform {
        channel,
        phy: Phy::Ofdm,
        power: POWER,
        expires_ms: 40,
    };
    let he = ClientWaveform {
        phy: Phy::He,
        ..ofdm
    };
    let mut grants = [None; 2];
    let mut network = owner.reserve_client_set(evidence, &[ofdm, he], &mut grants, 1)?;
    let original = grants;
    let old_network = network;
    assert_eq!(owner.client_set_deadline(network, &grants, 1)?, Some(40));
    let fresh = NetworkEvidence {
        expires_ms: 200,
        ..evidence
    };
    owner.renew_client_set(&mut network, &mut grants, fresh, 190, 20)?;
    assert_eq!(owner.client_set_deadline(network, &grants, 20)?, Some(150));
    assert_eq!(
        owner.client_set_deadline(old_network, &original, 20),
        Err(Error::Stale)
    );
    assert_eq!(network.evidence(), fresh);
    assert_ne!(network, old_network);
    for (old, new) in original.into_iter().zip(grants) {
        let old = old.ok_or(Error::Stale)?;
        let new = new.ok_or(Error::Stale)?;
        assert_eq!(new.ticket, old.ticket);
        assert_eq!(new.context, old.context);
        assert_eq!(new.request.operation, Operation::Client(network));
        assert_eq!(new.admission.conducted_mbm, old.admission.conducted_mbm);
        assert_eq!(new.admission.expires_ms, 150);
        assert_eq!(owner.validate(new.ticket, true, 100)?, &new);
    }
    assert_eq!(owner.withdraw_network(old_network, 100), Err(Error::Stale));
    assert_eq!(
        owner.revoke_client_set(old_network, &original, 100),
        Err(Error::Stale)
    );
    owner.revoke_client_set(network, &grants, 101)?;
    assert_eq!(owner.client_set_deadline(network, &grants, 101)?, None);
    for grant in grants.iter().flatten() {
        assert_eq!(owner.validate(grant.ticket, true, 101), Err(Error::Stale));
    }
    owner.release_client_set_after_drain(network, &mut grants, 101)?;
    assert_eq!(grants, [None; 2]);
    assert!(owner.drained());
    Ok(())
}

#[test]
fn client_renewal_is_atomic_and_cannot_resurrect_a_partially_expired_set() -> Result<(), Error> {
    use wireless_cfg80211::regulatory::ClientWaveform;
    let channels = [entry(ch(Band::Ghz5, 36))];
    let rules = [rule(5_150_000, 5_250_000, 80_000)];
    let mut authority = authority(
        policy(&channels, &rules),
        [DfsSlot::empty(); 1],
        [GrantSlot::empty(); 2],
        [NetworkSlot::empty(); 1],
    )?;
    let mut owner = authority.owner();
    let channel = def(Band::Ghz5, 36)?;
    let evidence = NetworkEvidence {
        bssid: [2, 0, 0, 0, 0, 1],
        channel,
        class: PowerClass::Legacy,
        limits: Limits::default(),
        expires_ms: 100,
    };
    let ofdm = ClientWaveform {
        channel,
        phy: Phy::Ofdm,
        power: POWER,
        expires_ms: 30,
    };
    let he = ClientWaveform {
        phy: Phy::He,
        expires_ms: 80,
        ..ofdm
    };
    let mut grants = [None; 2];
    let mut network = owner.reserve_client_set(evidence, &[ofdm, he], &mut grants, 1)?;
    let original = grants;
    let old_network = network;
    assert_eq!(owner.client_set_deadline(network, &grants, 1)?, Some(30));
    assert_eq!(
        owner.client_set_deadline(network, &grants[..1], 1),
        Err(Error::Busy)
    );
    let fresh = NetworkEvidence {
        expires_ms: 200,
        ..evidence
    };
    let mut partial = [grants[0]];
    assert_eq!(
        owner.renew_client_set(&mut network, &mut partial, fresh, 150, 2),
        Err(Error::Busy)
    );
    assert_eq!(partial, [original[0]]);
    let mut duplicate = [grants[0], grants[0]];
    assert_eq!(
        owner.renew_client_set(&mut network, &mut duplicate, fresh, 150, 2),
        Err(Error::Stale)
    );
    assert_eq!(duplicate, [original[0], original[0]]);
    let changed = NetworkEvidence {
        limits: Limits {
            conducted_mbm: Some(1000),
            ..fresh.limits
        },
        ..fresh
    };
    assert_eq!(
        owner.renew_client_set(&mut network, &mut grants, changed, 150, 3),
        Err(Error::Evidence)
    );
    // First waveform could renew, second cannot. No partial update.
    assert_eq!(
        owner.renew_client_set(&mut network, &mut grants, fresh, 50, 4),
        Err(Error::Evidence)
    );
    assert_eq!(network, old_network);
    assert_eq!(grants, original);
    for grant in original.iter().flatten() {
        assert_eq!(owner.validate(grant.ticket, true, 4)?, grant);
    }
    assert_eq!(
        owner.renew_client_set(&mut network, &mut grants, fresh, 150, 31),
        Err(Error::Stale)
    );
    assert_eq!(network, old_network);
    assert_eq!(grants, original);
    assert_eq!(
        owner.validate(original[0].ok_or(Error::Stale)?.ticket, true, 31),
        Err(Error::Stale)
    );
    let second = original[1].ok_or(Error::Stale)?;
    assert_eq!(owner.validate(second.ticket, true, 31)?, &second);
    // The complete set expires when any fallback expires, even when
    // another grant would still be valid in isolation.
    assert_eq!(owner.client_set_deadline(network, &grants, 31)?, None);
    assert!(!owner.drained());
    owner.revoke_client_set(network, &grants, 31)?;
    owner.release_client_set_after_drain(network, &mut grants, 31)?;
    assert!(owner.drained());
    Ok(())
}

mod associated_rf {
    use super::*;
    use wireless_cfg80211::{
        dispatch::bss::MAX_AGE_MS,
        regulatory::{
            ClientWaveform,
            network::{Beacon, ClientLifetime, NetworkAdvertisement},
        },
    };
    use wireless_mac80211::{
        bip::{Binding, Crypto, Input},
        pmf,
        rx_security::{BipAlgorithm, Scope},
    };

    type TestResult = Result<(), String>;

    struct NoCrypto;
    impl Crypto<()> for NoCrypto {
        type Error = ();
        fn tag(&mut self, _: BipAlgorithm, (): &(), _: Input<'_>) -> Result<[u8; 16], ()> {
            Err(())
        }
    }

    const BSSID: [u8; 6] = [2, 0, 0, 0, 0, 1];

    fn beacon(bssid: [u8; 6], power: u8) -> Vec<u8> {
        let mut bytes = vec![0; 36];
        bytes[0] = 0x80;
        bytes[4..10].fill(255);
        bytes[10..16].copy_from_slice(&bssid);
        bytes[16..22].copy_from_slice(&bssid);
        bytes[32..34].copy_from_slice(&100u16.to_le_bytes());
        bytes[34] = 1;
        bytes.extend([0, 3, b'l', b'a', b'b', 7, 6, b'P', b'L', b' ', 36, 4, power]);
        bytes.extend([61, 22, 36, 0]);
        bytes.extend([0; 20]);
        bytes.extend([255, 7, 36, 0, 0, 0, 0, 0, 0]);
        bytes
    }

    fn admit(bytes: &[u8]) -> Result<pmf::Admitted<'_>, String> {
        pmf::clear_or_bip(
            bytes,
            pmf::Peer::Known {
                associated: true,
                pmf: true,
                pairwise_required: true,
                beacon_required: false,
                encrypted_association: false,
            },
            Binding {
                transmitter: BSSID,
                bssid: BSSID,
                scope: Scope::Group {
                    peer: NonZeroU64::MIN,
                    link: NonZeroU64::MIN,
                },
            },
            None,
            &mut NoCrypto,
        )
        .map_err(|e| format!("{e:?}"))
    }

    fn check<T>(r: Result<T, Error>) -> Result<T, String> {
        r.map_err(|e| format!("{e:?}"))
    }

    #[test]
    fn actual_beacon_renews_all_live_tickets_with_original_power_and_installation_cap() -> TestResult
    {
        let channel = ch(Band::Ghz5, 36);
        let channels = [entry(channel)];
        let rules = [rule(5_150_000, 5_250_000, 80_000)];
        let mut authority = check(authority(
            policy(&channels, &rules),
            [DfsSlot::empty(); 1],
            [GrantSlot::empty(); 2],
            [NetworkSlot::empty(); 1],
        ))?;
        let mut owner = authority.owner();
        let geometry = check(ChannelDef::new(channel, Width::Mhz20, 5_180_000, None, 0))?;
        let bytes = beacon(BSSID, 20);
        let frame = admit(&bytes)?;
        let observed = check(NetworkAdvertisement::from_beacon(&frame, channel, 100))?;
        let initial = check(observed.evidence(geometry, 101))?;
        assert_eq!(initial.limits.eirp_mbm, Some(2000));
        let (mut lifetime, initial) = check(ClientLifetime::new(initial, 31_000))?;
        let ofdm = ClientWaveform {
            channel: geometry,
            phy: Phy::Ofdm,
            power: POWER,
            expires_ms: initial.expires_ms,
        };
        let mut grants = [None; 2];
        let mut network = check(owner.reserve_client_set(
            initial,
            &[
                ofdm,
                ClientWaveform {
                    phy: Phy::He,
                    ..ofdm
                },
            ],
            &mut grants,
            101,
        ))?;
        let original = grants;
        // A delayed callback renews from the actual arrival time, never its execution time.
        check(lifetime.renew(
            &mut owner,
            &mut network,
            &mut grants,
            Beacon {
                frame: &frame,
                primary: channel,
                seen_ms: 500,
            },
            800,
        ))?;
        assert_eq!(network.evidence().expires_ms, 500 + MAX_AGE_MS);
        assert_eq!(
            check(owner.client_set_deadline(network, &grants, 800))?,
            Some(30_500)
        );
        for (old, new) in original.into_iter().zip(grants) {
            let old = old.ok_or("original")?;
            let new = new.ok_or("renewed")?;
            assert!(new.extends(&old));
            assert!(!old.extends(&new));
            assert_eq!(check(owner.validate(new.ticket, true, 800))?, &new);
        }
        check(lifetime.renew(
            &mut owner,
            &mut network,
            &mut grants,
            Beacon {
                frame: &frame,
                primary: channel,
                seen_ms: 2_000,
            },
            2_100,
        ))?;
        assert_eq!(
            check(owner.client_set_deadline(network, &grants, 2_100))?,
            Some(31_000)
        );

        verify_changed_beacon_retirement(&mut owner, &mut lifetime, network, grants, channel)
    }

    fn verify_changed_beacon_retirement<P: PolicyProvider>(
        owner: &mut wireless_cfg80211::regulatory::Owner<'_, P>,
        lifetime: &mut ClientLifetime,
        mut network: wireless_cfg80211::regulatory::NetworkGrant,
        mut grants: [Option<wireless_cfg80211::regulatory::Grant>; 2],
        channel: Channel,
    ) -> TestResult {
        let changed_bytes = beacon(BSSID, 10);
        let changed = admit(&changed_bytes)?;
        // An older queued observation cannot replace or retire newer authority.
        let previous = grants;
        check(lifetime.renew(
            owner,
            &mut network,
            &mut grants,
            Beacon {
                frame: &changed,
                primary: channel,
                seen_ms: 1_000,
            },
            2_200,
        ))?;
        assert_eq!(grants, previous);
        assert_eq!(
            lifetime.renew(
                owner,
                &mut network,
                &mut grants,
                Beacon {
                    frame: &changed,
                    primary: channel,
                    seen_ms: 2_300
                },
                2_301
            ),
            Err(Error::Evidence)
        );
        assert_eq!(grants, previous);
        // Caller revokes and drains the original set on incompatible evidence.
        check(owner.revoke_client_set(network, &grants, 2_301))?;
        assert_eq!(
            check(owner.client_set_deadline(network, &grants, 2_301))?,
            None
        );
        assert!(!owner.drained());
        check(owner.release_client_set_after_drain(network, &mut grants, 2_302))?;
        assert!(owner.drained());
        Ok(())
    }

    #[test]
    fn foreign_unprotected_or_expired_beacon_cannot_extend_original_authorization() -> TestResult {
        let channel = ch(Band::Ghz5, 36);
        let channels = [entry(channel)];
        let rules = [rule(5_150_000, 5_250_000, 80_000)];
        let mut authority = check(authority(
            policy(&channels, &rules),
            [DfsSlot::empty(); 1],
            [GrantSlot::empty(); 1],
            [NetworkSlot::empty(); 1],
        ))?;
        let mut owner = authority.owner();
        let geometry = check(ChannelDef::new(channel, Width::Mhz20, 5_180_000, None, 0))?;
        let bytes = beacon(BSSID, 20);
        let frame = admit(&bytes)?;
        let original = check(
            check(NetworkAdvertisement::from_beacon(&frame, channel, 100))?.evidence(geometry, 101),
        )?;
        let (mut lifetime, original) = check(ClientLifetime::new(original, DAY))?;
        let waveform = ClientWaveform {
            channel: geometry,
            phy: Phy::Ofdm,
            power: POWER,
            expires_ms: original.expires_ms,
        };
        let mut grants = [None; 1];
        let mut network = check(owner.reserve_client_set(original, &[waveform], &mut grants, 101))?;
        let saved = grants;
        assert!(admit(&beacon([2, 0, 0, 0, 0, 2], 20)).is_err());
        let protected_peer = pmf::Peer::Known {
            associated: true,
            pmf: true,
            pairwise_required: true,
            beacon_required: true,
            encrypted_association: false,
        };
        assert!(
            pmf::clear_or_bip(
                &bytes,
                protected_peer,
                Binding {
                    transmitter: BSSID,
                    bssid: BSSID,
                    scope: Scope::Group {
                        peer: NonZeroU64::MIN,
                        link: NonZeroU64::MIN
                    },
                },
                None,
                &mut NoCrypto
            )
            .is_err()
        );
        assert_eq!(
            lifetime.renew(
                &mut owner,
                &mut network,
                &mut grants,
                Beacon {
                    frame: &frame,
                    primary: ch(Band::Ghz5, 40),
                    seen_ms: 200
                },
                201
            ),
            Err(Error::Evidence)
        );
        assert_eq!(grants, saved);
        // A new beacon delivered after the old grant expired cannot resurrect it.
        assert_eq!(
            lifetime.renew(
                &mut owner,
                &mut network,
                &mut grants,
                Beacon {
                    frame: &frame,
                    primary: channel,
                    seen_ms: 30_099
                },
                30_101
            ),
            Err(Error::Stale)
        );
        assert_eq!(network.evidence(), original);
        assert_eq!(grants, saved);
        assert!(!owner.drained());
        check(owner.revoke_client_set(network, &grants, 30_101))?;
        check(owner.release_client_set_after_drain(network, &mut grants, 30_102))?;
        assert!(owner.drained());
        Ok(())
    }
}

#[test]
fn released_generic_regdb_ceiling_preserves_client_use_without_granting_another_class()
-> Result<(), Box<dyn std::error::Error>> {
    use wireless_cfg80211::regulatory::regdb::Database;
    let check = |e| format!("{e:?}");
    let db = Database::parse(include_bytes!("regdb-fixtures/regulatory-2026.09.03.db"))
        .map_err(check)?;
    let country = db.country(*b"US").map_err(check)?.ok_or("US")?;
    let kernel = country
        .rules()
        .map(|r| r.and_then(wireless_cfg80211::regulatory::regdb::Record::policy_rule))
        .collect::<Result<Vec<_>, _>>()
        .map_err(check)?;
    let channel = ch(Band::Ghz6, 1);
    let channels = [entry(channel)];
    // Independent class-specific limits in this test, not a claim about
    // any particular board's real certification or firmware capability.
    let firmware = [Rule {
        classes: Classes::one(PowerClass::Vlp),
        ..rule(5_925_000, 7_125_000, 320_000)
    }];
    let board = [rule(5_925_000, 7_125_000, 320_000)];
    let p = Policy {
        kernel: wireless_cfg80211::regulatory::HostDomain::Managed(Source::ordered(&kernel)),
        firmware: Source::constraints(&firmware),
        board: Source::constraints(&board),
        ..policy(&channels, &board)
    };
    let mut authority = authority(
        p,
        [DfsSlot::empty(); 1],
        [GrantSlot::empty(); 2],
        [NetworkSlot::empty(); 2],
    )
    .map_err(|e| format!("{e:?}"))?;
    let mut owner = authority.owner();
    let channel = def(Band::Ghz6, 1).map_err(|e| format!("{e:?}"))?;
    let evidence = NetworkEvidence {
        bssid: [2, 0, 0, 0, 0, 1],
        channel,
        class: PowerClass::Vlp,
        limits: Limits {
            eirp_mbm: Some(2000),
            ..Limits::default()
        },
        expires_ms: 100,
    };
    // Original US v20 rule: NO_IR, NO_OUTDOOR, 12 dBm EIRP.
    // NO_IR does not prohibit an independently authorized client.
    assert_eq!(
        owner.request(tx(channel, Operation::Initiate(PowerClass::Vlp), 100), 0),
        Err(Error::Prohibited)
    );
    let network = owner
        .authorize_network(evidence, 1)
        .map_err(|e| format!("{e:?}"))?;
    let grant = owner
        .request(tx(channel, Operation::Client(network), 100), 2)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(grant.admission.conducted_mbm, Some(600));
    let other = owner
        .authorize_network(
            NetworkEvidence {
                class: PowerClass::Standard,
                ..evidence
            },
            3,
        )
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        owner.request(tx(channel, Operation::Client(other), 100), 4),
        Err(Error::Prohibited)
    );
    Ok(())
}

#[test]
fn self_managed_radio_uses_actual_firmware_domain_not_global_world() -> Result<(), Error> {
    use wireless_cfg80211::regulatory::HostDomain;
    let channels = [entry(ch(Band::Ghz6, 1))];
    let world = [rule(2_402_000, 2_472_000, 40_000)];
    let firmware = [Rule {
        classes: Classes::one(PowerClass::Lpi),
        limits: Limits {
            eirp_mbm: Some(2300),
            ..Limits::default()
        },
        ..rule(5_945_000, 6_425_000, 320_000)
    }];
    let board = [rule(5_945_000, 6_425_000, 320_000)];
    let managed = Policy {
        kernel: HostDomain::Managed(Source::ordered(&world)),
        firmware: Source::ordered(&firmware),
        board: Source::constraints(&board),
        ..policy(&channels, &board)
    };
    let request = tx(
        def(Band::Ghz6, 1)?,
        Operation::Initiate(PowerClass::Lpi),
        100,
    );
    let mut managed_owner = authority(managed, [DfsSlot::empty(); 1], [GrantSlot::empty(); 1], [])?;
    assert_eq!(
        managed_owner.owner().request(request, 0),
        Err(Error::Prohibited)
    );

    let actual = Policy {
        kernel: HostDomain::SelfManaged,
        ..managed
    };
    let copy = OwnedPolicy::try_copy(
        actual,
        |rows| Ok::<_, Error>(rows.to_vec()),
        |rows| Ok(rows.to_vec()),
    )?;
    assert!(matches!(copy.policy().kernel, HostDomain::SelfManaged));
    let mut self_managed = authority(copy, [DfsSlot::empty(); 1], [GrantSlot::empty(); 1], [])?;
    let grant = self_managed.owner().request(request, 0)?;
    assert_eq!(grant.admission.conducted_mbm, Some(1700));

    // Delegation never substitutes for the actual firmware or board.
    for missing in [
        Policy {
            firmware: Source::ordered(&[]),
            ..actual
        },
        Policy {
            board: Source::constraints(&[]),
            ..actual
        },
        Policy {
            kernel: HostDomain::Managed(Source::ordered(&[])),
            ..actual
        },
    ] {
        assert!(matches!(
            authority(missing, [DfsSlot::empty(); 1], [GrantSlot::empty(); 1], []),
            Err(Error::Policy)
        ));
    }
    Ok(())
}

#[path = "regulatory/advertisement.rs"]
mod advertisement;
