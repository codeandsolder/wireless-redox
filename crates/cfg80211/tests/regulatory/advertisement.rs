// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use wireless_cfg80211::{
    dispatch::replies::{Frequency, FrequencyFlags},
    nl80211::uapi as u,
    regulatory::{HostDomain, HostScanPolicy, OwnedHostScanPolicy},
};

type Test = Result<(), Box<dyn std::error::Error>>;

fn checked<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

#[test]
fn retained_host_inputs_preserve_ordered_alternatives_and_independent_board() -> Test {
    let owned = {
        let channels = [entry(ch(Band::Ghz5, 36))];
        let kernel = [
            Rule {
                limits: Limits {
                    eirp_mbm: Some(1700),
                    ..Limits::default()
                },
                ..rule(5_170_000, 5_190_000, 20_000)
            },
            rule(5_150_000, 5_250_000, 80_000),
        ];
        let board = [
            rule(5_150_000, 5_250_000, 80_000),
            Rule {
                limits: Limits {
                    conducted_mbm: Some(900),
                    ..Limits::default()
                },
                ..rule(5_175_000, 5_185_000, 10_000)
            },
        ];
        // The narrow board subrange has AUTO_BW backed by the contiguous
        // enclosing source; its independent power ceiling still applies.
        let mut board = board;
        board[1].auto_bw = true;
        let host = HostScanPolicy {
            channels: &channels,
            kernel: HostDomain::Managed(Source::ordered(&kernel)),
            board: Source::constraints(&board),
            environment: Environment::Unknown,
            dfs_region: DfsRegion::Etsi,
        };
        let original = checked(host.ceiling(channels[0].channel, PowerClass::Legacy, Phy::Ofdm))?;
        assert_eq!(original.limits.eirp_mbm, Some(1700));
        assert_eq!(original.limits.conducted_mbm, Some(900));
        checked(OwnedHostScanPolicy::try_copy(
            host,
            |channels| Ok::<_, Error>(channels.to_vec()),
            |rules| Ok(rules.to_vec()),
        ))?
    };
    let view = owned.view();
    let channel = ch(Band::Ghz5, 36);
    let retained = checked(view.ceiling(channel, PowerClass::Legacy, Phy::Ofdm))?;
    assert_eq!(retained.limits.eirp_mbm, Some(1700));
    assert_eq!(retained.limits.conducted_mbm, Some(900));
    assert_eq!(view.environment, Environment::Unknown);
    assert_eq!(view.dfs_region, DfsRegion::Etsi);
    assert!(matches!(view.kernel, HostDomain::Managed(_)));
    let self_managed = checked(OwnedHostScanPolicy::try_copy(
        HostScanPolicy {
            kernel: HostDomain::SelfManaged,
            ..view
        },
        |channels| Ok::<_, Error>(channels.to_vec()),
        |rules| Ok(rules.to_vec()),
    ))?;
    let retained = checked(
        self_managed
            .view()
            .ceiling(channel, PowerClass::Legacy, Phy::Ofdm),
    )?;
    assert_eq!(retained.limits.eirp_mbm, Some(3000));
    assert_eq!(retained.limits.conducted_mbm, Some(900));
    Ok(())
}

#[test]
fn live_primary_reports_actual_independent_limits_and_preserves_physical_flags() -> Test {
    let channels = [entry(ch(Band::Ghz5, 36)), entry(ch(Band::Ghz5, 40))];
    let firmware = [Rule {
        restrictions: Restrictions::INDOOR.union(Restrictions::NO_HE),
        limits: Limits {
            psd_mbm_mhz: Some(-1601),
            ..rule(5_150_000, 5_250_000, 80_000).limits
        },
        ..rule(5_150_000, 5_250_000, 80_000)
    }];
    let board = [Rule {
        limits: Limits {
            conducted_mbm: Some(1100),
            ..rule(5_150_000, 5_250_000, 80_000).limits
        },
        ..rule(5_150_000, 5_250_000, 80_000)
    }];
    let p = Policy {
        kernel: HostDomain::SelfManaged,
        firmware: Source::ordered(&firmware),
        board: Source::constraints(&board),
        environment: Environment::Unknown,
        ..policy(&channels, &firmware)
    };
    let mut rf = checked(authority(
        p,
        [DfsSlot::empty(); 2],
        [GrantSlot::empty(); 1],
        [],
    ))?;
    let primary = channels[0].channel;
    let status = checked(rf.channel_status(primary, PowerClass::Legacy, 1))?.ok_or("primary")?;
    let closed = Frequency {
        khz: 5_180_000,
        power: 0,
        flags: FrequencyFlags::DISABLED.union(FrequencyFlags::NO_160),
        psd_dbm_mhz: None,
        dfs_state: None,
        cac_ms: None,
    };
    let frequency = checked(closed.from_status(status, 1250))?;
    let flags: Vec<_> = frequency.flags.attributes().collect();
    for flag in [
        u::NL80211_FREQUENCY_ATTR_INDOOR_ONLY,
        u::NL80211_FREQUENCY_ATTR_NO_HE,
        u::NL80211_FREQUENCY_ATTR_NO_EHT,
        u::NL80211_FREQUENCY_ATTR_NO_HT40_MINUS,
        u::NL80211_FREQUENCY_ATTR_NO_160MHZ,
        u::NL80211_FREQUENCY_ATTR_NO_320MHZ,
    ] {
        assert!(flags.contains(&flag), "missing {flag}");
    }
    for flag in [
        u::NL80211_FREQUENCY_ATTR_DISABLED,
        u::NL80211_FREQUENCY_ATTR_NO_IR,
        u::NL80211_FREQUENCY_ATTR_RADAR,
        u::NL80211_FREQUENCY_ATTR_NO_HT40_PLUS,
        u::NL80211_FREQUENCY_ATTR_NO_80MHZ,
    ] {
        assert!(!flags.contains(&flag), "unexpected {flag}");
    }
    assert!(frequency.preserves_physical(&closed));
    assert_eq!(frequency.power, 1100);
    assert_eq!(frequency.psd_dbm_mhz, Some(-17));
    assert_eq!(frequency.dfs_state, None);
    assert_eq!(frequency.cac_ms, None);
    assert!(checked(rf.channel_status(ch(Band::Ghz5, 44), PowerClass::Legacy, 1))?.is_none());
    assert!(checked(rf.channel_status(primary, PowerClass::Lpi, 1))?.is_none());

    let request = Request {
        phy: Phy::Ofdm,
        ..tx(
            checked(def(Band::Ghz5, 36))?,
            Operation::Initiate(PowerClass::Legacy),
            DAY,
        )
    };
    assert_eq!(rf.owner().request(request, 2), Err(Error::Prohibited));
    // Discoverability does not imply a transmit grant, and policy expiry
    // must not advance the authority's original clock.
    assert!(checked(rf.channel_status(primary, PowerClass::Legacy, DAY))?.is_none());
    assert!(checked(rf.channel_status(primary, PowerClass::Legacy, 2))?.is_some());
    rf.owner().invalidate_policy();
    assert!(checked(rf.channel_status(primary, PowerClass::Legacy, 3))?.is_none());
    assert!(checked(rf.current_policy(3))?.is_none());
    Ok(())
}

#[test]
fn discovery_uses_current_cac_requirement_and_original_nop_across_domain_change() -> Test {
    let channel = ch(Band::Ghz5, 52);
    let channels = [entry(channel)];
    let rules = [dfs_rule(5_250_000, 5_350_000, 80_000)];
    let longer = [Rule {
        cac_ms: 600_000,
        ..rules[0]
    }];
    let no_radar = [rule(5_250_000, 5_350_000, 80_000)];
    let p = policy(&channels, &rules);
    let mut rf = checked(authority(
        p,
        [DfsSlot::empty(); 1],
        [GrantSlot::empty(); 2],
        [],
    ))?;
    let cac = tx(
        checked(def(Band::Ghz5, 52))?,
        Operation::Cac(PowerClass::Legacy),
        DAY,
    );
    let status = |rf: &Authority<_, _, _, _>, now| {
        checked(rf.channel_status(channel, PowerClass::Legacy, now))?
            .ok_or_else(|| "missing original channel".to_owned())
    };
    assert_eq!(status(&rf, 0)?.dfs, Some(DfsState::Usable));
    let first = checked(rf.owner().request(cac, 1))?;
    checked(checkpoint(&mut rf.owner(), 1, None))?;
    checked(rf.owner().cac_started(first.ticket, 2))?;
    assert_eq!(status(&rf, 2)?.dfs, Some(DfsState::Usable));
    let end = 2 + u64::from(CAC);
    checked(
        rf.owner()
            .cac_completed(first.ticket, CacOutcome::Complete, end),
    )?;
    checked(rf.owner().release_after_drain(first.ticket, None, end))?;
    assert_eq!(
        status(&rf, end)?.dfs,
        Some(DfsState::AvailableIndefinitely { observed_ms: CAC })
    );
    let stronger = policy(&channels, &longer);
    checked(rf.owner().replace_policy(stronger, end + 1))?;
    let next = status(&rf, end + 1)?;
    assert_eq!(next.dfs, Some(DfsState::Usable));
    assert_eq!(next.cac_ms, Some(600_000));
    let initiate = tx(cac.channel, Operation::Initiate(PowerClass::Legacy), DAY);
    assert_eq!(rf.owner().request(initiate, end + 1), Err(Error::Dfs));

    let next = checked(rf.owner().request(cac, end + 2))?;
    checked(checkpoint(&mut rf.owner(), end + 2, None))?;
    checked(rf.owner().cac_started(next.ticket, end + 3))?;
    let observed = end + 4;
    checked(rf.owner().radar(next.ticket, observed))?;
    checked(rf.owner().release_after_drain(next.ticket, None, observed))?;
    checked(
        rf.owner()
            .replace_policy(policy(&channels, &no_radar), observed),
    )?;
    let status_nop = status(&rf, observed)?;
    assert_eq!(
        status_nop.dfs,
        Some(DfsState::NonOccupancy {
            until_ms: observed + NOP
        })
    );
    assert_eq!(status_nop.cac_ms, None);
    let row = checked(
        Frequency {
            khz: 5_260_000,
            power: 0,
            flags: FrequencyFlags::DISABLED,
            psd_dbm_mhz: None,
            dfs_state: None,
            cac_ms: None,
        }
        .from_status(status_nop, 1000),
    )?;
    assert_eq!(row.dfs_state, Some(1));
    assert!(
        row.flags
            .attributes()
            .any(|flag| flag == u::NL80211_FREQUENCY_ATTR_RADAR)
    );
    assert_eq!(rf.owner().request(initiate, observed), Err(Error::Dfs));
    assert_eq!(status(&rf, observed + NOP)?.dfs, None);
    assert!(rf.owner().request(initiate, observed + NOP).is_ok());
    Ok(())
}
