// SPDX-License-Identifier: GPL-2.0-only
use core::{fmt::Debug, num::NonZeroU64};
use wireless_ath12k::{
    spatial_reuse_control::{self as q, *},
    transport::{BootIdentity, Radio, VifTarget},
    wmi::{Message, Services},
};
use wireless_cfg80211::{
    regulatory::{
        Authority, ChannelDef, Classes, DfsRegion, DfsRegions, DfsSlot, Environment, GrantSlot,
        History, Limits, NetworkSlot, Operation, Owner, Phy, Policy, PowerClass, PowerEvidence,
        RadioChannel, RadioFeatures, Request, Resources, Restrictions, Rule, Source, Width,
    },
    spatial_reuse::{
        self as sr, Advertisement, AppliedPower, Hardware, Identity, Offset, Range, Setting,
    },
};
use wireless_ieee80211::channel::{Band, Channel};
use wireless_mac80211::telemetry::{Clock, Scope, Stamp};

type Test<T = ()> = Result<T, String>;

fn checked<T, E: Debug>(result: Result<T, E>) -> Test<T> {
    result.map_err(|error| format!("{error:?}"))
}

fn nz(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap_or(NonZeroU64::MIN)
}

fn stamp(ticks: u64) -> Stamp {
    Stamp {
        clock: Clock {
            domain: nz(1),
            hz: nz(1000),
        },
        ticks,
    }
}

fn radio() -> Radio {
    Radio {
        boot: BootIdentity {
            device: nz(7),
            generation: nz(8),
        },
        firmware_pdev: 3,
    }
}

fn target(vdev: u32) -> VifTarget {
    VifTarget {
        radio: radio(),
        vdev,
        incarnation: nz(u64::from(vdev) + 10),
    }
}

const fn profile() -> Profile {
    Profile {
        vdev: Some(VdevAbi::ExtendedOffsets),
        threshold: ThresholdAbi::AbsoluteDbm,
    }
}

fn offset(value: u8) -> Test<Offset> {
    checked(Offset::new(value))
}

fn range(min: u8, max: u8) -> Test<Range> {
    checked(Range::new(offset(min)?, offset(max)?))
}

fn services(srg: bool) -> Test<Services> {
    let mut map = Services::default();
    let mut bytes = vec![3, 0, 0, 0, 20, 0, 0x2f, 2, 128, 0, 0, 0];
    // Service 162 at offset 128+34, service 249 at 128+121.
    for word in [0u32, 4, 0, if srg { 1 << 25 } else { 0 }] {
        bytes.extend(word.to_le_bytes());
    }
    checked(map.service_available(checked(Message::parse(&bytes))?))?;
    assert!(map.contains(162));
    assert_eq!(map.contains(249), srg);
    Ok(map)
}

#[test]
fn exact_vdev_and_default_wire_profiles() -> Test {
    let r = Some(range(5, 20)?);
    let vif = target(0x1234);
    assert_eq!(
        q::vdev_range(VdevAbi::CompactOffsets, vif, r).as_bytes(),
        [
            1, 0, 4, 0, 16, 0, 0xef, 2, 1, 0, 0, 0, 5, 0, 0, 0, 20, 0, 0, 0, 0x34, 0x12, 0, 0
        ]
    );
    assert_eq!(
        q::vdev_range(VdevAbi::ExtendedOffsets, vif, r).as_bytes(),
        [
            1, 0, 4, 0, 20, 0, 0xef, 2, 0, 0, 0, 0, 1, 0, 0, 0, 5, 0, 0, 0, 20, 0, 0, 0, 0x34,
            0x12, 0, 0
        ]
    );
    assert_eq!(
        q::vdev_range(VdevAbi::CompactDbm, vif, r).as_bytes(),
        [
            1, 0, 4, 0, 16, 0, 0xef, 2, 1, 0, 0, 0, 179, 255, 255, 255, 194, 255, 255, 255, 0x34,
            0x12, 0, 0
        ]
    );
    assert_eq!(
        q::vdev_range(VdevAbi::ExtendedOffsets, vif, None).as_bytes(),
        [
            1, 0, 4, 0, 20, 0, 0xef, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x34, 0x12,
            0, 0
        ]
    );
    assert_eq!(
        q::default_range(DefaultKind::Station, range(0, 20)?).as_bytes(),
        [
            2, 0, 4, 0, 12, 0, 0xf6, 2, 174, 255, 255, 255, 194, 255, 255, 255, 2, 0, 0, 0
        ]
    );
    assert_eq!(
        q::default_range(DefaultKind::Ap, range(1, 1)?).as_bytes(),
        [
            2, 0, 4, 0, 12, 0, 0xf6, 2, 175, 255, 255, 255, 175, 255, 255, 255, 1, 0, 0, 0
        ]
    );
    Ok(())
}

#[test]
fn every_bitmap_command_and_bit_position() {
    let r = radio();
    for bit in 0..64 {
        let bits = 1u64 << bit;
        let variants = [
            (Bitmap::SrgColors(bits), 0x3b, 0x7b),
            (Bitmap::SrgPartialBssids(bits), 0x3c, 0x7c),
            (Bitmap::SrgColorEnable(bits), 0x3d, 0x81),
            (Bitmap::SrgBssidEnable(bits), 0x3e, 0x82),
            (Bitmap::NonSrgColorEnable(bits), 0x3f, 0x83),
            (Bitmap::NonSrgBssidEnable(bits), 0x40, 0x84),
        ];
        for (command, id, tag) in variants {
            let frame = command.encode(r);
            let mut expected = [0; 20];
            expected[..12].copy_from_slice(&[id, 0x40, 0, 0, 12, 0, tag, 3, 3, 0, 0, 0]);
            expected[12 + bit / 8] = 1 << (bit % 8);
            assert_eq!(frame.as_bytes(), expected);
        }
    }
}

#[test]
fn threshold_units_flags_and_disabled_classes() -> Test {
    let r = radio();
    let both = Setting {
        non_srg: Some(offset(10)?),
        srg: Some(offset(20)?),
    };
    assert_eq!(
        checked(q::threshold(profile(), r, both))?.as_bytes(),
        [
            3, 0x40, 0, 0, 12, 0, 0x52, 0, 3, 0, 0, 0, 0xbc, 0, 0, 0, 184, 194, 0, 0xe0
        ]
    );
    assert_eq!(
        checked(q::threshold(profile(), r, Setting::OFF))?.as_bytes(),
        [
            3, 0x40, 0, 0, 12, 0, 0x52, 0, 3, 0, 0, 0, 0xbc, 0, 0, 0, 0, 0, 0, 0
        ]
    );
    let relative = Profile {
        threshold: ThresholdAbi::NoiseRelative {
            noise_floor_dbm: -95,
        },
        ..profile()
    };
    assert_eq!(
        checked(q::threshold(relative, r, Setting { srg: None, ..both }))?.as_bytes(),
        [
            3, 0x40, 0, 0, 12, 0, 0x52, 0, 3, 0, 0, 0, 0xbc, 0, 0, 0, 23, 0, 0, 0x80
        ]
    );
    assert_eq!(q::threshold(relative, r, both), Err(q::Error::Unsupported));
    Ok(())
}

fn with_owner(run: impl FnOnce(&mut Owner<'_, Policy<'_>>, Link, Link) -> Test) -> Test {
    let channel = Channel {
        band: Band::Ghz5,
        number: 36,
    };
    let channels = [RadioChannel {
        channel,
        max_bw_khz: 20_000,
        ofdm_bw_khz: 20_000,
        he_bw_khz: 20_000,
        eht_bw_khz: 20_000,
        restrictions: Restrictions::NONE,
        features: RadioFeatures::RADAR,
        radar_regions: DfsRegions::one(DfsRegion::Etsi),
    }];
    let rules = [Rule {
        start_khz: 5_170_000,
        end_khz: 5_190_000,
        max_bw_khz: 20_000,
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
    }];
    let policy = Policy {
        channels: &channels,
        kernel: wireless_cfg80211::regulatory::HostDomain::Managed(Source::constraints(&rules)),
        firmware: Source::constraints(&rules),
        board: Source::constraints(&rules),
        environment: Environment::Indoor,
        expires_ms: 10_000,
        dfs_region: DfsRegion::Etsi,
        nop_ms: 1_800_000,
        pre_cac_ms: 1000,
        afc: None,
    };
    let history =
        History::fresh(nz(9), 0, [DfsSlot::empty(); 1]).map_err(|(e, _)| format!("{e:?}"))?;
    let mut rf = Authority::start(
        Resources {
            history,
            policy,
            grants: [GrantSlot::empty(); 2],
            networks: [NetworkSlot::empty(); 1],
        },
        0,
    )
    .map_err(|(e, _)| format!("{e:?}"))?;
    let mut owner = rf.owner();
    let def = checked(ChannelDef::new(channel, Width::Mhz20, 5_180_000, None, 0))?;
    let request = Request {
        channel: def,
        operation: Operation::Initiate(PowerClass::Legacy),
        phy: Phy::Eht,
        power: Some(PowerEvidence::Measured {
            eirp_gain: 600,
            antenna_gain: 400,
            spectral_spreading: 1000,
        }),
        expires_ms: 10_000,
    };
    let a = make_link(&mut owner, request, 1)?;
    let b = make_link(&mut owner, request, 2)?;
    run(&mut owner, a, b)
}

fn make_link(owner: &mut Owner<'_, Policy<'_>>, request: Request, vdev: u32) -> Test<Link> {
    let grant = checked(owner.request(request, 0))?;
    let scope = Scope {
        device: nz(8),
        radio: grant.context.id.radio(),
        interface: Some(nz(u64::from(vdev) + 10)),
        link: Some(nz(u64::from(vdev) + 20)),
        peer: None,
    };
    let identity = Identity {
        scope,
        ticket: grant.ticket,
        context: grant.context,
        policy: nz(4),
        capability: nz(5),
    };
    let parameters = checked(sr::Parameters::new(
        sr::Control::from_wire(12),
        Some(20),
        Some(sr::Srg {
            min_offset: 5,
            max_offset: 20,
            colors: 1 << 3,
            partial_bssids: 1 << 63,
        }),
    ))?;
    Ok(Link {
        binding: Binding {
            target: target(vdev),
            scope,
        },
        identity,
        advertisement: Advertisement {
            identity,
            origin: sr::Origin::LocalAp,
            seen: stamp(990),
            parameters: Some(parameters),
        },
        hardware: Hardware {
            revision: nz(5),
            non_srg: sr::Thresholds::ALL,
            srg: sr::Thresholds::ALL,
            reference: sr::ReferencePower::Dbm21,
            connector_gain_mbi: 200,
            min_programmed_mbm: -1000,
        },
        power: AppliedPower::Common(900),
    })
}

fn ctx<'a>(services: &'a Services, live: &'a [Binding]) -> Context<'a> {
    Context {
        radio: radio(),
        services,
        profile: profile(),
        live,
        now: stamp(1000),
        rf_now_ms: 1000,
        max_age_ns: nz(500_000_000),
    }
}

const fn maps() -> Maps {
    Maps {
        colors: 1 << 3,
        partial_bssids: 1 << 63,
        srg_colors: 1 << 3,
        srg_bssids: 1 << 63,
        non_srg_colors: !1,
        non_srg_bssids: u64::MAX,
    }
}

fn setting() -> Test<Setting> {
    Ok(Setting {
        non_srg: Some(offset(10)?),
        srg: Some(offset(10)?),
    })
}

#[test]
fn complete_radio_cohort_power_and_order() -> Test {
    with_owner(|owner, a, b| {
        let services = services(true)?;
        let live = [a.binding, b.binding];
        let context = ctx(&services, &live);
        let setting = setting()?;
        let program = checked(q::authorize_radio(owner, context, &[a, b], setting, maps()))?;
        assert_eq!(program.radio(), radio());
        let frames: Vec<_> = program.frames().map(Frame::as_bytes).collect();
        assert_eq!(frames.len(), 10);
        assert_eq!(
            frames[0],
            [
                3, 0x40, 0, 0, 12, 0, 0x52, 0, 3, 0, 0, 0, 0xbc, 0, 0, 0, 0, 0, 0, 0
            ]
        );
        for (frame, id) in frames[1..7].iter().zip(0x3b..=0x40) {
            assert_eq!(frame[0], id);
        }
        assert_eq!(
            frames[9],
            [
                3, 0x40, 0, 0, 12, 0, 0x52, 0, 3, 0, 0, 0, 0xbc, 0, 0, 0, 184, 184, 0, 0xe0
            ]
        );
        assert!(matches!(
            q::authorize_radio(owner, context, &[a], setting, maps()),
            Err(q::Error::Identity)
        ));
        assert!(matches!(
            q::authorize_radio(owner, context, &[a, a], setting, maps()),
            Err(q::Error::Identity)
        ));
        let stale = Context {
            now: stamp(1500),
            rf_now_ms: 1500,
            ..context
        };
        assert!(matches!(
            q::authorize_radio(owner, stale, &[a, b], setting, maps()),
            Err(q::Error::Authority(sr::Error::Stale))
        ));
        checked(owner.revoke(b.identity.ticket, 1500))?;
        let a = Link {
            advertisement: Advertisement {
                seen: stamp(1490),
                ..a.advertisement
            },
            ..a
        };
        let b = Link {
            advertisement: Advertisement {
                seen: stamp(1490),
                ..b.advertisement
            },
            ..b
        };
        assert!(matches!(
            q::authorize_radio(owner, stale, &[a, b], setting, maps()),
            Err(q::Error::Authority(sr::Error::Authority(_)))
        ));
        Ok(())
    })
}

#[test]
fn rejects_power_identity_and_bitmap_violations() -> Test {
    with_owner(|owner, a, b| {
        let services = services(true)?;
        let live = [a.binding, b.binding];
        let context = ctx(&services, &live);
        let setting = setting()?;
        let underpowered = Link {
            power: AppliedPower::Common(901),
            ..b
        };
        assert!(matches!(
            q::authorize_radio(owner, context, &[a, underpowered], setting, maps()),
            Err(q::Error::Power)
        ));
        let old = Link {
            binding: Binding {
                target: VifTarget {
                    incarnation: nz(99),
                    ..b.binding.target
                },
                ..b.binding
            },
            ..b
        };
        assert!(matches!(
            q::authorize_radio(owner, context, &[a, old], setting, maps()),
            Err(q::Error::Identity)
        ));
        let wrong_radio = Context {
            radio: Radio {
                firmware_pdev: 4,
                ..radio()
            },
            ..context
        };
        assert!(matches!(
            q::authorize_radio(owner, wrong_radio, &[a, b], setting, maps()),
            Err(q::Error::Identity)
        ));
        assert!(matches!(
            q::authorize_radio(
                owner,
                context,
                &[a, b],
                setting,
                Maps {
                    srg_colors: 1 << 4,
                    ..maps()
                }
            ),
            Err(q::Error::Bitmap)
        ));
        assert!(matches!(
            q::authorize_radio(
                owner,
                context,
                &[a, b],
                setting,
                Maps {
                    non_srg_colors: u64::MAX,
                    ..maps()
                }
            ),
            Err(q::Error::Bitmap)
        ));
        Ok(())
    })
}

#[test]
fn vdev_range_requires_all_candidate_thresholds_and_actual_power() -> Test {
    with_owner(|owner, a, b| {
        let services = services(true)?;
        let live = [a.binding, b.binding];
        let context = ctx(&services, &live);
        let setting = setting()?;
        let frame = checked(q::authorize_vdev(
            owner,
            context,
            &a,
            setting,
            range(5, 10)?,
        ))?;
        assert_eq!(
            frame.as_bytes(),
            [
                1, 0, 4, 0, 20, 0, 0xef, 2, 0, 0, 0, 0, 1, 0, 0, 0, 5, 0, 0, 0, 10, 0, 0, 0, 1, 0,
                0, 0
            ]
        );
        assert_eq!(
            q::authorize_vdev(owner, context, &a, setting, range(5, 11)?),
            Err(q::Error::Power)
        );
        assert_eq!(
            q::authorize_vdev(owner, context, &a, setting, range(11, 20)?),
            Err(q::Error::Threshold)
        );
        let sparse = Link {
            hardware: Hardware {
                non_srg: checked(sr::Thresholds::from_bits((1 << 5) | (1 << 10)))?,
                ..a.hardware
            },
            ..a
        };
        assert_eq!(
            q::authorize_vdev(owner, context, &sparse, setting, range(5, 10)?),
            Err(q::Error::Authority(sr::Error::Unsupported))
        );
        Ok(())
    })
}

#[test]
fn pdev_services_do_not_authorize_unqualified_vdev_commands() -> Test {
    with_owner(|owner, a, b| {
        let services = services(true)?;
        let live = [a.binding, b.binding];
        let context = Context {
            profile: Profile {
                vdev: None,
                ..profile()
            },
            ..ctx(&services, &live)
        };
        let setting = setting()?;
        // A PDEV-only firmware profile can still prepare the complete radio
        // program and revoke it, including on loss of the VDEV evidence.
        let program = checked(q::authorize_radio(owner, context, &[a, b], setting, maps()))?;
        assert_eq!(program.frames().count(), 10);
        let disable = checked(q::disable_radio(context))?;
        assert_eq!(
            disable.as_bytes(),
            checked(q::threshold(profile(), radio(), Setting::OFF))?.as_bytes()
        );

        assert_eq!(
            q::authorize_vdev(owner, context, &a, setting, range(5, 10)?),
            Err(q::Error::Unsupported)
        );
        assert_eq!(
            q::disable_vdev(context, a.binding.target),
            Err(q::Error::Unsupported)
        );

        // Positive control: the same service map and actual grants, with
        // independent VDEV ABI qualification, permit the original operation.
        let qualified = ctx(&services, &live);
        let enable = checked(q::authorize_vdev(
            owner,
            qualified,
            &a,
            setting,
            range(5, 10)?,
        ))?;
        assert_eq!(enable.as_bytes()[..4], [1, 0, 4, 0]);
        let disable = checked(q::disable_vdev(qualified, a.binding.target))?;
        assert_eq!(disable.as_bytes()[..4], [1, 0, 4, 0]);
        Ok(())
    })
}

#[test]
fn no_service_no_implicit_srg_support() -> Test {
    with_owner(|owner, a, b| {
        let missing = Services::default();
        let live = [a.binding, b.binding];
        let s = setting()?;
        assert!(matches!(
            q::authorize_radio(owner, ctx(&missing, &live), &[a, b], s, maps()),
            Err(q::Error::Unsupported)
        ));
        let legacy = services(false)?;
        let context = Context {
            profile: Profile {
                threshold: ThresholdAbi::NoiseRelative {
                    noise_floor_dbm: -95,
                },
                ..profile()
            },
            ..ctx(&legacy, &live)
        };
        assert!(matches!(
            q::authorize_radio(owner, context, &[a, b], s, maps()),
            Err(q::Error::Unsupported)
        ));
        let plan = checked(q::authorize_radio(
            owner,
            context,
            &[a, b],
            Setting { srg: None, ..s },
            Maps::default(),
        ))?;
        let commands: Vec<_> = plan.frames().map(Frame::as_bytes).collect();
        assert_eq!(commands.len(), 4);
        assert_eq!(
            commands[3],
            [
                3, 0x40, 0, 0, 12, 0, 0x52, 0, 3, 0, 0, 0, 0xbc, 0, 0, 0, 23, 0, 0, 0x80
            ]
        );
        Ok(())
    })
}

#[test]
fn ordered_update_cancellation_stale_receipts_and_revoked_grant() -> Test {
    with_owner(|owner, a, b| {
        let services = services(true)?;
        let live = [a.binding, b.binding];
        let context = ctx(&services, &live);
        let links = [a, b];
        let program = checked(q::authorize_radio(
            owner,
            context,
            &links,
            setting()?,
            maps(),
        ))?;
        let mut update = checked(RadioUpdate::begin(
            owner,
            context,
            links,
            setting()?,
            maps(),
            nz(42),
        ))?;
        let first = checked(update.prepare(owner, context, &links))?;
        let old = first.ticket().ok_or("stage")?;
        let first_bytes = first.as_bytes().to_vec();
        assert_eq!(update.state(), UpdateState::Prepared);
        assert!(matches!(
            update.prepare(owner, context, &links),
            Err(q::Error::Transition)
        ));
        assert_eq!(update.ordered(old), Err(q::Error::Transition));
        checked(update.cancel(old))?;
        let retry = checked(update.prepare(owner, context, &links))?;
        let ticket = retry.ticket().ok_or("retry")?;
        assert_ne!(old, ticket);
        assert_eq!(first_bytes, retry.as_bytes());
        assert_eq!(update.published(old), Err(q::Error::Transition));
        checked(update.published(ticket))?;
        assert_eq!(update.state(), UpdateState::Awaiting);
        assert_eq!(update.cancel(ticket), Err(q::Error::Transition));
        checked(update.ordered(ticket))?;
        assert_eq!(update.ordered(ticket), Err(q::Error::Transition));
        for expected in program.frames().skip(1).take(8) {
            let frame = checked(update.prepare(owner, context, &links))?;
            assert_eq!(frame.as_bytes(), expected.as_bytes());
            let stage = frame.ticket().ok_or("stage")?;
            checked(update.published(stage))?;
            checked(update.ordered(stage))?;
        }
        // The last activation command cannot use a now-revoked link grant.
        checked(owner.revoke(b.identity.ticket, 1000))?;
        assert!(matches!(
            update.prepare(owner, context, &links),
            Err(q::Error::Authority(sr::Error::Authority(_)))
        ));
        assert_eq!(update.state(), UpdateState::Ready);
        let disable = checked(q::disable_radio(context))?;
        assert_eq!(disable.as_bytes(), first_bytes);
        Ok(())
    })
}

#[test]
fn full_update_and_ambiguous_stage_never_claim_applied_state() -> Test {
    with_owner(|owner, a, b| {
        let services = services(true)?;
        let live = [a.binding, b.binding];
        let context = ctx(&services, &live);
        let links = [a, b];
        let program = checked(q::authorize_radio(
            owner,
            context,
            &links,
            setting()?,
            maps(),
        ))?;
        let mut update = checked(RadioUpdate::begin(
            owner,
            context,
            links,
            setting()?,
            maps(),
            nz(43),
        ))?;
        for expected in program.frames() {
            let frame = checked(update.prepare(owner, context, &links))?;
            assert_eq!(frame.as_bytes(), expected.as_bytes());
            let ticket = frame.ticket().ok_or("stage")?;
            checked(update.published(ticket))?;
            checked(update.ordered(ticket))?;
        }
        assert_eq!(update.state(), UpdateState::Complete);
        assert!(matches!(
            update.prepare(owner, context, &links),
            Err(q::Error::Transition)
        ));
        let mut faulted = checked(RadioUpdate::begin(
            owner,
            context,
            links,
            setting()?,
            maps(),
            nz(44),
        ))?;
        let pending = checked(faulted.prepare(owner, context, &links))?
            .ticket()
            .ok_or("stage")?;
        checked(faulted.published(pending))?;
        checked(faulted.fault(pending))?;
        assert_eq!(faulted.state(), UpdateState::Faulted);
        assert_eq!(faulted.ordered(pending), Err(q::Error::Transition));
        assert!(matches!(
            faulted.prepare(owner, context, &links),
            Err(q::Error::Transition)
        ));
        Ok(())
    })
}

#[test]
fn ordered_update_cannot_inherit_receipts_for_a_replacement_cohort() -> Test {
    with_owner(|owner, a, b| {
        let services = services(true)?;
        let live = [a.binding, b.binding];
        let context = ctx(&services, &live);
        let setting = setting()?;
        let mut update = checked(RadioUpdate::begin(
            owner,
            context,
            [a, b],
            setting,
            maps(),
            nz(45),
        ))?;
        let ticket = checked(update.prepare(owner, context, &[a, b]))?
            .ticket()
            .ok_or("disable")?;
        checked(update.published(ticket))?;
        checked(update.ordered(ticket))?;

        // A smaller current cohort would independently authorize the
        // exact same radio program. It is not the original transaction.
        let smaller = [a.binding];
        let smaller_context = ctx(&services, &smaller);
        checked(q::authorize_radio(
            owner,
            smaller_context,
            &[a],
            setting,
            maps(),
        ))?;
        assert!(matches!(
            update.prepare(owner, smaller_context, &[a]),
            Err(q::Error::Identity)
        ));

        // A new policy revision with otherwise identical parameters is
        // independently authorized, but cannot reuse the old receipts.
        let identity = Identity {
            policy: nz(99),
            ..b.identity
        };
        let changed = Link {
            identity,
            advertisement: Advertisement {
                identity,
                ..b.advertisement
            },
            ..b
        };
        checked(q::authorize_radio(
            owner,
            context,
            &[a, changed],
            setting,
            maps(),
        ))?;
        assert!(matches!(
            update.prepare(owner, context, &[a, changed]),
            Err(q::Error::Identity)
        ));

        // A genuinely updated measurement of the same original policy
        // and more restrictive physical power remains eligible. Cohort
        // enumeration order is not part of the authority identity.
        let refreshed = Link {
            advertisement: Advertisement {
                seen: stamp(1000),
                ..b.advertisement
            },
            power: AppliedPower::Common(800),
            ..b
        };
        let refreshed_context = Context {
            now: stamp(1010),
            rf_now_ms: 1010,
            ..context
        };
        let next = checked(update.prepare(owner, refreshed_context, &[refreshed, a]))?;
        assert_eq!(
            next.as_bytes(),
            Bitmap::SrgColors(maps().colors).encode(radio()).as_bytes()
        );
        Ok(())
    })
}

#[test]
fn all_threshold_combinations_match_pinned_c_oracle() -> Test {
    // FNV-1a of the little-endian parameter words, generated by executing
    // ath12k_wmi_build_obss_pd from pinned backports 7.2, with the caller's
    // zero-word disable branch. See qualification/features/251.
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    let mut add = |frame: q::Frame| {
        for &byte in &frame.as_bytes()[16..20] {
            hash = (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
        }
    };
    let offsets = core::iter::once(None).chain((0..=20).map(|value| Offset::new(value).ok()));
    for non_srg in offsets.clone() {
        for srg in offsets.clone() {
            add(checked(q::threshold(
                profile(),
                radio(),
                Setting { non_srg, srg },
            ))?);
        }
    }
    let relative = Profile {
        threshold: ThresholdAbi::NoiseRelative {
            noise_floor_dbm: -95,
        },
        ..profile()
    };
    for non_srg in offsets {
        add(checked(q::threshold(
            relative,
            radio(),
            Setting { non_srg, srg: None },
        ))?);
    }
    assert_eq!(hash, 0x2d16_4ec4_8c98_d0c8);
    Ok(())
}
