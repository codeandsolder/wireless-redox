// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU8, NonZeroU64};
use wireless_ath12k::{
    ap_control::{Error, Step, Transaction, native},
    transport::{BootIdentity, Radio, VifTarget},
    vdev::{Command, Lane, Receipt},
    wmi_vdev::{
        Channel, Create, Event, Kind, Mbssid, Parameter, SetParam, Start, StartKind, Started,
        Streams, Subtype,
    },
};
use wireless_ieee80211::{qos::Tid, scatter::Span, sequence::Sequence};
use wireless_mac80211::{
    ap::{
        BeaconOwner, BeaconTemplate, GroupOwner,
        lifecycle::{AccessPoint, ApLink, Configuration, LinkId, Phase, Role},
    },
    runtime::tx::SequenceSource,
    tx_scheduler::{Ac, PriorityInput, Traffic, Wmm},
};

#[test]
fn native_ap_reserves_only_clear_qos_eapol_for_the_host() -> Result<(), String> {
    let dedicated = Tid::NETWORK_CONTROL;
    let device_voice = Tid::new(6).ok_or("voice TID")?;
    let wmm = Wmm::default();
    check(native::control_wmm(wmm))?;
    assert_eq!(native::CLEAR_CONTROL_TID, dedicated);
    for (tid, source) in native::peer_sequences().into_iter().enumerate() {
        let expected = if tid == usize::from(dedicated.get()) {
            SequenceSource::Host(Sequence::new(0))
        } else {
            SequenceSource::Device
        };
        assert_eq!(source, expected);
    }

    let clear = native::tx_wmm(wmm, true).classify(Tid::ZERO, true, true);
    assert_eq!((clear.tid, clear.ac), (dedicated, Ac::Voice));
    assert!(native::tx_class(
        Traffic::ControlPort(Some(clear.tid)),
        true
    ));
    let protected = native::tx_wmm(wmm, false).classify(Tid::ZERO, true, true);
    assert_eq!((protected.tid, protected.ac), (device_voice, Ac::Voice));
    assert!(native::tx_class(
        Traffic::ControlPort(Some(protected.tid)),
        false
    ));

    let payload = Span::linear(&[]);
    for input in [
        PriorityInput::capture(263, None, 0x0800, payload),
        PriorityInput::capture(0, Some(7), 0x0800, payload),
        PriorityInput::Dscp(48),
    ] {
        assert_eq!(input.classify(None), dedicated);
        let normal = native::tx_wmm(wmm, false).classify(input.classify(None), true, false);
        assert_eq!((normal.tid, normal.ac), (device_voice, Ac::Voice));
        assert!(native::tx_class(Traffic::Data(normal.tid), false));
    }
    assert!(!native::tx_class(Traffic::Data(dedicated), false));
    assert!(!native::tx_class(Traffic::Data(dedicated), true));
    assert!(!native::tx_class(
        Traffic::ControlPort(Some(device_voice)),
        true
    ));
    assert!(!native::tx_class(
        Traffic::ControlPort(Some(dedicated)),
        false
    ));
    assert!(!native::tx_class(Traffic::ControlPort(None), true));
    assert_eq!(
        native::control_wmm(Wmm {
            admission_required: 0xc0,
            ..wmm
        }),
        Err(Error::Unsupported)
    );
    Ok(())
}

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const TARGET: VifTarget = VifTarget {
    radio: Radio {
        boot: BOOT,
        firmware_pdev: 2,
    },
    vdev: 7,
    incarnation: NonZeroU64::MIN,
};
const ADDRESS: [u8; 6] = [2, 1, 2, 3, 4, 5];
const MBSSID: Mbssid = Mbssid {
    flags: 1,
    transmitting_vdev: 0,
};
const STREAMS: Streams = Streams { tx: 2, rx: 2 };
const CREATE: Create = Create {
    target: TARGET,
    kind: Kind::Ap,
    subtype: Subtype::None,
    address: ADDRESS,
    streams_2g: STREAMS,
    streams_5g: STREAMS,
    mbssid: MBSSID,
    stats_id: None,
    mld: None,
};
const START: Start<'static> = Start {
    target: TARGET,
    kind: StartKind::Initial {
        ssid: b"native",
        hidden: false,
        pmf: false,
        multi_link: None,
    },
    channel: Channel {
        primary_mhz: 5180,
        center_mhz: 5180,
        mode: 17,
        flags: 0,
        max_power: 20,
        max_reg_power: 20,
        max_antenna_gain: 6,
    },
    beacon_interval: 100,
    dtim_period: 2,
    beacon_tx_rate: 6,
    streams: STREAMS,
    he_ops: 0,
    cac_duration_ms: 0,
    regdomain: 0,
    mbssid: MBSSID,
    punct_bitmap: u32::MAX,
};
const STARTED: Started = Started {
    vdev: TARGET.vdev,
    requestor: 0,
    restart: false,
    status: 0,
    chain_mask: 3,
    smps_mode: 0,
    mac_or_pdev: 0,
    tx_streams: 2,
    rx_streams: 2,
    max_allowed_tx_power: 20,
};
const TIM: &[u8] = &[5, 4, 0, 2, 0, 0];
const HEAD: [u8; 36] = [
    0x80, 0, 0, 0, 255, 255, 255, 255, 255, 255, 2, 1, 2, 3, 4, 5, 2, 1, 2, 3, 4, 5, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 100, 0, 0, 0,
];
type Link = ApLink<(), BeaconTemplate<'static>>;
type Ap = AccessPoint<(), BeaconTemplate<'static>, [Option<NonZeroU64>; 1], Vec<Option<Link>>>;

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}
fn ap() -> Result<Ap, String> {
    check(AccessPoint::new(
        NonZeroU64::MIN,
        Role::Ap,
        [None; 1],
        vec![None],
    ))
}
fn config() -> Result<Configuration<(), BeaconTemplate<'static>>, String> {
    Ok(Configuration {
        channel: (),
        template: check(BeaconTemplate::new(&HEAD, &[]))?,
        dtim_period: NonZeroU8::new(2).ok_or("period")?,
        beacon_owner: BeaconOwner::Firmware,
        group_owner: GroupOwner::Firmware,
    })
}
fn created() -> Result<Lane, String> {
    let mut lane = Lane::new(TARGET);
    let ticket = check(lane.prepare(Command::Create(CREATE), &mut [0; 512]))?.ticket;
    check(lane.publish(ticket))?;
    Ok(lane)
}
fn submit(
    tx: &mut Transaction,
    link: &mut Link,
    lane: &mut Lane,
) -> Result<wireless_ath12k::vdev::Ticket, String> {
    let command = check(tx.command(link, Some(START), TIM))?;
    let ticket = check(lane.prepare(command, &mut [0; 512]))?.ticket;
    check(tx.prepared(ticket))?;
    check(lane.publish(ticket))?;
    check(tx.published(link, ticket))?;
    Ok(ticket)
}
fn started(tx: &mut Transaction, link: &mut Link, lane: &mut Lane) -> Result<(), String> {
    let ticket = submit(tx, link, lane)?;
    assert!(!link.data_allowed());
    let completion = check(lane.receive(BOOT, Event::Started(STARTED)))?;
    check(tx.receive(Receipt { ticket, completion }))?;
    assert_eq!(tx.step(), Step::Beacon);
    submit(tx, link, lane)?;
    assert!(!link.data_allowed());
    assert_eq!(tx.step(), Step::Up);
    submit(tx, link, lane)?;
    assert!(!link.data_allowed());
    check(tx.complete(link))?;
    assert!(link.data_allowed());
    Ok(())
}

#[test]
fn start_update_and_stop_follow_original_hardware_publications() -> Result<(), String> {
    let mut ap = ap()?;
    let id = check(ap.add_link(LinkId::LEGACY))?;
    let link = check(ap.link_mut(id))?;
    let shared = check(link.start(config()?))?;
    let mut tx = check(Transaction::new(TARGET, link, shared))?;
    let mut lane = created()?;
    let wrong = check(lane.prepare(
        Command::SetParam(SetParam {
            target: TARGET,
            parameter: Parameter::RtsThreshold(512),
        }),
        &mut [0; 512],
    ))?
    .ticket;
    assert_eq!(tx.prepared(wrong), Err(Error::Stale));
    check(lane.cancel(wrong))?;
    let pending =
        check(lane.prepare(check(tx.command(link, Some(START), TIM))?, &mut [0; 512]))?.ticket;
    check(tx.prepared(pending))?;
    assert_eq!(link.pending_operation(), Some((shared, false)));
    check(lane.cancel(pending))?;
    check(tx.cancelled(pending))?;
    started(&mut tx, link, &mut lane)?;
    let replacement = check(BeaconTemplate::new(&HEAD, &[0, 1, b'X']))?;
    let update = check(link.update(replacement))?;
    let mut tx = check(Transaction::new(TARGET, link, update))?;
    submit(&mut tx, link, &mut lane)?;
    let retired = check(tx.complete(link))?;
    assert!(retired.template.is_some());
    assert_eq!(
        link.active().ok_or("active")?.template.tail(),
        replacement.tail()
    );
    let stop = check(link.stop())?;
    let mut tx = check(Transaction::new(TARGET, link, stop))?;
    assert!(!link.data_allowed());
    assert_eq!(tx.step(), Step::Drain);
    assert!(matches!(tx.command(link, None, TIM), Err(Error::Busy)));
    assert!(matches!(tx.complete(link), Err(Error::Busy)));
    check(tx.drained())?;
    assert_eq!(tx.step(), Step::Down);
    assert_eq!(tx.drained(), Err(Error::Busy));
    submit(&mut tx, link, &mut lane)?;
    let ticket = submit(&mut tx, link, &mut lane)?;
    assert_eq!(tx.awaiting(), Some(ticket));
    let completion = check(lane.receive(BOOT, Event::Stopped(TARGET.vdev)))?;
    check(tx.receive(Receipt { ticket, completion }))?;
    assert_eq!(tx.step(), Step::Complete);
    assert!(check(tx.complete(link))?.active.is_some());
    assert_eq!(link.phase(), Phase::Stopped);
    Ok(())
}

#[test]
fn cancellation_before_visibility_returns_owner_but_failure_after_start_retains_it()
-> Result<(), String> {
    let mut ap = ap()?;
    let id = check(ap.add_link(LinkId::LEGACY))?;
    let link = check(ap.link_mut(id))?;
    let shared = check(link.start(config()?))?;
    let mut tx = check(Transaction::new(TARGET, link, shared))?;
    assert!(check(tx.fail(link))?.active.is_some());
    assert_eq!(link.phase(), Phase::Stopped);
    let shared = check(link.start(config()?))?;
    let mut tx = check(Transaction::new(TARGET, link, shared))?;
    let mut lane = created()?;
    let ticket = submit(&mut tx, link, &mut lane)?;
    let completion = check(lane.receive(
        BOOT,
        Event::Started(Started {
            status: 1,
            ..STARTED
        }),
    ))?;
    assert_eq!(
        tx.receive(Receipt { ticket, completion }),
        Err(Error::Firmware)
    );
    assert!(check(tx.fail(link))?.active.is_none());
    assert_eq!(link.phase(), Phase::Faulted);
    assert!(link.active().is_some());
    assert!(!link.data_allowed());
    Ok(())
}

const RSN_REQUIRED: &[u8] =
    b"\x30\x14\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x08\xc0\x00";

#[test]
fn retained_network_identity_and_replacement_geometry() -> Result<(), String> {
    use wireless_ath12k::ap_control::{Network, StartIntent};
    let dtim = NonZeroU8::new(2).ok_or("period")?;
    let head = [HEAD.as_slice(), b"\x00\x06native", RSN_REQUIRED].concat();
    let frame = check(BeaconTemplate::new(&head, &[]))?;
    let intent = check(StartIntent::new(
        TARGET,
        ADDRESS,
        frame,
        Network {
            ssid: Some(b"native"),
            hidden: 0,
            interval: 100,
            dtim,
        },
    ))?;
    let command = intent.command(TARGET, START.profile());
    assert_eq!(
        command.kind,
        StartKind::Initial {
            ssid: b"native",
            hidden: false,
            pmf: true,
            multi_link: None
        }
    );
    assert_eq!(command.profile(), START.profile());
    assert_eq!(intent.initial_tim(), TIM);
    assert!(check(intent.validate(TARGET, ADDRESS, frame))? >= head.len() + 256);
    assert_eq!(
        intent.validate(TARGET, [2, 0, 0, 0, 0, 0], frame),
        Err(Error::Template)
    );
    let duplicate = check(BeaconTemplate::new(&head, b"\x00\x01x"))?;
    assert_eq!(
        intent.validate(TARGET, ADDRESS, duplicate),
        Err(Error::Template)
    );
    let hidden = [HEAD.as_slice(), b"\x00\x00"].concat();
    let frame = check(BeaconTemplate::new(&hidden, &[]))?;
    assert!(
        StartIntent::new(
            TARGET,
            ADDRESS,
            frame,
            Network {
                ssid: None,
                hidden: 1,
                interval: 100,
                dtim
            }
        )
        .is_err()
    );
    let intent = check(StartIntent::new(
        TARGET,
        ADDRESS,
        frame,
        Network {
            ssid: Some(b"native"),
            hidden: 1,
            interval: 100,
            dtim,
        },
    ))?;
    assert!(matches!(
        intent.command(TARGET, START.profile()).kind,
        StartKind::Initial {
            ssid: b"native",
            hidden: true,
            ..
        }
    ));
    Ok(())
}

#[test]
fn single_association_owns_all_negotiated_variable_parameters() -> Result<(), String> {
    use wireless_ath12k::{
        wmi_assoc::{Association, Eht, He, MAX_BYTES, Mcs, SingleAssociation},
        wmi_peer::Target,
    };
    let target = Target {
        vif: TARGET,
        address: [2, 0, 0, 0, 0, 1],
    };
    let mut expected = [0; MAX_BYTES];
    let (owned, len) = {
        let rates = [12, 24, 48, 108];
        let ht = [0, 3, 7, 15];
        let he = [
            Mcs {
                rx: 0xfffa,
                tx: 0xfffe,
            },
            Mcs {
                rx: 0xfffe,
                tx: 0xfffe,
            },
        ];
        let eht = [Mcs { rx: 0x11, tx: 0x22 }];
        let input = Association {
            aid: 123,
            new_assoc: true,
            nss: 2,
            legacy_rates: &rates,
            ht_rates: &ht,
            he: He {
                mcs: &he,
                ..He::default()
            },
            eht: Eht {
                mcs: &eht,
                ..Eht::default()
            },
            ..Association::default()
        };
        let len = input
            .write(target, &mut expected)
            .map_err(|e| format!("{e:?}"))?;
        (
            SingleAssociation::new(target, &input).map_err(|e| format!("{e:?}"))?,
            len,
        )
    };
    let mut actual = [0; MAX_BYTES];
    let written = owned
        .parameters()
        .write(target, &mut actual)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(written, len);
    assert_eq!(&actual[..written], &expected[..len]);
    assert!(
        SingleAssociation::new(
            target,
            &Association {
                nss: 0,
                ..Association::default()
            }
        )
        .is_err()
    );
    assert!(
        SingleAssociation::new(
            target,
            &Association {
                nss: 1,
                legacy_rates: &[0; 129],
                ..Association::default()
            }
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn ap_beacon_pmf_policy_cannot_be_downgraded_or_invented_by_update() -> Result<(), String> {
    use wireless_ath12k::ap_control::{Network, StartIntent};
    use wireless_ieee80211::security::rsn::ManagementProtection;
    let head = [HEAD.as_slice(), b"\x00\x06native"].concat();
    let request = Network {
        ssid: None,
        hidden: 0,
        interval: 100,
        dtim: NonZeroU8::new(2).ok_or("period")?,
    };
    let required = check(BeaconTemplate::new(&head, RSN_REQUIRED))?;
    let intent = check(StartIntent::new(TARGET, ADDRESS, required, request))?;
    assert_eq!(
        intent.management_protection(),
        ManagementProtection::Required
    );
    assert!(!intent.management_protection().accepts(false));
    let open = check(BeaconTemplate::new(&head, &[]))?;
    assert_eq!(intent.validate(TARGET, ADDRESS, open), Err(Error::Template));
    let open_intent = check(StartIntent::new(TARGET, ADDRESS, open, request))?;
    assert_eq!(
        open_intent.management_protection(),
        ManagementProtection::Disabled
    );
    assert_eq!(
        open_intent.validate(TARGET, ADDRESS, required),
        Err(Error::Template)
    );
    let mut capable = RSN_REQUIRED.to_vec();
    capable[20] = 0x80;
    let frame = check(BeaconTemplate::new(&head, &capable))?;
    let optional = check(StartIntent::new(TARGET, ADDRESS, frame, request))?;
    assert_eq!(
        optional.management_protection(),
        ManagementProtection::Capable
    );
    assert!(optional.management_protection().accepts(false));
    assert!(optional.management_protection().accepts(true));
    assert_eq!(
        intent.validate(TARGET, ADDRESS, frame),
        Err(Error::Template)
    );
    capable[20] = 0x40;
    let malformed = check(BeaconTemplate::new(&head, &capable))?;
    assert_eq!(
        StartIntent::new(TARGET, ADDRESS, malformed, request),
        Err(Error::Template)
    );
    let duplicate = [RSN_REQUIRED, RSN_REQUIRED].concat();
    let duplicate = check(BeaconTemplate::new(&head, &duplicate))?;
    assert_eq!(
        StartIntent::new(TARGET, ADDRESS, duplicate, request),
        Err(Error::Template)
    );
    Ok(())
}

#[test]
fn beacon_security_elements_are_immutable_during_live_replacement() -> Result<(), String> {
    use wireless_ath12k::ap_control::{Network, StartIntent};
    let mut head = [HEAD.as_slice(), b"\x00\x06native"].concat();
    head[34] |= 0x10;
    let request = Network {
        ssid: None,
        hidden: 0,
        interval: 100,
        dtim: NonZeroU8::new(2).ok_or("period")?,
    };
    let wpa = b"\xdd\x16\x00\x50\xf2\x01\x01\x00\x00\x50\xf2\x02\x01\x00\x00\x50\xf2\x04\x01\x00\x00\x50\xf2\x02";
    let tail = [RSN_REQUIRED, wpa.as_slice()].concat();
    let current = check(BeaconTemplate::new(&head, &tail))?;
    let intent = check(StartIntent::new(TARGET, ADDRESS, current, request))?;
    let security = intent.security();
    assert!(security.privacy && security.rsn && security.wpa);
    let unrelated = [tail.as_slice(), &[1, 1, 0x82]].concat();
    let update = check(BeaconTemplate::new(&head, &unrelated))?;
    check(intent.validate_update(TARGET, ADDRESS, current, update))?;
    let mut changed = tail.clone();
    changed[7] = 8; // group cipher changed, PMF policy unchanged.
    let update = check(BeaconTemplate::new(&head, &changed))?;
    assert_eq!(
        intent.validate_update(TARGET, ADDRESS, current, update),
        Err(Error::Template)
    );
    let only_rsn = check(BeaconTemplate::new(&head, RSN_REQUIRED))?;
    assert_eq!(
        intent.validate_update(TARGET, ADDRESS, current, only_rsn),
        Err(Error::Template)
    );
    Ok(())
}

#[test]
fn failed_stop_cannot_reopen_after_upper_teardown() -> Result<(), String> {
    let mut ap = ap()?;
    let id = check(ap.add_link(LinkId::LEGACY))?;
    let link = check(ap.link_mut(id))?;
    let mut lane = created()?;
    let shared = check(link.start(config()?))?;
    let mut tx = check(Transaction::new(TARGET, link, shared))?;
    started(&mut tx, link, &mut lane)?;
    let stop = check(link.stop())?;
    let mut tx = check(Transaction::new(TARGET, link, stop))?;
    assert_eq!(tx.step(), Step::Drain);
    // Peer and key teardown may already have side effects before any WMI
    // doorbell, so failure cannot restore the running AP.
    assert!(check(tx.fail(link))?.active.is_none());
    assert_eq!(link.phase(), Phase::Faulted);
    assert!(!link.data_allowed());
    assert!(link.active().is_some());
    Ok(())
}
