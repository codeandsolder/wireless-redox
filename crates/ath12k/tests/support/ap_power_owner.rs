// SPDX-License-Identifier: GPL-2.0-only

use super::{
    Backend, HTC_PIPE, PIPE, beacon_owner, check, htc_transport, initialize, publish_vdev_up,
    radio_initialized_with_plan, regulatory_fixture, vdev_create, vdev_packet, vdev_response,
    vdev_runtime_from, vdev_runtime_unprogrammed, vdev_start, wmi_fixture,
};
use core::num::{NonZeroU8, NonZeroU64};
use wireless_ath12k::{
    ap_control::{self, Step, Transaction},
    ce_hw::Chip,
    ce_owner::{IoError, OwnerSlot, Tx},
    htc::Endpoint,
    regulatory,
    regulatory_policy::Policy,
    transport::{ApPowerStep, Error, Inbound, Radio, TpcSample, Transport, VdevFrame, VifTarget},
    vdev,
    wmi::{MessageId, Tag},
    wmi_init::{Decap, MemoryProfile},
    wmi_regulatory::{self, ChannelList, ScanChannel},
    wmi_tpc::{self, RequestType},
    wmi_vdev::{ApEdca, Parameter, SetParam, Start},
};
use wireless_cfg80211::regulatory::{Admission, Edca, Phy, Wmm};
use wireless_ieee80211::channel::{Band, Channel};
use wireless_mac80211::ap::{
    BeaconOwner, BeaconTemplate, GroupOwner,
    lifecycle::{AccessPoint, ApLink, Configuration, LinkId, Role},
};

const HE20_2G: u8 = 21;
const HE20_5G: u8 = 16;
const CHANNEL_36_MHZ: u32 = 5180;
const HT20_2G: u8 = 5;
const TIM: &[u8] = &[5, 4, 0, 2, 0, 0];
type Link = ApLink<(), BeaconTemplate<'static>>;

fn publish_ap_step(
    transport: &mut Transport,
    endpoint: Endpoint,
    tx: &mut Transaction,
    link: &mut Link,
    frame: VdevFrame,
) -> Result<(), String> {
    let ticket = frame.ticket();
    check(tx.prepared(ticket))?;
    let reservation = frame.into_reservation();
    let credits = reservation.credits();
    check(transport.published(reservation, None))?;
    check(tx.published(link, ticket))?;
    assert!(!link.data_allowed());
    regulatory_fixture::credits(transport, endpoint, credits)
}

const fn ba_command(target: VifTarget) -> vdev::Command<'static> {
    vdev::Command::SetParam(SetParam {
        target,
        parameter: Parameter::HeBlockAck,
    })
}

fn start_through_up(
    transport: &mut Transport,
    endpoint: Endpoint,
    link: &mut Link,
    start: Start<'static>,
) -> Result<Transaction, String> {
    let target = start.target;
    let shared = check(link.start(Configuration {
        channel: (),
        template: beacon_owner::frame()?,
        dtim_period: NonZeroU8::new(2).ok_or("period")?,
        beacon_owner: BeaconOwner::Firmware,
        group_owner: GroupOwner::Firmware,
    }))?;
    let mut tx = check(Transaction::new(target, link, shared))?;
    let ready = transport.radio_ready().ok_or("ready")?;
    check(tx.configure_native_start(&ready, start.profile()))?;
    assert_eq!(
        transport.prepare_vdev(ba_command(target), None).err(),
        Some(Error::Vdev(vdev::Error::WrongPhase))
    );
    let command = check(tx.command(link, Some(start), TIM))?;
    let frame = check(transport.prepare_vdev(command, None))?;
    publish_ap_step(transport, endpoint, &mut tx, link, frame)?;
    let started = vdev_response(
        endpoint,
        MessageId::VDEV_STARTED,
        40,
        &[
            target.vdev,
            0,
            0,
            0,
            3,
            0,
            target.radio.firmware_pdev,
            u32::from(start.streams.tx),
            u32::from(start.streams.rx),
            20,
        ],
    )?;
    let Inbound::Vdev { receipt, .. } = check(transport.receive(PIPE.boot, 2, &started, None))?
    else {
        return Err("start receipt".into());
    };
    check(tx.receive(receipt))?;
    let command = check(tx.command(link, None, TIM))?;
    let frame = check(transport.prepare_vdev(command, None))?;
    publish_ap_step(transport, endpoint, &mut tx, link, frame)?;
    assert_eq!(
        transport.prepare_vdev(ba_command(target), None).err(),
        Some(Error::Vdev(vdev::Error::WrongPhase))
    );
    let command = check(tx.command(link, None, TIM))?;
    let frame = check(transport.prepare_vdev(command, None))?;
    publish_ap_step(transport, endpoint, &mut tx, link, frame)?;
    Ok(tx)
}

#[test]
fn native_companion_he_ba_requires_original_he_service() -> Result<(), String> {
    let (mut transport, _) = vdev_runtime_unprogrammed()?;
    let target = check(transport.allocate_vdev())?;
    assert_eq!(
        transport.prepare_vdev(ba_command(target), None).err(),
        Some(Error::WrongRadioPlan)
    );
    Ok(())
}

#[test]
fn native_he20_ap_applies_stock_ba_mode_after_up_before_data() -> Result<(), String> {
    for mode in [HE20_2G, HT20_2G] {
        let (mut transport, endpoint) = integrated_runtime()?;
        let target = check(transport.allocate_vdev())?;
        program_2ghz(&mut transport, endpoint, target.radio)?;
        let create = check(transport.prepare_vdev(vdev_create(target), None))?;
        check(transport.published(create.into_reservation(), None))?;
        let mut ap = check(AccessPoint::new(
            NonZeroU64::MIN,
            Role::Ap,
            [None; 1],
            vec![None],
        ))?;
        let id = check(ap.add_link(LinkId::LEGACY))?;
        let link = check(ap.link_mut(id))?;
        let mut start = start_2ghz(target)?;
        start.channel.mode = mode;
        let mut tx = start_through_up(&mut transport, endpoint, link, start)?;

        if mode == HE20_2G {
            assert_eq!(tx.step(), Step::HeBlockAck);
            assert!(matches!(tx.complete(link), Err(ap_control::Error::Busy)));
            let command = check(tx.command(link, None, TIM))?;
            assert_eq!(command, ba_command(target));
            let frame = check(transport.prepare_vdev(command, None))?;
            let expected = [0x5008_u32, 0x005f_000c, target.vdev, 0x7e, 3];
            assert!(
                frame.bytes()[8..]
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .copied()
                    .map(u32::from_le_bytes)
                    .eq(expected)
            );
            assert_eq!(
                transport.prepare(endpoint, &frame.bytes()[8..]).err(),
                Some(Error::ControlState)
            );
            let ticket = frame.ticket();
            check(tx.prepared(ticket))?;
            check(transport.cancel(frame.into_reservation(), None))?;
            check(tx.cancelled(ticket))?;
            assert_eq!(tx.step(), Step::HeBlockAck);
            let frame = check(transport.prepare_vdev(command, None))?;
            publish_ap_step(&mut transport, endpoint, &mut tx, link, frame)?;
        }
        assert_eq!(tx.step(), Step::Complete);
        assert_eq!(
            check(transport.vdev_snapshot(target))?
                .parameters
                .contains(Parameter::HeBlockAck),
            mode == HE20_2G
        );
        assert_eq!(
            transport.prepare_vdev(ba_command(target), None).err(),
            Some(Error::Vdev(vdev::Error::WrongPhase))
        );
        check(tx.complete(link))?;
        assert!(link.data_allowed());
    }
    Ok(())
}

#[test]
fn companion_ap_applies_stock_ba_mode_after_up_before_data() -> Result<(), String> {
    for (mode, center) in [(HE20_5G, CHANNEL_36_MHZ), (18, 5210)] {
        check_companion_ba(mode, center)?;
    }
    Ok(())
}

fn check_companion_ba(mode: u8, center: u32) -> Result<(), String> {
    let (mut transport, endpoint, target) = inactive_companion_ap()?;
    let mut start = start_5ghz(target)?;
    start.channel.mode = mode;
    start.channel.center_mhz = center;
    prepare_companion_power(&mut transport, endpoint, start)?;
    let mut ap = check(AccessPoint::new(
        NonZeroU64::MIN,
        Role::Ap,
        [None; 1],
        vec![None],
    ))?;
    let id = check(ap.add_link(LinkId::LEGACY))?;
    let link = check(ap.link_mut(id))?;
    let mut tx = start_through_up(&mut transport, endpoint, link, start)?;

    assert_eq!(tx.step(), Step::HeBlockAck);
    assert!(matches!(tx.complete(link), Err(ap_control::Error::Busy)));
    let command = check(tx.command(link, None, TIM))?;
    assert_eq!(command, ba_command(target));
    let mut foreign = target;
    foreign.radio.firmware_pdev -= 1;
    assert_eq!(
        transport.prepare_vdev(ba_command(foreign), None).err(),
        Some(Error::WrongRadioPlan)
    );
    let frame = check(transport.prepare_vdev(command, None))?;
    assert!(
        frame.bytes()[8..]
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(u32::from_le_bytes)
            .eq([0x5008_u32, 0x005f_000c, target.vdev, 0x7e, 3])
    );
    publish_ap_step(&mut transport, endpoint, &mut tx, link, frame)?;
    assert!(
        check(transport.vdev_snapshot(target))?
            .parameters
            .contains(Parameter::HeBlockAck)
    );
    assert_eq!(tx.step(), Step::Complete);
    check(tx.complete(link))?;
    assert!(link.data_allowed());
    Ok(())
}

#[test]
fn companion_he_ba_rejects_an_unqualified_active_channel() -> Result<(), String> {
    let (mut transport, endpoint, target) = inactive_companion_ap()?;
    program_5ghz(&mut transport, endpoint, target.radio)?;
    let mut start = start_5ghz(target)?;
    start.channel.primary_mhz = 5200;
    start.channel.center_mhz = 5200;
    let mut ap = check(AccessPoint::new(
        NonZeroU64::MIN,
        Role::Ap,
        [None; 1],
        vec![None],
    ))?;
    let id = check(ap.add_link(LinkId::LEGACY))?;
    let link = check(ap.link_mut(id))?;
    let tx = start_through_up(&mut transport, endpoint, link, start)?;
    assert_eq!(tx.step(), Step::Complete);
    assert_eq!(
        transport.prepare_vdev(ba_command(target), None).err(),
        Some(Error::Vdev(vdev::Error::WrongPhase))
    );
    assert!(
        !check(transport.vdev_snapshot(target))?
            .parameters
            .contains(Parameter::HeBlockAck)
    );
    Ok(())
}

#[test]
fn companion_he_ba_cannot_publish_after_regulatory_revocation() -> Result<(), String> {
    let (mut transport, _, target) = live_companion_ap()?;
    let frame = check(transport.prepare_vdev(ba_command(target), None))?;
    check(transport.revoke_regulatory(None))?;
    let failure = transport
        .published(frame.into_reservation(), None)
        .err()
        .ok_or("revoked BA publication")?;
    assert_eq!(
        failure.reason,
        Error::RegulatoryState(regulatory::Error::NotProgrammed)
    );
    check(transport.cancel(failure.reservation, None))?;
    assert!(
        !check(transport.vdev_snapshot(target))?
            .parameters
            .contains(Parameter::HeBlockAck)
    );
    Ok(())
}

#[test]
fn native_ap_power_uses_original_wmi_credits_and_program() -> Result<(), String> {
    let (mut transport, wmi) = integrated_runtime()?;
    let ap = check(transport.allocate_vdev())?;
    let create = check(transport.prepare_vdev(vdev_create(ap), None))?;
    check(transport.published(create.into_reservation(), None))?;
    let profile = start_2ghz(ap)?.profile();
    assert_eq!(
        transport
            .prepare_ap_power(ap, profile, ApPowerStep::TxChains)
            .err(),
        Some(Error::RegulatoryState(regulatory::Error::NotProgrammed))
    );

    program_2ghz(&mut transport, wmi, ap.radio)?;

    let monitor = check(transport.allocate_monitor())?;
    let vdev::Command::Create(mut create) = vdev_create(monitor) else {
        return Err("create fixture".into());
    };
    create.kind = wireless_ath12k::wmi_vdev::Kind::Monitor;
    create.mbssid.flags = 0;
    let create = check(transport.prepare_vdev(vdev::Command::Create(create), None))?;
    check(transport.published(create.into_reservation(), None))?;
    assert_eq!(
        transport
            .prepare_ap_power(monitor, profile, ApPowerStep::TxChains)
            .err(),
        Some(Error::Vdev(vdev::Error::WrongPhase))
    );

    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let initialized = initialize(HTC_PIPE)?.tx.ok_or("source")?;
    let mut tx = check(Tx::new(&mut Some((
        initialized,
        backend.clone(),
        &mut slots,
    ))))?;
    let mut step = Some(ApPowerStep::TxChains);
    for (number, expected) in [(1, 5), (2, 1), (3, 40)] {
        let current = step.ok_or("step")?;
        let initial = transport.available(wmi);
        let frame = check(transport.prepare_ap_power(ap, profile, current))?;
        assert_eq!(
            &frame.bytes()[16..20],
            &ap.radio.firmware_pdev.to_le_bytes()
        );
        assert_eq!(
            &frame.bytes()[20..28],
            &[number, 0, 0, 0, expected, 0, 0, 0]
        );
        let mut pending = [vdev_packet(frame, u32::from(number))?];
        if current == ApPowerStep::TxChains {
            backend.fail(true);
            assert_eq!(
                tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None),
                Err(IoError::Io("write"))
            );
            assert!(pending[0].is_some());
            assert_eq!(transport.available(wmi), initial - 1);
            backend.fail(false);
        }
        assert_eq!(
            check(tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None))?,
            1
        );
        assert!(pending[0].is_none());
        assert_eq!(
            check(tx.submit_htc(HTC_PIPE, &mut transport, &mut [], None))?,
            0
        );
        step = current.next();
    }
    assert_eq!(step, None);

    let initial = transport.available(wmi);
    let stale = check(transport.prepare_ap_power(ap, profile, ApPowerStep::TxChains))?;
    check(transport.revoke_regulatory(None))?;
    let error = transport
        .published(stale.into_reservation(), None)
        .err()
        .ok_or("stale program")?;
    assert_eq!(
        error.reason,
        Error::RegulatoryState(regulatory::Error::NotProgrammed)
    );
    check(transport.cancel(error.reservation, None))?;
    assert_eq!(transport.available(wmi), initial);
    Ok(())
}

#[test]
fn companion_power_uses_the_original_pdev_and_unshifted_5ghz_chain_masks() -> Result<(), String> {
    let (mut transport, wmi, ap) = inactive_companion_ap()?;
    let profile = start_5ghz(ap)?.profile();
    let ready = transport.radio_ready().ok_or("original radio")?;
    assert_eq!(ready.plan().radio().hw_link(), 1);
    assert_eq!(ap.radio.firmware_pdev, 42);
    assert_eq!(
        transport
            .prepare_ap_power(ap, profile, ApPowerStep::TxChains)
            .err(),
        Some(Error::RegulatoryState(regulatory::Error::NotProgrammed))
    );
    program_5ghz(&mut transport, wmi, ap.radio)?;

    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let initialized = initialize(HTC_PIPE)?.tx.ok_or("source")?;
    let mut ce = check(Tx::new(&mut Some((
        initialized,
        backend.clone(),
        &mut slots,
    ))))?;
    let mut step = Some(ApPowerStep::TxChains);
    for (number, expected) in [(1, 0x55), (2, 0x15), (4, 24)] {
        let current = step.ok_or("step")?;
        let available = transport.available(wmi);
        let frame = check(transport.prepare_ap_power(ap, profile, current))?;
        assert_eq!(frame.ticket(), current);
        let wire = [0x4003, 0x0052_000c, 42, number, expected];
        let payload = &frame.bytes()[8..];
        assert_eq!(payload, wire.map(u32::to_le_bytes).as_flattened());
        assert_eq!(
            transport.prepare(wmi, payload).err(),
            Some(Error::ControlState)
        );
        let mut pending = [vdev_packet(frame, number)?];
        if current == ApPowerStep::PowerLimit {
            backend.fail(true);
            assert_eq!(
                ce.submit_htc(HTC_PIPE, &mut transport, &mut pending, None),
                Err(IoError::Io("write"))
            );
            assert!(pending[0].is_some());
            assert_eq!(transport.available(wmi), available - 1);
            backend.fail(false);
        }
        assert_eq!(
            check(ce.submit_htc(HTC_PIPE, &mut transport, &mut pending, None))?,
            1
        );
        assert!(pending[0].is_none());
        assert_eq!(
            check(ce.submit_htc(HTC_PIPE, &mut transport, &mut [], None))?,
            0
        );
        step = current.next();
    }
    assert_eq!(step, None);
    Ok(())
}

#[test]
fn companion_power_rejects_an_unsupported_profile_or_replaced_program() -> Result<(), String> {
    let (mut transport, wmi, ap) = inactive_companion_ap()?;
    program_5ghz(&mut transport, wmi, ap.radio)?;
    let profile = start_5ghz(ap)?.profile();
    let original_credits = transport.available(wmi);
    let different_pdev = VifTarget {
        radio: Radio {
            firmware_pdev: 1,
            ..ap.radio
        },
        ..ap
    };
    assert_eq!(
        transport
            .prepare_ap_power(different_pdev, profile, ApPowerStep::TxChains)
            .err(),
        Some(Error::WrongRadioPlan)
    );
    let channel = profile.channel;
    for channel in [
        wireless_ath12k::wmi_vdev::Channel {
            mode: 18,
            ..channel
        }, // HE80
        wireless_ath12k::wmi_vdev::Channel {
            center_mhz: 5190,
            ..channel
        },
        wireless_ath12k::wmi_vdev::Channel {
            primary_mhz: 5200,
            center_mhz: 5200,
            ..channel
        },
        wireless_ath12k::wmi_vdev::Channel {
            primary_mhz: 5955,
            center_mhz: 5955,
            ..channel
        },
        wireless_ath12k::wmi_vdev::Channel {
            flags: 1 << 10,
            ..channel
        },
        wireless_ath12k::wmi_vdev::Channel {
            flags: 1 << 7,
            ..channel
        },
        wireless_ath12k::wmi_vdev::Channel {
            max_power: 0,
            ..channel
        },
        wireless_ath12k::wmi_vdev::Channel {
            max_reg_power: 0xff,
            ..channel
        },
    ] {
        let invalid = wireless_ath12k::wmi_vdev::StartProfile { channel, ..profile };
        assert_eq!(
            transport
                .prepare_ap_power(ap, invalid, ApPowerStep::PowerLimit)
                .err(),
            Some(Error::ApPower)
        );
    }
    let mut wrong_streams = profile;
    wrong_streams.streams.tx -= 1;
    assert_eq!(
        transport
            .prepare_ap_power(ap, wrong_streams, ApPowerStep::TxChains)
            .err(),
        Some(Error::ApPower)
    );
    assert_eq!(transport.available(wmi), original_credits);

    let replaced = check(transport.prepare_ap_power(ap, profile, ApPowerStep::PowerLimit))?;
    program_5ghz(&mut transport, wmi, ap.radio)?;
    let failure = transport
        .published(replaced.into_reservation(), None)
        .err()
        .ok_or("stale set")?;
    assert_eq!(
        failure.reason,
        Error::RegulatoryState(regulatory::Error::Stale)
    );
    check(transport.cancel(failure.reservation, None))?;
    assert_eq!(transport.reserved(wmi), 0);
    Ok(())
}

#[test]
fn companion_power_requires_original_he_service() -> Result<(), String> {
    let (transport, wmi) = vdev_runtime_unprogrammed()?;
    let (mut transport, wmi, ap) = create_inactive_ap(transport, wmi)?;
    program_5ghz(&mut transport, wmi, ap.radio)?;
    let profile = start_5ghz(ap)?.profile();
    assert_eq!(
        transport
            .prepare_ap_power(ap, profile, ApPowerStep::TxChains)
            .err(),
        Some(Error::ApPower)
    );
    assert_eq!(transport.reserved(wmi), 0);
    Ok(())
}

fn wmm_fixture() -> Result<ApEdca, String> {
    let limits = |cw_min, cw_max, aifsn, cot| Edca {
        cw_min,
        cw_max,
        aifsn,
        cot,
    };
    let admission = Admission {
        wmm: Some(Wmm {
            client: [limits(127, 2047, 15, 0); 4],
            ap: [
                limits(7, 31, 4, 0),
                limits(15, 63, 5, 10),
                limits(31, 2047, 6, 12),
                limits(63, 511, 8, 24),
            ],
        }),
        ..Admission::default()
    };
    check(ApEdca::for_admission(&admission, Phy::Ofdm))?.ok_or_else(|| "AP limits".into())
}

fn inactive_ap() -> Result<(Transport, Endpoint, VifTarget), String> {
    let (transport, wmi) = integrated_runtime()?;
    create_inactive_ap(transport, wmi)
}

#[test]
fn native_ap_default_queues_are_a_complete_cancellable_wmi_command() -> Result<(), String> {
    let (mut transport, wmi, ap) = inactive_ap()?;
    program_2ghz(&mut transport, wmi, ap.radio)?;
    let initial = transport.available(wmi);
    for phy in [Phy::Ofdm, Phy::He] {
        let edca = check(ApEdca::for_admission(&Admission::default(), phy))?
            .ok_or("missing stock AP defaults")?;
        let frame = check(transport.prepare_ap_wmm(ap, edca))?;
        // Firmware order is BE, BK, VI, VO. TXOP uses units of 32 µs.
        let wire = [
            0x500d,
            0x00c7_0078,
            ap.vdev, // Fixed command and VDEV
            0x00c7_0018,
            15,
            1023,
            3,
            0,
            0,
            0, // BE
            0x00c7_0018,
            15,
            1023,
            7,
            0,
            0,
            0, // BK
            0x00c7_0018,
            7,
            15,
            2,
            94,
            0,
            0, // VI
            0x00c7_0018,
            3,
            7,
            2,
            47,
            0,
            0, // VO
            0, // wmm_param_type
        ];
        assert_eq!(
            &frame.bytes()[8..],
            wire.map(u32::to_le_bytes).as_flattened()
        );
        check(transport.cancel(frame.into_reservation(), None))?;
        assert_eq!(transport.available(wmi), initial);
        assert_eq!(transport.reserved(wmi), 0);
    }
    Ok(())
}

#[test]
fn native_ap_wmm_is_typed_and_retries_the_original_ce_publication() -> Result<(), String> {
    let (mut transport, wmi, ap) = inactive_ap()?;
    let edca = wmm_fixture()?;
    program_2ghz(&mut transport, wmi, ap.radio)?;

    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let initialized = initialize(HTC_PIPE)?.tx.ok_or("source")?;
    let mut tx = check(Tx::new(&mut Some((
        initialized,
        backend.clone(),
        &mut slots,
    ))))?;
    let initial = transport.available(wmi);
    let frame = check(transport.prepare_ap_wmm(ap, edca))?;
    assert_eq!(frame.ticket(), ap);
    let payload = &frame.bytes()[8..];
    let wire = [
        0x500d,
        0x00c7_0078,
        ap.vdev, // Fixed WMI command, payload length and VDEV.
        0x00c7_0018,
        31,
        2047,
        6,
        0,
        0,
        0, // BE retains the stock zero TXOP.
        0x00c7_0018,
        63,
        1023,
        8,
        0,
        0,
        0, // BK retains the larger stock CWmax.
        0x00c7_0018,
        15,
        63,
        5,
        10,
        0,
        0, // VI applies the stricter signed TXOP.
        0x00c7_0018,
        7,
        31,
        4,
        0,
        0,
        0, // VO applies the signed zero TXOP.
        0, // wmm_param_type
    ];
    assert_eq!(payload, wire.map(u32::to_le_bytes).as_flattened());
    assert_eq!(
        transport.prepare(wmi, payload).err(),
        Some(Error::ControlState)
    );

    let mut pending = [vdev_packet(frame, 1)?];
    backend.fail(true);
    assert_eq!(
        tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None),
        Err(IoError::Io("write"))
    );
    let reserved = transport.reserved(wmi);
    assert!(reserved > 0);
    assert_eq!(transport.available(wmi), initial - reserved);
    backend.fail(false);
    assert_eq!(
        check(tx.submit_htc(HTC_PIPE, &mut transport, &mut pending, None))?,
        1
    );
    assert!(pending[0].is_none());
    assert_eq!(transport.reserved(wmi), 0);
    Ok(())
}

#[test]
fn native_ap_wmm_rejects_stale_programs_and_wrong_vdevs() -> Result<(), String> {
    let (mut transport, wmi, ap) = inactive_ap()?;
    let edca = wmm_fixture()?;
    assert_eq!(
        transport.prepare_ap_wmm(ap, edca).err(),
        Some(Error::RegulatoryState(regulatory::Error::NotProgrammed))
    );
    program_2ghz(&mut transport, wmi, ap.radio)?;
    let stale_vdev = VifTarget {
        incarnation: ap.incarnation.checked_add(1).ok_or("incarnation")?,
        ..ap
    };
    assert_eq!(
        transport.prepare_ap_wmm(stale_vdev, edca).err(),
        Some(Error::Vdev(vdev::Error::WrongTarget))
    );
    let initial = transport.available(wmi);
    let stale_program = check(transport.prepare_ap_wmm(ap, edca))?;
    check(transport.revoke_regulatory(None))?;
    let failure = transport
        .published(stale_program.into_reservation(), None)
        .err()
        .ok_or("stale program reached publication")?;
    assert_eq!(
        failure.reason,
        Error::RegulatoryState(regulatory::Error::NotProgrammed)
    );
    check(transport.cancel(failure.reservation, None))?;
    assert_eq!(transport.available(wmi), initial);
    assert_eq!(transport.reserved(wmi), 0);

    program_2ghz(&mut transport, wmi, ap.radio)?;
    let replaced = check(transport.prepare_ap_wmm(ap, edca))?;
    program_2ghz(&mut transport, wmi, ap.radio)?;
    let failure = transport
        .published(replaced.into_reservation(), None)
        .err()
        .ok_or("replaced program reached publication")?;
    assert_eq!(
        failure.reason,
        Error::RegulatoryState(regulatory::Error::Stale)
    );
    check(transport.cancel(failure.reservation, None))?;

    let (mut running, _, ap) = live_integrated_ap()?;
    assert_eq!(
        running.prepare_ap_wmm(ap, edca).err(),
        Some(Error::RegulatoryState(regulatory::Error::Busy))
    );
    Ok(())
}

fn program_2ghz(transport: &mut Transport, wmi: Endpoint, radio: Radio) -> Result<(), String> {
    let mut fixed = [0; 78];
    fixed[2] = u32::from_le_bytes(*b"PL\0\0");
    fixed[3] = 1;
    fixed[6] = 2;
    fixed[8] = 20;
    fixed[9] = 40;
    fixed[12] = 1;
    let rules = wmi_fixture::event(
        MessageId::REG_CHAN_LIST_EXT,
        &[
            wmi_fixture::record(Tag(0x3aa), &fixed)?,
            wmi_fixture::record(
                Tag::ARRAY_STRUCT,
                &[
                    0x03a9_0010,
                    0x0962 | (0x09b2 << 16),
                    0x28 | (0x14 << 16) | (0x06 << 24),
                    0,
                    0,
                ],
            )?,
        ],
    );
    check(transport.receive(PIPE.boot, 2, &wmi_fixture::htc_event(wmi, &rules)?, None))?;
    let channels = [ScanChannel {
        channel: Channel {
            band: Band::Ghz2,
            number: 1,
        },
        max_power: 40,
        reg_power: 40,
        antenna_gain: 12,
        ..regulatory_fixture::channel(36)
    }];
    publish_ap_program(transport, radio, channels)
}

fn program_5ghz(transport: &mut Transport, wmi: Endpoint, radio: Radio) -> Result<(), String> {
    let rules = regulatory_fixture::event(wmi, 0, *b"PL", 0)?;
    check(transport.receive(PIPE.boot, 2, &rules, None))?;
    publish_ap_program(transport, radio, [regulatory_fixture::channel(36)])
}

fn publish_ap_program(
    transport: &mut Transport,
    radio: Radio,
    channels: [ScanChannel; 1],
) -> Result<(), String> {
    let revision = transport.regulatory_rules().ok_or("rules")?.revision;
    let list = check(ChannelList::new(radio, channels))?;
    let host = check(transport.revoke_regulatory(None))?;
    let program = check(transport.begin_scan_program(host, revision, Policy::MONITOR, list))?;
    let mut scratch = [0; wmi_regulatory::MAX_SCAN_BYTES];
    let batch = check(transport.prepare_scan_batch(&program, &mut scratch))?.ok_or("program")?;
    check(transport.published(batch.into_reservation(), None))?;
    Ok(())
}

fn inactive_companion_ap() -> Result<(Transport, Endpoint, VifTarget), String> {
    let (transport, _) = companion_initialized()?;
    let (transport, wmi) = vdev_runtime_from(transport)?;
    create_inactive_ap(transport, wmi)
}

fn companion_initialized() -> Result<(Transport, Endpoint), String> {
    let (mut transport, wmi) = htc_transport(PIPE.boot, HTC_PIPE.pipe)?;
    let mut fixed = [0; 32];
    fixed[9] = 4;
    fixed[14] = 30;
    let mut services = [0; 32];
    services[24] = 4; // HE service 98.
    let base = wmi_fixture::event(
        MessageId::SERVICE_READY,
        &[
            wmi_fixture::record(Tag::SERVICE_READY, &fixed)?,
            wmi_fixture::record(Tag::ARRAY_U32, &services)?,
        ],
    );
    let [_, phy] = wmi_fixture::discovery_events_with_pdev(1, 42)?;
    for event in [base, phy] {
        let wire = wmi_fixture::htc_event(wmi, &event)?;
        check(transport.receive(PIPE.boot, 2, &wire, None))?;
    }
    let plan = check(transport.wmi_plan(Chip::Qcn6432, MemoryProfile::Low256, Decap::NativeWifi))?
        .ok_or("companion plan")?;
    radio_initialized_with_plan(transport, wmi, plan)
}

fn create_inactive_ap(
    mut transport: Transport,
    wmi: Endpoint,
) -> Result<(Transport, Endpoint, VifTarget), String> {
    let target = check(transport.allocate_vdev())?;
    let create = check(transport.prepare_vdev(vdev_create(target), None))?;
    check(transport.published(create.into_reservation(), None))?;
    Ok((transport, wmi, target))
}

fn start_5ghz(target: VifTarget) -> Result<Start<'static>, String> {
    let vdev::Command::Start(mut start) = vdev_start(target) else {
        return Err("start fixture".into());
    };
    start.channel.center_mhz = CHANNEL_36_MHZ;
    start.channel.mode = HE20_5G;
    start.channel.max_power = 12;
    start.channel.max_reg_power = 15;
    start.streams.tx = 4;
    start.streams.rx = 3;
    Ok(start)
}

fn start_2ghz(target: VifTarget) -> Result<Start<'static>, String> {
    let vdev::Command::Start(mut start) = vdev_start(target) else {
        return Err("start fixture".into());
    };
    start.channel.primary_mhz = 2412;
    start.channel.center_mhz = 2412;
    start.channel.mode = 6;
    start.channel.flags = 0;
    start.channel.max_power = 20;
    start.channel.max_reg_power = 20;
    start.streams.rx = 1;
    Ok(start)
}

fn integrated_runtime() -> Result<(Transport, Endpoint), String> {
    let (mut transport, endpoint) = htc_transport(PIPE.boot, HTC_PIPE.pipe)?;
    for event in wmi_fixture::discovery_events_with_pdev(1, 1)? {
        let wire = wmi_fixture::htc_event(endpoint, &event)?;
        check(transport.receive(PIPE.boot, 2, &wire, None))?;
    }
    let plan = check(transport.wmi_plan(Chip::Ipq5332, MemoryProfile::Default, Decap::NativeWifi))?
        .ok_or("integrated plan")?;
    let (transport, _) = radio_initialized_with_plan(transport, endpoint, plan)?;
    vdev_runtime_from(transport)
}

pub fn live_integrated_ap() -> Result<(Transport, Endpoint, VifTarget), String> {
    let (mut transport, endpoint) = integrated_runtime()?;
    let ap = check(transport.allocate_vdev())?;
    program_2ghz(&mut transport, endpoint, ap.radio)?;
    let create = check(transport.prepare_vdev(vdev_create(ap), None))?;
    check(transport.published(create.into_reservation(), None))?;
    let start = check(transport.prepare_vdev(vdev::Command::Start(start_2ghz(ap)?), None))?;
    check(transport.published(start.into_reservation(), None))?;
    let started = vdev_response(
        endpoint,
        MessageId::VDEV_STARTED,
        40,
        &[ap.vdev, 0, 0, 0, 3, 0, ap.radio.firmware_pdev, 2, 1, 20],
    )?;
    check(transport.receive(PIPE.boot, 2, &started, None))?;
    beacon_owner::publish_fixture(&mut transport, ap)?;
    publish_vdev_up(&mut transport, ap)?;
    Ok((transport, endpoint, ap))
}

fn live_companion_ap() -> Result<(Transport, Endpoint, VifTarget), String> {
    let (mut transport, endpoint, ap) = inactive_companion_ap()?;
    let start = start_5ghz(ap)?;
    prepare_companion_power(&mut transport, endpoint, start)?;
    let start = check(transport.prepare_vdev(vdev::Command::Start(start), None))?;
    check(transport.published(start.into_reservation(), None))?;
    let started = vdev_response(
        endpoint,
        MessageId::VDEV_STARTED,
        40,
        &[ap.vdev, 0, 0, 0, 3, 0, ap.radio.firmware_pdev, 4, 3, 20],
    )?;
    check(transport.receive(PIPE.boot, 2, &started, None))?;
    beacon_owner::publish_fixture(&mut transport, ap)?;
    publish_vdev_up(&mut transport, ap)?;
    Ok((transport, endpoint, ap))
}

fn prepare_companion_power(
    transport: &mut Transport,
    endpoint: Endpoint,
    start: Start<'_>,
) -> Result<(), String> {
    program_5ghz(transport, endpoint, start.target.radio)?;
    let profile = start.profile();
    let mut step = Some(ApPowerStep::TxChains);
    while let Some(current) = step {
        let frame = check(transport.prepare_ap_power(start.target, profile, current))?;
        check(transport.published(frame.into_reservation(), None))?;
        step = current.next();
    }
    Ok(())
}

fn receive_tpc(
    transport: &mut Transport,
    endpoint: Endpoint,
    pdev: u32,
    index: u32,
) -> Result<(), String> {
    receive_tpc_with_config(
        transport,
        endpoint,
        pdev,
        index,
        &[55, 2412, 6, 0, 80, 0, 40, 588, 2, 0, 0, 0],
    )
}

fn receive_tpc_with_config(
    transport: &mut Transport,
    endpoint: Endpoint,
    pdev: u32,
    index: u32,
    config: &[u32; 12],
) -> Result<(), String> {
    let mut records = match index {
        0 => wmi_fixture::record(Tag::TPC_STATS_CONFIG_EVENT, config)?,
        1 | 2 => wmi_fixture::record(Tag::TPC_STATS_RATES_ARRAY, &[index - 1, 2])?,
        _ => wmi_fixture::record(
            Tag::TPC_STATS_CTL_PWR_TABLE_EVENT,
            &[0, 88, 1, 1, 2, 11, 2, 2],
        )?,
    };
    if index == 0 {
        records.extend(wmi_fixture::record(
            Tag::TPC_STATS_REG_PWR_ALLOWED,
            &[0, 4, 2, 1, 1, 1],
        )?);
    }
    let mut ctl = [16; 88];
    ctl[20] = 90;
    ctl[64] = 68;
    let (raw_tag, raw): (_, &[_]) = match index {
        0 => (Tag::ARRAY_I16, &[82, 0, 74, 0]),
        1 => (Tag::ARRAY_I16, &[80, 127, 0, 0]),
        2 => (Tag::ARRAY_I16, &[10, 0, 0, 0]),
        _ => (Tag::ARRAY_BYTE, &ctl),
    };
    let event = wmi_fixture::event(
        MessageId::HALPHY_CTRL_PATH_STATS,
        &[
            wmi_fixture::record(
                Tag::HALPHY_CTRL_PATH_EVENT_FIXED_PARAM,
                &[pdev, u32::from(index == 3), index],
            )?,
            wmi_fixture::tlv(Tag::ARRAY_STRUCT, &records)?,
            wmi_fixture::tlv(
                if index == 3 {
                    Tag::ARRAY_I16
                } else {
                    Tag::ARRAY_BYTE
                },
                &[],
            )?,
            wmi_fixture::tlv(raw_tag, raw)?,
        ],
    );
    let frame = wmi_fixture::htc_event(endpoint, &event)?;
    check(transport.receive(PIPE.boot, 2, &frame, None))?;
    Ok(())
}

fn receive_qsdk_tpc_first(
    transport: &mut Transport,
    endpoint: Endpoint,
    pdev: u32,
) -> Result<(), String> {
    let config = wmi_fixture::record(
        Tag::TPC_STATS_CONFIG_EVENT,
        &[55, 2412, 6, 0, 80, 0, 56, 400, 2, 0, 0, 0, 2],
    )?;
    let regulatory = wmi_fixture::record(Tag::TPC_STATS_REG_PWR_ALLOWED, &[0, 4, 2, 1, 1, 1])?;
    let event = wmi_fixture::event(
        MessageId::HALPHY_CTRL_PATH_STATS,
        &[
            wmi_fixture::record(Tag::HALPHY_CTRL_PATH_EVENT_FIXED_PARAM, &[0, 0, 0, pdev])?,
            wmi_fixture::tlv(Tag::ARRAY_STRUCT, &config)?,
            wmi_fixture::tlv(Tag::ARRAY_STRUCT, &regulatory)?,
            wmi_fixture::tlv(Tag::ARRAY_I16, &[54, 0, 40, 0])?,
            wmi_fixture::tlv(Tag::ARRAY_STRUCT, &[])?,
            wmi_fixture::tlv(Tag::ARRAY_I16, &[])?,
            wmi_fixture::tlv(Tag::ARRAY_STRUCT, &[])?,
            wmi_fixture::tlv(Tag::ARRAY_BYTE, &[])?,
        ],
    );
    let frame = wmi_fixture::htc_event(endpoint, &event)?;
    check(transport.receive(PIPE.boot, 2, &frame, None))?;
    Ok(())
}

#[test]
fn tpc_qsdk_echoes_the_command_pdev_and_cannot_switch_layout() -> Result<(), String> {
    for (echo_command_pdev, switch_layout, expected) in [
        (true, false, TpcSample::Timeout),
        (false, false, TpcSample::InvalidReport),
        (true, true, TpcSample::InvalidReport),
    ] {
        let (mut transport, endpoint, ap) = live_integrated_ap()?;
        let query = check(transport.prepare_ap_tpc(ap))?.ok_or("TPC query")?;
        let pdev = u32::from_le_bytes(check(query.bytes()[36..40].try_into())?);
        assert_eq!(pdev, ap.radio.firmware_pdev);
        check(transport.published(query.into_reservation(), None))?;
        let raw = if echo_command_pdev { pdev } else { pdev - 1 };
        receive_qsdk_tpc_first(&mut transport, endpoint, raw)?;
        if switch_layout {
            receive_tpc(&mut transport, endpoint, pdev - 1, 1)?;
        }
        assert_eq!(transport.finish_ap_tpc(), Some(expected));
    }
    Ok(())
}

#[test]
fn companion_tpc_matches_pdev_channel_and_active_chains_without_cck() -> Result<(), String> {
    let config = [
        55,
        CHANNEL_36_MHZ,
        u32::from(HE20_5G),
        0,
        60,
        0,
        48,
        588,
        4,
        0,
        0,
        0,
    ];
    let (mut transport, endpoint, ap) = live_companion_ap()?;
    let query = check(transport.prepare_ap_tpc(ap))?.ok_or("companion TPC")?;
    assert_eq!(&query.bytes()[8..], &wmi_tpc::query(42, RequestType::Su));
    check(transport.published(query.into_reservation(), None))?;
    for index in 0..4 {
        receive_tpc_with_config(&mut transport, endpoint, 41, index, &config)?;
    }
    let Some(TpcSample::Complete(report)) = transport.finish_ap_tpc() else {
        return Err("unreported companion TPC".into());
    };
    assert_eq!(report.config.channel_mhz, CHANNEL_36_MHZ);
    assert_eq!(report.config.power_limit, 48);
    assert_eq!(report.config.tx_chains, 4);
    assert_eq!(report.reg_power_quarter_dbm, [82, 74]);
    assert_eq!(report.cck_0x100_quarter_dbm, [None; 2]);
    assert!(check(transport.prepare_ap_tpc(ap))?.is_none());

    let mut wrong_channel = config;
    wrong_channel[1] = 2412;
    let mut wrong_chains = config;
    wrong_chains[8] = 2;
    for (pdev, config) in [
        (0, config),
        (42, config),
        (41, wrong_channel),
        (41, wrong_chains),
    ] {
        let (mut transport, endpoint, ap) = live_companion_ap()?;
        let query = check(transport.prepare_ap_tpc(ap))?.ok_or("companion TPC")?;
        check(transport.published(query.into_reservation(), None))?;
        receive_tpc_with_config(&mut transport, endpoint, pdev, 0, &config)?;
        assert_eq!(transport.finish_ap_tpc(), Some(TpcSample::InvalidReport));
        assert_eq!(
            transport.control_phase(),
            wireless_ath12k::transport::ControlPhase::Running
        );
    }
    Ok(())
}

#[test]
fn tpc_summary_consumes_only_a_complete_original_ce_request() -> Result<(), String> {
    let (mut transport, endpoint, ap) = live_integrated_ap()?;
    let request = check(transport.prepare_ap_tpc(ap))?.ok_or("TPC query")?;
    let on_wire = wmi_tpc::query(ap.radio.firmware_pdev, RequestType::Su);
    assert_eq!(&request.bytes()[8..], on_wire.as_slice());
    assert_eq!(
        transport.prepare(endpoint, &on_wire).err(),
        Some(Error::ControlState)
    );
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let initialized = initialize(HTC_PIPE)?.tx.ok_or("source")?;
    let mut ce = check(Tx::new(&mut Some((
        initialized,
        backend.clone(),
        &mut slots,
    ))))?;
    let mut pending = [vdev_packet(request, 1)?];
    backend.fail(true);
    assert_eq!(
        ce.submit_htc(HTC_PIPE, &mut transport, &mut pending, None),
        Err(IoError::Io("write"))
    );
    receive_tpc(&mut transport, endpoint, ap.radio.firmware_pdev - 1, 0)?;
    assert_eq!(transport.finish_ap_tpc(), None);
    backend.fail(false);
    assert_eq!(
        check(ce.submit_htc(HTC_PIPE, &mut transport, &mut pending, None))?,
        1
    );
    for index in 0..4 {
        receive_tpc(&mut transport, endpoint, ap.radio.firmware_pdev - 1, index)?;
    }
    let Some(TpcSample::Complete(report)) = transport.finish_ap_tpc() else {
        return Err("unreported TPC".into());
    };
    assert_eq!(report.config.channel_mhz, 2412);
    assert_eq!(report.config.power_limit, 40);
    assert_eq!(report.config.twice_max_reg_power, 80);
    assert_eq!(report.config.tx_chains, 2);
    assert_eq!(report.reg_power_quarter_dbm, [82, 74]);
    assert_eq!(report.cck_0x100_quarter_dbm, [Some(80), Some(68)]);
    assert!(check(transport.prepare_ap_tpc(ap))?.is_none());
    assert_eq!(transport.finish_ap_tpc(), None);
    Ok(())
}

#[test]
fn tpc_timeout_invalid_pdev_and_stop_keep_the_transport_running() -> Result<(), String> {
    for expected in [
        TpcSample::Timeout,
        TpcSample::InvalidReport,
        TpcSample::Changed,
    ] {
        let (mut transport, endpoint, ap) = live_integrated_ap()?;
        let frame = check(transport.prepare_ap_tpc(ap))?.ok_or("TPC query")?;
        check(transport.published(frame.into_reservation(), None))?;
        match expected {
            TpcSample::InvalidReport => {
                // A reply PDEV is zero-based. The one-based request ID does not match.
                receive_tpc(&mut transport, endpoint, ap.radio.firmware_pdev, 0)?;
            }
            TpcSample::Changed => {
                let down = check(transport.prepare_vdev(vdev::Command::Down(ap), None))?;
                check(transport.published(down.into_reservation(), None))?;
            }
            _ => {}
        }
        assert_eq!(transport.finish_ap_tpc(), Some(expected));
        receive_tpc(&mut transport, endpoint, ap.radio.firmware_pdev - 1, 0)?;
        assert_eq!(transport.finish_ap_tpc(), None);
        assert!(check(transport.prepare_ap_tpc(ap))?.is_none());
        assert_eq!(
            transport.control_phase(),
            wireless_ath12k::transport::ControlPhase::Running
        );
    }
    Ok(())
}
