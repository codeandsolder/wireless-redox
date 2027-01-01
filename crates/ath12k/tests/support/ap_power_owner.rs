// SPDX-License-Identifier: GPL-2.0-only

use super::{
    Backend, HTC_PIPE, PIPE, beacon_owner, check, htc_transport, initialize, publish_vdev_up,
    radio_initialized_with_plan, regulatory_fixture, vdev_create, vdev_packet, vdev_response,
    vdev_runtime_from, vdev_runtime_unprogrammed, vdev_start, wmi_fixture,
};
use wireless_ath12k::{
    ce_hw::Chip,
    ce_owner::{IoError, OwnerSlot, Tx},
    htc::Endpoint,
    regulatory,
    regulatory_policy::Policy,
    transport::{ApPowerStep, Error, Radio, TpcSample, Transport, VifTarget},
    vdev,
    wmi::{MessageId, Tag},
    wmi_init::{Decap, MemoryProfile},
    wmi_regulatory::{self, ChannelList, ScanChannel},
    wmi_tpc::{self, RequestType},
    wmi_vdev::Start,
};
use wireless_ieee80211::channel::{Band, Channel};

#[test]
fn native_ap_power_uses_original_wmi_credits_and_program() -> Result<(), String> {
    let (mut transport, wmi) = vdev_runtime_unprogrammed()?;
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
    let revision = transport.regulatory_rules().ok_or("rules")?.revision;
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
    let list = check(ChannelList::new(radio, channels))?;
    let host = check(transport.revoke_regulatory(None))?;
    let program = check(transport.begin_scan_program(host, revision, Policy::MONITOR, list))?;
    let mut scratch = [0; wmi_regulatory::MAX_SCAN_BYTES];
    let batch = check(transport.prepare_scan_batch(&program, &mut scratch))?.ok_or("program")?;
    check(transport.published(batch.into_reservation(), None))?;
    Ok(())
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

pub(super) fn live_integrated_ap() -> Result<(Transport, Endpoint, VifTarget), String> {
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

fn receive_tpc(
    transport: &mut Transport,
    endpoint: Endpoint,
    pdev: u32,
    index: u32,
) -> Result<(), String> {
    let mut records = match index {
        0 => wmi_fixture::record(
            Tag::TPC_STATS_CONFIG_EVENT,
            &[55, 2412, 6, 0, 80, 0, 40, 588, 2, 0, 0, 0],
        )?,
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
