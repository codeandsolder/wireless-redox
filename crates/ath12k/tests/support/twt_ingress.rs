// SPDX-License-Identifier: GPL-2.0-only
use super::{
    HTC_PIPE, PIPE, STALE, check, htc_fixture, htc_transport, radio_initialized,
    radio_initialized_from, vdev_runtime_from, vdev_runtime_unprogrammed, wmi_fixture,
};
use wireless_ath12k::{
    htc::{Endpoint, Ready, Service},
    transport::{Error, Inbound, Radio, Transport, TransportSlot},
    twt_dialog::{self, Operation, Record},
};

fn wire(id: u32, tag: u16, words: &[u32]) -> Result<Vec<u8>, String> {
    let mut payload = id.to_le_bytes().to_vec();
    let len = check(u16::try_from(words.len() * 4))?;
    payload.extend_from_slice(&(u32::from(tag) << 16 | u32::from(len)).to_le_bytes());
    for word in words {
        payload.extend_from_slice(&word.to_le_bytes());
    }
    Ok(payload)
}

fn radio(transport: &Transport) -> Result<Radio, String> {
    Ok(transport.radio_ready().ok_or("radio")?.radio())
}

#[test]
fn twt_ingress_distinguishes_ack_completion_and_unsequenced_notification() -> Result<(), String> {
    let (mut transport, endpoint) = vdev_runtime_unprogrammed()?;
    let origin = radio(&transport)?;
    let selector = [17, 0x0302_0102, 0x0504, 9];
    let mut dialog = wire(0x3e003, 0x2dd, &[selector.as_slice(), &[0]].concat())?;
    dialog.extend_from_slice(&[28, 0, 18, 0]);
    dialog.extend(
        wire(0, 0x39c, &[0x204, 1024, 8192, 7, 0x9abc_def0, 0x1234_5678])?
            .into_iter()
            .skip(4),
    );
    let ack = wire(
        0x3e00c,
        0x3ec,
        &[selector.as_slice(), &[0x3e003, 0]].concat(),
    )?;
    let notify = wire(0x3e00b, 0x3bd, &[17, 2])?;
    let enable = wire(0x3e001, 0x2db, &[origin.firmware_pdev, 0])?;
    for payload in [&dialog, &ack, &notify, &enable] {
        let packet = wmi_fixture::htc_event(endpoint, payload)?;
        let Inbound::Twt {
            radio,
            payload: actual,
            poll_tx_pipe,
        } = check(transport.receive(PIPE.boot, 2, &packet, None))?
        else {
            return Err("TWT not routed".into());
        };
        assert_eq!(radio, origin);
        assert_eq!(actual, payload.as_slice());
        assert_eq!(poll_tx_pipe, 3);
        match check(Record::parse(radio, actual))? {
            Record::Dialog(event) => {
                assert_eq!(event.operation, Operation::Add);
                assert_eq!(event.dialog.id, 9);
                assert_eq!(
                    event.parameters().next().ok_or("parameters")?.tsf,
                    0x1234_5678_9abc_def0
                );
                assert_eq!(actual, dialog.as_slice());
            }
            Record::Ack(event) => {
                assert_eq!(event.command, 0x3e003);
                assert_eq!(actual, ack.as_slice());
            }
            Record::Notification(event) => {
                assert_eq!(event.code, 2);
                assert_eq!(actual, notify.as_slice());
            }
            Record::Radio(event) => {
                assert!(event.enable);
                assert_eq!(event.pdev, radio.firmware_pdev);
                assert_eq!(actual, enable.as_slice());
            }
        }
    }
    Ok(())
}

#[test]
fn twt_ingress_rejects_foreign_boot_pipe_pdev_and_malformed_records() -> Result<(), String> {
    let (mut transport, endpoint) = vdev_runtime_unprogrammed()?;
    let pdev = radio(&transport)?.firmware_pdev;
    let event = wire(0x3e001, 0x2db, &[pdev, 0])?;
    let packet = wmi_fixture::htc_event(endpoint, &event)?;
    assert_eq!(
        transport.receive(STALE.boot, 2, &packet, None),
        Err(Error::WrongBoot)
    );
    assert_eq!(
        transport.receive(PIPE.boot, 1, &packet, None),
        Err(Error::WrongPipe)
    );
    for payload in [
        wire(0x3e001, 0x2db, &[pdev.wrapping_add(1), 0])?,
        wire(0x3e002, 0x2db, &[pdev, 0])?,
        wire(0x3e00c, 0x3ec, &[17, 0x0302_0102, 0x0504, 9, 0x3e003])?,
        wire(0x3e003, 0x2dd, &[17, 0x0302_0102, 0x0504, 255, 0])?,
    ] {
        let packet = wmi_fixture::htc_event(endpoint, &payload)?;
        assert!(matches!(
            transport.receive(PIPE.boot, 2, &packet, None),
            Err(Error::Twt(
                twt_dialog::Error::Wire | twt_dialog::Error::Stale
            ))
        ));
    }
    let (mut early, _) = radio_initialized()?;
    let wmi = early.radio_ready().ok_or("radio")?.plan().endpoint();
    let packet = wmi_fixture::htc_event(wmi, &event)?;
    assert!(matches!(
        check(early.receive(PIPE.boot, 2, &packet, None))?,
        Inbound::Twt { .. }
    ));
    let (mut unacknowledged, wmi) = htc_transport(PIPE.boot, HTC_PIPE.pipe)?;
    let packet = wmi_fixture::htc_event(wmi, &event)?;
    assert_eq!(
        unacknowledged.receive(PIPE.boot, 2, &packet, None),
        Err(Error::RadioNotReady)
    );
    Ok(())
}

#[test]
fn twt_ingress_uses_acknowledged_wmi_endpoint_not_any_credit_service() -> Result<(), String> {
    let mut slot = TransportSlot::EMPTY;
    let transport = check(slot.configure(
        PIPE.boot,
        Ready {
            credits: 32,
            credit_size: 256,
            max_endpoints: 9,
            extended: None,
        },
        2,
        htc_fixture::configuration(HTC_PIPE.pipe),
    ))?;
    let primary = check(htc_fixture::install(
        transport,
        PIPE.boot,
        Service::WMI,
        1,
        2048,
    ))?;
    check(htc_fixture::finish(transport, PIPE.boot))?;
    let (transport, _) =
        radio_initialized_from(slot.into_transport().ok_or("transport")?, primary)?;
    let (mut transport, endpoint) = vdev_runtime_from(transport)?;
    assert_eq!(endpoint, primary);
    let secondary: Endpoint = transport
        .service_endpoint(Service::WMI_MAC1)
        .ok_or("secondary")?;
    let event = wire(0x3e001, 0x2db, &[radio(&transport)?.firmware_pdev, 0])?;
    let packet = wmi_fixture::htc_event(secondary, &event)?;
    assert_eq!(
        transport.receive(PIPE.boot, 2, &packet, None),
        Err(Error::InvalidService)
    );
    let packet = wmi_fixture::htc_event(primary, &event)?;
    assert!(matches!(
        check(transport.receive(PIPE.boot, 2, &packet, None))?,
        Inbound::Twt { .. }
    ));
    Ok(())
}

const fn radio_enable() -> twt_dialog::RadioCommand {
    twt_dialog::RadioCommand::Enable(twt_dialog::RadioPolicy {
        sta_config_timer_ms: 100,
        mbss_support: true,
        default_slot_size: 102,
        congestion_setup: 3,
        congestion_teardown: 4,
        congestion_critical: 5,
        interference_teardown: 6,
        interference_setup: 7,
        min_stations_setup: 108,
        min_stations_teardown: 109,
        broadcast_multicast_slots: 10,
        min_twt_slots: 111,
        max_twt_stations: 112,
        mode_check_interval: 113,
        add_station_slot_interval: 114,
        remove_station_slot_interval: 115,
    })
}

fn twt_runtime() -> Result<(Transport, Endpoint), String> {
    use super::TX_PIPE;
    let (mut transport, wmi) = htc_transport(PIPE.boot, TX_PIPE.pipe)?;
    // The WMI extension advertises service 152 in the original boot.
    let services = wire(3, 559, &[128, 1 << 24, 0, 0, 0])?;
    check(transport.receive(PIPE.boot, 2, &wmi_fixture::htc_event(wmi, &services)?, None))?;
    let (transport, _) = radio_initialized_from(transport, wmi)?;
    vdev_runtime_from(transport)
}

fn radio_result(
    transport: &mut Transport,
    endpoint: Endpoint,
    enable: bool,
    status: u32,
) -> Result<(), String> {
    let payload = wire(
        if enable { 0x3e001 } else { 0x3e002 },
        if enable { 0x2db } else { 0x2dc },
        &[radio(transport)?.firmware_pdev, status],
    )?;
    check(transport.receive(
        PIPE.boot,
        2,
        &wmi_fixture::htc_event(endpoint, &payload)?,
        None,
    ))?;
    Ok(())
}

#[test]
fn twt_radio_result_is_owned_by_original_ce_publication() -> Result<(), String> {
    use super::{Backend, TX_PIPE, buffer, tx_ring};
    use wireless_ath12k::{
        ce_owner::{HtcSend, IoError, OwnerSlot},
        transport::TwtRadioPhase as Phase,
    };

    let (mut transport, endpoint) = twt_runtime()?;
    let phase = Phase::Inactive;
    let enable = radio_enable();
    assert_eq!(transport.twt_radio_phase(), phase);
    radio_result(&mut transport, endpoint, true, 0)?;
    assert_eq!(transport.twt_radio_phase(), phase);
    let mut raw = [0; 92];
    let len = check(enable.encode(radio(&transport)?.firmware_pdev, &mut raw))?;
    assert_eq!(
        transport.prepare(endpoint, &raw[..len]).err(),
        Some(Error::ControlState)
    );
    let frame = check(transport.prepare_twt_radio(enable))?;
    let cancelled = frame.ticket();
    assert_eq!(
        transport.twt_radio_phase(),
        Phase::Prepared {
            ticket: cancelled,
            enable: true
        }
    );
    check(transport.cancel(frame.into_reservation(), None))?;
    assert_eq!(transport.twt_radio_phase(), phase);
    let frame = check(transport.prepare_twt_radio(enable))?;
    let ticket = frame.ticket();
    assert_ne!(ticket, cancelled);
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let backend = Backend::default();
    let mut tx = tx_ring(backend.clone(), &mut slots)?;
    let len = check(u16::try_from(frame.bytes().len()))?;
    let mut pending = [Some(HtcSend {
        buffer: buffer(1, len)?.ok_or("buffer")?,
        reservation: frame.into_reservation(),
    })];
    backend.fail(true);
    assert_eq!(
        tx.submit_htc(TX_PIPE, &mut transport, &mut pending, None),
        Err(IoError::Io("write"))
    );
    radio_result(&mut transport, endpoint, true, 0)?;
    assert_eq!(
        transport.twt_radio_phase(),
        Phase::Prepared {
            ticket,
            enable: true
        }
    );
    assert!(transport.twt_radio_timeout(ticket).is_err());
    backend.fail(false);
    assert_eq!(
        check(tx.submit_htc(TX_PIPE, &mut transport, &mut pending, None))?,
        1
    );
    assert_eq!(
        transport.twt_radio_phase(),
        Phase::Awaiting {
            ticket,
            enable: true
        }
    );
    assert!(transport.twt_radio_timeout(cancelled).is_err());
    radio_result(&mut transport, endpoint, false, 0)?;
    assert_eq!(
        transport.twt_radio_phase(),
        Phase::Awaiting {
            ticket,
            enable: true
        }
    );
    check(transport.twt_radio_timeout(ticket))?;
    assert_eq!(
        transport.twt_radio_phase(),
        Phase::Uncertain {
            ticket,
            enable: true
        }
    );
    radio_result(&mut transport, endpoint, true, 3)?;
    assert_eq!(
        transport.twt_radio_phase(),
        Phase::Uncertain {
            ticket,
            enable: true
        }
    );
    radio_result(&mut transport, endpoint, true, 0)?;
    assert_eq!(transport.twt_radio_phase(), Phase::Enabled);
    verify_radio_disable(&mut transport, endpoint)
}

fn verify_radio_disable(transport: &mut Transport, endpoint: Endpoint) -> Result<(), String> {
    use wireless_ath12k::transport::TwtRadioPhase as Phase;
    let disable = twt_dialog::RadioCommand::Disable;
    let frame = check(transport.prepare_twt_radio(disable))?;
    check(transport.cancel(frame.into_reservation(), None))?;
    assert_eq!(transport.twt_radio_phase(), Phase::Enabled);
    let frame = check(transport.prepare_twt_radio(disable))?;
    let ticket = frame.ticket();
    check(transport.published(frame.into_reservation(), None))?;
    radio_result(transport, endpoint, true, 0)?;
    assert_eq!(
        transport.twt_radio_phase(),
        Phase::Awaiting {
            ticket,
            enable: false
        }
    );
    radio_result(transport, endpoint, false, 0)?;
    assert_eq!(transport.twt_radio_phase(), Phase::Retired);
    assert!(transport.prepare_twt_radio(radio_enable()).is_err());
    radio_result(transport, endpoint, true, 0)?;
    assert_eq!(transport.twt_radio_phase(), Phase::Retired);
    Ok(())
}

#[test]
fn twt_radio_enable_requires_actual_advertised_service() -> Result<(), String> {
    let (mut transport, _) = vdev_runtime_unprogrammed()?;
    assert_eq!(
        transport.prepare_twt_radio(radio_enable()).err(),
        Some(Error::Twt(twt_dialog::Error::Unsupported))
    );
    assert_eq!(
        transport.twt_radio_phase(),
        wireless_ath12k::transport::TwtRadioPhase::Inactive
    );
    Ok(())
}
