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
