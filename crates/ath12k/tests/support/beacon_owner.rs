// SPDX-License-Identifier: GPL-2.0-only
use super::{
    Backend, HTC_PIPE, buffer, ce_owner, check, initialize, publish_vdev_start, regulatory_fixture,
    vdev_create, vdev_runtime,
};
use wireless_ath12k::{
    transport::{self, Transport, VifTarget},
    vdev::{Command, Error, Phase},
    wmi::MessageId,
    wmi_beacon::{self, Template},
    wmi_vdev::Up,
};
use wireless_mac80211::ap::BeaconTemplate;

const HEAD: [u8; 36] = [
    0x80, 0, 0, 0, 255, 255, 255, 255, 255, 255, 2, 1, 2, 3, 4, 5, 2, 1, 2, 3, 4, 5, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 100, 0, 0, 0,
];

pub fn frame() -> Result<BeaconTemplate<'static>, String> {
    check(BeaconTemplate::new(&HEAD, &[0, 3, 97, 112, 49]))
}

fn template(target: VifTarget) -> Result<Template<'static>, String> {
    check(Template::new(target, frame()?, &[5, 4, 0, 2, 0, 0]))
}

pub fn publish_fixture(transport: &mut Transport, target: VifTarget) -> Result<(), String> {
    let mut scratch = [0; 128];
    let prepared = check(transport.prepare_beacon(template(target)?, &mut scratch))?;
    let reservation = prepared.into_reservation();
    let endpoint = reservation.header().endpoint;
    let credits = reservation.credits();
    check(transport.published(reservation, None))?;
    regulatory_fixture::credits(transport, endpoint, credits)
}

const fn up(target: VifTarget) -> Command<'static> {
    Command::Up(Up {
        target,
        aid: 0,
        bssid: [2, 1, 2, 3, 4, 5],
        non_transmitting: None,
    })
}

fn runtime() -> Result<(Transport, wireless_ath12k::htc::Endpoint, VifTarget), String> {
    let (mut transport, endpoint) = vdev_runtime()?;
    let target = check(transport.allocate_vdev())?;
    let create = check(transport.prepare_vdev(vdev_create(target), None))?;
    let reservation = create.into_reservation();
    let credits = reservation.credits();
    check(transport.published(reservation, None))?;
    regulatory_fixture::credits(&mut transport, endpoint, credits)?;
    publish_vdev_start(&mut transport, target, endpoint)?;
    Ok((transport, endpoint, target))
}

#[test]
fn beacon_and_ap_up_share_the_vdev_ce_transaction() -> Result<(), String> {
    let (mut transport, endpoint, target) = runtime()?;
    assert_eq!(
        transport.prepare_vdev(up(target), None).err(),
        Some(transport::Error::Vdev(Error::BeaconRequired))
    );
    let mut scratch = [0; 128];
    let request = template(target)?;
    assert_eq!(
        transport.prepare_beacon(request, &mut scratch[..1]).err(),
        Some(transport::Error::Vdev(Error::Beacon(
            wmi_beacon::Error::ShortOutput
        )))
    );
    let available = transport.available(endpoint);
    let frame = check(transport.prepare_beacon(request, &mut scratch))?;
    assert_eq!(
        transport.prepare(endpoint, &scratch[..frame.bytes()]).err(),
        Some(transport::Error::ControlState)
    );
    assert_eq!(
        u32::from_le_bytes(scratch[..4].try_into().map_err(|_| "header")?),
        MessageId::BEACON_TEMPLATE.get()
    );
    assert_eq!(
        transport.prepare_vdev(up(target), None).err(),
        Some(transport::Error::Vdev(Error::Busy))
    );
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| ce_owner::OwnerSlot::default());
    let mut ring = check(ce_owner::Tx::new(&mut Some((
        initialize(HTC_PIPE)?.tx.ok_or("source")?,
        backend.clone(),
        &mut slots,
    ))))?;
    let len = check(u16::try_from(frame.bytes() + 8))?;
    let mut pending = [Some(ce_owner::HtcSend {
        buffer: buffer(1, len)?.ok_or("buffer")?,
        reservation: frame.into_reservation(),
    })];
    backend.fail(true);
    assert!(
        ring.submit_htc(HTC_PIPE, &mut transport, &mut pending, None)
            .is_err()
    );
    assert_eq!(check(transport.vdev_state(target))?.phase, Phase::Started);
    check(transport.cancel(pending[0].take().ok_or("pending")?.reservation, None))?;
    assert_eq!(transport.available(endpoint), available);
    assert_eq!(
        transport.prepare_vdev(up(target), None).err(),
        Some(transport::Error::Vdev(Error::BeaconRequired))
    );
    let retry = check(transport.prepare_beacon(request, &mut scratch))?;
    pending[0] = Some(ce_owner::HtcSend {
        buffer: buffer(2, len)?.ok_or("buffer")?,
        reservation: retry.into_reservation(),
    });
    backend.fail(false);
    assert_eq!(
        check(ring.submit_htc(HTC_PIPE, &mut transport, &mut pending, None))?,
        1
    );
    let up = check(transport.prepare_vdev(up(target), None))?;
    check(transport.published(up.into_reservation(), None))?;
    assert_eq!(check(transport.vdev_state(target))?.phase, Phase::Up);
    let down = check(transport.prepare_vdev(Command::Down(target), None))?;
    check(transport.published(down.into_reservation(), None))?;
    assert_eq!(
        transport.prepare_vdev(self::up(target), None).err(),
        Some(transport::Error::Vdev(Error::BeaconRequired))
    );
    Ok(())
}

#[test]
fn beacon_uses_acknowledged_timing_and_original_incarnation() -> Result<(), String> {
    let (mut transport, _, target) = runtime()?;
    let frame = check(BeaconTemplate::new(&HEAD, &[]))?;
    let wrong = check(Template::new(target, frame, &[5, 4, 0, 3, 0, 0]))?;
    let mut scratch = [0; 128];
    assert_eq!(
        transport.prepare_beacon(wrong, &mut scratch).err(),
        Some(transport::Error::Vdev(Error::Beacon(
            wmi_beacon::Error::Template
        )))
    );
    let mut address = HEAD;
    address[10] = 4;
    address[16] = 4;
    let frame = check(BeaconTemplate::new(&address, &[]))?;
    let wrong = check(Template::new(target, frame, &[5, 4, 0, 2, 0, 0]))?;
    assert_eq!(
        transport.prepare_beacon(wrong, &mut scratch).err(),
        Some(transport::Error::Vdev(Error::Beacon(
            wmi_beacon::Error::Template
        )))
    );
    assert!(!check(transport.vdev_state(target))?.busy);
    Ok(())
}

#[test]
fn beacon_status_is_advisory_for_the_active_ap_only() -> Result<(), String> {
    use super::{PIPE, STALE, vdev_response};
    use transport::Inbound;
    let (mut transport, endpoint, target) = runtime()?;
    let message = vdev_response(
        endpoint,
        MessageId::BEACON_TX_STATUS,
        222,
        &[target.vdev, 0x89],
    )?;
    assert_eq!(
        transport.receive(PIPE.boot, 2, &message, None),
        Err(transport::Error::Vdev(Error::WrongPhase))
    );
    publish_fixture(&mut transport, target)?;
    assert_eq!(
        transport.receive(PIPE.boot, 2, &message, None),
        Err(transport::Error::Vdev(Error::WrongPhase))
    );
    let frame = check(transport.prepare_vdev(up(target), None))?;
    check(transport.published(frame.into_reservation(), None))?;
    assert!(transport.receive(STALE.boot, 2, &message, None).is_err());
    let event = Inbound::BeaconStatus {
        observation: wmi_beacon::Observation { target, raw: 0x89 },
        poll_tx_pipe: 3,
    };
    assert_eq!(
        check(transport.receive(PIPE.boot, 2, &message, None))?,
        event
    );
    // Duplicate status is a valid observation, never a second command receipt.
    assert_eq!(
        check(transport.receive(PIPE.boot, 2, &message, None))?,
        event
    );
    let mut scratch = [0; 128];
    let update = check(transport.prepare_beacon(template(target)?, &mut scratch))?;
    assert_eq!(
        check(transport.receive(PIPE.boot, 2, &message, None))?,
        event
    );
    assert!(check(transport.vdev_state(target))?.busy);
    check(transport.cancel(update.into_reservation(), None))?;
    let down = check(transport.prepare_vdev(Command::Down(target), None))?;
    check(transport.published(down.into_reservation(), None))?;
    assert_eq!(
        transport.receive(PIPE.boot, 2, &message, None),
        Err(transport::Error::Vdev(Error::WrongPhase))
    );
    Ok(())
}
