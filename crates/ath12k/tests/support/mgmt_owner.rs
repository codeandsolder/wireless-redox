// SPDX-License-Identifier: GPL-2.0-only
use super::{
    Backend, HTC_PIPE, PIPE, STALE, buffer, check, initialize, publish_vdev_start,
    regulatory_fixture, vdev_create, vdev_runtime, wmi_fixture,
};
use core::num::{NonZeroU32, NonZeroU64};
use wireless_ath12k::{
    ce_owner::{self, IoError, OwnerSlot, Tx},
    htc::Endpoint,
    mgmt_tx::{
        self, Completion, Frequency, Intent, LinkSelection, Mapped, Mapping, Prefix, Slot, Status,
        Table,
    },
    peer::{LinkId, Registry},
    transport::{self, ControlPhase, Inbound, Transport, VifTarget},
    wmi::{MessageId, Tag},
    wmi_mgmt,
};
use wireless_mac80211::rx_security::Keys;

#[test]
fn stock_ap_pmf_uses_original_clean_wmi_event_and_association() -> Result<(), String> {
    use wireless_ath12k::wmi_mgmt::ApRoute;
    use wireless_ieee80211::channel::{Band, Channel};
    use wireless_mac80211::{crypto::Engine, pmf::Peer};
    let (mut transport, wmi, target) = super::ap_power_owner::live_integrated_ap()?;
    let ready = transport.radio_ready().ok_or("radio")?;
    let local = [2, 1, 2, 3, 4, 5];
    super::with_peer_registry(|peers| {
        let (link, mut keys) = pmf_peer(&mut transport, wmi, target, peers)?;
        let key = keys.live(0).ok_or("pairwise key")?;
        let remote = [2, 0, 0, 0, 0, 1];
        let route = ApRoute {
            target,
            channel: Channel {
                band: Band::Ghz2,
                number: 1,
            },
            bssid: local,
        };
        let policy = Peer::Known {
            associated: true,
            pmf: true,
            pairwise_required: true,
            beacon_required: false,
            encrypted_association: false,
        };
        let frame = protected_sa_query(local, remote);

        let dirty = protected_wmi_event(wmi, target, 0x10, &frame)?;
        let Inbound::ManagementRx(dirty) =
            check(transport.receive(PIPE.boot, 2, &dirty, Some(peers)))?
        else {
            return Err("management event".into());
        };
        assert_eq!(
            route
                .associated(
                    peers,
                    link,
                    dirty.radio,
                    dirty.received.metadata(),
                    dirty.received.bytes()
                )
                .err(),
            Some(wmi_mgmt::Error::ReceiveStatus)
        );

        let wire = protected_wmi_event(wmi, target, 0, &frame)?;
        let Inbound::ManagementRx(ingress) =
            check(transport.receive(PIPE.boot, 2, &wire, Some(peers)))?
        else {
            return Err("management event".into());
        };
        let routed = || {
            route.associated(
                peers,
                link,
                ingress.radio,
                ingress.received.metadata(),
                ingress.received.bytes(),
            )
        };
        let mut engine = Engine::new(ManagementPrimitive);
        let incompatible = super::radio_initialized()?
            .0
            .radio_ready()
            .ok_or("foreign radio")?;
        assert_eq!(
            check(routed())?
                .admit_native_ap_wmi(&incompatible, policy, &mut keys, &mut engine, &mut [0; 4])
                .err(),
            Some(wmi_mgmt::Error::UnsupportedProtectedFormat)
        );
        let mut scratch = [0; 4];
        let admitted = check(check(routed())?.admit_native_ap_wmi(
            &ready,
            policy,
            &mut keys,
            &mut engine,
            &mut scratch,
        ))?;
        assert_eq!(admitted.admitted().body, &[8, 0, 1, 2]);
        assert_eq!(
            admitted
                .admitted()
                .proof
                .as_ref()
                .ok_or("replay witness")?
                .identity(),
            key
        );
        let mut delivered = [0; 28];
        assert_eq!(
            admitted
                .admitted()
                .copy_frame(&mut delivered)
                .ok_or("delivered frame")?[1],
            0x40
        );
        Ok(())
    })
}

fn protected_sa_query(local: [u8; 6], remote: [u8; 6]) -> [u8; 44] {
    let mut frame = [0; 44];
    frame[..2].copy_from_slice(&[0xd0, 0x40]);
    frame[4..10].copy_from_slice(&local);
    frame[10..16].copy_from_slice(&remote);
    frame[16..22].copy_from_slice(&local);
    frame[24..32].copy_from_slice(&[1, 0, 0, 0x20, 0, 0, 0, 0]);
    frame[32..36].copy_from_slice(&[8, 0, 1, 2]);
    frame[36..].fill(0x5a);
    frame
}

fn pmf_peer(
    transport: &mut Transport,
    wmi: Endpoint,
    target: VifTarget,
    peers: &mut Registry<'_>,
) -> Result<(LinkId, Keys<[u8; 16]>), String> {
    use wireless_ath12k::{peer::Command, wmi_assoc::Association};
    use wireless_mac80211::rx_security::{Algorithm, Install, Outcome, Scope};
    regulatory_fixture::credits(transport, wmi, 8)?;
    let link = super::mapped_association_peer(transport, peers, target)?;
    let mut command = [0; wireless_ath12k::wmi_assoc::MAX_BYTES];
    let parameters = Association {
        nss: 1,
        new_assoc: true,
        legacy_rates: &[2, 4, 11, 22],
        ..Association::default()
    };
    let associated = check(transport.prepare_peer(
        peers,
        Command::Associate {
            link,
            parameters: &parameters,
        },
        &mut command,
    ))?;
    check(transport.published(associated.into_reservation(), Some(peers)))?;
    let reply = super::vdev_response(
        wmi,
        MessageId::PEER_ASSOCIATED,
        434,
        &[target.vdev, 2, 0x0100],
    )?;
    check(transport.receive(PIPE.boot, 2, &reply, Some(peers)))?;
    let scope = Scope::Pairwise {
        peer: check(peers.mapped_link(link))?.station.generation(),
    };
    let mut keys = Keys::new(scope, false);
    let Install::Program(operation) =
        check(keys.stage(0, Algorithm::Ccmp128, None, &mut Some([1; 16]), &mut None))?
    else {
        return Err("key install".into());
    };
    check(keys.finish_install(operation, Outcome::Accepted))?;
    Ok((link, keys))
}

fn protected_wmi_event(
    wmi: Endpoint,
    target: VifTarget,
    status: u32,
    frame: &[u8],
) -> Result<Vec<u8>, String> {
    let mut fields = [0; 17];
    fields[0] = 1;
    fields[4] = check(u32::try_from(frame.len()))?;
    fields[5] = status;
    fields[15] = target.radio.firmware_pdev;
    fields[16] = 2412;
    let payload = wmi_fixture::event(
        MessageId::MGMT_RX,
        &[
            wmi_fixture::record(Tag::MGMT_RX_HEADER, &fields)?,
            wmi_fixture::tlv(Tag::ARRAY_BYTE, frame)?,
        ],
    );
    wmi_fixture::htc_event(wmi, &payload)
}

#[derive(Debug)]
struct ManagementPrimitive;

impl wireless_mac80211::crypto::Provider<[u8; 16]> for ManagementPrimitive {
    type Error = ();

    fn aead(
        &mut self,
        _: &[u8; 16],
        _: wireless_mac80211::rx_security::Algorithm,
        _: &wireless_mac80211::crypto::aead::Input,
        body: &mut [&mut [u8]],
        tag: &mut [u8],
        direction: wireless_mac80211::crypto::Direction,
    ) -> Result<(), ()> {
        let [body] = body else { return Err(()) };
        if direction != wireless_mac80211::crypto::Direction::Seal || *body != [8, 0, 1, 2] {
            return Err(());
        }
        tag.fill(0x5a);
        Ok(())
    }

    fn bip(
        &mut self,
        _: &[u8; 16],
        _: wireless_mac80211::rx_security::BipAlgorithm,
        _: &wireless_mac80211::bip::Input<'_>,
    ) -> Result<[u8; 16], ()> {
        Err(())
    }

    fn arc4(&mut self, _: &[u8; 16], _: &mut [&mut [u8]], _: &mut [u8; 4]) -> Result<(), ()> {
        Err(())
    }

    fn crc32(&mut self, state: u32, _: &[u8]) -> u32 {
        state
    }

    fn erase(&mut self, bytes: &mut [u8]) {
        bytes.fill(0);
    }
}

fn runtime() -> Result<(Transport, Endpoint, VifTarget), String> {
    let (mut transport, endpoint) = vdev_runtime()?;
    let vif = check(transport.allocate_vdev())?;
    let create = check(transport.prepare_vdev(vdev_create(vif), None))?;
    let reservation = create.into_reservation();
    let credits = reservation.credits();
    check(transport.published(reservation, None))?;
    regulatory_fixture::credits(&mut transport, endpoint, credits)?;
    publish_vdev_start(&mut transport, vif, endpoint)?;
    Ok((transport, endpoint, vif))
}

fn action() -> [u8; 100] {
    let mut frame = [0x42; 100];
    frame[0] = 0xd0;
    frame[1] = 0;
    frame[22] = 0;
    frame[23] = 0;
    frame[4..10].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    frame[10..16].copy_from_slice(&[2, 6, 7, 8, 9, 10]);
    frame[16..22].copy_from_slice(&[2, 6, 7, 8, 9, 10]);
    frame[24] = 4;
    frame[25] = 9;
    frame
}

fn mapped(owner: u32) -> Result<Mapped<u32>, String> {
    check(Mapped::new(
        check(Prefix::new(&action()))?,
        check(Mapping::new(
            NonZeroU64::new(0x1234_5678).ok_or("address")?,
            100,
        ))?,
        owner,
    ))
}

const fn intent(target: VifTarget) -> Intent {
    Intent {
        target,
        frequency: Frequency::Current,
        link: LinkSelection::Explicit,
        no_ack: false,
    }
}

fn completion(endpoint: Endpoint, id: mgmt_tx::Identity, status: u32) -> Result<Vec<u8>, String> {
    let mut bytes = MessageId::MGMT_TX_COMPLETE.get().to_le_bytes().to_vec();
    bytes.extend_from_slice(&(u32::from(Tag::MGMT_TX_COMPLETE.0) << 16 | 0x14).to_le_bytes());
    for word in [
        u32::from(id.descriptor),
        status,
        id.target.radio.firmware_pdev,
        7,
        (-47i32).cast_unsigned(),
    ] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    wmi_fixture::htc_event(endpoint, &bytes)
}

fn decoded(event: Inbound<'_>) -> Result<Completion, String> {
    match event {
        Inbound::ManagementTx { completion, .. } => Ok(completion),
        _ => Err("expected typed management TX completion".into()),
    }
}

fn assert_terminal<S: AsRef<[Slot<u32>]> + AsMut<[Slot<u32>]>>(
    table: &mut Table<u32, S>,
    id: mgmt_tx::Identity,
    notice: Completion,
) -> Result<(), String> {
    let vif = id.target;
    assert_eq!(table.pending(), 1);
    assert_eq!(
        table.complete(STALE.boot, notice).err(),
        Some(mgmt_tx::Error::WrongRadio)
    );
    assert_eq!(
        table
            .complete(
                PIPE.boot,
                Completion {
                    firmware_pdev: notice.firmware_pdev.wrapping_add(1),
                    ..notice
                }
            )
            .err(),
        Some(mgmt_tx::Error::WrongRadio)
    );
    let retired = check(table.complete(PIPE.boot, notice))?;
    assert_eq!(
        (retired.owner, retired.identity, retired.status),
        (11, id, Status::Acked { rssi: -47 })
    );
    assert_eq!(retired.mapping.bytes(), 100);
    assert_eq!(
        table.complete(PIPE.boot, notice).err(),
        Some(mgmt_tx::Error::NotPublished)
    );
    assert!(!table.has_vif(vif));
    Ok(())
}

#[test]
fn management_command_and_original_mpdu_publish_together() -> Result<(), String> {
    let (mut transport, endpoint, vif) = runtime()?;
    let mut storage = [Slot::vacant(), Slot::vacant()];
    let mut table = check(Table::new(vif.radio, &mut storage))?;
    let packet = check(table.reserve(intent(vif), mapped(11)?))?;
    let mut scratch = [0; mgmt_tx::COMMAND_BYTES];
    assert_eq!(
        transport
            .prepare(endpoint, &MessageId::MGMT_TX.get().to_le_bytes())
            .err(),
        Some(transport::Error::ControlState)
    );
    let frame = check(transport.prepare_management(&mut table, &packet, &mut scratch))?;
    let id = frame.ticket();
    assert_eq!(packet.identity(), id);
    assert_eq!(&scratch[44..108], &action()[..64]);
    assert_eq!(
        transport
            .prepare_management(&mut table, &packet, &mut scratch)
            .err(),
        Some(transport::Error::ManagementTx(
            mgmt_tx::Error::CommandReserved
        ))
    );
    assert_eq!(
        transport.management_timeout(&table, id),
        Err(transport::Error::ManagementTx(mgmt_tx::Error::NotPublished))
    );
    let event = completion(endpoint, id, 0)?;
    let notice = decoded(check(transport.receive(PIPE.boot, 2, &event, None))?)?;
    assert_eq!(
        table.complete(PIPE.boot, notice).err(),
        Some(mgmt_tx::Error::NotPublished)
    );
    let bytes = check(u16::try_from(frame.bytes() + 8))?;
    let failure = transport
        .published(frame.into_reservation(), None)
        .err()
        .ok_or("raw publication")?;
    assert_eq!(failure.reason, transport::Error::InvalidReservation);
    let credits = failure.reservation.credits();
    let mut send = Some(ce_owner::HtcSend {
        buffer: buffer(22, bytes)?.ok_or("command")?,
        reservation: failure.reservation,
    });
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut ring = check(Tx::new(&mut Some((
        initialize(HTC_PIPE)?.tx.ok_or("source")?,
        backend.clone(),
        &mut slots,
    ))))?;
    assert_eq!(
        ring.submit_htc(
            HTC_PIPE,
            &mut transport,
            core::slice::from_mut(&mut send),
            None
        ),
        Err(IoError::Owner(ce_owner::Error::Transport(
            transport::Error::InvalidReservation
        )))
    );
    backend.fail(true);
    assert_eq!(
        ring.submit_management(HTC_PIPE, &mut transport, &mut send, None, &mut table),
        Err(IoError::Io("write"))
    );
    assert_eq!(
        table.complete(PIPE.boot, notice).err(),
        Some(mgmt_tx::Error::NotPublished)
    );
    assert!(send.is_some());
    backend.fail(false);
    assert_eq!(
        check(ring.submit_management(HTC_PIPE, &mut transport, &mut send, None, &mut table))?,
        1
    );
    check(table.check_published(id))?;
    assert!(send.is_none());
    assert!(table.has_vif(vif));
    backend.remote(4);
    check(ring.refresh(HTC_PIPE))?;
    assert_eq!(
        check(ring.complete(HTC_PIPE))?
            .ok_or("command completion")?
            .into_owner(),
        22
    );
    regulatory_fixture::credits(&mut transport, endpoint, credits)?;
    assert_terminal(&mut table, id, notice)
}

#[test]
fn management_revocation_timeout_and_fenced_retirement() -> Result<(), String> {
    let (mut transport, endpoint, vif) = runtime()?;
    let mut storage = [Slot::vacant(), Slot::vacant(), Slot::vacant()];
    let mut table = check(Table::new(vif.radio, &mut storage))?;
    let mut scratch = [0; mgmt_tx::COMMAND_BYTES];
    let wrong = check(table.reserve(
        Intent {
            frequency: Frequency::RemainOnChannel(NonZeroU32::new(5180).ok_or("frequency")?),
            ..intent(vif)
        },
        mapped(1)?,
    ))?;
    assert_eq!(
        transport
            .prepare_management(&mut table, &wrong, &mut scratch)
            .err(),
        Some(transport::Error::ManagementTx(mgmt_tx::Error::Routing))
    );
    assert_eq!(check(table.cancel(wrong))?.owner, 1);
    let packet = check(table.reserve(intent(vif), mapped(2)?))?;
    let frame = check(transport.prepare_management(&mut table, &packet, &mut scratch))?;
    let bytes = check(u16::try_from(frame.bytes() + 8))?;
    let mut send = Some(ce_owner::HtcSend {
        buffer: buffer(22, bytes)?.ok_or("command")?,
        reservation: frame.into_reservation(),
    });
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut ring = check(Tx::new(&mut Some((
        initialize(HTC_PIPE)?.tx.ok_or("source")?,
        backend,
        &mut slots,
    ))))?;
    check(transport.revoke_regulatory(None))?;
    assert_eq!(
        ring.submit_management(HTC_PIPE, &mut transport, &mut send, None, &mut table),
        Err(IoError::Owner(ce_owner::Error::Transport(
            transport::Error::RegulatoryState(wireless_ath12k::regulatory::Error::NotProgrammed)
        )))
    );
    let send = send.take().ok_or("retained command")?;
    let credits = send.reservation.credits();
    check(transport.cancel(send.reservation, None))?;
    assert_eq!(check(table.cancel(packet))?.owner, 2);
    assert_eq!(transport.reserved(endpoint), 0);
    assert!(credits > 0);
    // New boot fixture: timeout never releases the original mapped MPDU.
    let (mut transport, _, vif) = runtime()?;
    let mut storage = [Slot::vacant()];
    let mut table = check(Table::new(vif.radio, &mut storage))?;
    let packet = check(table.reserve(intent(vif), mapped(3)?))?;
    let frame = check(transport.prepare_management(&mut table, &packet, &mut scratch))?;
    let id = frame.ticket();
    let bytes = check(u16::try_from(frame.bytes() + 8))?;
    let mut send = Some(ce_owner::HtcSend {
        buffer: buffer(33, bytes)?.ok_or("command")?,
        reservation: frame.into_reservation(),
    });
    assert_eq!(
        check(ring.submit_management(HTC_PIPE, &mut transport, &mut send, None, &mut table))?,
        1
    );
    check(transport.management_timeout(&table, id))?;
    assert_eq!(transport.control_phase(), ControlPhase::Faulted);
    assert_eq!(table.pending(), 1);
    let recovery = check(super::quiescence::fenced(PIPE.boot))?;
    let proof = recovery.quiesced().ok_or("fence")?;
    let mut retired = Vec::new();
    check(table.drain_quiesced(proof, |owner| retired.push(owner)))?;
    assert_eq!(retired.len(), 1);
    assert_eq!((retired[0].owner, retired[0].status), (3, Status::Reset));
    Ok(())
}

pub fn rx(
    endpoint: Endpoint,
    pdev: u32,
    status: u32,
    frame: &[u8],
    ancillary: &[u8],
) -> Result<Vec<u8>, String> {
    let mut payload = MessageId::MGMT_RX.get().to_le_bytes().to_vec();
    payload.extend_from_slice(&(u32::from(Tag::MGMT_RX_HEADER.0) << 16 | 0x44).to_le_bytes());
    let length = check(u32::try_from(frame.len()))?;
    for word in [
        36,
        40,
        6000,
        11,
        length,
        status,
        1,
        2,
        3,
        4,
        0,
        (-40i32).cast_unsigned(),
        15,
        1,
        2,
        pdev,
        5180,
    ] {
        payload.extend_from_slice(&word.to_le_bytes());
    }
    payload.extend_from_slice(
        &(u32::from(Tag::ARRAY_BYTE.0) << 16 | length.next_multiple_of(4)).to_le_bytes(),
    );
    payload.extend_from_slice(frame);
    payload.resize(
        payload.len() + (frame.len().next_multiple_of(4) - frame.len()),
        0,
    );
    payload.extend_from_slice(ancillary);
    wmi_fixture::htc_event(endpoint, &payload)
}

#[test]
fn management_rx_routes_exact_unadmitted_frame_and_status() -> Result<(), String> {
    let (mut transport, endpoint, vif) = runtime()?;
    let frame = action();
    // Exact nested WMI removal metadata following the padded frame.
    let ancillary = [8, 0, 0x12, 0, 4, 0, 0x61, 4, 7, 5, 3, 0];
    let bytes = rx(
        endpoint,
        vif.radio.firmware_pdev,
        0x10,
        &frame[..99],
        &ancillary,
    )?;
    let event = check(transport.receive(PIPE.boot, 2, &bytes, None))?;
    let Inbound::ManagementRx(wireless_ath12k::transport::ManagementRx {
        radio,
        received,
        removals,
        ..
    }) = event
    else {
        return Err("wrong event".into());
    };
    assert_eq!(radio, vif.radio);
    assert_eq!(removals, Ok(None));
    assert_eq!(received.bytes(), &frame[..99]);
    assert_eq!(
        received.bytes(),
        &bytes[8 + received.offset()..8 + received.offset() + 99]
    );
    let payload = &bytes[8..8 + received.payload_len()];
    assert_eq!(&payload[payload.len() - ancillary.len()..], &ancillary);
    let records = check(wireless_ath12k::dynamic_link::MgmtCountdowns::parse(check(
        wireless_ath12k::wmi::Message::parse(payload),
    )?))?;
    assert_eq!(
        records.entries().collect::<Vec<_>>(),
        [wireless_ath12k::dynamic_link::MgmtCountdown {
            vdev: 7,
            hardware_link: 5,
            count: 3,
        }]
    );
    assert!(received.metadata().status.michael_failed());
    assert_eq!(
        transport.receive(
            PIPE.boot,
            2,
            &rx(endpoint, vif.radio.firmware_pdev, 1, &frame, &[])?,
            None
        ),
        Err(transport::Error::ManagementRx(
            wmi_mgmt::Error::ReceiveStatus
        ))
    );
    assert_eq!(
        transport.receive(
            PIPE.boot,
            2,
            &rx(
                endpoint,
                vif.radio.firmware_pdev.wrapping_add(1),
                0,
                &frame,
                &[]
            )?,
            None
        ),
        Err(transport::Error::ManagementRx(wmi_mgmt::Error::WrongRadio))
    );
    let mut data = frame;
    data[0] = 0x08;
    assert_eq!(
        transport.receive(
            PIPE.boot,
            2,
            &rx(endpoint, vif.radio.firmware_pdev, 0, &data, &[])?,
            None
        ),
        Err(transport::Error::ManagementRx(
            wmi_mgmt::Error::InvalidFrame
        ))
    );
    Ok(())
}
