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
            ..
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

fn twt_runtime(pipe: u8) -> Result<(Transport, Endpoint), String> {
    let (mut transport, wmi) = htc_transport(PIPE.boot, pipe)?;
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

    let (mut transport, endpoint) = twt_runtime(TX_PIPE.pipe)?;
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

mod dialog_publication {
    use super::super::{
        Backend, HTC_PIPE, buffer, initialize, mapped_association_peer, program_vdev_runtime,
        publish_vdev_start, regulatory_fixture, vdev_create, vdev_response, with_peer_registry,
    };
    use super::*;
    use core::num::NonZeroU64;
    use wireless_ath12k::{
        ce_owner::{HtcSend, IoError, OwnerSlot, Tx},
        peer::{self, Registry},
        transport::{ControlTicket, VifTarget},
        twt_dialog::{
            Add, Binding, Command, Dialog, Protection, Role,
            owner::{DialogSlot, Dialogs, Observation, Submission},
        },
        vdev,
        wmi::MessageId,
        wmi_assoc::{Association, MAX_BYTES},
        wmi_vdev,
    };
    use wireless_mac80211::{
        telemetry::{Clock, Scope, Stamp},
        twt::{
            Action, Agreement, Announcement, Applied, Authority, Completion, Features, Flow, Key,
            Owner, Recurrence, Schedule, Slot, State,
        },
    };

    type Test<T = ()> = Result<T, String>;
    type DialogOwner = Dialogs<[DialogSlot; 4]>;
    type Agreements = Authority<[Slot; 2]>;

    const fn nz(value: u64) -> NonZeroU64 {
        match NonZeroU64::new(value) {
            Some(value) => value,
            None => NonZeroU64::MIN,
        }
    }

    const HOST: Clock = Clock {
        domain: nz(100),
        hz: nz(1_000_000_000),
    };
    const TSF: Clock = Clock {
        domain: nz(101),
        hz: nz(1_000_000),
    };
    const EPOCH: NonZeroU64 = nz(102);
    const SUPPORT: Features = Features::INDIVIDUAL
        .union(Features::IMPLICIT)
        .union(Features::ANNOUNCED)
        .union(Features::FIRMWARE)
        .union(Features::TRIGGER)
        .union(Features::TERMINATE)
        .union(Features::PAUSE)
        .union(Features::RESUME);
    const ADD: Add = Add {
        interval_us: 8192,
        mantissa: 32,
        duration_us: 1024,
        offset_us: 0,
        flags: 0x200,
        persistence: 0,
        recommendation: 0,
        tolerance: [0; 4],
        tsf: 0x1234_5678_9abc_def0,
        tail: [0; 4],
    };

    struct Fixture {
        transport: Transport,
        endpoint: Endpoint,
        binding: Binding,
        scope: Scope,
        agreement: Agreement,
        dialogs: DialogOwner,
        authority: Agreements,
    }

    fn station_vif(
        transport: &mut Transport,
        endpoint: Endpoint,
        peers: &mut Registry<'_>,
    ) -> Test<VifTarget> {
        let vif = check(transport.allocate_vdev())?;
        let vdev::Command::Create(mut create) = vdev_create(vif) else {
            return Err("create fixture".into());
        };
        create.kind = wmi_vdev::Kind::Station;
        let frame = check(transport.prepare_vdev(vdev::Command::Create(create), Some(peers)))?;
        let reservation = frame.into_reservation();
        let credits = reservation.credits();
        check(transport.published(reservation, Some(peers)))?;
        regulatory_fixture::credits(transport, endpoint, credits)?;
        publish_vdev_start(transport, vif, endpoint)?;
        regulatory_fixture::credits(transport, endpoint, 1)?;
        Ok(vif)
    }

    fn associated(
        transport: &mut Transport,
        endpoint: Endpoint,
        peers: &mut Registry<'_>,
        vif: VifTarget,
    ) -> Test<Binding> {
        let link = mapped_association_peer(transport, peers, vif)?;
        regulatory_fixture::credits(transport, endpoint, 1)?;
        let parameters = Association {
            nss: 1,
            new_assoc: true,
            ..Association::default()
        };
        let frame = check(transport.prepare_peer(
            peers,
            peer::Command::Associate {
                link,
                parameters: &parameters,
            },
            &mut [0; MAX_BYTES],
        ))?;
        let reservation = frame.into_reservation();
        let credits = reservation.credits();
        check(transport.published(reservation, Some(peers)))?;
        regulatory_fixture::credits(transport, endpoint, credits)?;
        let confirmation = vdev_response(
            endpoint,
            MessageId::PEER_ASSOCIATED,
            434,
            &[vif.vdev, 2, 0x0100],
        )?;
        check(transport.receive(PIPE.boot, 2, &confirmation, Some(peers)))?;
        check(peers.activate(link))?;
        let route = check(peers.live_link(link))?;
        let up = check(transport.prepare_vdev(
            vdev::Command::Up(wmi_vdev::Up {
                target: vif,
                aid: 1,
                bssid: route.spec.address,
                non_transmitting: None,
            }),
            Some(peers),
        ))?;
        let reservation = up.into_reservation();
        let credits = reservation.credits();
        check(transport.published(reservation, Some(peers)))?;
        regulatory_fixture::credits(transport, endpoint, credits)?;
        let scope = Scope {
            device: nz(110),
            radio: nz(111),
            interface: Some(vif.incarnation),
            link: Some(link.generation()),
            peer: Some(route.station.generation()),
        };
        check(Binding::new(
            peers,
            route,
            scope,
            Role::Requester,
            Protection {
                command_set: true,
                event_set: true,
            },
        ))
    }

    impl Fixture {
        fn new(peers: &mut Registry<'_>) -> Test<Self> {
            let (transport, endpoint) = twt_runtime(HTC_PIPE.pipe)?;
            let (mut transport, endpoint) = program_vdev_runtime(transport, endpoint)?;
            let vif = station_vif(&mut transport, endpoint, peers)?;
            let binding = associated(&mut transport, endpoint, peers, vif)?;
            let route = binding.route();
            let scope = Scope {
                device: nz(110),
                radio: nz(111),
                interface: Some(vif.incarnation),
                link: Some(route.link.generation()),
                peer: Some(route.station.generation()),
            };
            let agreement = Agreement {
                schedule: check(Schedule::new(
                    Stamp {
                        clock: TSF,
                        ticks: ADD.tsf,
                    },
                    nz(8192),
                    nz(1024),
                    Recurrence::Implicit,
                ))?,
                owner: Owner::Firmware,
                announcement: Announcement::Announced,
                triggered: true,
                protected: false,
            };
            let frame = check(transport.prepare_twt_radio(radio_enable()))?;
            let reservation = frame.into_reservation();
            let credits = reservation.credits();
            check(transport.published(reservation, None))?;
            regulatory_fixture::credits(&mut transport, endpoint, credits)?;
            radio_result(&mut transport, endpoint, true, 0)?;
            Ok(Self {
                transport,
                endpoint,
                binding,
                scope,
                agreement,
                dialogs: check(Dialogs::new(vif.radio, EPOCH, [DialogSlot::EMPTY; 4]))?,
                authority: check(Authority::new(EPOCH, HOST, [Slot::EMPTY; 2]))?,
            })
        }

        fn setup(&mut self, peers: &Registry<'_>, flow: u8, now: u64) -> Test<Submission> {
            let pending = check(self.authority.setup(
                check(Key::new(self.scope, Flow::Individual(flow)))?,
                self.agreement,
                SUPPORT,
                Stamp {
                    clock: HOST,
                    ticks: now,
                },
                nz(1000),
            ))?;
            let services = self
                .transport
                .phy_capabilities()
                .ok_or("capabilities")?
                .services;
            check(self.dialogs.reserve(
                &self.authority,
                peers,
                &services,
                self.binding,
                pending.ticket,
                Command::Add(ADD),
            ))
        }

        fn prepare(
            &mut self,
            peers: &Registry<'_>,
            submission: &Submission,
        ) -> Test<(ControlTicket, [Option<HtcSend<u32>>; 1])> {
            let frame = check(self.transport.prepare_twt_dialog(
                &self.dialogs,
                &self.authority,
                peers,
                submission,
            ))?;
            let ticket = frame.ticket();
            let len = check(u16::try_from(frame.bytes().len()))?;
            assert_eq!(frame.bytes()[20..26], submission.dialog().peer);
            let owner = u32::from(submission.dialog().id) + 1;
            Ok((
                ticket,
                [Some(HtcSend {
                    buffer: buffer(owner, len)?.ok_or("buffer")?,
                    reservation: frame.into_reservation(),
                })],
            ))
        }

        fn observe(
            &mut self,
            dialog: Dialog,
            id: u32,
            tag: u16,
            tail: &[u32],
        ) -> Test<Observation> {
            let mut words = vec![
                dialog.vdev,
                u32::from_le_bytes([
                    dialog.peer[0],
                    dialog.peer[1],
                    dialog.peer[2],
                    dialog.peer[3],
                ]),
                u32::from(u16::from_le_bytes([dialog.peer[4], dialog.peer[5]])),
                u32::from(dialog.id),
            ];
            words.extend_from_slice(tail);
            let payload = wire(id, tag, &words)?;
            let packet = wmi_fixture::htc_event(self.endpoint, &payload)?;
            let Inbound::Twt {
                observation: Some(observation),
                ..
            } = check(self.transport.receive(PIPE.boot, 2, &packet, None))?
            else {
                return Err("original observation".into());
            };
            Ok(observation)
        }

        fn finish(
            &mut self,
            peers: &Registry<'_>,
            observation: Observation,
            outcome: Completion,
        ) -> Test {
            check(self.transport.complete_twt_dialog(
                &mut self.dialogs,
                &mut self.authority,
                peers,
                observation,
                outcome,
            ))
        }

        fn publish(&mut self, peers: &mut Registry<'_>, submission: &Submission) -> Test {
            let (ticket, mut pending) = self.prepare(peers, submission)?;
            let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
            let mut tx = check(Tx::new(&mut Some((
                initialize(HTC_PIPE)?.tx.ok_or("source")?,
                Backend::default(),
                &mut slots,
            ))))?;
            let credits = pending[0].as_ref().ok_or("pending")?.reservation.credits();
            assert_eq!(
                check(check(self.transport.publish_twt_dialog(
                    &mut self.dialogs,
                    &self.authority,
                    peers,
                    ticket,
                    |transport, peers| tx.submit_htc(
                        HTC_PIPE,
                        transport,
                        &mut pending,
                        Some(peers)
                    )
                ))?)?,
                1
            );
            regulatory_fixture::credits(&mut self.transport, self.endpoint, credits)?;
            Ok(())
        }
    }

    #[test]
    fn radar_handoff_invalidates_prepared_twt_dialog_before_ce_publication() -> Test {
        with_peer_registry(|peers| {
            let mut f = Fixture::new(peers)?;
            let submission = f.setup(peers, 0, 1)?;
            let initial = f.transport.available(f.endpoint);
            let (ticket, mut pending) = f.prepare(peers, &submission)?;
            let reserved = f.transport.available(f.endpoint);
            let backend = Backend::default();
            let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
            let mut tx = check(Tx::new(&mut Some((
                initialize(HTC_PIPE)?.tx.ok_or("source")?,
                backend.clone(),
                &mut slots,
            ))))?;
            let receipt = regulatory_fixture::radar(&mut f.transport, f.endpoint)?;
            // No CE publication while radar handling owns the RF gate.
            assert!(
                f.transport
                    .publish_twt_dialog(
                        &mut f.dialogs,
                        &f.authority,
                        peers,
                        ticket,
                        |transport, peers| tx.submit_htc(
                            HTC_PIPE,
                            transport,
                            &mut pending,
                            Some(peers)
                        ),
                    )
                    .is_err()
            );
            check(f.transport.complete_radar(receipt))?;
            assert!(f.transport.rf_programmed());
            // Completing radar delivery cannot resurrect the old CE reservation.
            let result = check(f.transport.publish_twt_dialog(
                &mut f.dialogs,
                &f.authority,
                peers,
                ticket,
                |transport, peers| tx.submit_htc(HTC_PIPE, transport, &mut pending, Some(peers)),
            ))?;
            assert_eq!(
                result,
                Err(IoError::Owner(wireless_ath12k::ce_owner::Error::Transport(
                    Error::RegulatoryState(wireless_ath12k::regulatory::Error::Stale)
                )))
            );
            assert!(pending[0].is_some());
            assert_eq!(f.transport.available(f.endpoint), reserved);
            assert!(
                !backend
                    .0
                    .borrow()
                    .events
                    .iter()
                    .any(|e| matches!(e, super::super::Event::Head(_)))
            );
            let send = pending[0].take().ok_or("retained reservation")?;
            check(f.transport.cancel(send.reservation, Some(peers)))?;
            check(f.dialogs.cancel(&mut f.authority, &submission))?;
            assert_eq!(f.transport.available(f.endpoint), initial);
            let next = f.setup(peers, 0, 2)?;
            f.publish(peers, &next)?;
            Ok(())
        })
    }

    #[test]
    fn twt_dialog_publication_stamps_prepublication_events_and_separates_ack() -> Test {
        with_peer_registry(|peers| {
            let mut f = Fixture::new(peers)?;
            let submission = f.setup(peers, 0, 1)?;
            let dialog = submission.dialog();
            let (ticket, mut pending) = f.prepare(peers, &submission)?;
            let early = f.observe(dialog, 0x3e003, 0x2dd, &[0])?;
            assert_eq!(f.dialogs.candidate(early), None);
            let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
            let backend = Backend::default();
            let mut tx = check(Tx::new(&mut Some((
                initialize(HTC_PIPE)?.tx.ok_or("source")?,
                backend.clone(),
                &mut slots,
            ))))?;
            // The raw CE path cannot bypass the original upper authority.
            assert!(
                tx.submit_htc(HTC_PIPE, &mut f.transport, &mut pending, Some(peers))
                    .is_err()
            );
            assert!(pending[0].is_some());
            backend.fail(true);
            let result = check(f.transport.publish_twt_dialog(
                &mut f.dialogs,
                &f.authority,
                peers,
                ticket,
                |transport, peers| tx.submit_htc(HTC_PIPE, transport, &mut pending, Some(peers)),
            ))?;
            assert_eq!(result, Err(IoError::Io("write")));
            assert!(pending[0].is_some());
            assert!(f.dialogs.timeout(&mut f.authority, &submission).is_err());
            let still_early = f.observe(dialog, 0x3e003, 0x2dd, &[0])?;
            backend.fail(false);
            assert_eq!(
                check(check(f.transport.publish_twt_dialog(
                    &mut f.dialogs,
                    &f.authority,
                    peers,
                    ticket,
                    |transport, peers| tx.submit_htc(
                        HTC_PIPE,
                        transport,
                        &mut pending,
                        Some(peers)
                    )
                ))?)?,
                1
            );
            assert_eq!(f.dialogs.candidate(early), None);
            assert_eq!(f.dialogs.candidate(still_early), None);
            let ack = f.observe(dialog, 0x3e00c, 0x3ec, &[0x3e003, 0])?;
            assert_eq!(f.dialogs.candidate(ack), Some(submission.ticket()));
            assert!(f.finish(peers, ack, Completion::Unknown).is_err());
            assert_eq!(
                f.authority
                    .view(submission.ticket().id())
                    .ok_or("agreement")?
                    .state,
                State::Negotiating
            );
            check(f.dialogs.timeout(&mut f.authority, &submission))?;
            let result = f.observe(dialog, 0x3e003, 0x2dd, &[0])?;
            assert_eq!(f.dialogs.candidate(result), Some(submission.ticket()));
            f.finish(
                peers,
                result,
                Completion::Applied(Applied::Setup {
                    flow: Flow::Individual(1),
                    agreement: f.agreement,
                }),
            )?;
            assert_eq!(
                f.authority
                    .view(submission.ticket().id())
                    .ok_or("agreement")?
                    .state,
                State::Active
            );
            assert_eq!(f.dialogs.candidate(result), None);
            assert!(f.finish(peers, result, Completion::Unknown).is_err());
            assert!(
                f.transport
                    .prepare_twt_radio(twt_dialog::RadioCommand::Disable)
                    .is_err()
            );
            Ok(())
        })
    }

    #[test]
    fn twt_dialog_scope_preserves_exact_reservation_across_rejected_submissions() -> Test {
        with_peer_registry(|peers| {
            let mut f = Fixture::new(peers)?;
            let submission = f.setup(peers, 0, 1)?;
            let (ticket, [dialog]) = f.prepare(peers, &submission)?;
            let echo = super::super::vdev_packet(check(f.transport.prepare_echo())?, 42)?;
            let mut batch = [dialog, echo];
            let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
            let mut tx = check(Tx::new(&mut Some((
                initialize(HTC_PIPE)?.tx.ok_or("source")?,
                Backend::default(),
                &mut slots,
            ))))?;
            let reserved = f.transport.reserved(f.endpoint);
            let rejected = Err(IoError::Owner(wireless_ath12k::ce_owner::Error::Transport(
                Error::InvalidReservation,
            )));
            check(f.transport.publish_twt_dialog(
                &mut f.dialogs,
                &f.authority,
                peers,
                ticket,
                |transport, peers| -> Test {
                    assert_eq!(
                        tx.submit_htc(HTC_PIPE, transport, &mut batch[1..], Some(peers)),
                        rejected,
                    );
                    let mut dialog = batch[0].take().ok_or("dialog retained")?;
                    let error = transport
                        .cancel(dialog.reservation, Some(peers))
                        .err()
                        .ok_or("armed cancellation accepted")?;
                    assert_eq!(error.reason, Error::InvalidReservation);
                    dialog.reservation = error.reservation;
                    batch[0] = Some(dialog);
                    for _ in 0..2 {
                        assert_eq!(
                            tx.submit_htc(HTC_PIPE, transport, &mut batch, Some(peers)),
                            rejected,
                        );
                        assert_eq!(transport.reserved(f.endpoint), reserved);
                        batch.swap(0, 1);
                    }
                    Ok(())
                },
            ))??;
            let echo = batch[1].take().ok_or("echo retained")?;
            check(f.transport.cancel(echo.reservation, Some(peers)))?;
            assert_eq!(
                check(check(f.transport.publish_twt_dialog(
                    &mut f.dialogs,
                    &f.authority,
                    peers,
                    ticket,
                    |transport, peers| tx.submit_htc(
                        HTC_PIPE,
                        transport,
                        &mut batch[..1],
                        Some(peers)
                    ),
                ))?)?,
                1
            );
            assert_eq!(f.transport.reserved(f.endpoint), 0);
            let observed = f.observe(submission.dialog(), 0x3e003, 0x2dd, &[0])?;
            assert_eq!(f.dialogs.candidate(observed), Some(submission.ticket()));
            Ok(())
        })
    }

    #[test]
    fn twt_dialog_publication_rechecks_authority_and_returns_unpublished_credits() -> Test {
        with_peer_registry(|peers| {
            let mut f = Fixture::new(peers)?;
            let submission = f.setup(peers, 0, 1)?;
            let before = f.transport.available(f.endpoint);
            let (ticket, mut pending) = f.prepare(peers, &submission)?;
            let after = f.transport.available(f.endpoint);
            assert!(after < before);
            // The original authority can expire during asynchronous mapping.
            check(f.authority.expire(Stamp {
                clock: HOST,
                ticks: 2_000_000_000,
            }))?;
            let mut submitted = false;
            let result = f.transport.publish_twt_dialog(
                &mut f.dialogs,
                &f.authority,
                peers,
                ticket,
                |_, _| submitted = true,
            );
            assert!(result.is_err());
            assert!(!submitted);
            let reservation = pending[0].take().ok_or("pending")?.reservation;
            check(f.transport.cancel(reservation, Some(peers)))?;
            assert_eq!(f.transport.available(f.endpoint), before);
            check(f.dialogs.cancel(&mut f.authority, &submission))?;
            assert!(f.authority.drained());
            let next = f.setup(peers, 0, 2_000_000_001)?;
            assert_eq!(next.dialog(), submission.dialog());
            assert_ne!(next.ticket(), submission.ticket());
            Ok(())
        })
    }

    fn check_dialog_route_busy(f: &mut Fixture, peers: &mut Registry<'_>) {
        let route = f.binding.route();
        let vif = route.spec.vif;
        let credits = f.transport.available(f.endpoint);
        let busy = Error::Twt(twt_dialog::Error::Busy);
        for command in [
            vdev::Command::Down(vif),
            vdev::Command::Stop(vif),
            vdev::Command::Delete(vif),
        ] {
            assert_eq!(
                f.transport.prepare_vdev(command, Some(peers)).err(),
                Some(busy)
            );
        }
        let parameters = Association {
            nss: 1,
            new_assoc: false,
            ..Association::default()
        };
        for command in [
            peer::Command::Associate {
                link: route.link,
                parameters: &parameters,
            },
            peer::Command::Delete(route.link),
        ] {
            assert_eq!(
                f.transport
                    .prepare_peer(peers, command, &mut [0; MAX_BYTES])
                    .err(),
                Some(busy)
            );
        }
        assert_eq!(
            f.transport.check_peer_twt_drained(peers, route.link, vif),
            Err(busy)
        );
        assert_eq!(
            f.transport.begin_peer_delete(peers, route.link, vif),
            Err(busy)
        );
        assert_eq!(peers.live_link(route.link), Ok(route));
        assert_eq!(f.transport.release_vdev_drained(vif, peers), Err(busy));
        assert_eq!(f.transport.available(f.endpoint), credits);
    }

    #[test]
    fn original_twt_prepared_route_blocks_destructive_commands_until_cancellation() -> Test {
        with_peer_registry(|peers| {
            let mut f = Fixture::new(peers)?;
            let original = f.binding.route();
            let first = f.setup(peers, 0, 1)?;
            let (_, mut pending) = f.prepare(peers, &first)?;
            check_dialog_route_busy(&mut f, peers);
            check(
                f.transport
                    .cancel(pending[0].take().ok_or("pending")?.reservation, Some(peers)),
            )?;
            check(f.dialogs.cancel(&mut f.authority, &first))?;
            // No physical command was published; the old VDEV is again available.
            let down = check(
                f.transport
                    .prepare_vdev(vdev::Command::Down(original.spec.vif), Some(peers)),
            )?;
            check(f.transport.cancel(down.into_reservation(), Some(peers)))?;
            assert!(f.authority.drained());
            Ok(())
        })
    }

    #[test]
    fn original_twt_published_route_blocks_destructive_commands_until_definitive_retirement() -> Test
    {
        with_peer_registry(|peers| {
            let mut f = Fixture::new(peers)?;
            let original = f.binding.route();
            let next = f.setup(peers, 0, 2)?;
            f.publish(peers, &next)?;
            check_dialog_route_busy(&mut f, peers);
            check(f.dialogs.timeout(&mut f.authority, &next))?;
            check_dialog_route_busy(&mut f, peers);
            let add = f.observe(next.dialog(), 0x3e003, 0x2dd, &[0])?;
            f.finish(
                peers,
                add,
                Completion::Applied(Applied::Setup {
                    flow: Flow::Individual(0),
                    agreement: f.agreement,
                }),
            )?;
            check_dialog_route_busy(&mut f, peers);
            // An unrelated VDEV may still be started and stopped.
            let other = station_vif(&mut f.transport, f.endpoint, peers)?;
            assert_ne!(other, original.spec.vif);
            assert_eq!(
                f.transport.begin_peer_delete(peers, original.link, other),
                Err(Error::WrongRadioPlan)
            );
            let stop = check(
                f.transport
                    .prepare_vdev(vdev::Command::Stop(other), Some(peers)),
            )?;
            check(f.transport.cancel(stop.into_reservation(), Some(peers)))?;
            let term = check(f.authority.begin(
                next.ticket().id(),
                Action::Terminate,
                Stamp {
                    clock: HOST,
                    ticks: 3,
                },
                nz(1000),
            ))?;
            let services = f.transport.phy_capabilities().ok_or("caps")?.services;
            let delete = check(f.dialogs.reserve(
                &f.authority,
                peers,
                &services,
                f.binding,
                term.ticket,
                Command::Delete {
                    persistence: 0,
                    broadcast: false,
                },
            ))?;
            f.publish(peers, &delete)?;
            check_dialog_route_busy(&mut f, peers);
            let ack = f.observe(delete.dialog(), 0x3e00c, 0x3ec, &[0x3e004, 0])?;
            assert!(
                f.finish(peers, ack, Completion::Applied(Applied::Terminated))
                    .is_err()
            );
            check_dialog_route_busy(&mut f, peers);
            let result = f.observe(delete.dialog(), 0x3e004, 0x2de, &[0])?;
            f.finish(peers, result, Completion::Applied(Applied::Terminated))?;
            assert!(f.authority.drained());
            let down = check(
                f.transport
                    .prepare_vdev(vdev::Command::Down(original.spec.vif), Some(peers)),
            )?;
            check(f.transport.cancel(down.into_reservation(), Some(peers)))?;
            let parameters = Association {
                nss: 1,
                new_assoc: false,
                ..Association::default()
            };
            let reassoc = check(f.transport.prepare_peer(
                peers,
                peer::Command::Associate {
                    link: original.link,
                    parameters: &parameters,
                },
                &mut [0; MAX_BYTES],
            ))?;
            check(f.transport.cancel(reassoc.into_reservation(), Some(peers)))?;
            check(
                f.transport
                    .check_peer_twt_drained(peers, original.link, original.spec.vif),
            )?;
            check(
                f.transport
                    .begin_peer_delete(peers, original.link, original.spec.vif),
            )?;
            assert_eq!(
                check(peers.snapshot(original.link))?.phase,
                peer::Phase::DeletePending
            );
            Ok(())
        })
    }

    #[test]
    fn original_twt_publication_does_not_cross_a_pending_vdev_transition() -> Test {
        with_peer_registry(|peers| {
            let mut f = Fixture::new(peers)?;
            let submission = f.setup(peers, 0, 1)?;
            let down = check(
                f.transport
                    .prepare_vdev(vdev::Command::Down(f.binding.route().spec.vif), Some(peers)),
            )?;
            let credits = f.transport.available(f.endpoint);
            assert!(
                f.transport
                    .prepare_twt_dialog(&f.dialogs, &f.authority, peers, &submission)
                    .is_err()
            );
            assert_eq!(f.transport.available(f.endpoint), credits);
            check(f.transport.cancel(down.into_reservation(), Some(peers)))?;
            f.publish(peers, &submission)?;
            check_dialog_route_busy(&mut f, peers);
            Ok(())
        })
    }

    fn drained_devices(
        boot: wireless_ath12k::transport::BootIdentity,
    ) -> Test<wireless_ath12k::platform_lifecycle::Recovery> {
        use super::super::quiescence;
        use wireless_ath12k::platform_lifecycle::Phase;
        let mut recovery = check(quiescence::fenced(boot))?;
        while recovery.phase() == Phase::DrainOwners {
            check(recovery.advance(&mut quiescence::quiescence_inventory::Mock))?;
        }
        Ok(recovery)
    }

    #[test]
    fn twt_dialog_retirement_requires_exact_boot_and_closed_authority() -> Test {
        with_peer_registry(|peers| {
            let mut f = Fixture::new(peers)?;
            let submission = f.setup(peers, 0, 1)?;
            f.publish(peers, &submission)?;
            check(f.dialogs.timeout(&mut f.authority, &submission))?;
            let wrong = drained_devices(super::super::STALE.boot)?;
            let right = drained_devices(PIPE.boot)?;
            let proof = right.devices_drained().ok_or("group fence")?;
            assert!(f.dialogs.retire_fenced(&mut f.authority, &proof).is_err());
            f.authority.close();
            let wrong_proof = wrong.devices_drained().ok_or("foreign group fence")?;
            assert!(
                f.dialogs
                    .retire_fenced(&mut f.authority, &wrong_proof)
                    .is_err()
            );
            let mut foreign = check(Authority::new(nz(103), HOST, [Slot::EMPTY; 2]))?;
            assert!(f.dialogs.retire_fenced(&mut foreign, &proof).is_err());
            assert!(!f.authority.drained());
            check(f.dialogs.retire_fenced(&mut f.authority, &proof))?;
            assert!(f.authority.drained());
            Ok(())
        })
    }

    #[test]
    fn twt_dialog_namespace_keeps_independent_pending_and_retired_handles() -> Test {
        with_peer_registry(|peers| {
            let mut f = Fixture::new(peers)?;
            let first = f.setup(peers, 0, 1)?;
            f.publish(peers, &first)?;
            check(f.dialogs.timeout(&mut f.authority, &first))?;
            let second = f.setup(peers, 1, 2)?;
            f.publish(peers, &second)?;
            assert_ne!(first.dialog(), second.dialog());
            let second_result = f.observe(second.dialog(), 0x3e003, 0x2dd, &[0])?;
            f.finish(
                peers,
                second_result,
                Completion::Applied(Applied::Setup {
                    flow: Flow::Individual(1),
                    agreement: f.agreement,
                }),
            )?;
            let old_result = f.observe(first.dialog(), 0x3e003, 0x2dd, &[7])?;
            f.finish(peers, old_result, Completion::NoEffect)?;
            assert!(f.authority.view(first.ticket().id()).is_none());
            let third = f.setup(peers, 2, 3)?;
            assert_eq!(
                third.ticket().id().storage_index(),
                first.ticket().id().storage_index()
            );
            assert_ne!(third.dialog(), first.dialog());
            f.publish(peers, &third)?;
            assert_eq!(f.dialogs.candidate(old_result), None);
            let duplicate = f.observe(first.dialog(), 0x3e003, 0x2dd, &[0])?;
            assert_eq!(f.dialogs.candidate(duplicate), None);
            let rejection = f.observe(third.dialog(), 0x3e003, 0x2dd, &[7])?;
            f.finish(peers, rejection, Completion::NoEffect)?;
            let term = check(f.authority.begin(
                second.ticket().id(),
                Action::Terminate,
                Stamp {
                    clock: HOST,
                    ticks: 4,
                },
                nz(1000),
            ))?;
            let services = f.transport.phy_capabilities().ok_or("caps")?.services;
            let delete = check(f.dialogs.reserve(
                &f.authority,
                peers,
                &services,
                f.binding,
                term.ticket,
                Command::Delete {
                    persistence: 0,
                    broadcast: false,
                },
            ))?;
            assert_eq!(delete.dialog(), second.dialog());
            f.publish(peers, &delete)?;
            let result = f.observe(delete.dialog(), 0x3e004, 0x2de, &[0])?;
            f.finish(peers, result, Completion::Applied(Applied::Terminated))?;
            assert!(f.authority.drained());
            assert!(
                f.transport
                    .prepare_twt_radio(twt_dialog::RadioCommand::Disable)
                    .is_ok()
            );
            Ok(())
        })
    }
}

#[test]
fn echo_and_twt_radio_share_ce_publication_without_sharing_receipts() -> Result<(), String> {
    use super::{Backend, TX_PIPE, tx_ring, vdev_packet};
    use wireless_ath12k::{
        ce_owner::{IoError, OwnerSlot},
        transport::TwtRadioPhase as Phase,
        wmi_echo::State,
    };

    let (mut transport, endpoint) = twt_runtime(TX_PIPE.pipe)?;
    let echo = check(transport.prepare_echo())?;
    let echo_ticket = echo.ticket();
    let twt = check(transport.prepare_twt_radio(radio_enable()))?;
    let twt_ticket = twt.ticket();
    let reply = wmi_fixture::htc_event(
        endpoint,
        &wire(0x1d001, 0x36, &[echo_ticket.cookie().get()])?,
    )?;
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut tx = tx_ring(backend.clone(), &mut slots)?;
    let mut pending = [vdev_packet(twt, 1)?, vdev_packet(echo, 2)?];
    let reserved = transport.reserved(endpoint);
    let prepared = Phase::Prepared {
        ticket: twt_ticket,
        enable: true,
    };
    let awaiting = Phase::Awaiting {
        ticket: twt_ticket,
        enable: true,
    };

    backend.fail(true);
    assert_eq!(
        tx.submit_htc(TX_PIPE, &mut transport, &mut pending, None),
        Err(IoError::Io("write"))
    );
    assert!(pending.iter().all(Option::is_some));
    assert_eq!(transport.reserved(endpoint), reserved);
    assert_eq!(transport.echo_state(echo_ticket), State::Prepared);
    assert_eq!(transport.twt_radio_phase(), prepared);
    assert!(matches!(
        check(transport.receive(PIPE.boot, 2, &reply, None))?,
        Inbound::Echo { receipt: None, .. }
    ));
    radio_result(&mut transport, endpoint, true, 0)?;
    assert_eq!(transport.twt_radio_phase(), prepared);

    backend.fail(false);
    assert_eq!(
        check(tx.submit_htc(TX_PIPE, &mut transport, &mut pending, None))?,
        2
    );
    assert!(pending.iter().all(Option::is_none));
    assert_eq!(transport.reserved(endpoint), 0);
    assert_eq!(transport.echo_state(echo_ticket), State::Awaiting);
    assert_eq!(transport.twt_radio_phase(), awaiting);
    assert!(matches!(
        check(transport.receive(PIPE.boot, 2, &reply, None))?,
        Inbound::Echo {
            receipt: Some(_),
            ..
        }
    ));
    assert!(transport.take_echo_receipt(echo_ticket).is_some());
    assert_eq!(transport.twt_radio_phase(), awaiting);
    radio_result(&mut transport, endpoint, true, 0)?;
    assert_eq!(transport.twt_radio_phase(), Phase::Enabled);
    assert_eq!(transport.echo_state(echo_ticket), State::Unknown);
    Ok(())
}
