// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use wireless_ath12k::{
    dp_lmac::MonitorMode,
    monitor_control::{Action, Config, Session, Tuning},
    vdev::{Command, Error as VdevError},
    wmi::MessageId,
    wmi_vdev::{Channel, DataFormat, Kind, Parameter, SetParam, StartKind, StartProfile, Streams},
};

const CONFIG: Config = Config {
    address: [2, 1, 2, 3, 4, 5],
    radio_address: [2, 6, 7, 8, 9, 10],
    streams_2g: Streams { tx: 2, rx: 2 },
    streams_5g: Streams { tx: 2, rx: 2 },
    rts_threshold: u32::MAX,
    stats_id: None,
};

const INITIAL: Tuning = Tuning {
    profile: StartProfile {
        streams: Streams { tx: 2, rx: 2 },
        channel: Channel {
            primary_mhz: 5180,
            center_mhz: 5210,
            mode: 18,
            flags: 1 << 17,
            max_power: 24,
            max_reg_power: 30,
            max_antenna_gain: 6,
        },
        he_ops: 0,
        cac_duration_ms: 0,
        regdomain: 0,
        punct_bitmap: u32::MAX,
    },
    nss: core::num::NonZeroU8::MIN,
};

struct Fixture {
    transport: Transport,
    endpoint: Endpoint,
    session: Session,
    bound: Option<transport::CaptureRoute>,
}

impl Fixture {
    fn new() -> Result<Self, String> {
        let (mut transport, endpoint) = vdev_runtime()?;
        let target = check(transport.allocate_monitor())?;
        Ok(Self {
            transport,
            endpoint,
            session: Session::new(target, CONFIG, INITIAL),
            bound: None,
        })
    }

    fn action(&self) -> Result<Action, String> {
        check(self.session.next(
            &check(self.transport.monitor_snapshot(self.session.target()))?,
            self.bound,
        ))
    }

    fn reserve_vdev(
        &mut self,
        command: Command<'static>,
        peers: &wireless_ath12k::peer::Registry<'_>,
    ) -> Result<transport::VdevFrame, String> {
        let frame = check(self.transport.prepare_vdev(command, Some(peers)))?;
        let snapshot = check(self.transport.monitor_snapshot(self.session.target()))?;
        assert!(snapshot.vdev.busy);
        assert_eq!(snapshot.awaiting, None);
        assert_eq!(self.action()?, Action::Wait);
        Ok(frame)
    }

    fn return_credits(&mut self, credits: u32) -> Result<(), String> {
        let eid = self.endpoint.get();
        let credits = check(u8::try_from(credits))?;
        let frame = [eid, 2, 8, 0, 8, 0, 0, 0, 1, 4, 0, 0, eid, credits, 0, 0];
        assert_eq!(
            check(self.transport.receive(PIPE.boot, 2, &frame, None))?,
            transport::Inbound::Credits
        );
        Ok(())
    }

    fn response(&self, command: Command<'static>) -> Result<Option<Vec<u8>>, String> {
        let target = self.session.target();
        let response = match command {
            Command::Start(_) => vdev_response(
                self.endpoint,
                MessageId::VDEV_STARTED,
                40,
                &[target.vdev, 0, 0, 0, 3, 0, 42, 2, 2, 24],
            )?,
            Command::Stop(_) => {
                vdev_response(self.endpoint, MessageId::VDEV_STOPPED, 41, &[target.vdev])?
            }
            Command::Delete(_) => {
                vdev_response(self.endpoint, MessageId::VDEV_DELETED, 450, &[target.vdev])?
            }
            _ => return Ok(None),
        };
        Ok(Some(response))
    }

    fn vdev(
        &mut self,
        command: Command<'static>,
        peers: &mut wireless_ath12k::peer::Registry<'_>,
    ) -> Result<(), String> {
        let frame = self.reserve_vdev(command, peers)?;
        let previous = frame.ticket();
        check(self.transport.cancel(frame.into_reservation(), Some(peers)))?;
        assert_eq!(self.action()?, Action::Vdev(command));
        let frame = self.reserve_vdev(command, peers)?;
        let ticket = frame.ticket();
        assert_ne!(ticket, previous);
        let reservation = frame.into_reservation();
        let credits = reservation.credits();
        check(self.transport.published(reservation, Some(peers)))?;
        self.return_credits(credits)?;
        if let Some(response) = self.response(command)? {
            let snapshot = check(self.transport.monitor_snapshot(self.session.target()))?;
            assert_eq!(snapshot.awaiting, Some(ticket));
            assert_eq!(self.action()?, Action::Wait);
            check(self.transport.receive(PIPE.boot, 2, &response, Some(peers)))?;
            let snapshot = check(self.transport.monitor_snapshot(self.session.target()))?;
            assert_eq!(snapshot.awaiting, None);
            assert!(!snapshot.vdev.busy);
            assert_eq!(
                self.transport.vdev_timeout(ticket),
                Err(transport::Error::Vdev(VdevError::WrongTicket))
            );
        }
        Ok(())
    }

    fn filter(
        &mut self,
        action: Action,
        peers: &mut wireless_ath12k::peer::Registry<'_>,
    ) -> Result<(), String> {
        for cancel in [true, false] {
            let frame = match action {
                Action::Capture => check(
                    self.transport
                        .prepare_monitor(MonitorMode::Capture(self.session.target())),
                )?,
                Action::RestoreStatus => check(
                    self.transport
                        .prepare_monitor_restore(self.session.target()),
                )?,
                _ => return Err("not a filter action".into()),
            }
            .ok_or("filter frame")?;
            assert!(check(self.transport.monitor_snapshot(self.session.target()))?.filter_pending);
            assert_eq!(self.action()?, Action::Wait);
            if cancel {
                check(self.transport.cancel(frame.into_reservation(), Some(peers)))?;
                assert_eq!(self.action()?, action);
            } else {
                check(
                    self.transport
                        .published(frame.into_reservation(), Some(peers)),
                )?;
            }
        }
        Ok(())
    }

    fn step(&mut self, peers: &mut wireless_ath12k::peer::Registry<'_>) -> Result<Action, String> {
        let action = self.action()?;
        match action {
            Action::Vdev(command) => self.vdev(command, peers)?,
            Action::Capture | Action::RestoreStatus => self.filter(action, peers)?,
            Action::Bind(route) => self.bound = Some(route),
            Action::Unbind => self.bound = None,
            _ => {}
        }
        Ok(action)
    }

    fn close_and_release(
        &mut self,
        peers: &mut wireless_ath12k::peer::Registry<'_>,
    ) -> Result<(), String> {
        self.session.close();
        for _ in 0..7 {
            let action = self.step(peers)?;
            assert_ne!(action, Action::Active);
            assert!(!matches!(action, Action::Bind(_)));
            if action == Action::Retire {
                assert!(self.bound.is_none());
                let target = self.session.target();
                assert_eq!(
                    self.transport.allocate_monitor(),
                    Err(transport::Error::Vdev(VdevError::Busy))
                );
                check(self.transport.release_vdev_drained(target, peers))?;
                let next = check(self.transport.allocate_monitor())?;
                assert_eq!(next.vdev, target.vdev);
                assert_ne!(next.incarnation, target.incarnation);
                check(self.transport.release_vdev_drained(next, peers))?;
                return Ok(());
            }
        }
        Err("teardown did not converge".into())
    }
}

#[test]
fn monitor_session_closes_from_every_committed_opening_stage() -> Result<(), String> {
    for stages in 0..=9 {
        with_peer_registry(|peers| {
            let mut fixture = Fixture::new()?;
            for stage in 0..stages {
                let action = fixture.step(peers)?;
                match (stage, action) {
                    (0, Action::Vdev(Command::Create(create))) => {
                        assert_eq!(create.kind, Kind::Monitor);
                        assert_eq!(create.address, CONFIG.address);
                        assert_eq!(create.mld, None);
                        assert_eq!(create.mbssid.flags, 1);
                    }
                    (1..=4, Action::Vdev(Command::SetParam(parameter))) => {
                        let expected = [
                            Parameter::TxEncap(DataFormat::NativeWifi),
                            Parameter::RxDecap(DataFormat::NativeWifi),
                            Parameter::SpatialStreams(INITIAL.nss),
                            Parameter::RtsThreshold(CONFIG.rts_threshold),
                        ];
                        assert_eq!(parameter.parameter, expected[stage - 1]);
                        assert!(
                            check(fixture.transport.monitor_snapshot(fixture.session.target()))?
                                .parameters
                                .contains(parameter.parameter)
                        );
                    }
                    (5, Action::Vdev(Command::Start(start))) => {
                        assert_eq!(start.channel, INITIAL.profile.channel);
                        assert_eq!(start.punct_bitmap, u32::MAX);
                        assert_eq!(start.beacon_interval, 0);
                        assert_eq!(
                            start.kind,
                            StartKind::Initial {
                                ssid: &[],
                                hidden: false,
                                pmf: false,
                                multi_link: None
                            }
                        );
                    }
                    (6, Action::Vdev(Command::Up(up))) => {
                        assert_eq!(up.bssid, CONFIG.radio_address);
                        assert_eq!(up.aid, 0);
                    }
                    (7, Action::Capture) | (8, Action::Bind(_)) => {}
                    _ => return Err(format!("wrong opening action {action:?} at {stage}")),
                }
            }
            if stages == 9 {
                assert_eq!(fixture.action()?, Action::Active);
            }
            fixture.close_and_release(peers)
        })?;
    }
    Ok(())
}

#[test]
fn monitor_reservation_excludes_duplicate_and_wrong_kind_creates() -> Result<(), String> {
    with_peer_registry(|peers| {
        let (mut transport, _) = vdev_runtime()?;
        let generic = check(transport.allocate_vdev())?;
        let other = check(transport.allocate_vdev())?;
        let create = check(transport.prepare_vdev(monitor_create(generic)?, None))?;
        assert_eq!(
            transport.allocate_monitor(),
            Err(transport::Error::Vdev(VdevError::Busy))
        );
        assert_eq!(
            transport.prepare_vdev(monitor_create(other)?, None).err(),
            Some(transport::Error::Vdev(VdevError::Busy))
        );
        check(transport.cancel(create.into_reservation(), None))?;
        let owner = check(transport.allocate_monitor())?;
        assert_eq!(
            transport.prepare_vdev(vdev_create(owner), None).err(),
            Some(transport::Error::Vdev(VdevError::WrongPhase))
        );
        assert_eq!(
            transport.prepare_vdev(monitor_create(other)?, None).err(),
            Some(transport::Error::Vdev(VdevError::Busy))
        );
        assert_eq!(
            transport.monitor_snapshot(generic).err(),
            Some(transport::Error::Vdev(VdevError::WrongPhase))
        );
        assert_eq!(
            transport.prepare_monitor_restore(other).err(),
            Some(transport::Error::MonitorOwned)
        );
        let create = check(transport.prepare_vdev(monitor_create(owner)?, None))?;
        check(transport.cancel(create.into_reservation(), None))?;
        assert_eq!(
            transport.allocate_monitor(),
            Err(transport::Error::Vdev(VdevError::Busy))
        );
        check(transport.release_vdev_drained(owner, peers))?;
        let replacement = check(transport.allocate_monitor())?;
        check(transport.release_vdev_drained(replacement, peers))?;
        Ok(())
    })
}

#[test]
fn monitor_close_waits_for_published_start_and_never_ups() -> Result<(), String> {
    with_peer_registry(|peers| {
        let mut fixture = Fixture::new()?;
        for _ in 0..5 {
            fixture.step(peers)?;
        }
        let Action::Vdev(command @ Command::Start(_)) = fixture.action()? else {
            return Err("start missing".into());
        };
        let frame = fixture.reserve_vdev(command, peers)?;
        let reservation = frame.into_reservation();
        let credits = reservation.credits();
        check(fixture.transport.published(reservation, Some(peers)))?;
        fixture.return_credits(credits)?;
        fixture.session.close();
        assert_eq!(fixture.action()?, Action::Wait);
        let response = fixture.response(command)?.ok_or("start response")?;
        check(
            fixture
                .transport
                .receive(PIPE.boot, 2, &response, Some(peers)),
        )?;
        assert_eq!(
            fixture.action()?,
            Action::Vdev(Command::Stop(fixture.session.target()))
        );
        fixture.close_and_release(peers)
    })
}

#[test]
fn monitor_parameter_publication_is_transactional_and_cannot_be_bypassed() -> Result<(), String> {
    with_peer_registry(|peers| {
        let mut fixture = Fixture::new()?;
        fixture.step(peers)?;
        let target = fixture.session.target();
        let Action::Vdev(command @ Command::SetParam(set)) = fixture.action()? else {
            return Err("parameter command missing".into());
        };
        let raw = set.encode();
        assert_eq!(
            fixture.transport.prepare(fixture.endpoint, &raw).err(),
            Some(transport::Error::ControlState)
        );
        let original = fixture.reserve_vdev(command, peers)?;
        assert!(
            !check(fixture.transport.monitor_snapshot(target))?
                .parameters
                .contains(set.parameter)
        );
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut tx = check(Tx::new(&mut Some((
            initialize(HTC_PIPE)?.tx.ok_or("source")?,
            backend.clone(),
            &mut slots,
        ))))?;
        let credits = fixture.transport.reserved(fixture.endpoint);
        let mut pending = [vdev_packet(original, 1)?];
        backend.fail(true);
        assert_eq!(
            tx.submit_htc(HTC_PIPE, &mut fixture.transport, &mut pending, Some(peers)),
            Err(IoError::Io("write"))
        );
        assert!(
            !check(fixture.transport.monitor_snapshot(target))?
                .parameters
                .contains(set.parameter)
        );
        backend.fail(false);
        assert_eq!(
            check(tx.submit_htc(HTC_PIPE, &mut fixture.transport, &mut pending, Some(peers)))?,
            1
        );
        assert!(
            check(fixture.transport.monitor_snapshot(target))?
                .parameters
                .contains(set.parameter)
        );
        fixture.return_credits(credits)?;
        assert_ne!(fixture.action()?, Action::Vdev(command));
        backend.remote(4);
        assert_eq!(check(tx.refresh(HTC_PIPE))?, 1);
        assert_eq!(
            check(tx.complete(HTC_PIPE))?
                .ok_or("completion")?
                .into_owner(),
            1
        );
        fixture.close_and_release(peers)
    })
}

#[test]
fn monitor_parameter_change_invalidates_active_route_and_is_repaired() -> Result<(), String> {
    with_peer_registry(|peers| {
        let mut fixture = Fixture::new()?;
        for _ in 0..9 {
            fixture.step(peers)?;
        }
        let route = fixture.bound.ok_or("binding")?;
        let target = fixture.session.target();
        let changed = check(fixture.transport.prepare_vdev(
            Command::SetParam(SetParam {
                target,
                parameter: Parameter::RtsThreshold(2048),
            }),
            Some(peers),
        ))?;
        assert_eq!(fixture.action()?, Action::Unbind);
        let reservation = changed.into_reservation();
        let credits = reservation.credits();
        check(fixture.transport.published(reservation, Some(peers)))?;
        fixture.return_credits(credits)?;
        assert_eq!(fixture.step(peers)?, Action::Unbind);
        assert_eq!(
            fixture.step(peers)?,
            Action::Vdev(Command::SetParam(SetParam {
                target,
                parameter: Parameter::RtsThreshold(CONFIG.rts_threshold),
            }))
        );
        assert_eq!(fixture.step(peers)?, Action::Capture);
        let Action::Bind(next) = fixture.step(peers)? else {
            return Err("new route missing".into());
        };
        assert_ne!(next, route);
        fixture.close_and_release(peers)
    })
}

#[test]
fn monitor_parameter_credit_exhaustion_preserves_committed_state() -> Result<(), String> {
    with_peer_registry(|peers| {
        let mut fixture = Fixture::new()?;
        fixture.step(peers)?;
        let target = fixture.session.target();
        let Action::Vdev(command @ Command::SetParam(_)) = fixture.action()? else {
            return Err("parameter command missing".into());
        };
        let before = check(fixture.transport.monitor_snapshot(target))?;
        let mut credits = Vec::new();
        while fixture.transport.available(fixture.endpoint) != 0 {
            credits.push(check(fixture.transport.prepare(fixture.endpoint, &[0]))?);
        }
        assert!(matches!(
            fixture.transport.prepare_vdev(command, Some(peers)).err(),
            Some(transport::Error::NoCredits { available: 0, .. })
        ));
        assert_eq!(check(fixture.transport.monitor_snapshot(target))?, before);
        assert_eq!(fixture.action()?, Action::Vdev(command));
        for reservation in credits {
            check(fixture.transport.cancel(reservation, Some(peers)))?;
        }
        fixture.vdev(command, peers)?;
        fixture.close_and_release(peers)
    })
}

const RETUNE: Tuning = Tuning {
    profile: StartProfile {
        channel: Channel {
            primary_mhz: 6115,
            center_mhz: 6105,
            mode: 28,
            ..INITIAL.profile.channel
        },
        streams: Streams { tx: 1, rx: 2 },
        punct_bitmap: 0xfff7,
        ..INITIAL.profile
    },
    nss: core::num::NonZeroU8::MIN.saturating_add(1),
};

fn converge_tuning(
    fixture: &mut Fixture,
    peers: &mut wireless_ath12k::peer::Registry<'_>,
    tuning: Tuning,
) -> Result<(transport::CaptureRoute, usize), String> {
    let target = fixture.session.target();
    let mut stops = 0;
    for _ in 0..16 {
        let action = fixture.action()?;
        let snapshot = check(fixture.transport.monitor_snapshot(target))?;
        match action {
            Action::Vdev(Command::Start(start)) => {
                assert_eq!(start.profile(), tuning.profile);
                assert_eq!(start.target, target);
                assert_ne!(snapshot.mode, MonitorMode::Capture(target));
            }
            Action::Vdev(Command::Up(_)) | Action::Capture | Action::Bind(_) => {
                assert_eq!(snapshot.started, Some(tuning.profile));
                assert!(
                    snapshot
                        .parameters
                        .contains(Parameter::SpatialStreams(tuning.nss))
                );
            }
            Action::Vdev(Command::Stop(_)) => stops += 1,
            Action::Vdev(Command::Delete(_)) | Action::Retire => {
                return Err("retune retired original VDEV".into());
            }
            Action::Active => {
                let route = fixture.bound.ok_or("active binding")?;
                assert_eq!(route.target, target);
                assert_eq!(snapshot.started, Some(tuning.profile));
                return Ok((route, stops));
            }
            _ => {}
        }
        fixture.step(peers)?;
    }
    Err("retune did not converge".into())
}

#[test]
fn monitor_retune_converges_from_every_opening_stage_without_vdev_reuse() -> Result<(), String> {
    for stages in 0..=9 {
        with_peer_registry(|peers| {
            let mut fixture = Fixture::new()?;
            for _ in 0..stages {
                fixture.step(peers)?;
            }
            let old = fixture.bound;
            assert!(check(fixture.session.retune(Some(RETUNE)))?);
            assert!(!check(fixture.session.retune(Some(RETUNE)))?);
            let (new, stops) = converge_tuning(&mut fixture, peers, RETUNE)?;
            assert_eq!(stops, usize::from(stages >= 6));
            if let Some(old) = old {
                assert_ne!(old, new);
                assert_eq!(old.target, new.target);
            }
            fixture.close_and_release(peers)
        })?;
    }
    Ok(())
}

#[test]
fn monitor_retune_supersedes_unpublished_and_published_start_differently() -> Result<(), String> {
    for published in [false, true] {
        with_peer_registry(|peers| {
            let mut fixture = Fixture::new()?;
            for _ in 0..5 {
                fixture.step(peers)?;
            }
            let Action::Vdev(command @ Command::Start(_)) = fixture.action()? else {
                return Err("original START missing".into());
            };
            let frame = fixture.reserve_vdev(command, peers)?;
            let target = fixture.session.target();
            let reservation = frame.into_reservation();
            if published {
                let credits = reservation.credits();
                check(fixture.transport.published(reservation, Some(peers)))?;
                fixture.return_credits(credits)?;
                assert!(check(fixture.session.retune(Some(RETUNE)))?);
                assert_eq!(fixture.action()?, Action::Wait);
                let response = fixture.response(command)?.ok_or("START response")?;
                check(
                    fixture
                        .transport
                        .receive(PIPE.boot, 2, &response, Some(peers)),
                )?;
                assert_eq!(
                    check(fixture.transport.monitor_snapshot(target))?.started,
                    Some(INITIAL.profile)
                );
                assert_eq!(fixture.action()?, Action::Vdev(Command::Stop(target)));
            } else {
                assert!(check(fixture.session.retune(Some(RETUNE)))?);
                assert_eq!(fixture.action()?, Action::Wait);
                check(fixture.transport.cancel(reservation, Some(peers)))?;
                assert_eq!(
                    check(fixture.transport.monitor_snapshot(target))?.started,
                    None
                );
            }
            let (_, stops) = converge_tuning(&mut fixture, peers, RETUNE)?;
            assert_eq!(stops, usize::from(published));
            fixture.close_and_release(peers)
        })?;
    }
    Ok(())
}

#[test]
fn monitor_retune_nss_only_rebinds_without_restarting_channel() -> Result<(), String> {
    with_peer_registry(|peers| {
        let mut fixture = Fixture::new()?;
        let (old, _) = converge_tuning(&mut fixture, peers, INITIAL)?;
        let nss = Tuning {
            nss: RETUNE.nss,
            ..INITIAL
        };
        assert!(check(fixture.session.retune(Some(nss)))?);
        assert_eq!(fixture.action()?, Action::Unbind);
        let (new, stops) = converge_tuning(&mut fixture, peers, nss)?;
        assert_eq!(stops, 0);
        assert_eq!(old.target, new.target);
        assert_ne!(old.publication, new.publication);
        fixture.session.close();
        assert_eq!(
            fixture.session.retune(Some(RETUNE)),
            Err(wireless_ath12k::monitor_control::Error::Closing)
        );
        fixture.close_and_release(peers)
    })
}

#[test]
fn monitor_retune_during_published_stop_honors_latest_intent_or_close() -> Result<(), String> {
    for close in [false, true] {
        with_peer_registry(|peers| {
            let mut fixture = Fixture::new()?;
            let (old, _) = converge_tuning(&mut fixture, peers, INITIAL)?;
            let target = fixture.session.target();
            assert!(check(fixture.session.retune(Some(RETUNE)))?);
            assert_eq!(fixture.step(peers)?, Action::Unbind);
            let stop = Command::Stop(target);
            let frame = fixture.reserve_vdev(stop, peers)?;
            let reservation = frame.into_reservation();
            let credits = reservation.credits();
            check(fixture.transport.published(reservation, Some(peers)))?;
            fixture.return_credits(credits)?;
            assert!(check(fixture.session.retune(Some(INITIAL)))?);
            if close {
                fixture.session.close();
            }
            assert_eq!(fixture.action()?, Action::Wait);
            let response = fixture.response(stop)?.ok_or("STOP response")?;
            check(
                fixture
                    .transport
                    .receive(PIPE.boot, 2, &response, Some(peers)),
            )?;
            assert_eq!(
                check(fixture.transport.monitor_snapshot(target))?.started,
                None
            );
            if !close {
                let (new, stops) = converge_tuning(&mut fixture, peers, INITIAL)?;
                assert_eq!(stops, 0);
                assert_eq!(old.target, new.target);
                assert_ne!(old.publication, new.publication);
            }
            fixture.close_and_release(peers)
        })?;
    }
    Ok(())
}

#[test]
fn regulatory_revoke_pauses_from_every_opening_stage_without_reuse() -> Result<(), String> {
    for stages in 0..=9 {
        with_peer_registry(|peers| {
            let mut fixture = Fixture::new()?;
            for _ in 0..stages {
                fixture.step(peers)?;
            }
            let target = fixture.session.target();
            let old = fixture.bound;
            assert!(check(fixture.session.retune(None))?);
            assert!(!check(fixture.session.retune(None))?);
            for _ in 0..8 {
                let action = fixture.step(peers)?;
                assert!(!matches!(
                    action,
                    Action::Active
                        | Action::Bind(_)
                        | Action::Capture
                        | Action::Retire
                        | Action::Vdev(Command::Start(_) | Command::Up(_) | Command::Delete(_))
                ));
                if action == Action::Paused {
                    break;
                }
            }
            assert_eq!(fixture.action()?, Action::Paused);
            assert!(fixture.bound.is_none());
            let snapshot = check(fixture.transport.monitor_snapshot(target))?;
            assert!(snapshot.started.is_none());
            assert_ne!(snapshot.mode, MonitorMode::Capture(target));
            assert_eq!(
                fixture.transport.allocate_monitor(),
                Err(transport::Error::Vdev(VdevError::Busy))
            );
            assert!(check(fixture.session.retune(Some(RETUNE)))?);
            let (new, stops) = converge_tuning(&mut fixture, peers, RETUNE)?;
            assert_eq!(stops, 0);
            assert_eq!(new.target, target);
            if let Some(old) = old {
                assert_ne!(new.publication, old.publication);
            }
            fixture.close_and_release(peers)
        })?;
    }
    Ok(())
}

#[test]
fn regulatory_revoke_waits_for_published_start_then_stops_without_up() -> Result<(), String> {
    with_peer_registry(|peers| {
        let mut fixture = Fixture::new()?;
        for _ in 0..5 {
            fixture.step(peers)?;
        }
        let target = fixture.session.target();
        let Action::Vdev(command @ Command::Start(_)) = fixture.action()? else {
            return Err("original START missing".into());
        };
        let frame = fixture.reserve_vdev(command, peers)?;
        let reservation = frame.into_reservation();
        let credits = reservation.credits();
        check(fixture.transport.published(reservation, Some(peers)))?;
        fixture.return_credits(credits)?;
        assert!(check(fixture.session.retune(None))?);
        assert_eq!(fixture.action()?, Action::Wait);
        let response = fixture.response(command)?.ok_or("START response")?;
        check(
            fixture
                .transport
                .receive(PIPE.boot, 2, &response, Some(peers)),
        )?;
        assert_eq!(fixture.step(peers)?, Action::Vdev(Command::Stop(target)));
        assert_eq!(fixture.action()?, Action::Paused);
        fixture.close_and_release(peers)
    })
}
