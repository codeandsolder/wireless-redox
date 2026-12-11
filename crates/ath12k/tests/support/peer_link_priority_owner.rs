// SPDX-License-Identifier: GPL-2.0-only
//! Exercise typed peer policy through the acknowledged WMI/CE path.

use super::{
    Backend, HTC_PIPE, PIPE, buffer, check, htc_transport, initialize, program_vdev_runtime,
    programmed_cookies, publish_vdev_start, regulatory_fixture, vdev_create, vdev_response,
    vdev_runtime_from, with_peer_registry, wmi_fixture,
};
use core::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use wireless_ath12k::{
    ce_hw::Chip,
    ce_owner::{HtcSend, IoError, OwnerSlot, Tx},
    htc::Endpoint,
    htt::PeerMap,
    peer::{self, Registry},
    peer_link_priority::{
        Binding, Control, Error as PriorityError, MAX_BYTES, Maps, Publication, Request,
        VifEvidence,
    },
    transport::{self, Transport, VifTarget},
    vdev,
    wmi::MessageId,
    wmi_assoc::{Association, LinkFlags, Mlo},
    wmi_init::{Decap, MemoryProfile},
    wmi_peer::Kind as PeerKind,
    wmi_vdev::{self, DataFormat, Kind, Parameter},
};
use wireless_ieee80211::channel::{Band, Channel};
use wireless_mac80211::{
    link_reconfiguration::{self, Id, Mld, Support},
    mlme::{
        self, AuthOwner, RequestKind, Security, Ssid, Timing, Work,
        topology::{Address, Association as Negotiated, Link, Target},
    },
    runtime::tx::{
        self as runtime, DrainedPeer, KeyOwner, Peer, PortPolicy, Radio, SequenceSource,
    },
    rx_security::Keys,
    telemetry::Clock,
    tid_link::{self, Direction, Element, Mapping, TIDS, Width},
    tx_scheduler::{Limits, OwnerSlot as TxOwnerSlot, PacketSlot, PeerPause, Policy, QueueSlot},
};

type Test<T = ()> = Result<T, String>;
const ONE: NonZeroU64 = NonZeroU64::MIN;
const LOCAL: [u8; 6] = [2, 1, 2, 3, 4, 5];
const LOCAL_MLD: [u8; 6] = [2, 1, 2, 3, 4, 6];
const REMOTE: [u8; 6] = [2, 0, 0, 0, 0, 7];
const REMOTE_MLD: [u8; 6] = [2, 0, 0, 0, 0, 8];

fn runtime(advertised: bool) -> Test<(Transport, Endpoint)> {
    let (mut transport, wmi) = htc_transport(PIPE.boot, HTC_PIPE.pipe)?;
    if advertised {
        // Service 379 is bit 123 of the original 256-based segment.
        let words = [3u32, 0x022f_0014, 256, 0, 0, 0, 1 << 27];
        let payload = words
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>();
        check(transport.receive(PIPE.boot, 2, &wmi_fixture::htc_event(wmi, &payload)?, None))?;
    }
    for payload in wmi_fixture::discovery_events_with_pdev(1, 1)? {
        check(transport.receive(PIPE.boot, 2, &wmi_fixture::htc_event(wmi, &payload)?, None))?;
    }
    let plan = check(transport.wmi_plan(Chip::Qcn6432, MemoryProfile::Low256, Decap::NativeWifi))?
        .ok_or("complete discovery")?;
    let hardware = wmi_fixture::hardware(plan)?;
    let mut link_slots = [wireless_ath12k::rx_link::State::Vacant; 2];
    let idle = wmi_fixture::idle(&hardware, &mut link_slots)?;
    let lookup = wmi_fixture::lookup(&hardware)?;
    let cookies = programmed_cookies(&hardware)?;
    let frame = check(transport.prepare_init(&hardware, &idle, &lookup, &cookies))?;
    check(transport.published(frame.into_reservation(), None))?;
    check(transport.receive(PIPE.boot, 2, &wmi_fixture::ready(wmi, 0)?, None))?;
    let (transport, endpoint) = vdev_runtime_from(transport)?;
    program_vdev_runtime(transport, endpoint)
}

fn publish_vdev(
    transport: &mut Transport,
    peers: &mut Registry<'_>,
    endpoint: Endpoint,
    command: vdev::Command<'_>,
) -> Test {
    let frame = check(transport.prepare_vdev(command, Some(peers)))?;
    let reservation = frame.into_reservation();
    let credits = reservation.credits();
    check(transport.published(reservation, Some(peers)))?;
    regulatory_fixture::credits(transport, endpoint, credits)
}

fn vif(transport: &mut Transport, peers: &mut Registry<'_>, endpoint: Endpoint) -> Test<VifTarget> {
    let target = check(transport.allocate_vdev())?;
    let vdev::Command::Create(mut create) = vdev_create(target) else {
        return Err("create fixture".into());
    };
    create.kind = Kind::Station;
    create.address = LOCAL;
    create.mld = Some(LOCAL_MLD);
    publish_vdev(transport, peers, endpoint, vdev::Command::Create(create))?;
    publish_vdev(
        transport,
        peers,
        endpoint,
        vdev::Command::SetParam(wmi_vdev::SetParam {
            target,
            parameter: Parameter::TxEncap(DataFormat::NativeWifi),
        }),
    )?;
    publish_vdev_start(transport, target, endpoint)?;
    regulatory_fixture::credits(transport, endpoint, 1)?;
    Ok(target)
}

fn up(
    transport: &mut Transport,
    peers: &mut Registry<'_>,
    endpoint: Endpoint,
    target: VifTarget,
) -> Test {
    publish_vdev(
        transport,
        peers,
        endpoint,
        vdev::Command::Up(wmi_vdev::Up {
            target,
            aid: 1,
            bssid: REMOTE,
            non_transmitting: None,
        }),
    )
}

fn peer(
    transport: &mut Transport,
    peers: &mut Registry<'_>,
    endpoint: Endpoint,
    target: VifTarget,
    hardware_link: u8,
) -> Test<peer::Resolved> {
    let station = check(peers.create_station(REMOTE_MLD, peer::Mode::HostMld(17)))?;
    let link = check(peers.create_link(
        station,
        peer::LinkSpec {
            device: 0,
            pdev: 0,
            hardware_link,
            logical_link: 0,
            ieee_link: 9,
            vif: target,
            address: REMOTE,
        },
    ))?;
    let mut scratch = vec![0; wireless_ath12k::wmi_assoc::MAX_BYTES];
    let frame = check(transport.prepare_peer(
        peers,
        peer::Command::Create {
            link,
            kind: PeerKind::Default,
        },
        &mut scratch,
    ))?;
    let reservation = frame.into_reservation();
    let credits = reservation.credits();
    check(transport.published(reservation, Some(peers)))?;
    regulatory_fixture::credits(transport, endpoint, credits)?;
    check(peers.map_link(
        0,
        PIPE.boot,
        PeerMap {
            vdev: check(u8::try_from(target.vdev))?,
            peer: 5,
            address: REMOTE,
            hardware: None,
        },
    ))?;
    let parameters = Association {
        nss: 1,
        new_assoc: true,
        mlo: Some(Mlo {
            address: REMOTE_MLD,
            flags: LinkFlags {
                association: true,
                ..LinkFlags::default()
            },
            peer_id: Some(17),
            ieee_link: 9,
            eml_cap: 0,
            partners: &[],
        }),
        ..Association::default()
    };
    let frame = check(transport.prepare_peer(
        peers,
        peer::Command::Associate {
            link,
            parameters: &parameters,
        },
        &mut scratch,
    ))?;
    let reservation = frame.into_reservation();
    let credits = reservation.credits();
    check(transport.published(reservation, Some(peers)))?;
    regulatory_fixture::credits(transport, endpoint, credits)?;
    let confirmation = vdev_response(
        endpoint,
        MessageId::PEER_ASSOCIATED,
        434,
        &[target.vdev, 2, 0x0700],
    )?;
    check(transport.receive(PIPE.boot, 2, &confirmation, Some(peers)))?;
    check(peers.activate(link))?;
    check(peers.live_link(link))
}

type SharedRadio =
    Radio<(), Vec<TxOwnerSlot>, Vec<QueueSlot>, Vec<PacketSlot<runtime::Packet<()>>>>;

struct DrainFixture {
    radio: SharedRadio,
    peer: Peer<Keys<[u8; 16]>>,
    station: mlme::Station,
    pause: PeerPause,
}

impl DrainFixture {
    fn new(fixture: &Fixture, mld: Mld) -> Test<Self> {
        let link_id = fixture.order[0].shared;
        let (link, _, _) = fixture.association.view(link_id).ok_or("shared link")?;
        let mut links = [None; 15];
        links[usize::from(link_id.number)] = Some(link);
        let target = check(Target::multi(mld.local, mld.remote, link_id.number, &links))?;
        let timeout = NonZeroU32::new(1000).ok_or("timeout")?;
        let mut station = mlme::Station::new(
            mld.interface,
            Timing {
                reports_ack: true,
                firmware_sme: true,
                driver_ms: timeout,
                external_ms: timeout,
                firmware_ms: timeout,
            },
        );
        check(station.up())?;
        let (connection, effect) = check(station.start(
            mlme::Request {
                target,
                peer_lifetime: mld.peer,
                ssid: Ssid::new(b"fixture").ok_or("SSID")?,
                authentication: AuthOwner::Firmware,
                kind: RequestKind::Connect,
                security: Security::Open,
            },
            0,
        ))?;
        let Work::Prepare(prepared) = effect.work else {
            return Err("prepare".into());
        };
        let Work::FirmwareConnect(firmware) = check(station.prepared(prepared, true, 1))?.work
        else {
            return Err("firmware connect".into());
        };
        let mut status = [None; 15];
        status[usize::from(link_id.number)] = Some(0);
        let Work::InstallAssociation(installation, _) = check(station.firmware_result(
            firmware,
            Ok(Negotiated {
                capability: 0,
                aid: None,
                links: 1 << link_id.number,
                dormant: 0,
                status,
            }),
            2,
        ))?
        .work
        else {
            return Err("install association".into());
        };
        let Work::SetPort(port, true) = check(station.installed(installation, true, 3))?.work
        else {
            return Err("authorize open port".into());
        };
        check(station.port_result(port, true, 4))?;
        let mut radio = check(Radio::new(
            mld.device,
            Policy {
                aql: true,
                tx_airtime: true,
                rx_airtime: true,
                threshold: 1024,
                limits: [Limits::new(512, 1024).ok_or("limits")?; 4],
                weight: NonZeroU16::new(256).ok_or("weight")?,
                active_us: 100_000,
            },
            vec![TxOwnerSlot::default()],
            vec![QueueSlot::default()],
            vec![PacketSlot::default()],
        ))?;
        let peer = check(radio.register(
            &station,
            connection,
            PortPolicy {
                ethertype: 0x888e,
                clear_control: true,
                protected_data: false,
            },
            KeyOwner::Hardware,
            [SequenceSource::Device; 16],
        ))?;
        let pause = check(radio.pause_peer(&peer))?;
        Ok(Self {
            radio,
            peer,
            station,
            pause,
        })
    }

    fn proof(&self) -> Test<DrainedPeer<'_>> {
        check(
            self.radio
                .drained_peer(&self.peer, &self.station, self.pause),
        )
    }
}

struct Fixture {
    transport: Transport,
    endpoint: Endpoint,
    order: [Binding; 1],
    association: link_reconfiguration::Authority,
    mapping: tid_link::Authority,
}

impl Fixture {
    fn new(peers: &mut Registry<'_>, advertised: bool) -> Test<Self> {
        Self::with_selector(peers, advertised, 1)
    }

    fn with_selector(peers: &mut Registry<'_>, advertised: bool, hardware_link: u8) -> Test<Self> {
        let (mut transport, endpoint) = runtime(advertised)?;
        let target = vif(&mut transport, peers, endpoint)?;
        let route = peer(&mut transport, peers, endpoint, target, hardware_link)?;
        up(&mut transport, peers, endpoint, target)?;
        let mld = Mld {
            device: ONE,
            interface: target.incarnation,
            peer: route.station.generation(),
            local: Address::new(LOCAL_MLD).ok_or("local MLD")?,
            remote: Address::new(REMOTE_MLD).ok_or("remote MLD")?,
        };
        let clock = Clock {
            domain: ONE,
            hz: ONE.saturating_add(999_999),
        };
        let shared = Id {
            mld,
            number: 9,
            lifetime: route.link.generation(),
        };
        let mut topology = [None; 15];
        topology[9] = Some(Link {
            lifetime: shared.lifetime,
            local: Address::new(LOCAL).ok_or("local link")?,
            peer: Address::new(REMOTE).ok_or("remote link")?,
            channel: Channel {
                band: Band::Ghz5,
                number: 36,
            },
        });
        let association = check(link_reconfiguration::Authority::new(
            mld,
            Support {
                add: true,
                delete: true,
                timed: true,
            },
            clock,
            &topology,
        ))?;
        let mut links = [None; 15];
        links[9] = Some(tid_link::Link {
            incarnation: shared.lifetime,
            clock,
        });
        let mapping = check(tid_link::Authority::new(mld.peer, &links))?;
        Ok(Self {
            transport,
            endpoint,
            order: [Binding { route, shared }],
            association,
            mapping,
        })
    }

    fn vifs(&self, peers: &Registry<'_>) -> Test<[Option<VifEvidence>; 1]> {
        Ok([Some(check(
            self.transport
                .peer_priority_vif(peers, self.order[0].route.link),
        )?)])
    }

    fn prepare(
        &mut self,
        peers: &Registry<'_>,
        control: Control,
        scratch: &mut [u8],
    ) -> Test<transport::ScratchFrame<transport::ControlTicket>> {
        self.prepare_direction(peers, control, Direction::Uplink, scratch)
    }

    fn prepare_direction(
        &mut self,
        peers: &Registry<'_>,
        control: Control,
        direction: Direction,
        scratch: &mut [u8],
    ) -> Test<transport::ScratchFrame<transport::ControlTicket>> {
        let vifs = self.vifs(peers)?;
        let request = Request {
            target: self.order[0].route.link,
            order: &self.order,
            direction,
            control,
            maps: Maps::StaticCurrent,
        };
        check(self.transport.prepare_peer_link_priority(
            peers,
            wireless_ath12k::peer_link_priority::Projection {
                association: &self.association,
                mapping: &mut self.mapping,
                request,
                times: &[],
            },
            &vifs,
            scratch,
        ))
    }
}

#[test]
fn peer_priority_requires_real_boot_service_and_optional_control_is_not_implied() -> Test {
    with_peer_registry(|peers| {
        let f = Fixture::new(peers, false)?;
        assert_eq!(
            f.transport.peer_priority_vif(peers, f.order[0].route.link),
            Err(transport::Error::PeerLinkPriority(
                PriorityError::Unsupported
            ))
        );
        Ok(())
    })?;
    with_peer_registry(|peers| {
        let mut f = Fixture::new(peers, true)?;
        let before = f.transport.available(f.endpoint);
        let mut scratch = [0; MAX_BYTES];
        assert!(
            f.prepare(
                peers,
                Control::Configure {
                    tuple: Some(1 << 9),
                    preferred_timeout_ms: None
                },
                &mut scratch
            )
            .is_err()
        );
        assert_eq!(f.transport.available(f.endpoint), before);
        assert_eq!(f.transport.reserved(f.endpoint), 0);
        Ok(())
    })
}

#[test]
fn peer_priority_ce_scope_retains_original_credits_and_packet_on_failure() -> Test {
    with_peer_registry(|peers| {
        let mut f = Fixture::new(peers, true)?;
        let drain = DrainFixture::new(&f, f.association.mld())?;
        let proof = drain.proof()?;
        let before = f.transport.available(f.endpoint);
        let mut scratch = [0; MAX_BYTES];
        let frame = f.prepare(peers, Control::Keep, &mut scratch)?;
        let ticket = frame.ticket();
        let size = check(u16::try_from(frame.bytes() + 8))?;
        assert_eq!(&scratch[..4], &0x48005u32.to_le_bytes());
        assert_eq!(frame.bytes(), 104);
        let reservation = frame.into_reservation();
        let credits = reservation.credits();
        let failure = f
            .transport
            .published(reservation, Some(peers))
            .err()
            .ok_or("direct publication")?;
        assert_eq!(failure.reason, transport::Error::InvalidReservation);
        let mut pending = [Some(HtcSend {
            buffer: buffer(99, size)?.ok_or("buffer")?,
            reservation: failure.reservation,
        })];
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let initialized = initialize(HTC_PIPE)?.tx.ok_or("source")?;
        let mut tx = check(Tx::new(&mut Some((
            initialized,
            backend.clone(),
            &mut slots[..],
        ))))?;
        assert!(
            tx.submit_htc(HTC_PIPE, &mut f.transport, &mut pending, Some(peers))
                .is_err()
        );
        assert!(pending[0].is_some());
        assert_eq!(f.transport.reserved(f.endpoint), credits);
        let vifs = f.vifs(peers)?;
        backend.fail(true);
        assert_eq!(
            check(f.transport.publish_peer_link_priority(
                peers,
                Publication {
                    association: &f.association,
                    mapping: &f.mapping,
                    drained: &proof
                },
                &vifs,
                ticket,
                |transport, peers| {
                    tx.submit_htc(HTC_PIPE, transport, &mut pending, Some(peers))
                }
            ))?,
            Err(IoError::Io("write"))
        );
        assert!(pending[0].is_some());
        assert_eq!(f.transport.available(f.endpoint), before - credits);
        assert_eq!(f.transport.reserved(f.endpoint), credits);
        backend.fail(false);
        assert_eq!(
            check(check(f.transport.publish_peer_link_priority(
                peers,
                Publication {
                    association: &f.association,
                    mapping: &f.mapping,
                    drained: &proof
                },
                &vifs,
                ticket,
                |transport, peers| {
                    tx.submit_htc(HTC_PIPE, transport, &mut pending, Some(peers))
                }
            ))?)?,
            1
        );
        assert!(pending[0].is_none());
        assert_eq!(f.transport.reserved(f.endpoint), 0);
        assert_eq!(f.transport.available(f.endpoint), before - credits);
        assert!(
            f.transport
                .publish_peer_link_priority(
                    peers,
                    Publication {
                        association: &f.association,
                        mapping: &f.mapping,
                        drained: &proof
                    },
                    &vifs,
                    ticket,
                    |_, _| ()
                )
                .is_err()
        );
        Ok(())
    })
}

#[test]
fn peer_priority_scope_rejects_direct_retirement_and_unrelated_ce_batch() -> Test {
    with_peer_registry(|peers| {
        let mut f = Fixture::new(peers, true)?;
        let drain = DrainFixture::new(&f, f.association.mld())?;
        let proof = drain.proof()?;
        let before = f.transport.available(f.endpoint);
        let mut scratch = [0; MAX_BYTES];
        let frame = f.prepare(peers, Control::Keep, &mut scratch)?;
        let ticket = frame.ticket();
        let size = check(u16::try_from(frame.bytes() + 8))?;
        let reservation = frame.into_reservation();
        let vifs = f.vifs(peers)?;
        let publication = Publication {
            association: &f.association,
            mapping: &f.mapping,
            drained: &proof,
        };
        let reservation = check(check(f.transport.publish_peer_link_priority(
            peers,
            publication,
            &vifs,
            ticket,
            |transport, peers| {
                let rejected = transport
                    .published(reservation, Some(peers))
                    .err()
                    .ok_or("direct scoped publication")?;
                assert_eq!(rejected.reason, transport::Error::InvalidReservation);
                let rejected = transport
                    .cancel(rejected.reservation, Some(peers))
                    .err()
                    .ok_or("direct scoped cancellation")?;
                assert_eq!(rejected.reason, transport::Error::InvalidReservation);
                Ok::<_, String>(rejected.reservation)
            },
        ))?)?;
        let echo = check(f.transport.prepare_echo())?;
        let echo_ticket = echo.ticket();
        let mut pending = [
            Some(HtcSend {
                buffer: buffer(99, size)?.ok_or("priority buffer")?,
                reservation,
            }),
            super::vdev_packet(echo, 100)?,
        ];
        let credits = f.transport.reserved(f.endpoint);
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let initialized = initialize(HTC_PIPE)?.tx.ok_or("source")?;
        let mut tx = check(Tx::new(&mut Some((
            initialized,
            backend.clone(),
            &mut slots[..],
        ))))?;
        for _ in 0..2 {
            assert_eq!(
                check(f.transport.publish_peer_link_priority(
                    peers,
                    publication,
                    &vifs,
                    ticket,
                    |transport, peers| {
                        tx.submit_htc(HTC_PIPE, transport, &mut pending, Some(peers))
                    },
                ))?,
                Err(IoError::Owner(wireless_ath12k::ce_owner::Error::Transport(
                    transport::Error::InvalidReservation,
                ))),
            );
            assert!(pending.iter().all(Option::is_some));
            assert_eq!(f.transport.reserved(f.endpoint), credits);
            assert_eq!(
                f.transport.echo_state(echo_ticket),
                wireless_ath12k::wmi_echo::State::Prepared
            );
            pending.swap(0, 1);
        }
        assert!(
            !backend
                .0
                .borrow()
                .events
                .iter()
                .any(|e| matches!(e, super::Event::Head(_)))
        );
        for send in pending.into_iter().flatten() {
            check(f.transport.cancel(send.reservation, Some(peers)))?;
        }
        assert_eq!(f.transport.reserved(f.endpoint), 0);
        assert_eq!(f.transport.available(f.endpoint), before);
        Ok(())
    })
}

#[test]
fn peer_priority_stale_mapping_or_vdev_revision_cannot_reach_the_doorbell() -> Test {
    with_peer_registry(|peers| {
        let mut f = Fixture::new(peers, true)?;
        let drain = DrainFixture::new(&f, f.association.mld())?;
        let proof = drain.proof()?;
        let before = f.transport.available(f.endpoint);
        let mut scratch = [0; MAX_BYTES];
        let frame = f.prepare(peers, Control::Keep, &mut scratch)?;
        let ticket = frame.ticket();
        let element = check(Element::new(
            Direction::Both,
            Mapping::Explicit([NonZeroU16::new(1 << 9); TIDS]),
            Width::Two,
            None,
            None,
        ))?;
        let negotiation = check(f.mapping.negotiate(1, &[element]))?;
        let vifs = f.vifs(peers)?;
        let mut invoked = false;
        assert!(
            f.transport
                .publish_peer_link_priority(
                    peers,
                    Publication {
                        association: &f.association,
                        mapping: &f.mapping,
                        drained: &proof
                    },
                    &vifs,
                    ticket,
                    |_, _| invoked = true
                )
                .is_err()
        );
        assert!(!invoked);
        check(f.transport.cancel(frame.into_reservation(), None))?;
        check(f.mapping.finish(negotiation, tid_link::Outcome::Rejected))?;
        let frame = f.prepare(peers, Control::Keep, &mut scratch)?;
        let ticket = frame.ticket();
        let target = f.order[0].route.spec.vif;
        publish_vdev(
            &mut f.transport,
            peers,
            f.endpoint,
            vdev::Command::Down(target),
        )?;
        up(&mut f.transport, peers, f.endpoint, target)?;
        let vifs = f.vifs(peers)?;
        assert!(
            f.transport
                .publish_peer_link_priority(
                    peers,
                    Publication {
                        association: &f.association,
                        mapping: &f.mapping,
                        drained: &proof
                    },
                    &vifs,
                    ticket,
                    |_, _| invoked = true
                )
                .is_err()
        );
        assert!(!invoked);
        check(f.transport.cancel(frame.into_reservation(), None))?;
        assert_eq!(f.transport.available(f.endpoint), before);
        assert_eq!(f.transport.reserved(f.endpoint), 0);
        Ok(())
    })
}

#[test]
fn peer_priority_rejects_foreign_live_scheduler_drain_with_same_peer_lifetime() -> Test {
    with_peer_registry(|peers| {
        let mut f = Fixture::new(peers, true)?;
        let mut scratch = [0; MAX_BYTES];
        let frame = f.prepare(peers, Control::Keep, &mut scratch)?;
        let ticket = frame.ticket();
        let vifs = f.vifs(peers)?;
        let original = f.association.mld();
        let mut invoked = false;
        for foreign in [
            Mld {
                interface: original.interface.saturating_add(1),
                ..original
            },
            Mld {
                local: Address::new([2, 1, 2, 3, 4, 0x51]).ok_or("local MLD")?,
                ..original
            },
            Mld {
                remote: Address::new([2, 1, 2, 3, 4, 0x52]).ok_or("remote MLD")?,
                ..original
            },
        ] {
            let drain = DrainFixture::new(&f, foreign)?;
            let proof = drain.proof()?;
            assert_eq!(proof.lifetime(), original.peer);
            assert_eq!(
                f.transport.publish_peer_link_priority(
                    peers,
                    Publication {
                        association: &f.association,
                        mapping: &f.mapping,
                        drained: &proof
                    },
                    &vifs,
                    ticket,
                    |_, _| invoked = true,
                ),
                Err(transport::Error::PeerLinkPriority(PriorityError::Identity))
            );
            assert!(!invoked);
        }
        check(f.transport.cancel(frame.into_reservation(), None))?;
        Ok(())
    })
}

#[test]
fn peer_priority_requires_original_physical_selector() -> Test {
    with_peer_registry(|peers| {
        let f = Fixture::with_selector(peers, true, 2)?;
        assert_eq!(
            f.transport.peer_priority_vif(peers, f.order[0].route.link),
            Err(transport::Error::PeerLinkPriority(PriorityError::Identity))
        );
        Ok(())
    })
}

#[test]
fn peer_priority_rejects_foreign_channel_and_reversed_local_direction() -> Test {
    with_peer_registry(|peers| {
        let mut f = Fixture::new(peers, true)?;
        let before = f.transport.available(f.endpoint);
        let mut scratch = [0; MAX_BYTES];
        assert!(
            f.prepare_direction(peers, Control::Keep, Direction::Downlink, &mut scratch)
                .is_err()
        );
        let id = f.order[0].shared;
        let (mut link, _, _) = f.association.view(id).ok_or("link")?;
        link.channel.number = 40;
        let mut topology = [None; 15];
        topology[usize::from(id.number)] = Some(link);
        f.association = check(link_reconfiguration::Authority::new(
            id.mld,
            Support {
                add: true,
                delete: true,
                timed: true,
            },
            Clock {
                domain: ONE,
                hz: ONE.saturating_add(999_999),
            },
            &topology,
        ))?;
        assert!(f.prepare(peers, Control::Keep, &mut scratch).is_err());
        assert_eq!(f.transport.reserved(f.endpoint), 0);
        assert_eq!(f.transport.available(f.endpoint), before);
        Ok(())
    })
}

#[test]
fn peer_priority_timing_observation_never_retires_original_reservation() -> Test {
    use wireless_ath12k::peer_link_priority::observation::{Record, Timing};
    with_peer_registry(|peers| {
        let mut f = Fixture::new(peers, true)?;
        let mut scratch = [0; MAX_BYTES];
        let frame = f.prepare(peers, Control::Keep, &mut scratch)?;
        let reservation = frame.into_reservation();
        let radio = f.order[0].route.spec.vif.radio;
        let vdev = f.order[0].route.spec.vif.vdev;
        let payload = [0x4800du32, 0x04e4_0008, 0, vdev]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>();
        let event = wmi_fixture::htc_event(f.endpoint, &payload)?;
        assert_eq!(
            f.transport
                .receive(super::STALE.boot, 2, &event, Some(peers)),
            Err(transport::Error::WrongBoot)
        );
        assert_eq!(
            f.transport.receive(PIPE.boot, 1, &event, Some(peers)),
            Err(transport::Error::WrongPipe)
        );
        assert_eq!(
            check(f.transport.receive(PIPE.boot, 2, &event, Some(peers)))?,
            transport::Inbound::PeerLinkObservation {
                radio,
                record: Record::Timing {
                    vdev,
                    status: Timing::SwitchTsf
                },
                poll_tx_pipe: HTC_PIPE.pipe,
            }
        );
        assert_eq!(f.transport.reserved(f.endpoint), reservation.credits());
        let rejected = f
            .transport
            .published(reservation, Some(peers))
            .err()
            .ok_or("raw publication")?;
        assert_eq!(rejected.reason, transport::Error::InvalidReservation);
        check(f.transport.cancel(rejected.reservation, None))?;
        assert_eq!(f.transport.reserved(f.endpoint), 0);
        Ok(())
    })
}

#[test]
fn sawf_and_peer_priority_cannot_nest_original_publication_authorities() -> Test {
    use super::sawf_fixture;
    use wireless_ath12k::sawf;

    with_peer_registry(|peers| {
        let mut f = Fixture::new(peers, true)?;
        let route = f.order[0].route;
        let binding = sawf::Binding {
            route,
            interface: route.spec.vif.incarnation,
            peer: route.station.generation(),
        };
        let (authority, operation) = sawf_fixture::admit(binding)?;
        let entry = sawf_fixture::entry(&authority, operation)?;
        let mut table = sawf_fixture::class_table(ONE, PIPE.boot)?;
        let consumer = check(table.attach(peers, binding, entry, sawf::Extras::default()))?;
        let class =
            check(f.transport.prepare_sawf_class(&mut table, consumer.class()))?.ok_or("class")?;
        let class_ticket = class.ticket();

        let drain = DrainFixture::new(&f, f.association.mld())?;
        let proof = drain.proof()?;
        let mut scratch = [0; MAX_BYTES];
        let frame = f.prepare(peers, Control::Keep, &mut scratch)?;
        let ticket = frame.ticket();
        let vifs = f.vifs(peers)?;
        let publication = Publication {
            association: &f.association,
            mapping: &f.mapping,
            drained: &proof,
        };
        let credits = f.transport.reserved(f.endpoint);
        let mut nested_called = false;

        // Both independently valid owners can acquire their own scope;
        // neither may enter the other scope while its original borrow lives.
        check(f.transport.publish_peer_link_priority(
            peers,
            publication,
            &vifs,
            ticket,
            |transport, _| {
                assert_eq!(
                    transport.publish_sawf_class(&mut table, class_ticket, |_| {
                        nested_called = true;
                    }),
                    Err(transport::Error::InvalidReservation)
                );
            },
        ))?;
        check(
            f.transport
                .publish_sawf_class(&mut table, class_ticket, |transport| {
                    assert_eq!(
                        transport.publish_peer_link_priority(
                            peers,
                            publication,
                            &vifs,
                            ticket,
                            |_, _| {
                                nested_called = true;
                            }
                        ),
                        Err(transport::Error::InvalidReservation)
                    );
                }),
        )?;
        assert!(!nested_called);
        assert_eq!(f.transport.reserved(f.endpoint), credits);
        assert_eq!(table.submitted(consumer), Ok(false));
        check(table.validate(class_ticket))?;
        check(f.transport.cancel(frame.into_reservation(), Some(peers)))?;
        check(
            f.transport
                .cancel_sawf_class(&mut table, class.into_reservation()),
        )?;
        assert_eq!(f.transport.reserved(f.endpoint), 0);
        Ok(())
    })
}
