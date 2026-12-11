// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU8, NonZeroU16, NonZeroU64};
use wireless_ath12k::{
    htt::PeerMap,
    peer::{
        Generations, LinkSlot, LinkSpec, MLD_COUNT, Mode, Registry, Resolved, StationSlot,
        WireEvent,
    },
    transport::{BootIdentity, Radio, VifTarget},
    ul_ofdma::{
        Admission, Error, Feedback, Ingress, Phase, Publication, RateCodes, Request, Route, Rx, Su,
        Transaction, Trigger, User,
    },
    wmi::{Message, Services},
    wmi_assoc::{Association, MAX_BYTES},
    wmi_peer::{Address, Event, Kind},
    wmi_vdev,
};
use wireless_ieee80211::phy::{Bandwidth, Ru};
use wireless_mac80211::{
    telemetry::{Clock, Scope, Stamp},
    tx_mode::{BasicRu, Channel, Identity, Part, Placement},
    tx_scheduler::Ac,
};

const ONE: NonZeroU64 = NonZeroU64::MIN;
const BOOT: BootIdentity = BootIdentity {
    device: ONE,
    generation: ONE,
};
const VIF: VifTarget = VifTarget {
    radio: Radio {
        boot: BOOT,
        firmware_pdev: 0,
    },
    vdev: 7,
    incarnation: ONE,
};
const ROUTE: Route = Route {
    vif: VIF,
    identity: Identity {
        device: ONE,
        radio: ONE,
        interface: ONE,
        channel: ONE,
        chains: ONE,
        geometry: ONE,
        policy: ONE,
    },
    channel: Channel {
        width: Bandwidth::M80,
        primary: 0,
        punctured: 0,
    },
};
const A: [u8; 6] = [2, 1, 2, 3, 4, 5];
const B: [u8; 6] = [2, 1, 2, 3, 4, 6];
const C: [u8; 6] = [2, 1, 2, 3, 4, 7];
const FIRST: [Part; 1] = [Part {
    size: BasicRu::R242,
    ordinal: 0,
}];
const SECOND: [Part; 1] = [Part {
    size: BasicRu::R242,
    ordinal: 1,
}];
const CLOCK: Clock = Clock {
    domain: ONE,
    hz: NonZeroU64::MIN.saturating_add(999_999_999),
};

fn services() -> Result<Services, wireless_ath12k::wmi::Error> {
    let mut result = Services::default();
    let mut base = [0; 128];
    base[96] = 4;
    result.add_base(&base)?;
    // Extended bitmap beginning at service 256, service 368 is word 3 bit 16.
    let bytes = wire(&[3, 0x0010_0010, 0, 0, 0, 0x1_0000]);
    result.service_available(Message::parse(&bytes)?)?;
    Ok(result)
}

fn wire(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

fn associated(
    table: &mut Registry<'_>,
    address: [u8; 6],
    peer: u16,
) -> Result<Resolved, wireless_ath12k::peer::Error> {
    let station = table.create_station(address, Mode::Single)?;
    let link = table.create_link(
        station,
        LinkSpec {
            device: 0,
            pdev: 0,
            hardware_link: 0,
            logical_link: 0,
            ieee_link: 0,
            vif: VIF,
            address,
        },
    )?;
    let create = table
        .prepare_create(link, Kind::Default, &mut [0; 36])?
        .ticket();
    table.publication(create)?.commit();
    table.map_link(
        0,
        BOOT,
        PeerMap {
            vdev: 7,
            address,
            peer,
            hardware: None,
        },
    )?;
    let assoc = table
        .prepare_associate(
            link,
            &Association {
                nss: 1,
                new_assoc: true,
                ..Association::default()
            },
            &mut [0; MAX_BYTES],
        )?
        .ticket();
    table.publication(assoc)?.commit();
    table.receive(
        BOOT,
        WireEvent::Wmi(Event::Associated(Address {
            vdev: 7,
            peer: address,
        })),
    )?;
    table.activate(link)?;
    table.live_link(link)
}

fn with_peers(
    test: impl FnOnce(&mut Registry<'_>, [Resolved; 2]) -> Result<(), Box<dyn std::error::Error>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut generations = Generations::default();
    let mut stations = [StationSlot::default(); 4];
    let mut links = [LinkSlot::default(); 8];
    let mut by_link = vec![None; 1024];
    let mut by_mld = [None; MLD_COUNT];
    let mut boots = [None; wireless_ath12k::platform_lifecycle::MAX_DEVICES];
    boots[0] = Some(BOOT);
    let mut table = Registry::new(
        &mut generations,
        boots,
        1024,
        &mut stations,
        &mut links,
        &mut by_link,
        &mut by_mld,
    )
    .map_err(|e| format!("{e:?}"))?;
    let peers = [
        associated(&mut table, A, 42).map_err(|e| format!("{e:?}"))?,
        associated(&mut table, B, 43).map_err(|e| format!("{e:?}"))?,
    ];
    test(&mut table, peers)
}

fn users(peers: [Resolved; 2]) -> [User<'static>; 2] {
    core::array::from_fn(|i| User {
        peer: peers[i],
        scope: Scope {
            device: ONE,
            radio: ONE,
            interface: Some(ONE),
            link: Some(ONE),
            peer: Some(ONE.saturating_add(i as u64)),
        },
        placement: Placement::Ru {
            shape: Ru::R242,
            parts: if i == 0 { &FIRST } else { &SECOND },
        },
        admission: Admission::Qualified,
        rates: RateCodes {
            mcs: 1 << 9,
            nss: 1 << 2,
        },
    })
}

const SU: Su = Su {
    count: NonZeroU8::MIN.saturating_add(2),
    length: NonZeroU16::MIN.saturating_add(1022),
    mcs: 9,
    nss_code: 2,
    target_rssi: -65,
};
const fn request<'a>(users: &'a [User<'a>], trigger: Trigger) -> Request<'a> {
    Request {
        route: ROUTE,
        generation: ONE,
        role: wmi_vdev::Kind::Ap,
        admission: Admission::Qualified,
        ac: Ac::Voice,
        trigger,
        users,
        timeout_ns: ONE.saturating_add(99),
    }
}
const fn stamp(ticks: u64) -> Stamp {
    Stamp {
        clock: CLOCK,
        ticks,
    }
}
const fn ingress(ticks: u64) -> Ingress {
    Ingress {
        route: ROUTE,
        generation: ONE,
        stamp: stamp(ticks),
    }
}

fn feedback(current: u32, remaining: u32, status: u32) -> Result<Feedback, Error> {
    let bytes = wire(&[
        0x4d001,
        0x048e_0018,
        7,
        0,
        current,
        remaining,
        0,
        status,
        0x0013_0008,
        0x0302_0102,
        0x0504,
    ]);
    Feedback::parse(Message::parse(&bytes).map_err(|_| Error::Wire)?)
}
fn rx_words(address: [u8; 6], count: usize) -> Vec<u32> {
    let [mac0, mac1, mac2, mac3, mac4, mac5] = address;
    let mut words = vec![
        0x4d002,
        0x0496_0010,
        7,
        0xffff_ffc4,
        2,
        2,
        0x0012_0000 | u32::try_from(count * 48).unwrap_or_default(),
    ];
    for _ in 0..count {
        words.extend_from_slice(&[
            0x0495_002c,
            u32::from_le_bytes([mac0, mac1, mac2, mac3]),
            u32::from_le_bytes([mac4, mac5, 0, 0]),
            0x891,
            0xffff_ffc0,
            0xffff_ffbf,
            0xffff_ffbe,
            0xffff_ffbd,
            0xffff_ffbc,
            0xffff_ffbb,
            0xffff_ffba,
            0xffff_ffb9,
        ]);
    }
    words
}
fn rx(address: [u8; 6]) -> Result<Rx, Error> {
    let bytes = wire(&rx_words(address, 1));
    Rx::parse(Message::parse(&bytes).map_err(|_| Error::Wire)?)
}

fn reserve(
    request: Request<'_>,
    services: &Services,
    registry: &Registry<'_>,
) -> Result<Transaction, Error> {
    let mut transaction = Transaction::EMPTY;
    transaction.reserve(request, services, registry)?;
    Ok(transaction)
}

#[test]
fn exact_commands() -> Result<(), Box<dyn std::error::Error>> {
    let caps = services().map_err(|e| format!("{e:?}"))?;
    with_peers(|table, peers| {
        let users = users(peers);
        let su = request(&users[..1], Trigger::Su(SU));
        let mut txn = reserve(su, &caps, table).map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            txn.arm(su, &caps, table),
            Ok(wire(&[
                0x4d001,
                0x048c_0024,
                7,
                0x0302_0102,
                0x0504,
                3,
                3,
                1023,
                9,
                2,
                0xffff_ffbf
            ])
            .as_slice())
        );
        let mu = request(&users, Trigger::Mu);
        let mut txn = reserve(mu, &caps, table).map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            txn.arm(mu, &caps, table),
            Ok(wire(&[
                0x4d002,
                0x048d_0008,
                7,
                3,
                0x0013_0010,
                0x0302_0102,
                0x0504,
                0x0302_0102,
                0x0604
            ])
            .as_slice())
        );
        Ok(())
    })
}

#[test]
fn rejects_unqualified_admission() -> Result<(), Box<dyn std::error::Error>> {
    let caps = services().map_err(|e| format!("{e:?}"))?;
    with_peers(|table, peers| {
        let users = users(peers);
        let su = request(&users[..1], Trigger::Su(SU));
        let mu = request(&users, Trigger::Mu);
        assert_eq!(
            reserve(mu, &Services::default(), table).err(),
            Some(Error::Unsupported)
        );
        assert_eq!(
            reserve(
                Request {
                    role: wmi_vdev::Kind::Station,
                    ..mu
                },
                &caps,
                table
            )
            .err(),
            Some(Error::Unsupported)
        );
        assert_eq!(
            reserve(
                Request {
                    admission: Admission::Blocked,
                    ..mu
                },
                &caps,
                table
            )
            .err(),
            Some(Error::Admission)
        );
        assert_eq!(
            reserve(
                Request {
                    trigger: Trigger::Su(SU),
                    ..mu
                },
                &caps,
                table
            )
            .err(),
            Some(Error::Geometry)
        );
        let overlap = [
            users[0],
            User {
                placement: users[0].placement,
                ..users[1]
            },
        ];
        assert_eq!(
            reserve(request(&overlap, Trigger::Mu), &caps, table).err(),
            Some(Error::Geometry)
        );
        let mut route = ROUTE;
        route.channel.punctured = 2;
        assert_eq!(
            reserve(Request { route, ..mu }, &caps, table).err(),
            Some(Error::Geometry)
        );
        assert_eq!(
            reserve(
                Request {
                    trigger: Trigger::Su(Su { mcs: 8, ..SU }),
                    ..su
                },
                &caps,
                table
            )
            .err(),
            Some(Error::Geometry)
        );
        let duplicate = [users[0]; 2];
        assert_eq!(
            reserve(request(&duplicate, Trigger::Mu), &caps, table).err(),
            Some(Error::Identity)
        );
        Ok(())
    })
}

#[test]
fn independent_rx_wire_and_bounds() -> Result<(), Box<dyn std::error::Error>> {
    let event = rx(A).map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        (
            event.vdev,
            event.combined_rssi,
            event.response_type,
            event.width
        ),
        (7, -60, 2, 2)
    );
    let peer = event.peers().next().ok_or("missing RX peer")?;
    assert_eq!(peer.address, A);
    assert!(peer.data());
    assert_eq!((peer.mcs(), peer.nss(), peer.gi_ltf()), (8, 2, 2));
    assert_eq!(peer.rssi, [-64, -65, -66, -67, -68, -69, -70, -71]);
    for count in [4, 5] {
        let mut words = rx_words(A, count);
        for (index, record) in words[7..].as_chunks_mut::<12>().0.iter_mut().enumerate() {
            record[2] = 0x0504 + (u32::try_from(index)? << 8);
        }
        let bytes = wire(&words);
        let parsed = Rx::parse(Message::parse(&bytes).map_err(|e| format!("{e:?}"))?);
        if count == 4 {
            assert_eq!(parsed.map(|value| value.peers().count()), Ok(4));
        } else {
            assert_eq!(parsed, Err(Error::Wire));
        }
    }
    for count in [0, 2] {
        let bytes = wire(&rx_words(A, count));
        assert_eq!(
            Rx::parse(Message::parse(&bytes).map_err(|e| format!("{e:?}"))?),
            Err(Error::Wire)
        );
    }
    Ok(())
}

#[test]
fn progress_and_rx_are_independent_and_fenced() -> Result<(), Box<dyn std::error::Error>> {
    let caps = services().map_err(|e| format!("{e:?}"))?;
    with_peers(|table, peers| {
        let users = users(peers);
        let req = request(&users[..1], Trigger::Su(SU));
        let mut txn = reserve(req, &caps, table).map_err(|e| format!("{e:?}"))?;
        let first = feedback(1, 2, 0).map_err(|e| format!("{e:?}"))?;
        let done = feedback(3, 0, 1).map_err(|e| format!("{e:?}"))?;
        let report = rx(A).map_err(|e| format!("{e:?}"))?;
        let wrong = rx(C).map_err(|e| format!("{e:?}"))?;
        assert_eq!(txn.feedback(ingress(11), first, table), Err(Error::Phase));
        assert_eq!(
            txn.arm(
                Request {
                    ac: Ac::Video,
                    ..req
                },
                &caps,
                table
            ),
            Err(Error::Identity)
        );
        txn.arm(req, &caps, table).map_err(|e| format!("{e:?}"))?;
        assert_eq!(txn.publication(Publication::Sent, stamp(10)), Ok(()));
        assert_eq!(txn.rx(ingress(11), wrong, table), Err(Error::Identity));
        assert_eq!(
            txn.feedback(
                Ingress {
                    generation: ONE.saturating_add(1),
                    ..ingress(12)
                },
                first,
                table
            ),
            Err(Error::Identity)
        );
        let obs = txn
            .feedback(ingress(12), first, table)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(obs.latency_ns, 2);
        assert_eq!(
            txn.feedback(ingress(13), first, table),
            Err(Error::Progress)
        );
        assert_eq!(txn.rx(ingress(11), report, table), Err(Error::Clock));
        assert_eq!(txn.fenced(ROUTE, ONE), Err(Error::Phase));
        assert_eq!(
            txn.feedback(ingress(20), done, table)
                .map(|obs| obs.event.status),
            Ok(1)
        );
        assert_eq!(txn.phase(), Phase::FeedbackEnded);
        assert_eq!(
            txn.rx(ingress(21), report, table).map(|obs| obs.latency_ns),
            Ok(11)
        );
        assert_eq!(txn.rx(ingress(111), report, table), Err(Error::Expired));
        assert_eq!(txn.phase(), Phase::Drain);
        assert_eq!(txn.fenced(ROUTE, ONE), Ok(()));
        assert_eq!(txn.rx(ingress(22), report, table), Err(Error::Phase));
        Ok(())
    })
}

#[test]
fn reassociation_and_unknown_publication_do_not_reuse_admission()
-> Result<(), Box<dyn std::error::Error>> {
    let caps = services().map_err(|e| format!("{e:?}"))?;
    with_peers(|table, peers| {
        let users = users(peers);
        let req = request(&users[..1], Trigger::Su(SU));
        let mut txn = reserve(req, &caps, table).map_err(|e| format!("{e:?}"))?;
        txn.arm(req, &caps, table).map_err(|e| format!("{e:?}"))?;
        assert_eq!(txn.publication(Publication::Unknown, stamp(10)), Ok(()));
        assert_eq!(txn.phase(), Phase::Drain);
        let report = rx(A).map_err(|e| format!("{e:?}"))?;
        assert_eq!(txn.rx(ingress(11), report, table), Err(Error::Phase));
        assert_eq!(txn.fenced(ROUTE, ONE), Ok(()));
        let mut txn = reserve(req, &caps, table).map_err(|e| format!("{e:?}"))?;
        table
            .begin_delete(peers[0].link)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(txn.arm(req, &caps, table), Err(Error::Identity));
        Ok(())
    })
}

fn mu_feedback(remaining: u32, address: [u8; 6]) -> Result<Feedback, Error> {
    let [mac0, mac1, mac2, mac3, mac4, mac5] = address;
    let bytes = wire(&[
        0x4d001,
        0x048e_0018,
        7,
        1,
        0,
        0,
        remaining,
        0,
        0x0013_0008,
        u32::from_le_bytes([mac0, mac1, mac2, mac3]),
        u32::from_le_bytes([mac4, mac5, 0, 0]),
    ]);
    Feedback::parse(Message::parse(&bytes).map_err(|_| Error::Wire)?)
}

#[test]
fn mu_progress_does_not_release_peer_or_ingress_ownership() -> Result<(), Box<dyn std::error::Error>>
{
    let caps = services().map_err(|e| format!("{e:?}"))?;
    with_peers(|table, peers| {
        let users = users(peers);
        let req = request(&users, Trigger::Mu);
        let mut txn = reserve(req, &caps, table).map_err(|e| format!("{e:?}"))?;
        txn.arm(req, &caps, table).map_err(|e| format!("{e:?}"))?;
        assert_eq!(txn.publication(Publication::Sent, stamp(10)), Ok(()));
        let event =
            |remaining, address| mu_feedback(remaining, address).map_err(|e| format!("{e:?}"));
        assert_eq!(
            txn.feedback(ingress(11), event(3, A)?, table),
            Err(Error::Progress)
        );
        assert_eq!(
            txn.feedback(ingress(11), event(1, C)?, table),
            Err(Error::Identity)
        );
        assert_eq!(
            txn.feedback(ingress(12), event(1, A)?, table)
                .map(|obs| obs.event.remaining_mu),
            Ok(1)
        );
        assert_eq!(
            txn.feedback(ingress(13), event(2, B)?, table),
            Err(Error::Progress)
        );
        assert_eq!(
            txn.feedback(ingress(14), event(0, B)?, table)
                .map(|obs| obs.event.remaining_mu),
            Ok(0)
        );
        assert_eq!(txn.phase(), Phase::FeedbackEnded);
        let report = rx(B).map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            txn.rx(ingress(15), report, table).map(|obs| obs.latency_ns),
            Ok(5)
        );
        assert_eq!(
            txn.rx(ingress(16), report, table).map(|obs| obs.latency_ns),
            Ok(6)
        );
        assert_eq!(
            txn.fenced(ROUTE, ONE.saturating_add(1)),
            Err(Error::Identity)
        );
        assert_eq!(txn.fenced(ROUTE, ONE), Ok(()));
        assert_eq!(txn.phase(), Phase::Retired);
        Ok(())
    })
}

#[test]
fn silent_deadline_and_prepublication_cancellation_preserve_correct_fence()
-> Result<(), Box<dyn std::error::Error>> {
    let caps = services().map_err(|e| format!("{e:?}"))?;
    with_peers(|table, peers| {
        let users = users(peers);
        let req = request(&users[..1], Trigger::Su(SU));
        let new_transaction = || reserve(req, &caps, table).map_err(|e| format!("{e:?}"));
        let mut reserved = new_transaction()?;
        reserved.drain();
        assert_eq!(reserved.phase(), Phase::Retired);
        assert_eq!(reserved.arm(req, &caps, table), Err(Error::Phase));

        let mut armed = new_transaction()?;
        armed.arm(req, &caps, table).map_err(|e| format!("{e:?}"))?;
        armed.drain();
        assert_eq!(armed.phase(), Phase::Drain);
        assert_eq!(armed.fenced(ROUTE, ONE), Ok(()));

        let mut not_sent = new_transaction()?;
        not_sent
            .arm(req, &caps, table)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            not_sent.publication(Publication::NotSent, stamp(10)),
            Ok(())
        );
        assert_eq!(not_sent.phase(), Phase::Retired);

        let mut active = new_transaction()?;
        active
            .arm(req, &caps, table)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(active.publication(Publication::Sent, stamp(10)), Ok(()));
        assert_eq!(active.expire(stamp(9)), Err(Error::Clock));
        assert_eq!(
            active.expire(Stamp {
                clock: Clock {
                    domain: ONE.saturating_add(1),
                    ..CLOCK
                },
                ticks: 111
            }),
            Err(Error::Clock)
        );
        assert_eq!(active.expire(stamp(110)), Ok(false));
        assert_eq!(active.phase(), Phase::Active);
        assert_eq!(active.expire(stamp(111)), Ok(true));
        assert_eq!(active.phase(), Phase::Drain);
        let report = rx(A).map_err(|e| format!("{e:?}"))?;
        assert_eq!(active.rx(ingress(112), report, table), Err(Error::Phase));
        assert_eq!(active.fenced(ROUTE, ONE), Ok(()));
        Ok(())
    })
}

#[test]
fn retained_transaction_slot_cannot_replace_unfenced_work_or_reuse_generation()
-> Result<(), Box<dyn std::error::Error>> {
    let caps = services().map_err(|e| format!("{e:?}"))?;
    with_peers(|table, peers| {
        let users = users(peers);
        let req = request(&users, Trigger::Mu);
        let mut txn = Transaction::EMPTY;
        let overlapping = [
            users[0],
            User {
                placement: users[0].placement,
                ..users[1]
            },
        ];
        assert_eq!(
            txn.reserve(request(&overlapping, Trigger::Mu), &caps, table),
            Err(Error::Geometry)
        );
        assert_eq!(txn.phase(), Phase::Retired);
        txn.reserve(req, &caps, table)
            .map_err(|e| format!("{e:?}"))?;
        let next = Request {
            generation: ONE.saturating_add(1),
            ..req
        };
        assert_eq!(txn.reserve(next, &caps, table), Err(Error::Phase));
        txn.arm(req, &caps, table).map_err(|e| format!("{e:?}"))?;
        assert_eq!(txn.publication(Publication::Unknown, stamp(10)), Ok(()));
        assert_eq!(txn.reserve(next, &caps, table), Err(Error::Phase));
        assert_eq!(txn.fenced(ROUTE, ONE), Ok(()));
        assert_eq!(txn.reserve(req, &caps, table), Err(Error::Identity));
        txn.reserve(next, &caps, table)
            .map_err(|e| format!("{e:?}"))?;
        txn.arm(next, &caps, table).map_err(|e| format!("{e:?}"))?;
        assert_eq!(txn.publication(Publication::Sent, stamp(20)), Ok(()));
        let event = mu_feedback(1, A).map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            txn.feedback(ingress(21), event, table),
            Err(Error::Identity)
        );
        assert_eq!(
            txn.feedback(
                Ingress {
                    generation: next.generation,
                    ..ingress(21)
                },
                event,
                table
            )
            .map(|obs| obs.latency_ns),
            Ok(1)
        );
        Ok(())
    })
}

fn reassociate(
    table: &mut Registry<'_>,
    peer: Resolved,
) -> Result<(), wireless_ath12k::peer::Error> {
    let prepared = table.prepare_associate(
        peer.link,
        &Association {
            nss: 1,
            new_assoc: false,
            ..Association::default()
        },
        &mut [0; MAX_BYTES],
    )?;
    table.publication(prepared.ticket())?.commit();
    table.receive(
        peer.boot,
        WireEvent::Wmi(Event::Associated(Address {
            vdev: peer.spec.vif.vdev,
            peer: peer.spec.address,
        })),
    )?;
    Ok(())
}

#[test]
fn completed_reassociation_invalidates_reserved_and_active_trigger_peer_revisions()
-> Result<(), Box<dyn std::error::Error>> {
    let caps = services().map_err(|e| format!("{e:?}"))?;
    with_peers(|table, peers| {
        let users = users(peers);
        let req = request(&users[..1], Trigger::Su(SU));
        let mut txn = reserve(req, &caps, table).map_err(|e| format!("{e:?}"))?;
        reassociate(table, peers[0]).map_err(|e| format!("{e:?}"))?;
        assert_eq!(table.live_link(peers[0].link), Ok(peers[0]));
        assert_eq!(table.associated(peers[0].link), Ok(true));
        assert_eq!(txn.arm(req, &caps, table), Err(Error::Identity));
        txn.drain();
        let next = Request {
            generation: ONE.saturating_add(1),
            ..req
        };
        txn.reserve(next, &caps, table)
            .map_err(|e| format!("{e:?}"))?;
        txn.arm(next, &caps, table).map_err(|e| format!("{e:?}"))?;
        assert_eq!(txn.publication(Publication::Sent, stamp(20)), Ok(()));
        reassociate(table, peers[0]).map_err(|e| format!("{e:?}"))?;
        assert_eq!(table.live_link(peers[0].link), Ok(peers[0]));
        let report = rx(A).map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            txn.rx(
                Ingress {
                    generation: next.generation,
                    ..ingress(21)
                },
                report,
                table
            ),
            Err(Error::Identity)
        );
        assert_eq!(txn.phase(), Phase::Drain);
        assert_eq!(txn.fenced(ROUTE, next.generation), Ok(()));
        Ok(())
    })
}

#[test]
fn arm_preserves_full_reserved_admission_not_only_encoded_command()
-> Result<(), Box<dyn std::error::Error>> {
    let caps = services().map_err(|e| format!("{e:?}"))?;
    with_peers(|table, peers| {
        let users = users(peers);
        let original = request(&users, Trigger::Mu);
        let mut txn = reserve(original, &caps, table).map_err(|e| format!("{e:?}"))?;
        // MU firmware bytes omit host-qualified rate and RU admission.
        let mut changed_rates = users;
        changed_rates[0].rates.mcs ^= 1;
        let mut changed_footprint = users;
        changed_footprint[0].placement = users[1].placement;
        changed_footprint[1].placement = users[0].placement;
        let reordered = [users[1], users[0]];
        for changed in [
            &changed_rates[..],
            &changed_footprint,
            &reordered,
            &users[..1],
        ] {
            let alternative = request(changed, Trigger::Mu);
            assert!(reserve(alternative, &caps, table).is_ok());
            assert_eq!(txn.arm(alternative, &caps, table), Err(Error::Identity));
            assert_eq!(txn.phase(), Phase::Reserved);
        }
        // A changed first member must not hide the second member's
        // actual loss of admission, even though no wire field changed.
        let mut blocked = changed_rates;
        blocked[1].admission = Admission::Blocked;
        assert_eq!(
            txn.arm(request(&blocked, Trigger::Mu), &caps, table),
            Err(Error::Admission)
        );
        assert_eq!(txn.phase(), Phase::Reserved);
        txn.arm(original, &caps, table)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(txn.phase(), Phase::Armed);
        Ok(())
    })
}
