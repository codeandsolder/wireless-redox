// SPDX-License-Identifier: GPL-2.0-only
//! Actual AP association and native scheduler interoperability.
use core::num::{NonZeroU8, NonZeroU16, NonZeroU64};
use wireless_ieee80211::{
    msdu::{Ethernet, EthernetHeader},
    qos::Tid,
    scatter::Span,
    sequence::Sequence,
};
use wireless_mac80211::{
    ap::{
        AccessCategories, Aid, BeaconOwner, GroupOwner,
        buffer::{Limits as PsLimits, OwnerSlot as PsOwner, PacketSlot as PsPacket, Pool},
        lifecycle::{
            AccessPoint, ApLink, Configuration, LinkId, LinkIdentity, Outcome as ApOutcome, Role,
        },
        port::Port,
        power_save::{MaxService, PowerSaveOwner, Station, StationPolicy},
    },
    runtime::tx::{
        self, ControlOptions, Error, PortPolicy, Protection, Radio, SequenceAssignment,
        SequenceSource,
        ap::{Link, Spec},
    },
    rx_security::{Algorithm, Install, Keys, Outcome, Scope},
    tx_scheduler::{
        Ac, Cancel, Completion, Limits, OwnerSlot, PacketSlot, Policy, QueueSlot, Selection,
        Traffic,
    },
};

type Test<T = ()> = Result<T, String>;
type Skb = Box<[u8]>;
type TestAp = AccessPoint<u32, u32, [Option<NonZeroU64>; 2], Vec<Option<ApLink<u32, u32>>>>;
type TestRadio = Radio<Skb, Vec<OwnerSlot>, Vec<QueueSlot>, Vec<PacketSlot<tx::Packet<Skb>>>>;
type TestPool = Pool<Skb, Vec<PsOwner>, Vec<PsPacket<Skb>>>;
type TestPeer = tx::ap::Peer<Keys<[u8; 16]>>;
const ADDRESS: [u8; 6] = [2, 0, 0, 0, 0, 1];
const AP_ADDRESS: [u8; 6] = [2, 0, 0, 0, 0, 9];
const PORT: PortPolicy = PortPolicy {
    ethertype: 0x888e,
    clear_control: true,
    protected_data: true,
};
const HOST: StationPolicy = StationPolicy {
    sleep: PowerSaveOwner::Host,
    service: PowerSaveOwner::Host,
    tim: PowerSaveOwner::Host,
};
const FIRMWARE: StationPolicy = StationPolicy {
    sleep: PowerSaveOwner::Firmware,
    service: PowerSaveOwner::Firmware,
    tim: PowerSaveOwner::Firmware,
};

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Test<T> {
    r.map_err(|e| format!("{e:?}"))
}
fn nz(n: u64) -> Test<NonZeroU64> {
    NonZeroU64::new(n).ok_or_else(|| "identity".into())
}
fn radio() -> Test<TestRadio> {
    check(Radio::new(
        nz(71)?,
        Policy {
            aql: true,
            tx_airtime: true,
            rx_airtime: true,
            threshold: 1024,
            limits: [Limits::new(512, 1024).ok_or("limit")?; 4],
            weight: NonZeroU16::new(256).ok_or("weight")?,
            active_us: 100_000,
        },
        (0..8).map(|_| OwnerSlot::default()).collect::<Vec<_>>(),
        (0..32).map(|_| QueueSlot::default()).collect::<Vec<_>>(),
        (0..64).map(|_| PacketSlot::default()).collect::<Vec<_>>(),
    ))
}
fn ap() -> Test<(TestAp, LinkIdentity)> {
    let mut ap = check(AccessPoint::new(
        nz(1)?,
        Role::Ap,
        [None; 2],
        vec![None, None],
    ))?;
    let id = check(ap.add_link(LinkId::LEGACY))?;
    let link = check(ap.link_mut(id))?;
    let ticket = check(link.start(Configuration {
        channel: 36,
        template: 1,
        dtim_period: NonZeroU8::MIN,
        beacon_owner: BeaconOwner::Host,
        group_owner: GroupOwner::Host,
    }))?;
    check(link.publish(ticket))?;
    check(link.complete(ticket, ApOutcome::Applied))?;
    Ok((ap, id))
}
fn pool() -> Test<TestPool> {
    check(Pool::new(
        nz(8)?,
        PsLimits {
            normal: 16,
            filtered: 8,
        },
        (0..2).map(|_| PsOwner::default()).collect::<Vec<_>>(),
        (0..24).map(|_| PsPacket::default()).collect::<Vec<_>>(),
    ))
}
fn peer(
    ap: &mut TestAp,
    pool: &mut TestPool,
    radio: &mut TestRadio,
    policy: StationPolicy,
) -> Test<(TestPeer, Station)> {
    peer_with_sequences(ap, pool, radio, policy, PORT, [SequenceSource::Device; 16])
}

fn peer_with_sequences(
    ap: &mut TestAp,
    pool: &mut TestPool,
    radio: &mut TestRadio,
    policy: StationPolicy,
    port_policy: PortPolicy,
    sequences: [SequenceSource; 16],
) -> Test<(TestPeer, Station)> {
    let association = check(ap.associate(check(Aid::new(1))?))?;
    let ps = check(Station::new(
        pool,
        association,
        policy,
        check(AccessCategories::new(15))?,
        MaxService::Two,
    ))?;
    let spec = Spec {
        association,
        lifetime: nz(88)?,
        address: ADDRESS,
        policy: port_policy,
        sequences,
    };
    let peer = check(radio.register_ap(
        ap,
        spec,
        Keys::new(
            Scope::Pairwise {
                peer: spec.lifetime,
            },
            false,
        ),
    ))?;
    // The logical association, not a separately supplied peer generation,
    // determines whether this registration is a duplicate.
    let duplicate = Spec {
        lifetime: nz(89)?,
        ..spec
    };
    assert!(matches!(
        radio.register_ap(
            ap,
            duplicate,
            Keys::<[u8; 16]>::new(
                Scope::Pairwise {
                    peer: duplicate.lifetime
                },
                false
            )
        ),
        Err(Error::Queue(_))
    ));
    Ok((peer, ps))
}
type TestLink<'a> =
    Link<'a, Keys<[u8; 16]>, u32, u32, [Option<NonZeroU64>; 2], Vec<Option<ApLink<u32, u32>>>>;

const fn link<'a>(
    ap: &'a TestAp,
    peer: &'a TestPeer,
    ps: &'a Station,
    port: &'a Port,
    id: LinkIdentity,
) -> TestLink<'a> {
    Link {
        ap,
        peer,
        power_save: ps,
        port,
        identity: id,
    }
}
fn packet(protocol: u16) -> Skb {
    let mut bytes = Box::new([0; 32]);
    bytes[..6].copy_from_slice(&ADDRESS);
    bytes[6..12].copy_from_slice(&AP_ADDRESS);
    bytes[12..14].copy_from_slice(&protocol.to_be_bytes());
    bytes
}
fn header(p: &Skb) -> Option<EthernetHeader> {
    Ethernet::from_wire(Span::linear(p)).ok().map(|f| f.header)
}
fn selected(radio: &mut TestRadio) -> Test<wireless_mac80211::tx_scheduler::QueueId> {
    selected_ac(radio, Ac::BestEffort)
}

fn selected_ac(radio: &mut TestRadio, ac: Ac) -> Test<wireless_mac80211::tx_scheduler::QueueId> {
    if !radio.start_round(ac) {
        return Err("no round".into());
    }
    for _ in 0..64 {
        match check(radio.next_queue(ac))? {
            Selection::Ready(q) => return Ok(q),
            Selection::Blocked => return Err("blocked".into()),
            Selection::Retry => (),
        }
    }
    Err("no selection".into())
}
fn key(peer: &mut TestPeer) -> Test {
    let mut proposed = Some([0x42; 16]);
    let mut retired = None;
    let Install::Program(op) =
        check(
            peer.keys_mut()
                .stage(0, Algorithm::Ccmp128, None, &mut proposed, &mut retired),
        )?
    else {
        return Err("program".into());
    };
    check(peer.keys_mut().finish_install(op, Outcome::Accepted))?;
    check(peer.select_key(Some(0)))
}

fn publish_clear_control(
    radio: &mut TestRadio,
    live: &TestLink<'_>,
    control: tx::Route<tx::ApSource>,
    cookie: NonZeroU64,
    now_us: u64,
) -> Test<(Skb, tx::Publication<tx::ApSource>)> {
    let skb = packet(0x888e);
    let ptr = skb.as_ptr();
    check(radio.enqueue_ap_control(
        live,
        control,
        skb,
        header,
        ControlOptions {
            no_encrypt: true,
            cookie: Some(cookie),
            now_us,
        },
    ))?;
    let q = selected(radio)?;
    assert_eq!(q, control.queue());
    let route = check(radio.selected_route(q))?;
    assert_eq!(route, control.erase());
    assert_eq!(radio.route(q), Err(Error::Stale));
    let (skb, res) = check(radio.reserve_ap(live, q, |_| 31))?.into_parts();
    assert_eq!(skb.as_ptr(), ptr);
    let pub1 = check(radio.prepare_ap(live, res))?;
    assert_eq!(pub1.protection(), Protection::Clear);
    check(radio.arm_ap_batch(
        &[pub1],
        |p| p,
        |_| {
            Ok(link(
                live.ap,
                live.peer,
                live.power_save,
                live.port,
                live.identity,
            ))
        },
    ))?;
    check(radio.return_queue(q, now_us + 1))?;
    Ok((skb, pub1))
}

fn clear_control_round(
    radio: &mut TestRadio,
    live: &TestLink<'_>,
    control: tx::Route<tx::ApSource>,
) -> Test {
    let cookie = nz(4)?;
    let (skb, pub1) = publish_clear_control(radio, live, control, cookie, 0)?;
    let done = check(radio.complete(pub1, Completion::Unmeasured, 2))?;
    assert_eq!(done.status(), Some((control.erase(), cookie, true)));
    assert!(done.ethernet().is_none());
    assert_eq!(radio.pending_us(), 0);
    drop(skb);
    Ok(())
}

#[test]
fn qos_clear_control_retries_with_the_original_host_sequence_and_cookie() -> Test {
    let (mut ap, id) = ap()?;
    let mut pool = pool()?;
    let mut radio = radio()?;
    let host_tid = Tid::NETWORK_CONTROL;
    let device_tid = Tid::new(6).ok_or("voice TID")?;
    let mut sources = [SequenceSource::Device; 16];
    sources[usize::from(host_tid.get())] = SequenceSource::Host(Sequence::new(0));
    let policy = PortPolicy {
        clear_control: false,
        ..PORT
    };
    let (mut peer, ps) =
        peer_with_sequences(&mut ap, &mut pool, &mut radio, HOST, policy, sources)?;
    let mut port = check(Port::new(peer.association(), peer.lifetime(), policy))?;
    let live = link(&ap, &peer, &ps, &port, id);
    let clear = check(radio.add_ap_queue(&live, Traffic::ControlPort(Some(host_tid))))?;
    let protected = check(radio.add_ap_queue(&live, Traffic::ControlPort(Some(device_tid))))?;
    let cookie = nz(5)?;
    check(radio.enqueue_ap_control(
        &live,
        clear,
        packet(0x888e),
        header,
        ControlOptions {
            no_encrypt: false,
            cookie: Some(cookie),
            now_us: 0,
        },
    ))?;
    let q = selected_ac(&mut radio, Ac::Voice)?;
    assert_eq!(q, clear.queue());
    let (skb, reservation) = check(radio.reserve_ap(&live, q, |_| 31))?.into_parts();
    let assigned = check(radio.assign_ap_sequences(&live, reservation, NonZeroU16::MIN))?;
    assert_eq!(assigned.at(0), Some(Sequence::new(0)));
    let publication = check(radio.prepare_ap(&live, reservation))?;
    assert_eq!(publication.protection(), Protection::Clear);
    assert_eq!(publication.sequence(), SequenceAssignment::Host(assigned));
    check(radio.arm_ap_batch(&[publication], |p| p, |_| Ok(live)))?;
    let same = check(radio.rollback_unpublished(publication))?;
    assert_eq!(
        check(radio.assign_ap_sequences(&live, same, NonZeroU16::MIN))?,
        assigned
    );
    let publication = check(radio.prepare_ap(&live, same))?;
    assert_eq!(publication.sequence(), SequenceAssignment::Host(assigned));

    key(&mut peer)?;
    check(port.authorize(peer.association(), true, peer.keys(), peer.selected_key()))?;
    let live = link(&ap, &peer, &ps, &port, id);
    assert!(
        radio
            .arm_ap_batch(&[publication], |p| p, |_| Ok(live))
            .is_err()
    );
    assert!(check(radio.cancel(same, skb, Cancel::Return, 1))?.is_some());
    check(radio.return_queue(q, 1))?;

    check(radio.enqueue_ap_control(
        &live,
        protected,
        packet(0x888e),
        header,
        ControlOptions {
            no_encrypt: false,
            cookie: Some(cookie),
            now_us: 2,
        },
    ))?;
    let q = selected_ac(&mut radio, Ac::Voice)?;
    assert_eq!(q, protected.queue());
    let (_skb, reservation) = check(radio.reserve_ap(&live, q, |_| 31))?.into_parts();
    assert!(
        radio
            .assign_ap_sequences(&live, reservation, NonZeroU16::MIN)
            .is_err()
    );
    let publication = check(radio.prepare_ap(&live, reservation))?;
    assert!(matches!(publication.protection(), Protection::Hardware(_)));
    assert_eq!(publication.sequence(), SequenceAssignment::Device);
    check(radio.arm_ap_batch(&[publication], |p| p, |_| Ok(live)))?;
    check(radio.return_queue(q, 3))?;
    let report = check(radio.complete(publication, Completion::Unmeasured, 4))?;
    assert_eq!(report.status(), Some((protected.erase(), cookie, true)));
    assert_eq!(radio.pending_us(), 0);
    Ok(())
}

#[test]
fn ap_ethernet_control_requires_local_source_while_port_is_closed() -> Test {
    let (mut ap, id) = ap()?;
    let mut pool = pool()?;
    let mut radio = radio()?;
    let (mut peer, ps) = peer(&mut ap, &mut pool, &mut radio, FIRMWARE)?;
    let mut port = check(Port::new(
        peer.association(),
        peer.lifetime(),
        peer.policy(),
    ))?;
    let live = link(&ap, &peer, &ps, &port, id);
    let control = check(radio.add_ap_queue(&live, Traffic::ControlPort(None)))?;
    let data = check(radio.add_ap_queue(&live, Traffic::NonQos))?;
    let foreign = [2, 0, 0, 0, 0, 10];
    let mut forwarded = packet(PORT.ethertype);
    forwarded[6..12].copy_from_slice(&foreign);
    let original = forwarded.as_ptr();
    let rejected = radio
        .enqueue_ap(&live, control, forwarded, header, AP_ADDRESS, 0)
        .err()
        .ok_or("closed port accepted a non-local source")?;
    assert_eq!(rejected.reason, Error::Admission);
    assert_eq!(rejected.packet.as_ptr(), original);

    key(&mut peer)?;
    check(port.authorize(peer.association(), true, peer.keys(), peer.selected_key()))?;
    let live = link(&ap, &peer, &ps, &port, id);
    let mut bridged_data = packet(0x0800);
    bridged_data[6..12].copy_from_slice(&foreign);
    check(radio.enqueue_ap(&live, data, bridged_data, header, AP_ADDRESS, 1))?;
    let q = selected(&mut radio)?;
    assert_eq!(q, data.queue());
    let (skb, ticket) = check(radio.reserve_ap(&live, q, |_| 31))?.into_parts();
    assert!(matches!(
        check(radio.prepare_ap(&live, ticket))?.protection(),
        Protection::Hardware(_)
    ));
    check(radio.cancel(ticket, skb, Cancel::Return, 2))?;
    check(radio.return_queue(q, 2))?;

    check(radio.enqueue_ap(&live, control, rejected.packet, header, AP_ADDRESS, 3))?;
    let q = selected(&mut radio)?;
    let (skb, ticket) = check(radio.reserve_ap(&live, q, |_| 31))?.into_parts();
    let attempt = check(radio.prepare_ap(&live, ticket))?;
    assert_eq!(skb.as_ptr(), original);
    port.close();
    let live = link(&ap, &peer, &ps, &port, id);
    assert_eq!(radio.validate_ap(&live, &attempt), Err(Error::Admission));
    assert!(check(radio.cancel(ticket, skb, Cancel::Requeue, 4))?.is_none());
    check(radio.return_queue(q, 4))?;
    check(radio.enqueue_ap(
        &live,
        control,
        packet(PORT.ethertype),
        header,
        AP_ADDRESS,
        5,
    ))?;
    let q = selected(&mut radio)?;
    let (skb, ticket) = check(radio.reserve_ap(&live, q, |_| 31))?.into_parts();
    assert_eq!(skb.as_ptr(), original);
    assert_eq!(
        radio.prepare_ap(&live, ticket).err(),
        Some(Error::Admission)
    );
    let dropped = check(radio.cancel(ticket, skb, Cancel::Return, 6))?.ok_or("returned skb")?;
    assert_eq!(
        dropped.retire().1.ethernet(),
        Some((control.erase(), false))
    );
    check(radio.return_queue(q, 6))?;

    let q = selected(&mut radio)?;
    let (skb, ticket) = check(radio.reserve_ap(&live, q, |_| 31))?.into_parts();
    assert_eq!(header(&skb).ok_or("control header")?.source, AP_ADDRESS);
    assert_eq!(
        check(radio.prepare_ap(&live, ticket))?.protection(),
        Protection::Clear
    );
    check(radio.cancel(ticket, skb, Cancel::Return, 7))?;
    check(radio.return_queue(q, 7))?;
    Ok(())
}

#[test]
fn ap_control_then_keyed_data_with_sleep_and_revocation_between_mapping_and_doorbell() -> Test {
    let (mut ap, id) = ap()?;
    let mut pool = pool()?;
    let mut radio = radio()?;
    let (mut peer, mut ps) = peer(&mut ap, &mut pool, &mut radio, HOST)?;
    let mut port = check(Port::new(
        peer.association(),
        peer.lifetime(),
        peer.policy(),
    ))?;
    let l = link(&ap, &peer, &ps, &port, id);
    let data = check(radio.add_ap_queue(&l, Traffic::NonQos))?;
    let control = check(radio.add_ap_queue(&l, Traffic::ControlPort(None)))?;
    let rejected = radio
        .enqueue_ap(&l, data, packet(0x800), header, AP_ADDRESS, 0)
        .err()
        .ok_or("closed port accepted")?;
    assert_eq!(rejected.reason, Error::Admission);
    assert_eq!(
        port.authorize(peer.association(), true, peer.keys(), peer.selected_key()),
        Err(Error::Protection)
    );
    clear_control_round(&mut radio, &link(&ap, &peer, &ps, &port, id), control)?;
    key(&mut peer)?;
    check(port.authorize(peer.association(), true, peer.keys(), peer.selected_key()))?;
    let original = rejected.packet;
    let ptr = original.as_ptr();
    check(radio.enqueue_ap(
        &link(&ap, &peer, &ps, &port, id),
        data,
        original,
        header,
        AP_ADDRESS,
        3,
    ))?;
    let q = selected(&mut radio)?;
    let (skb, res) =
        check(radio.reserve_ap(&link(&ap, &peer, &ps, &port, id), q, |_| 31))?.into_parts();
    let pub2 = check(radio.prepare_ap(&link(&ap, &peer, &ps, &port, id), res))?;
    assert!(matches!(pub2.protection(), Protection::Hardware(_)));
    check(ps.set_asleep(peer.association(), PowerSaveOwner::Host, true))?;
    assert!(
        radio
            .arm_ap_batch(&[pub2], |p| p, |_| Ok(link(&ap, &peer, &ps, &port, id)))
            .is_err()
    );
    check(radio.synchronize_ap(&link(&ap, &peer, &ps, &port, id), data, 4))?;
    assert!(check(radio.cancel(res, skb, Cancel::Requeue, 4))?.is_none());
    check(radio.return_queue(q, 4))?;
    assert_eq!(radio.pending_us(), 0);
    check(ps.set_asleep(peer.association(), PowerSaveOwner::Host, false))?;
    check(radio.synchronize_ap(&link(&ap, &peer, &ps, &port, id), data, 5))?;
    let q = selected(&mut radio)?;
    let (skb, res) =
        check(radio.reserve_ap(&link(&ap, &peer, &ps, &port, id), q, |_| 31))?.into_parts();
    assert_eq!(skb.as_ptr(), ptr);
    let pub3 = check(radio.prepare_ap(&link(&ap, &peer, &ps, &port, id), res))?;
    check(port.authorize(peer.association(), false, peer.keys(), peer.selected_key()))?;
    assert_eq!(
        radio.arm_ap_batch(&[pub3], |p| p, |_| Ok(link(&ap, &peer, &ps, &port, id))),
        Err(Error::Admission)
    );
    check(port.authorize(peer.association(), true, peer.keys(), peer.selected_key()))?;
    check(radio.arm_ap_batch(&[pub3], |p| p, |_| Ok(link(&ap, &peer, &ps, &port, id))))?;
    check(radio.return_queue(q, 6))?;
    check(radio.close_ap(&mut peer))?;
    assert!(!radio.drained());
    assert!(radio.retire_ap_queue(&peer, data.queue()).is_err());
    let terminal = check(radio.discard_after_fence(pub3))?;
    assert_eq!(terminal.ethernet(), Some((data.erase(), false)));
    assert_eq!(radio.pending_us(), 0);
    drop(skb);
    check(radio.retire_ap_queue(&peer, data.queue()))?;
    check(radio.retire_ap_queue(&peer, control.queue()))?;
    let association = peer.association();
    let mut peer = Some(peer);
    let keys = check(radio.retire_ap(&mut peer))?;
    assert!(radio.drained());
    assert!(peer.is_none());
    assert!(keys.epoch(0).is_some());
    check(ps.close(&mut pool))?;
    check(ps.retire(&mut pool))?;
    check(ap.disassociate(association))?;
    Ok(())
}

#[test]
fn firmware_sleep_owner_accepts_original_unicast_but_not_foreign_destinations() -> Test {
    let (mut ap, id) = ap()?;
    let mut pool = pool()?;
    let mut radio = radio()?;
    let (mut peer, mut ps) = peer(&mut ap, &mut pool, &mut radio, FIRMWARE)?;
    let mut port = check(Port::new(
        peer.association(),
        peer.lifetime(),
        peer.policy(),
    ))?;
    key(&mut peer)?;
    check(port.authorize(peer.association(), true, peer.keys(), peer.selected_key()))?;
    check(ps.set_asleep(peer.association(), PowerSaveOwner::Firmware, true))?;
    let l = link(&ap, &peer, &ps, &port, id);
    let route = check(radio.add_ap_queue(&l, Traffic::NonQos))?;
    let mut wrong = packet(0x800);
    wrong[5] = 77;
    let ptr = wrong.as_ptr();
    let rejected = radio
        .enqueue_ap(&l, route, wrong, header, AP_ADDRESS, 0)
        .err()
        .ok_or("foreign destination accepted")?;
    assert_eq!(rejected.reason, Error::Protocol);
    assert_eq!(rejected.packet.as_ptr(), ptr);
    check(radio.enqueue_ap(&l, route, packet(0x800), header, AP_ADDRESS, 0))?;
    let q = selected(&mut radio)?;
    let (skb, res) = check(radio.reserve_ap(&l, q, |_| 31))?.into_parts();
    let p = check(radio.prepare_ap(&l, res))?;
    check(radio.arm_ap_batch(&[p], |p| p, |_| Ok(link(&ap, &peer, &ps, &port, id))))?;
    check(radio.return_queue(q, 1))?;
    check(radio.complete(p, Completion::Unmeasured, 2))?;
    drop(skb);
    assert_eq!(radio.pending_us(), 0);
    Ok(())
}

#[test]
fn pairwise_install_waits_for_the_published_eapol_completion() -> Test {
    use wireless_mac80211::{
        runtime::tx::queues::LinkQueues,
        tx_scheduler::{PriorityInput, Wmm},
    };

    let (mut ap, id) = ap()?;
    let mut pool = pool()?;
    let mut radio = radio()?;
    let (peer, ps) = peer(&mut ap, &mut pool, &mut radio, FIRMWARE)?;
    let port = check(Port::new(
        peer.association(),
        peer.lifetime(),
        peer.policy(),
    ))?;
    let live = link(&ap, &peer, &ps, &port, id);
    let mut queues = check(LinkQueues::new_ap(&live, false, vec![None; 2]))?;
    check(queues.populate_ap(&mut radio, &live))?;
    let control = check(queues.select(true, PriorityInput::Default, Wmm::default(), None))?;
    let (first, old) = publish_clear_control(&mut radio, &live, control, nz(4)?, 0)?;
    let done = check(radio.complete(old, Completion::Unmeasured, 2))?;
    assert_eq!(done.status(), Some((control.erase(), nz(4)?, true)));
    drop(first);

    let cookie = nz(5)?;
    let (pending, current) = publish_clear_control(&mut radio, &live, control, cookie, 3)?;
    let pause = check(radio.pause_ap(&peer))?;
    // The software FIFO is empty, but the device still owns message 3.
    assert!(check(queues.drain_paused_ap(&mut radio, &peer, pause))?.is_none());
    assert!(!check(radio.ap_pause_drained(&peer, pause))?);
    assert!(radio.complete(old, Completion::Unmeasured, 5).is_err());
    assert!(!check(radio.ap_pause_drained(&peer, pause))?);
    let done = check(radio.complete(current, Completion::Unmeasured, 6))?;
    assert_eq!(done.status(), Some((control.erase(), cookie, true)));
    drop(pending);
    assert!(radio.complete(current, Completion::Unmeasured, 7).is_err());
    assert!(check(radio.ap_pause_drained(&peer, pause))?);
    check(radio.resume_ap(&peer, pause, 8))?;
    assert!(queues.contains(control));
    Ok(())
}

#[test]
fn pairwise_install_drains_only_the_current_pause_and_preserves_ap_queues() -> Test {
    use wireless_mac80211::{
        runtime::tx::queues::LinkQueues,
        tx_scheduler::{PriorityInput, Wmm},
    };

    for (qos, count) in [(true, 16), (false, 2)] {
        let (mut ap, id) = ap()?;
        let mut pool = pool()?;
        let mut radio = radio()?;
        let (mut peer, ps) = peer(&mut ap, &mut pool, &mut radio, FIRMWARE)?;
        let mut port = check(Port::new(
            peer.association(),
            peer.lifetime(),
            peer.policy(),
        ))?;
        let l = link(&ap, &peer, &ps, &port, id);
        let mut queues = check(LinkQueues::new_ap(&l, qos, vec![None; count]))?;
        check(queues.populate_ap(&mut radio, &l))?;
        let control = check(queues.select(true, PriorityInput::Default, Wmm::default(), None))?;
        let data = check(queues.select(false, PriorityInput::Default, Wmm::default(), None))?;

        // The usual first PTK install has no packets left to drain.
        let first = check(radio.pause_ap(&peer))?;
        assert!(matches!(
            queues.drain_ap(&mut radio, &peer),
            Err(Error::Admission)
        ));
        assert!(check(queues.drain_paused_ap(&mut radio, &peer, first))?.is_none());
        check(radio.resume_ap(&peer, first, 1))?;

        let skb = packet(0x888e);
        let pointer = skb.as_ptr();
        let cookie = nz(5)?;
        check(radio.enqueue_ap_control(
            &l,
            control,
            skb,
            header,
            ControlOptions {
                no_encrypt: true,
                cookie: Some(cookie),
                now_us: 2,
            },
        ))?;
        let second = check(radio.pause_ap(&peer))?;
        assert!(!check(radio.ap_pause_drained(&peer, second))?);
        assert!(queues.drain_paused_ap(&mut radio, &peer, first).is_err());
        assert!(queues.retire_ap(&mut radio, &peer).is_err());
        let drained = check(queues.drain_paused_ap(&mut radio, &peer, second))?
            .ok_or("lost pending control packet")?;
        let (returned, terminal) = drained.retire();
        assert_eq!(returned.as_ptr(), pointer);
        assert_eq!(terminal.status(), Some((control.erase(), cookie, false)));
        assert!(check(radio.ap_pause_drained(&peer, second))?);

        key(&mut peer)?;
        check(radio.resume_ap(&peer, second, 3))?;
        check(port.authorize(peer.association(), true, peer.keys(), peer.selected_key()))?;
        assert!(queues.contains(control) && queues.contains(data));
        check(radio.enqueue_ap(
            &link(&ap, &peer, &ps, &port, id),
            data,
            packet(0x800),
            header,
            AP_ADDRESS,
            4,
        ))?;
        assert!(queues.drain_paused_ap(&mut radio, &peer, second).is_err());
        check(queues.close(&mut radio))?;
        assert!(queues.drain_paused_ap(&mut radio, &peer, second).is_err());
        let drained = check(queues.drain_ap(&mut radio, &peer))?.ok_or("lost post-key data")?;
        assert_eq!(drained.retire().1.ethernet(), Some((data.erase(), false)));
    }
    Ok(())
}

#[test]
fn ap_link_queue_index_preserves_classification_and_drains_exact_owners() -> Test {
    use wireless_mac80211::{
        runtime::tx::queues::LinkQueues,
        tx_scheduler::{PriorityInput, Wmm},
    };
    let (mut ap, id) = ap()?;
    let mut pool = pool()?;
    let mut radio = radio()?;
    let (mut peer, ps) = peer(&mut ap, &mut pool, &mut radio, HOST)?;
    let mut port = check(Port::new(
        peer.association(),
        peer.lifetime(),
        peer.policy(),
    ))?;
    key(&mut peer)?;
    check(port.authorize(peer.association(), true, peer.keys(), peer.selected_key()))?;
    let l = link(&ap, &peer, &ps, &port, id);
    let mut queues = check(LinkQueues::new_ap(&l, true, vec![None; 16]))?;
    check(queues.populate_ap(&mut radio, &l))?;
    check(queues.populate_ap(&mut radio, &l))?;
    let data = check(queues.select(false, PriorityInput::Dscp(46), Wmm::default(), None))?;
    let control = check(queues.select(true, PriorityInput::Default, Wmm::default(), None))?;
    assert_eq!(
        data.traffic(),
        Traffic::Data(wireless_ieee80211::qos::Tid::new(6).ok_or("tid")?)
    );
    assert!(matches!(control.traffic(), Traffic::ControlPort(_)));
    assert!(queues.contains(data));
    let owner = packet(0x800);
    let pointer = owner.as_ptr();
    check(radio.enqueue_ap(&l, data, owner, header, AP_ADDRESS, 0))?;
    check(queues.close(&mut radio))?;
    assert!(!queues.contains(data));
    assert!(queues.retains(data));
    assert!(queues.retains(control));
    assert!(queues.retire_ap(&mut radio, &peer).is_err());
    let drained = check(queues.drain_ap(&mut radio, &peer))?.ok_or("drained skb")?;
    let (returned, terminal) = drained.retire();
    assert_eq!(returned.as_ptr(), pointer);
    assert_eq!(terminal.ethernet(), Some((data.erase(), false)));
    assert!(terminal.status().is_none());
    assert!(check(queues.drain_ap(&mut radio, &peer))?.is_none());
    check(queues.retire_ap(&mut radio, &peer))?;
    assert!(!queues.retains(data));
    assert!(!queues.retains(control));
    check(radio.close_ap(&mut peer))?;
    let _keys = check(radio.retire_ap(&mut Some(peer)))?;
    Ok(())
}

#[test]
fn scheduler_cannot_borrow_a_foreign_controlled_port() -> Test {
    let (mut ap, id) = ap()?;
    let mut pool = pool()?;
    let mut radio = radio()?;
    let (mut peer, ps) = peer(&mut ap, &mut pool, &mut radio, HOST)?;
    key(&mut peer)?;
    let mut port = check(Port::new(
        peer.association(),
        peer.lifetime(),
        peer.policy(),
    ))?;
    check(port.authorize(peer.association(), true, peer.keys(), peer.selected_key()))?;
    let l = link(&ap, &peer, &ps, &port, id);
    let route = check(radio.add_ap_queue(&l, Traffic::NonQos))?;
    let wrong_scope = check(Port::new(peer.association(), nz(123)?, peer.policy()))?;
    let wrong_policy = check(Port::new(
        peer.association(),
        peer.lifetime(),
        PortPolicy {
            protected_data: false,
            ..peer.policy()
        },
    ))?;
    let other = check(ap.associate(check(Aid::new(2))?))?;
    let wrong_association = check(Port::new(other, peer.lifetime(), peer.policy()))?;
    for foreign in [&wrong_scope, &wrong_policy, &wrong_association] {
        let l = link(&ap, &peer, &ps, foreign, id);
        let skb = packet(0x800);
        let ptr = skb.as_ptr();
        let rejection = radio
            .enqueue_ap(&l, route, skb, header, AP_ADDRESS, 0)
            .err()
            .ok_or("foreign port accepted")?;
        assert_eq!(rejection.reason, Error::Stale);
        assert_eq!(rejection.packet.as_ptr(), ptr);
        assert_eq!(l.receive_policy(), Err(Error::Stale));
    }
    let l = link(&ap, &peer, &ps, &port, id);
    check(radio.enqueue_ap(&l, route, packet(0x800), header, AP_ADDRESS, 0))?;
    let q = selected(&mut radio)?;
    let (skb, receipt) = check(radio.reserve_ap(&l, q, |_| 31))?.into_parts();
    let publication = check(radio.prepare_ap(&l, receipt))?;
    assert_eq!(
        radio.arm_ap_batch(
            &[publication],
            |p| p,
            |_| Ok(link(&ap, &peer, &ps, &wrong_association, id))
        ),
        Err(Error::Stale)
    );
    check(radio.arm_ap_batch(&[publication], |p| p, |_| Ok(l)))?;
    check(radio.return_queue(q, 1))?;
    check(radio.complete(publication, Completion::Unmeasured, 2))?;
    drop(skb);
    Ok(())
}

#[test]
fn allocated_ap_key_authority_retains_the_original_table_through_retirement() -> Test {
    use wireless_mac80211::runtime::tx::key::{KeyAuthority, KeyStorage};
    let (mut ap, _) = ap()?;
    let association = check(ap.associate(check(Aid::new(1))?))?;
    let mut radio = radio()?;
    let lifetime = nz(88)?;
    let table = Box::new(Keys::new(Scope::Pairwise { peer: lifetime }, false));
    let address = core::ptr::from_ref(table.as_ref());
    let mut peer = check(radio.register_ap(
        &ap,
        Spec {
            association,
            lifetime,
            address: ADDRESS,
            policy: PORT,
            sequences: [SequenceSource::Device; 16],
        },
        KeyStorage::new(table),
    ))?;
    assert_eq!(core::ptr::from_ref(&**peer.keys()), address);
    let mut material = Some([7u8; 16]);
    let Install::Program(operation) =
        check(
            peer.keys_mut()
                .stage(0, Algorithm::Ccmp128, None, &mut material, &mut None),
        )?
    else {
        return Err("missing original key operation".into());
    };
    assert!(!KeyAuthority::available(peer.keys()));
    check(peer.keys_mut().finish_install(operation, Outcome::Accepted))?;
    let epoch = KeyAuthority::epoch(peer.keys(), 0).ok_or("missing epoch")?;
    check(peer.select_key(Some(0)))?;
    assert_eq!(peer.selected_key(), Some(epoch));
    check(radio.close_ap(&mut peer))?;
    let table = check(radio.retire_ap(&mut Some(peer)))?.into_storage();
    assert_eq!(core::ptr::from_ref(table.as_ref()), address);
    assert_eq!(table.epoch(0), Some(epoch));
    Ok(())
}

fn firmware_ap() -> Test<(TestAp, LinkIdentity)> {
    let (mut ap, id) = ap()?;
    let native = check(ap.link_mut(id))?;
    let stop = check(native.stop())?;
    check(native.publish(stop))?;
    check(native.complete(stop, ApOutcome::Applied))?;
    let start = check(native.start(Configuration {
        channel: 36,
        template: 1,
        dtim_period: NonZeroU8::MIN,
        beacon_owner: BeaconOwner::Firmware,
        group_owner: GroupOwner::Firmware,
    }))?;
    check(native.publish(start))?;
    check(native.complete(start, ApOutcome::Applied))?;
    Ok((ap, id))
}

fn rotate_gtk_while_mapped(
    radio: &mut TestRadio,
    group: &tx::group::Group,
    native: &ApLink<u32, u32>,
    keys: &mut Keys<[u8; 16]>,
    selected_key: Option<wireless_mac80211::rx_security::KeyEpoch>,
    publication: &tx::Publication<tx::GroupSource>,
) -> Test {
    use tx::group;
    // A real key installation during private mapping cannot arm the old
    // publication even when its old key is still live during GTK overlap.
    let mut new_material = Some([9u8; 16]);
    let Install::Program(op) =
        check(keys.stage(2, Algorithm::Ccmp128, None, &mut new_material, &mut None))?
    else {
        return Err("rotation programming".into());
    };
    let pending = group::Link {
        group,
        ap: native,
        keys: &*keys,
        selected: selected_key,
    };
    assert_eq!(
        radio.arm_group(&pending, publication),
        Err(Error::Protection)
    );
    check(keys.finish_install(op, Outcome::Accepted))?;
    let rotated = group::Link {
        group,
        ap: native,
        keys: &*keys,
        selected: keys.epoch(2),
    };
    assert_eq!(
        radio.arm_group(&rotated, publication),
        Err(Error::PublicationChanged)
    );
    let foreign = Keys::<[u8; 16]>::new(
        Scope::Group {
            peer: group.source().peer,
            link: nz(101)?,
        },
        false,
    );
    let foreign = group::Link {
        keys: &foreign,
        ..rotated
    };
    assert_eq!(
        radio.arm_group(&foreign, publication),
        Err(Error::Protection)
    );
    Ok(())
}

fn group_requires_original_gtk(
    radio: &mut TestRadio,
    group: &tx::group::Group,
    native: &ApLink<u32, u32>,
    keys: &mut Keys<[u8; 16]>,
) -> Test<(Skb, *const u8)> {
    use tx::group;
    let mut original = packet(0x0800);
    original[..6].fill(0xff);
    let pointer = original.as_ptr();
    let rejection = radio
        .enqueue_group(
            &group::Link {
                group,
                ap: native,
                keys: &*keys,
                selected: None,
            },
            original,
            header,
            0,
        )
        .err()
        .ok_or("unencrypted group accepted")?;
    assert_eq!(rejection.reason, Error::Protection);
    assert_eq!(rejection.packet.as_ptr(), pointer);
    let mut material = Some([7u8; 16]);
    let Install::Program(op) =
        check(keys.stage(1, Algorithm::Ccmp128, None, &mut material, &mut None))?
    else {
        return Err("group programming".into());
    };
    check(keys.finish_install(op, Outcome::Accepted))?;
    Ok((rejection.packet, pointer))
}

fn drain_unpublished_group_while_published_remains(
    radio: &mut TestRadio,
    group: &mut tx::group::Group,
    queued_ptr: *const u8,
) -> Test {
    let route = group.route().ok_or("group route")?;
    check(radio.close_group(group))?;
    assert!(radio.retire_group(group).is_err());
    let (returned, terminal) = check(radio.drain_group(group))?
        .ok_or("queued group owner")?
        .retire();
    assert_eq!(returned.as_ptr(), queued_ptr);
    assert_eq!(terminal.ethernet(), Some((route.erase(), false)));
    assert!(terminal.status().is_none());
    assert!(check(radio.drain_group(group))?.is_none());
    // CPU drainage cannot stand in for the already-published owner.
    assert!(radio.retire_group(group).is_err());
    Ok(())
}

#[test]
fn paused_group_keeps_only_unreserved_packets_across_gtk_installation() -> Test {
    use wireless_mac80211::runtime::tx::{GroupSource, group};
    let (mut ap, id) = firmware_ap()?;
    let native = check(ap.link_mut(id))?;
    let source = GroupSource {
        link: id,
        peer: nz(99)?,
        key_link: nz(100)?,
    };
    let mut radio = radio()?;
    let mut group = check(radio.register_group(native, source, PORT.ethertype, true))?;
    check(radio.populate_group(&mut group))?;
    let mut keys = Keys::new(
        Scope::Group {
            peer: source.peer,
            link: source.key_link,
        },
        false,
    );
    let (original, pointer) = group_requires_original_gtk(&mut radio, &group, native, &mut keys)?;
    let live = group::Link {
        group: &group,
        ap: native,
        keys: &keys,
        selected: keys.epoch(1),
    };
    check(radio.enqueue_group(&live, original, header, 1))?;
    let pause = check(radio.pause_group(&group))?;
    assert!(!check(radio.group_pause_drained(&group, pause))?);
    assert!(check(radio.group_pause_quiescent(&group, pause))?);
    let mut material = Some([8u8; 16]);
    let Install::Program(op) =
        check(keys.stage(2, Algorithm::Ccmp128, None, &mut material, &mut None))?
    else {
        return Err("group rotation".into());
    };
    check(keys.finish_install(op, Outcome::Accepted))?;
    check(radio.resume_group(&group, pause, 2))?;
    let rotated = group::Link {
        group: &group,
        ap: native,
        keys: &keys,
        selected: keys.epoch(2),
    };
    let queue = selected(&mut radio)?;
    let (packet, reservation) = check(radio.reserve_group(&rotated, queue, |_| 0))?.into_parts();
    assert_eq!(packet.as_ptr(), pointer);
    let publication = check(radio.prepare_group(&rotated, reservation))?;
    assert_eq!(
        publication.protection(),
        Protection::Hardware(keys.epoch(2).ok_or("rotated key")?)
    );
    check(radio.arm_group(&rotated, &publication))?;
    check(radio.return_queue(queue, 3))?;
    let pause = check(radio.pause_group(&group))?;
    assert!(!check(radio.group_pause_quiescent(&group, pause))?);
    check(radio.complete(publication.erase(), Completion::Unmeasured, 4))?;
    assert!(check(radio.group_pause_drained(&group, pause))?);
    check(radio.resume_group(&group, pause, 5))?;
    check(radio.close_group(&mut group))?;
    check(radio.retire_group(&mut group))?;
    Ok(())
}

#[test]
fn firmware_group_uses_self_link_and_original_gtk_through_terminal() -> Test {
    use wireless_mac80211::runtime::tx::{GroupSource, group};
    let (mut ap, id) = firmware_ap()?;
    let native = check(ap.link_mut(id))?;
    let source = GroupSource {
        link: id,
        peer: nz(99)?,
        key_link: nz(100)?,
    };
    let mut radio = radio()?;
    let mut group = check(radio.register_group(native, source, PORT.ethertype, true))?;
    assert!(matches!(
        radio.register_group(native, source, PORT.ethertype, true),
        Err(Error::Queue(_))
    ));
    check(radio.populate_group(&mut group))?;
    let route = group.route().ok_or("group route")?;
    let mut keys = Keys::new(
        Scope::Group {
            peer: source.peer,
            link: source.key_link,
        },
        false,
    );
    let (original, pointer) = group_requires_original_gtk(&mut radio, &group, native, &mut keys)?;
    let selected_key = keys.epoch(1);
    let live = group::Link {
        group: &group,
        ap: native,
        keys: &keys,
        selected: selected_key,
    };
    let wrong = radio
        .enqueue_group(&live, packet(0x0800), header, 1)
        .err()
        .ok_or("unicast accepted")?;
    assert_eq!(wrong.reason, Error::Protocol);
    check(radio.enqueue_group(&live, original, header, 1))?;
    let q = selected(&mut radio)?;
    assert_eq!(check(radio.selected_route(q))?, route.erase());
    let (p, reservation) = check(radio.reserve_group(&live, q, |_| 100))?.into_parts();
    assert_eq!(p.as_ptr(), pointer);
    let publication = check(radio.prepare_group(&live, reservation))?;
    assert_eq!(
        publication.protection(),
        Protection::Hardware(selected_key.ok_or("key")?)
    );
    let unavailable = group::Link {
        selected: None,
        ..live
    };
    assert_eq!(
        radio.arm_group(&unavailable, &publication),
        Err(Error::Protection)
    );
    rotate_gtk_while_mapped(
        &mut radio,
        &group,
        native,
        &mut keys,
        selected_key,
        &publication,
    )?;
    let rotated = group::Link {
        group: &group,
        ap: native,
        keys: &keys,
        selected: keys.epoch(2),
    };
    check(radio.return_queue(q, 2))?;
    let old = publication;
    assert!(check(radio.cancel(reservation, p, Cancel::Requeue, 3))?.is_none());
    let q = selected(&mut radio)?;
    let (p, reservation) = check(radio.reserve_group(&rotated, q, |_| 100))?.into_parts();
    assert_eq!(p.as_ptr(), pointer);
    assert!(radio.arm_group(&rotated, &old).is_err());
    let publication = check(radio.prepare_group(&rotated, reservation))?;
    assert_ne!(publication, old);
    assert_eq!(
        publication.protection(),
        Protection::Hardware(keys.epoch(2).ok_or("rotated key")?)
    );
    check(radio.arm_group(&rotated, &publication))?;
    check(radio.return_queue(q, 4))?;
    let mut queued = packet(0x0800);
    queued[..6].fill(0xff);
    let queued_ptr = queued.as_ptr();
    check(radio.enqueue_group(&rotated, queued, header, 4))?;
    drain_unpublished_group_while_published_remains(&mut radio, &mut group, queued_ptr)?;
    let terminal = check(radio.complete(publication.erase(), Completion::Unmeasured, 5))?;
    assert_eq!(terminal.ethernet(), Some((route.erase(), true)));
    assert!(terminal.status().is_none());
    assert!(
        radio
            .complete(publication.erase(), Completion::Unmeasured, 6)
            .is_err()
    );
    check(radio.retire_group(&mut group))?;
    assert_eq!(radio.pending_us(), 0);
    Ok(())
}

#[test]
fn firmware_group_cannot_survive_ap_restart_or_bypass_host_dtim() -> Test {
    use wireless_mac80211::runtime::tx::{GroupSource, group};
    let (mut ap, id) = ap()?;
    let native = check(ap.link_mut(id))?;
    let source = GroupSource {
        link: id,
        peer: nz(99)?,
        key_link: nz(100)?,
    };
    let mut radio = radio()?;
    assert!(matches!(
        radio.register_group(native, source, PORT.ethertype, false),
        Err(Error::Admission)
    ));
    let config = || Configuration {
        channel: 36,
        template: 1,
        dtim_period: NonZeroU8::MIN,
        beacon_owner: BeaconOwner::Firmware,
        group_owner: GroupOwner::Firmware,
    };
    let stop = check(native.stop())?;
    check(native.publish(stop))?;
    check(native.complete(stop, ApOutcome::Applied))?;
    let start = check(native.start(config()))?;
    check(native.publish(start))?;
    check(native.complete(start, ApOutcome::Applied))?;
    let mut group = check(radio.register_group(native, source, PORT.ethertype, false))?;
    check(radio.populate_group(&mut group))?;
    let keys = Keys::<[u8; 16]>::new(
        Scope::Group {
            peer: source.peer,
            link: source.key_link,
        },
        false,
    );
    let mut original = packet(0x0800);
    original[..6].fill(0xff);
    let live = group::Link {
        group: &group,
        ap: native,
        keys: &keys,
        selected: None,
    };
    check(radio.enqueue_group(&live, original, header, 0))?;
    let q = selected(&mut radio)?;
    let (p, reservation) = check(radio.reserve_group(&live, q, |_| 1))?.into_parts();
    let publication = check(radio.prepare_group(&live, reservation))?;
    assert_eq!(publication.protection(), Protection::Clear);
    let stop = check(native.stop())?;
    check(native.publish(stop))?;
    check(native.complete(stop, ApOutcome::Applied))?;
    let start = check(native.start(config()))?;
    check(native.publish(start))?;
    check(native.complete(start, ApOutcome::Applied))?;
    let restarted = group::Link {
        group: &group,
        ap: native,
        keys: &keys,
        selected: None,
    };
    assert_eq!(radio.arm_group(&restarted, &publication), Err(Error::Stale));
    check(radio.return_queue(q, 1))?;
    check(radio.close_group(&mut group))?;
    let original =
        check(radio.cancel(reservation.erase(), p, Cancel::Return, 2))?.ok_or("lost original")?;
    let (_, terminal) = original.retire();
    assert_eq!(
        terminal.ethernet(),
        Some((publication.route().erase(), false))
    );
    check(radio.retire_group(&mut group))?;
    let mut fresh = check(radio.register_group(native, source, PORT.ethertype, false))?;
    check(radio.populate_group(&mut fresh))?;
    assert_ne!(fresh.route(), Some(publication.route()));
    check(radio.close_group(&mut fresh))?;
    check(radio.retire_group(&mut fresh))?;
    Ok(())
}
