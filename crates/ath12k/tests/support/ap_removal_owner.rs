// SPDX-License-Identifier: GPL-2.0-only
//! Drive AP-local inventory, beacon lifetime, VDEV and CE ownership.
use super::{
    Backend, HTC_PIPE, PIPE, buffer, check, initialize, regulatory_fixture, vdev_create,
    vdev_response, vdev_runtime, vdev_start, with_peer_registry, wmi_fixture,
};
use core::num::{NonZeroU8, NonZeroU32, NonZeroU64};
use wireless_ath12k::{
    ce_owner::{self, IoError, OwnerSlot, Tx},
    dynamic_link::{
        Error as LinkError, MAX_REMOVAL_BYTES, REMOVE_CMD,
        ap_removal::{ApRemovalRoute, ApRemovalStamp, ApRemovalTicket},
        group_probe::GroupProbe,
    },
    htc::Endpoint,
    platform_lifecycle::{Inventory, MAX_DEVICES},
    transport::{self, Error, Inbound, Transport, VifTarget},
    vdev::{Command, Phase},
    wmi::MessageId,
    wmi_beacon::Template,
    wmi_vdev::{MultiLink, StartKind, Up},
};
use wireless_cfg80211::inventory::{
    self as inv,
    capability::{Common, Role},
};
use wireless_mac80211::ap::{
    BeaconOwner, BeaconTemplate, GroupOwner,
    lifecycle::{
        AccessPoint, ApLink, Configuration, LinkId, LinkIdentity, Outcome, Role as ApRole,
    },
};

type Test<T = ()> = Result<T, String>;
type Registry<'a> = inv::Registry<'a, inv::Profile<'static>>;
type Ap = AccessPoint<(), (), [Option<NonZeroU64>; 0], Vec<Option<ApLink<(), ()>>>>;
const NS: NonZeroU64 = NonZeroU64::MIN;
const MLD: [u8; 6] = [2, 1, 1, 1, 1, 1];
const AP_RADIO: inv::Radio<'static> = inv::Radio {
    id: NS,
    common: Common {
        roles: Role::Ap.bit(),
        features: 0,
        extended: [0; 4],
        mlo_roles: Role::Ap.bit(),
        max_links: 2,
        netns: true,
    },
    frequencies: &[inv::FrequencyRange {
        low: 5_150_000,
        high: 5_250_000,
    }],
    combinations: &[],
};
const PROFILE: inv::Profile<'static> = inv::Profile {
    radios: &[
        AP_RADIO,
        inv::Radio {
            id: NS.saturating_add(1),
            ..AP_RADIO
        },
    ],
    software_roles: 0,
    combinations: &[],
};

#[derive(Clone, Copy)]
struct Binding {
    inventory: inv::LinkId,
    native: LinkIdentity,
    target: VifTarget,
}

const fn local(number: u8) -> [u8; 6] {
    [2, 1, 2, 3, 4, number + 5]
}
const fn ie(number: u8) -> [u8; 11] {
    [255, 9, 107, 2, 0, 1, 0, 3, number, 0, 1]
}
fn send(
    transport: &mut Transport,
    reservation: transport::Reservation,
    peers: Option<&mut wireless_ath12k::peer::Registry<'_>>,
) -> Test {
    let endpoint = reservation.header().endpoint;
    let credits = reservation.credits();
    check(transport.published(reservation, peers))?;
    regulatory_fixture::credits_on(
        transport,
        transport.radio_ready().ok_or("radio")?.radio().boot,
        endpoint,
        credits,
    )
}
fn beacon(head: &[u8], target: VifTarget) -> Test<Template<'_>> {
    let frame = check(BeaconTemplate::new(head, &[0, 3, 97, 112, 49]))?;
    check(Template::new(target, frame, &[5, 4, 0, 2, 0, 0]))
}
fn head(address: [u8; 6]) -> [u8; 36] {
    let mut head = [0; 36];
    head[0] = 0x80;
    head[4..10].fill(255);
    head[10..16].copy_from_slice(&address);
    head[16..22].copy_from_slice(&address);
    head[32] = 100;
    head
}
fn start_vdev(
    transport: &mut Transport,
    endpoint: Endpoint,
    target: VifTarget,
    number: u8,
) -> Test {
    let Command::Start(mut start) = vdev_start(target) else {
        return Err("start fixture".into());
    };
    start.kind = StartKind::Initial {
        ssid: b"native",
        hidden: false,
        pmf: true,
        multi_link: Some(MultiLink {
            association_link: number == 0,
            multicast_link: false,
            link_add: false,
            partners: &[],
        }),
    };
    let frame = check(transport.prepare_vdev(Command::Start(start), None))?;
    send(transport, frame.into_reservation(), None)?;
    let event = vdev_response(
        endpoint,
        MessageId::VDEV_STARTED,
        40,
        &[target.vdev, 0, 0, 0, 3, 0, 42, 2, 2, 24],
    )?;
    check(transport.receive(target.radio.boot, 2, &event, None))?;
    let head = head(local(number));
    let frame = check(transport.prepare_beacon(beacon(&head, target)?, &mut [0; 128]))?;
    send(transport, frame.into_reservation(), None)?;
    let frame = check(transport.prepare_vdev(
        Command::Up(Up {
            target,
            aid: 0,
            bssid: local(number),
            non_transmitting: None,
        }),
        None,
    ))?;
    send(transport, frame.into_reservation(), None)
}
fn setup_vdev(transport: &mut Transport, endpoint: Endpoint, number: u8) -> Test<VifTarget> {
    let target = check(transport.allocate_vdev())?;
    let Command::Create(mut create) = vdev_create(target) else {
        return Err("create fixture".into());
    };
    create.address = local(number);
    create.mld = Some(MLD);
    let frame = check(transport.prepare_vdev(Command::Create(create), None))?;
    send(transport, frame.into_reservation(), None)?;
    start_vdev(transport, endpoint, target, number)?;
    Ok(target)
}
fn start_ap(ap: &mut ApLink<(), ()>, owner: BeaconOwner) -> Test {
    let ticket = check(ap.start(Configuration {
        channel: (),
        template: (),
        dtim_period: NonZeroU8::new(2).ok_or("period")?,
        beacon_owner: owner,
        group_owner: GroupOwner::Firmware,
    }))?;
    check(ap.publish(ticket))?;
    check(ap.complete(ticket, Outcome::Applied))?;
    Ok(())
}
fn with_ap(
    test: impl FnOnce(
        &mut Transport,
        Endpoint,
        &mut Registry<'_>,
        &mut Ap,
        [Binding; 2],
        &mut GroupProbe,
    ) -> Test,
) -> Test {
    let (mut transport, endpoint) = vdev_runtime()?;
    let targets = [
        setup_vdev(&mut transport, endpoint, 0)?,
        setup_vdev(&mut transport, endpoint, 1)?,
    ];
    let mut boots = [None; MAX_DEVICES];
    boots[0] = Some(PIPE.boot);
    let mut group = GroupProbe::new(&check(Inventory::new(&boots))?);
    with_ap_inventory(targets, [NS; 2], |registry, ap, bindings| {
        test(&mut transport, endpoint, registry, ap, bindings, &mut group)
    })
}

fn with_ap_inventory(
    targets: [VifTarget; 2],
    radios: [NonZeroU64; 2],
    test: impl FnOnce(&mut Registry<'_>, &mut Ap, [Binding; 2]) -> Test,
) -> Test {
    let mut inventory = check(inv::Authority::new(
        inv::Generations::default(),
        vec![None],
        vec![None],
        vec![None, None],
    ))?;
    let mut registry = inventory.registry();
    let wiphy = check(registry.reserve_wiphy(NS, PROFILE))?;
    check(registry.publish_wiphy(wiphy))?;
    let interface = check(registry.reserve_interface(
        wiphy,
        inv::InterfaceRegistration {
            role: Role::Ap,
            address: MLD,
            radio: NS,
        },
    ))?;
    check(registry.bind_ifindex(NS, interface, NonZeroU32::MIN))?;
    check(registry.publish_interface(interface))?;
    let activation = check(registry.start(interface))?;
    // No client station slots exist; the local AP operation must not need one.
    let mut ap = check(AccessPoint::new(
        interface.wire(),
        ApRole::Ap,
        [],
        vec![None, None],
    ))?;
    let mut bindings = Vec::new();
    for number in [0, 1] {
        let inventory = check(registry.reserve_link(
            activation,
            inv::LinkSpec {
                number: inv::LinkNumber::Mld(number),
                radio: radios[usize::from(number)],
                address: local(number),
                channel: None,
                beacon_interval: Some(100),
            },
        ))?;
        check(registry.publish_link(inventory))?;
        let native = check(ap.add_link(check(LinkId::new(number))?))?;
        start_ap(check(ap.link_mut(native))?, BeaconOwner::Firmware)?;
        bindings.push(Binding {
            inventory,
            native,
            target: targets[usize::from(number)],
        });
    }
    check(registry.publish_start(activation))?;
    test(
        &mut registry,
        &mut ap,
        bindings.try_into().map_err(|_| "bindings")?,
    )
}
fn route<'a>(
    registry: &'a Registry<'_>,
    ap: &'a Ap,
    binding: Binding,
    snapshot: &'a wireless_ath12k::vdev::Snapshot,
) -> Test<ApRemovalRoute<'a>> {
    check(ApRemovalRoute::resolve(
        registry,
        NS,
        binding.inventory,
        check(ap.link(binding.native))?,
        snapshot,
    ))
}
fn countdown(endpoint: Endpoint, target: VifTarget, count: u16) -> Test<Vec<u8>> {
    let mut payload = vec![4, 0x80, 4, 0, 4, 0, 0x63, 4];
    payload.extend_from_slice(&target.vdev.to_le_bytes());
    payload.extend_from_slice(&[20, 0, 0x62, 4]);
    for value in [
        u32::from(count),
        0x1234_5678,
        0x90ab_cdef,
        0x1122_3344,
        0x5566_7788,
    ] {
        payload.extend_from_slice(&value.to_le_bytes());
    }
    wmi_fixture::htc_event(endpoint, &payload)
}
fn pending(
    frame: transport::ScratchFrame<ApRemovalTicket>,
) -> Test<Option<ce_owner::HtcSend<u32>>> {
    let len = check(u16::try_from(frame.bytes() + 8))?;
    Ok(Some(ce_owner::HtcSend {
        buffer: buffer(99, len)?.ok_or("buffer")?,
        reservation: frame.into_reservation(),
    }))
}

#[test]
fn ap_removal_reserves_each_local_vdev_without_any_client_peer() -> Test {
    with_ap(
        |transport, endpoint, registry, ap, [first, second], _group| {
            let snapshot = check(transport.vdev_snapshot(first.target))?;
            let other = check(transport.vdev_snapshot(second.target))?;
            assert!(
                ApRemovalRoute::resolve(
                    registry,
                    NS,
                    first.inventory,
                    check(ap.link(first.native))?,
                    &other
                )
                .is_err()
            );
            assert!(
                ApRemovalRoute::resolve(
                    registry,
                    NS,
                    first.inventory,
                    check(ap.link(second.native))?,
                    &snapshot
                )
                .is_err()
            );
            let route = route(registry, ap, first, &snapshot)?;
            let other = self::route(registry, ap, second, &other)?;
            let available = transport.available(endpoint);
            let mut scratch = [0; MAX_REMOVAL_BYTES];
            let frame = check(transport.prepare_ap_removal(route, &ie(0), &mut scratch))?;
            assert_eq!(frame.bytes(), 32);
            assert_eq!(&scratch[..4], &REMOVE_CMD.to_le_bytes());
            assert_eq!(&scratch[20..31], &ie(0));
            assert_eq!(
                transport
                    .prepare_ap_removal(route, &ie(0), &mut scratch)
                    .err(),
                Some(Error::DynamicLink(LinkError::Busy))
            );
            let other_frame = check(transport.prepare_ap_removal(other, &ie(1), &mut scratch))?;
            assert_ne!(frame.ticket(), other_frame.ticket());
            check(transport.cancel(frame.into_reservation(), None))?;
            check(transport.cancel(other_frame.into_reservation(), None))?;
            assert_eq!(transport.available(endpoint), available);
            assert_eq!(transport.reserved(endpoint), 0);
            Ok(())
        },
    )
}

#[test]
fn ap_removal_ce_commit_stamps_countdown_and_keeps_vdev_until_real_retirement() -> Test {
    with_ap(
        |transport, endpoint, registry, ap, [first, second], group| {
            let snapshot = check(transport.vdev_snapshot(first.target))?;
            let route = route(registry, ap, first, &snapshot)?;
            let event = countdown(endpoint, first.target, 0)?;
            let mut scratch = [0; MAX_REMOVAL_BYTES];
            let frame = check(transport.prepare_ap_removal(route, &ie(0), &mut scratch))?;
            let rejected = transport
                .published(frame.into_reservation(), None)
                .err()
                .ok_or("raw publication")?;
            assert_eq!(rejected.reason, Error::InvalidReservation);
            check(transport.cancel(rejected.reservation, None))?;
            let frame = check(transport.prepare_ap_removal(route, &ie(0), &mut scratch))?;
            let ticket = frame.ticket();
            let mut pending = [pending(frame)?];
            let backend = Backend::default();
            let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
            let mut tx = check(Tx::new(&mut Some((
                initialize(HTC_PIPE)?.tx.ok_or("source")?,
                backend.clone(),
                &mut slots,
            ))))?;
            let credits = transport.reserved(endpoint);
            assert_eq!(
                transport.receive(PIPE.boot, 2, &event, None),
                Err(Error::DynamicLink(LinkError::State))
            );
            assert!(
                tx.submit_htc(HTC_PIPE, transport, &mut pending, None)
                    .is_err()
            );
            backend.fail(true);
            assert_eq!(
                check(
                    transport.publish_ap_removal(ticket, route, group, |transport| tx.submit_htc(
                        HTC_PIPE,
                        transport,
                        &mut pending,
                        None
                    ))
                )?,
                Err(IoError::Io("write"))
            );
            assert!(pending[0].is_some());
            assert_eq!(transport.reserved(endpoint), credits);
            assert_eq!(
                transport.receive(PIPE.boot, 2, &event, None),
                Err(Error::DynamicLink(LinkError::State))
            );
            backend.fail(false);
            assert_eq!(
                check(check(transport.publish_ap_removal(
                    ticket,
                    route,
                    group,
                    |transport| tx.submit_htc(HTC_PIPE, transport, &mut pending, None)
                ))?)?,
                1
            );
            assert!(pending[0].is_none());
            assert_eq!(transport.reserved(endpoint), 0);
            backend.remote(4);
            assert_eq!(check(tx.refresh(HTC_PIPE))?, 1);
            assert_eq!(
                check(tx.complete(HTC_PIPE))?
                    .ok_or("complete")?
                    .into_owner(),
                99
            );
            verify_countdown_retirement(transport, endpoint, first, second, route, ticket)?;
            Ok(())
        },
    )
}

fn verify_countdown_retirement(
    transport: &mut Transport,
    endpoint: Endpoint,
    first: Binding,
    second: Binding,
    route: ApRemovalRoute<'_>,
    ticket: ApRemovalTicket,
) -> Test {
    let event = countdown(endpoint, first.target, 0)?;
    let unrelated = countdown(endpoint, second.target, 0)?;
    let mut scratch = [0; MAX_REMOVAL_BYTES];
    let Inbound::ApRemovalCountdown {
        stamp,
        poll_tx_pipe,
    } = check(transport.receive(PIPE.boot, 2, &event, None))?
    else {
        return Err("missing stamped countdown".into());
    };
    assert_eq!(stamp.ticket(), ticket);
    let raw = check(transport.consume_ap_removal_countdown(stamp, route))?;
    assert_eq!(raw.count, 0);
    assert_eq!(raw.qtimer, 0x90ab_cdef_1234_5678);
    assert_eq!(
        transport.consume_ap_removal_countdown(stamp, route),
        Err(Error::DynamicLink(LinkError::State))
    );
    assert_eq!(poll_tx_pipe, HTC_PIPE.pipe);
    assert_eq!(
        transport.receive(PIPE.boot, 2, &unrelated, None),
        Err(Error::DynamicLink(LinkError::State))
    );
    assert_eq!(check(transport.vdev_state(first.target))?.phase, Phase::Up);
    assert_eq!(
        transport
            .prepare_ap_removal(route, &ie(0), &mut scratch)
            .err(),
        Some(Error::DynamicLink(LinkError::Busy))
    );
    let head = head(local(0));
    assert_eq!(
        transport
            .prepare_beacon(beacon(&head, first.target)?, &mut [0; 128])
            .err(),
        Some(Error::DynamicLink(LinkError::Busy))
    );
    retire(transport, endpoint, ticket)?;
    assert_eq!(stamp.ticket().target(), first.target);
    let next = check(transport.allocate_vdev())?;
    assert_eq!(next.vdev, first.target.vdev);
    assert_ne!(next, first.target);
    assert_eq!(
        transport.receive(PIPE.boot, 2, &event, None),
        Err(Error::DynamicLink(LinkError::State))
    );
    Ok(())
}

fn retire(transport: &mut Transport, endpoint: Endpoint, ticket: ApRemovalTicket) -> Test {
    let target = ticket.target();
    assert_eq!(
        transport.ap_removal_ingress_fenced(ticket),
        Err(Error::DynamicLink(LinkError::State))
    );
    with_peer_registry(|peers| {
        let frame = check(transport.prepare_vdev(Command::Down(target), Some(peers)))?;
        send(transport, frame.into_reservation(), Some(peers))?;
        let frame = check(transport.prepare_vdev(Command::Stop(target), Some(peers)))?;
        send(transport, frame.into_reservation(), Some(peers))?;
        let stop = vdev_response(endpoint, MessageId::VDEV_STOPPED, 41, &[target.vdev])?;
        check(transport.receive(PIPE.boot, 2, &stop, Some(peers)))?;
        let frame = check(transport.prepare_vdev(Command::Delete(target), Some(peers)))?;
        send(transport, frame.into_reservation(), Some(peers))?;
        let delete = vdev_response(endpoint, MessageId::VDEV_DELETED, 450, &[target.vdev])?;
        check(transport.receive(PIPE.boot, 2, &delete, Some(peers)))?;
        // A deletion ACK is not sufficient for the new countdown producer.
        assert_eq!(
            transport.release_vdev_drained(target, peers),
            Err(Error::DynamicLink(LinkError::Busy))
        );
        // Simulate the independent external producer fence.
        check(transport.ap_removal_ingress_fenced(ticket))?;
        check(transport.release_vdev_drained(target, peers))
    })
}

#[derive(Debug, Eq, PartialEq)]
struct Captured {
    delivery: wireless_ath12k::htc_ingress::Delivery<Vec<u8>>,
}
impl Captured {
    fn timer(
        &self,
        transport: &Transport,
        group: &GroupProbe,
        ticket: ApRemovalTicket,
        route: ApRemovalRoute<'_>,
    ) -> Test<Option<wireless_mac80211::link_reconfiguration::wire::probe::Timer>> {
        let observation = check(self.delivery.probe_removals())?.ok_or("probe observation")?;
        check(transport.ap_probe_removal_timer(group, observation, ticket, route))
    }
    fn count(
        &self,
        transport: &Transport,
        group: &GroupProbe,
        ticket: ApRemovalTicket,
        route: ApRemovalRoute<'_>,
    ) -> Test<Option<u16>> {
        Ok(self
            .timer(transport, group, ticket, route)?
            .map(|timer| timer.count))
    }
}
fn probe_removals(
    group: &mut GroupProbe,
    transport: &mut Transport,
    endpoint: Endpoint,
    target: VifTarget,
    subtype: u8,
    entries: &[(u32, u8, u16)],
) -> Test<Result<Option<Captured>, LinkError>> {
    let mut frame = [0; 24];
    frame[0] = subtype << 4;
    frame[4..10].fill(255);
    frame[10..16].copy_from_slice(&[2, 9, 8, 7, 6, 5]);
    frame[16..22].fill(255);
    let mut ancillary = Vec::new();
    if !entries.is_empty() {
        let length = check(u16::try_from(entries.len() * 8))?;
        ancillary.extend_from_slice(&length.to_le_bytes());
        ancillary.extend_from_slice(&[0x12, 0]);
        for &(vdev, hardware, count) in entries {
            ancillary.extend_from_slice(&[4, 0, 0x61, 4, check(u8::try_from(vdev))?, hardware]);
            ancillary.extend_from_slice(&count.to_le_bytes());
        }
    }
    let bytes = super::mgmt_owner::rx(endpoint, target.radio.firmware_pdev, 0, &frame, &ancillary)?;
    let length = check(u16::try_from(bytes.len()))?;
    let identity = ce_owner::Identity {
        boot: target.radio.boot,
        pipe: 2,
    };
    let received = super::receive_frame(identity, bytes, length)?;
    let cpu = check(received.sync(|bytes, _, _| Ok::<_, ce_owner::SyncFailure<_, String>>(bytes)))?;
    let sampled = core::cell::Cell::new(false);
    let delivery = check(
        wireless_ath12k::htc_ingress::receive_runtime(transport, cpu, None, group, || {
            sampled.set(true);
            wireless_mac80211::telemetry::Stamp {
                clock: wireless_mac80211::telemetry::Clock { domain: NS, hz: NS },
                ticks: 0,
            }
        })
        .into_delivery(),
    )?;
    assert!(!sampled.get(), "probe RX sampled an unrelated UL clock");
    let wireless_ath12k::htc_ingress::Event::ManagementRx { frame: extent, .. } = delivery.event()
    else {
        return Err("missing management event".into());
    };
    assert_eq!(extent.bytes(delivery.owner()), Some(frame.as_slice()));
    match delivery.probe_removals() {
        Ok(Some(_)) => Ok(Ok(Some(Captured { delivery }))),
        Ok(None) => Ok(Ok(None)),
        Err(error) => Ok(Err(error)),
    }
}

fn publish_removal(
    group: &mut GroupProbe,
    transport: &mut Transport,
    route: ApRemovalRoute<'_>,
    number: u8,
) -> Test<ApRemovalTicket> {
    let mut scratch = [0; MAX_REMOVAL_BYTES];
    let frame = check(transport.prepare_ap_removal(route, &ie(number), &mut scratch))?;
    publish_frame(group, transport, route, frame)
}

fn publish_frame(
    group: &mut GroupProbe,
    transport: &mut Transport,
    route: ApRemovalRoute<'_>,
    frame: transport::ScratchFrame<ApRemovalTicket>,
) -> Test<ApRemovalTicket> {
    let ticket = frame.ticket();
    let mut pending = [pending(frame)?];
    let identity = ce_owner::Identity {
        boot: route.target().radio.boot,
        ..HTC_PIPE
    };
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut tx = check(Tx::new(&mut Some((
        initialize(identity)?.tx.ok_or("source")?,
        backend.clone(),
        &mut slots,
    ))))?;
    assert_eq!(
        check(check(transport.publish_ap_removal(
            ticket,
            route,
            group,
            |transport| tx.submit_htc(identity, transport, &mut pending, None)
        ))?)?,
        1
    );
    backend.remote(4);
    assert_eq!(check(tx.refresh(identity))?, 1);
    assert!(check(tx.complete(identity))?.is_some());
    Ok(ticket)
}

#[test]
fn probe_request_countdowns_are_stamped_at_ingress_without_client_peers() -> Test {
    with_ap(
        |transport, endpoint, registry, ap, [first, second], group| {
            let hw = check(u8::try_from(
                transport
                    .radio_ready()
                    .ok_or("radio")?
                    .plan()
                    .radio()
                    .hw_link(),
            ))?;
            let foreign = hw.wrapping_add(1);
            let entries = [
                (first.target.vdev, hw, 0),
                (second.target.vdev, hw, 4),
                (first.target.vdev, foreign, 9),
            ];
            let snapshot = check(transport.vdev_snapshot(first.target))?;
            let other = check(transport.vdev_snapshot(second.target))?;
            let first_route = route(registry, ap, first, &snapshot)?;
            let other_route = route(registry, ap, second, &other)?;
            let frame = check(transport.prepare_ap_removal(
                first_route,
                &ie(0),
                &mut [0; MAX_REMOVAL_BYTES],
            ))?;
            assert_eq!(
                probe_removals(group, transport, endpoint, first.target, 4, &entries)?,
                Ok(None)
            );
            check(transport.cancel(frame.into_reservation(), None))?;
            let first_ticket = publish_removal(group, transport, first_route, 0)?;
            let before_second = check(probe_removals(
                group,
                transport,
                endpoint,
                first.target,
                4,
                &entries,
            )?)?
            .ok_or("probe count")?;
            assert_eq!(
                before_second.count(transport, group, first_ticket, first_route)?,
                Some(0)
            );
            let second_ticket = publish_removal(group, transport, other_route, 1)?;
            assert_eq!(
                before_second.count(transport, group, second_ticket, other_route)?,
                None
            );
            let captured = check(probe_removals(
                group,
                transport,
                endpoint,
                first.target,
                4,
                &entries,
            )?)?
            .ok_or("probe counts")?;
            assert_eq!(
                captured.count(transport, group, first_ticket, first_route)?,
                Some(0)
            );
            assert_eq!(
                captured.count(transport, group, second_ticket, other_route)?,
                Some(4)
            );
            verify_probe_rejections(group, transport, endpoint, first.target, &entries)?;
            verify_probe_replacement(
                transport,
                endpoint,
                registry,
                ap,
                first,
                [first_ticket, second_ticket],
                (&captured, group, [first_route, other_route]),
            )?;
            Ok(())
        },
    )
}

fn verify_probe_rejections(
    group: &mut GroupProbe,
    transport: &mut Transport,
    endpoint: Endpoint,
    target: VifTarget,
    entries: &[(u32, u8, u16); 3],
) -> Test {
    let foreign = entries[2].1;
    assert_eq!(
        probe_removals(group, transport, endpoint, target, 13, entries)?,
        Ok(None)
    );
    assert_eq!(
        probe_removals(
            group,
            transport,
            endpoint,
            target,
            4,
            &[(target.vdev, foreign, 9)]
        )?,
        Ok(None)
    );
    assert_eq!(
        probe_removals(
            group,
            transport,
            endpoint,
            target,
            4,
            &[entries[0], entries[0]]
        )?,
        Err(LinkError::Wire)
    );
    Ok(())
}

fn verify_probe_replacement(
    transport: &mut Transport,
    endpoint: Endpoint,
    registry: &Registry<'_>,
    ap: &Ap,
    first: Binding,
    [first_ticket, second_ticket]: [ApRemovalTicket; 2],
    (captured, group, [first_route, other_route]): (
        &Captured,
        &mut GroupProbe,
        [ApRemovalRoute<'_>; 2],
    ),
) -> Test {
    retire(transport, endpoint, first_ticket)?;
    let next = setup_vdev(transport, endpoint, 0)?;
    assert_eq!(next.vdev, first.target.vdev);
    assert_ne!(next, first.target);
    let next_snapshot = check(transport.vdev_snapshot(next))?;
    let replacement = route(
        registry,
        ap,
        Binding {
            target: next,
            ..first
        },
        &next_snapshot,
    )?;
    let replacement_ticket = publish_removal(group, transport, replacement, 0)?;
    assert_eq!(
        captured.count(transport, group, replacement_ticket, replacement)?,
        None
    );
    assert_eq!(
        captured.count(transport, group, first_ticket, first_route)?,
        None
    );
    assert_eq!(
        captured.count(transport, group, second_ticket, other_route)?,
        Some(4)
    );
    Ok(())
}

#[test]
fn ap_removal_rejects_replaced_beacon_lifetime_even_with_same_vdev() -> Test {
    with_ap(|transport, _, registry, ap, [first, _], group| {
        let snapshot = check(transport.vdev_snapshot(first.target))?;
        let old = route(registry, ap, first, &snapshot)?;
        let mut scratch = [0; MAX_REMOVAL_BYTES];
        let frame = check(transport.prepare_ap_removal(old, &ie(0), &mut scratch))?;
        let ticket = frame.ticket();
        let owner = check(ap.link_mut(first.native))?;
        let stop = check(owner.stop())?;
        check(owner.publish(stop))?;
        check(owner.complete(stop, Outcome::Applied))?;
        start_ap(owner, BeaconOwner::Host)?;
        assert!(ApRemovalRoute::resolve(registry, NS, first.inventory, owner, &snapshot).is_err());
        let stop = check(owner.stop())?;
        check(owner.publish(stop))?;
        check(owner.complete(stop, Outcome::Applied))?;
        start_ap(owner, BeaconOwner::Firmware)?;
        let replacement = route(registry, ap, first, &snapshot)?;
        assert_eq!(
            transport.publish_ap_removal(ticket, replacement, group, |_| ()),
            Err(Error::DynamicLink(LinkError::Identity))
        );
        check(transport.cancel(frame.into_reservation(), None))?;
        let next = check(transport.prepare_ap_removal(replacement, &ie(0), &mut scratch))?;
        assert_ne!(ticket, next.ticket());
        check(transport.cancel(next.into_reservation(), None))?;
        Ok(())
    })
}

#[test]
fn group_probe_counts_follow_original_partner_publication_not_numeric_vdev() -> Test {
    let second_boot = transport::BootIdentity {
        device: PIPE.boot.device.saturating_add(1),
        ..PIPE.boot
    };
    let (mut first, first_endpoint) = vdev_runtime()?;
    let (mut second, second_endpoint) = super::vdev_runtime_on(second_boot, 5)?;
    let first_target = setup_vdev(&mut first, first_endpoint, 0)?;
    let second_target = setup_vdev(&mut second, second_endpoint, 1)?;
    assert_eq!(first_target.vdev, second_target.vdev);
    assert_ne!(first_target.radio, second_target.radio);
    let mut boots = [None; MAX_DEVICES];
    boots[0] = Some(PIPE.boot);
    boots[MAX_DEVICES - 1] = Some(second_boot);
    let mut group = GroupProbe::new(&check(Inventory::new(&boots))?);
    with_ap_inventory(
        [first_target, second_target],
        [NS, NS.saturating_add(1)],
        |registry, ap, [local, partner]| {
            let local_snapshot = check(first.vdev_snapshot(first_target))?;
            let partner_snapshot = check(second.vdev_snapshot(second_target))?;
            let local_route = route(registry, ap, local, &local_snapshot)?;
            let partner_route = route(registry, ap, partner, &partner_snapshot)?;
            let local_ticket = publish_removal(&mut group, &mut first, local_route, 0)?;
            let prepared = check(second.prepare_ap_removal(
                partner_route,
                &ie(1),
                &mut [0; MAX_REMOVAL_BYTES],
            ))?;
            let partner_ticket = prepared.ticket();
            let entries = [(first_target.vdev, 1, 0), (second_target.vdev, 5, 9)];
            let before = check(probe_removals(
                &mut group,
                &mut first,
                first_endpoint,
                first_target,
                4,
                &entries,
            )?)?
            .ok_or("local probe")?;
            assert_eq!(
                before.count(&first, &group, local_ticket, local_route)?,
                Some(0)
            );
            assert_eq!(
                before.count(&second, &group, partner_ticket, partner_route)?,
                None
            );
            assert_eq!(
                publish_frame(&mut group, &mut second, partner_route, prepared)?,
                partner_ticket
            );
            assert_eq!(
                before.count(&second, &group, partner_ticket, partner_route)?,
                None
            );
            let after = check(probe_removals(
                &mut group,
                &mut first,
                first_endpoint,
                first_target,
                4,
                &entries,
            )?)?
            .ok_or("group probe")?;
            verify_probe_advertisement(
                after
                    .timer(&first, &group, local_ticket, local_route)?
                    .ok_or("local timer")?,
                after
                    .timer(&second, &group, partner_ticket, partner_route)?
                    .ok_or("partner timer")?,
            )?;
            let reverse = check(probe_removals(
                &mut group,
                &mut second,
                second_endpoint,
                second_target,
                4,
                &entries,
            )?)?
            .ok_or("partner probe")?;
            assert_eq!(
                reverse.count(&first, &group, local_ticket, local_route)?,
                Some(0)
            );
            assert_eq!(
                reverse.count(&second, &group, partner_ticket, partner_route)?,
                Some(9)
            );
            verify_group_rejections(
                &mut group,
                (&mut first, first_endpoint, first_target),
                (&mut second, second_endpoint, second_target),
                &entries,
            )?;
            Ok(())
        },
    )
}

fn verify_probe_advertisement(
    first: wireless_mac80211::link_reconfiguration::wire::probe::Timer,
    second: wireless_mac80211::link_reconfiguration::wire::probe::Timer,
) -> Test {
    use wireless_mac80211::{
        link_reconfiguration::wire::probe,
        mlme::topology::{Address, Scratch},
    };
    let mld = Address::new(MLD).ok_or("MLD")?;
    assert_eq!(first.mld, mld);
    assert_eq!(first.link, 0);
    assert_eq!(first.address, Address::new(local(0)).ok_or("first MAC")?);
    assert_eq!(second.mld, mld);
    assert_eq!(second.link, 1);
    assert_eq!(second.address, Address::new(local(1)).ok_or("partner MAC")?);
    let mut ies = [
        255, 18, 107, 2, 0, 1, 0, 5, 0x40, 0, 3, 7, 0, 0, 5, 0x41, 0, 3, 7, 0,
    ];
    let mut timers = probe::Timers::new(mld);
    check(timers.insert(first))?;
    check(timers.insert(second))?;
    check(probe::apply(
        &mut ies,
        &timers,
        probe::Coverage::Complete,
        &mut Scratch {
            multi_link: &mut [],
            profile: &mut [],
        },
    ))?;
    assert_eq!(
        ies,
        [
            255, 18, 107, 2, 0, 1, 0, 5, 0x40, 0, 3, 0, 0, 0, 5, 0x41, 0, 3, 9, 0
        ]
    );
    Ok(())
}

fn verify_group_rejections(
    group: &mut GroupProbe,
    (first, first_endpoint, first_target): (&mut Transport, Endpoint, VifTarget),
    (second, second_endpoint, second_target): (&mut Transport, Endpoint, VifTarget),
    entries: &[(u32, u8, u16); 2],
) -> Test {
    assert_eq!(
        probe_removals(
            group,
            first,
            first_endpoint,
            first_target,
            4,
            &[entries[1], entries[1]]
        )?,
        Err(LinkError::Wire)
    );
    let mut unrelated = [None; MAX_DEVICES];
    unrelated[0] = Some(PIPE.boot);
    let mut foreign_group = GroupProbe::new(&check(Inventory::new(&unrelated))?);
    assert_eq!(
        probe_removals(
            &mut foreign_group,
            second,
            second_endpoint,
            second_target,
            4,
            entries
        )?,
        Err(LinkError::Identity)
    );
    Ok(())
}

fn countdown_stamp(
    transport: &mut Transport,
    endpoint: Endpoint,
    target: VifTarget,
    count: u16,
) -> Test<ApRemovalStamp> {
    let Inbound::ApRemovalCountdown { stamp, .. } = check(transport.receive(
        target.radio.boot,
        2,
        &countdown(endpoint, target, count)?,
        None,
    ))?
    else {
        return Err("missing countdown".into());
    };
    Ok(stamp)
}

#[test]
fn countdown_consumption_rejects_superseded_repeated_and_wrong_ap_owner() -> Test {
    with_ap(
        |transport, endpoint, registry, ap, [first, second], group| {
            let snapshot = check(transport.vdev_snapshot(first.target))?;
            let other_snapshot = check(transport.vdev_snapshot(second.target))?;
            let first_route = route(registry, ap, first, &snapshot)?;
            let second_route = route(registry, ap, second, &other_snapshot)?;
            let ticket = publish_removal(group, transport, first_route, 0)?;
            let early = countdown_stamp(transport, endpoint, first.target, 8)?;
            let late = countdown_stamp(transport, endpoint, first.target, 0)?;
            assert_eq!(early.ticket(), ticket);
            assert_eq!(late.ticket(), ticket);
            assert_eq!(
                transport.consume_ap_removal_countdown(early, first_route),
                Err(Error::DynamicLink(LinkError::State))
            );
            assert_eq!(
                transport.consume_ap_removal_countdown(late, second_route),
                Err(Error::DynamicLink(LinkError::Identity))
            );
            assert_eq!(
                check(transport.consume_ap_removal_countdown(late, first_route))?.count,
                0
            );
            assert_eq!(
                transport.consume_ap_removal_countdown(late, first_route),
                Err(Error::DynamicLink(LinkError::State))
            );
            // A raw zero never retires the VDEV, and a later queued callback
            // cannot survive actual VDEV deletion and a new incarnation.
            assert_eq!(check(transport.vdev_state(first.target))?.phase, Phase::Up);
            let pending = countdown_stamp(transport, endpoint, first.target, 0)?;
            retire(transport, endpoint, ticket)?;
            let next = check(transport.allocate_vdev())?;
            assert_eq!(next.vdev, first.target.vdev);
            assert_ne!(next, first.target);
            assert!(
                transport
                    .consume_ap_removal_countdown(pending, first_route)
                    .is_err()
            );
            Ok(())
        },
    )
}

#[test]
fn probe_counts_require_original_live_beacon_owner_not_only_firmware_vdev() -> Test {
    with_ap(
        |transport, endpoint, registry, ap, [first, second], group| {
            let snapshot = check(transport.vdev_snapshot(first.target))?;
            let other_snapshot = check(transport.vdev_snapshot(second.target))?;
            let local_route = route(registry, ap, first, &snapshot)?;
            let other_route = route(registry, ap, second, &other_snapshot)?;
            let ticket = publish_removal(group, transport, local_route, 0)?;
            let captured = check(probe_removals(
                group,
                transport,
                endpoint,
                first.target,
                4,
                &[(first.target.vdev, 1, 3)],
            )?)?
            .ok_or("probe count")?;
            assert_eq!(
                captured.count(transport, group, ticket, local_route)?,
                Some(3)
            );
            let observation = check(captured.delivery.probe_removals())?.ok_or("observation")?;
            assert_eq!(
                transport.ap_probe_removal_timer(group, observation, ticket, other_route),
                Err(Error::DynamicLink(LinkError::Identity))
            );
            // A shared AP beacon lifetime may change even while its firmware
            // VDEV number is retained. The new owner must not consume old counts.
            let owner = check(ap.link_mut(first.native))?;
            let stop = check(owner.stop())?;
            check(owner.publish(stop))?;
            check(owner.complete(stop, Outcome::Applied))?;
            start_ap(owner, BeaconOwner::Firmware)?;
            let replacement = route(registry, ap, first, &snapshot)?;
            assert_eq!(
                transport.ap_probe_removal_timer(group, observation, ticket, replacement),
                Err(Error::DynamicLink(LinkError::Identity))
            );
            Ok(())
        },
    )
}

#[test]
fn radar_does_not_revive_reserved_ap_removal() -> Test {
    use wireless_ath12k::regulatory::Error as RegError;
    with_ap(|transport, endpoint, registry, ap, [first, _], group| {
        let snapshot = check(transport.vdev_snapshot(first.target))?;
        let route = route(registry, ap, first, &snapshot)?;
        let available = transport.available(endpoint);
        let mut scratch = [0; MAX_REMOVAL_BYTES];
        let frame = check(transport.prepare_ap_removal(route, &ie(0), &mut scratch))?;
        let ticket = frame.ticket();
        let mut pending = [pending(frame)?];
        let backend = Backend::default();
        let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
        let mut tx = check(Tx::new(&mut Some((
            initialize(HTC_PIPE)?.tx.ok_or("source")?,
            backend.clone(),
            &mut slots,
        ))))?;
        let reserved = transport.reserved(endpoint);
        let receipt = regulatory_fixture::radar(transport, endpoint)?;
        assert_eq!(
            transport.publish_ap_removal(ticket, route, group, |transport| {
                tx.submit_htc(HTC_PIPE, transport, &mut pending, None)
            }),
            Err(Error::RegulatoryState(RegError::NotProgrammed))
        );
        assert_eq!(transport.reserved(endpoint), reserved);
        assert!(pending[0].is_some());
        check(transport.complete_radar(receipt))?;
        assert_eq!(
            check(
                transport.publish_ap_removal(ticket, route, group, |transport| {
                    tx.submit_htc(HTC_PIPE, transport, &mut pending, None)
                })
            )?,
            Err(IoError::Owner(ce_owner::Error::Transport(
                Error::RegulatoryState(RegError::Stale)
            )))
        );
        assert_eq!(transport.reserved(endpoint), reserved);
        let send = pending[0].take().ok_or("lost original removal")?;
        assert_eq!(send.buffer.into_owner(), 99);
        check(transport.cancel(send.reservation, None))?;
        assert_eq!(transport.available(endpoint), available);
        assert_eq!(transport.reserved(endpoint), 0);
        let fresh = check(transport.prepare_ap_removal(route, &ie(0), &mut scratch))?;
        let fresh_ticket = fresh.ticket();
        let mut pending = [self::pending(fresh)?];
        assert_eq!(
            check(check(transport.publish_ap_removal(
                fresh_ticket,
                route,
                group,
                |transport| { tx.submit_htc(HTC_PIPE, transport, &mut pending, None) }
            ))?)?,
            1
        );
        assert!(pending[0].is_none());
        backend.remote(4);
        assert_eq!(check(tx.refresh(HTC_PIPE))?, 1);
        assert_eq!(
            check(tx.complete(HTC_PIPE))?
                .ok_or("fresh removal")?
                .into_owner(),
            99
        );
        Ok(())
    })
}
