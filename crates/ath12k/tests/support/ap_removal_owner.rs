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
        ApRemovalRoute, ApRemovalTicket, Error as LinkError, MAX_REMOVAL_BYTES, REMOVE_CMD,
    },
    htc::Endpoint,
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
const PROFILE: inv::Profile<'static> = inv::Profile {
    radios: &[inv::Radio {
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
    }],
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
    regulatory_fixture::credits(transport, endpoint, credits)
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
    check(transport.receive(PIPE.boot, 2, &event, None))?;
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
    test: impl FnOnce(&mut Transport, Endpoint, &mut Registry<'_>, &mut Ap, [Binding; 2]) -> Test,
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
    let (mut transport, endpoint) = vdev_runtime()?;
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
                radio: NS,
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
            target: setup_vdev(&mut transport, endpoint, number)?,
        });
    }
    check(registry.publish_start(activation))?;
    test(
        &mut transport,
        endpoint,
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
    with_ap(|transport, endpoint, registry, ap, [first, second]| {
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
    })
}

#[test]
fn ap_removal_ce_commit_stamps_countdown_and_keeps_vdev_until_real_retirement() -> Test {
    with_ap(|transport, endpoint, registry, ap, [first, second]| {
        let snapshot = check(transport.vdev_snapshot(first.target))?;
        let route = route(registry, ap, first, &snapshot)?;
        let event = countdown(endpoint, first.target, 0)?;
        let unrelated = countdown(endpoint, second.target, 0)?;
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
                transport.publish_ap_removal(ticket, route, |transport| tx.submit_htc(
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
        let Inbound::ApRemovalCountdown {
            stamp,
            poll_tx_pipe,
        } = check(transport.receive(PIPE.boot, 2, &event, None))?
        else {
            return Err("missing stamped countdown".into());
        };
        assert_eq!(stamp.ticket(), ticket);
        assert_eq!(stamp.countdown().count, 0);
        assert_eq!(stamp.countdown().qtimer, 0x90ab_cdef_1234_5678);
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
        retire(transport, endpoint, first.target)?;
        assert_eq!(stamp.ticket().target(), first.target);
        let next = check(transport.allocate_vdev())?;
        assert_eq!(next.vdev, first.target.vdev);
        assert_ne!(next, first.target);
        assert_eq!(
            transport.receive(PIPE.boot, 2, &event, None),
            Err(Error::DynamicLink(LinkError::State))
        );
        Ok(())
    })
}

fn retire(transport: &mut Transport, endpoint: Endpoint, target: VifTarget) -> Test {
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
        // Simulate the external producer fence, not the countdown as a fence.
        check(transport.release_vdev_drained(target, peers))
    })
}

#[test]
fn ap_removal_rejects_replaced_beacon_lifetime_even_with_same_vdev() -> Test {
    with_ap(|transport, _, registry, ap, [first, _]| {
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
            transport.publish_ap_removal(ticket, replacement, |_| ()),
            Err(Error::DynamicLink(LinkError::Identity))
        );
        check(transport.cancel(frame.into_reservation(), None))?;
        let next = check(transport.prepare_ap_removal(replacement, &ie(0), &mut scratch))?;
        assert_ne!(ticket, next.ticket());
        check(transport.cancel(next.into_reservation(), None))?;
        Ok(())
    })
}
