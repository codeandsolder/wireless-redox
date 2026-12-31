// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use wireless_cfg80211::{
    dispatch::management::{Registration, Subtype},
    runtime::management::{BeaconReceivers, Registrations, Slot},
};
use wireless_ieee80211::{frame::Frame, scatter::Span};

fn subscription(kind: u16, prefix: &[u8]) -> dispatch::Result<Registration<&[u8]>> {
    Ok(Registration {
        subtype: Subtype::from_uapi(kind)?,
        prefix,
    })
}

#[test]
fn stock_beacon_subscription_is_wiphy_scoped_and_namespace_admin() -> TestResult {
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let id = setup(&mut registry, Role::Ap)?.id().wiphy();
    let frontend = Frontend::new(id);
    let request = message(u::NL80211_CMD_REGISTER_BEACONS, |attrs| {
        attrs.u32(u::NL80211_ATTR_WIPHY, id.index())
    })?;
    assert!(matches!(
        checked(prepare(context(), &request, 0, &registry, &frontend))?.operation,
        Operation::RegisterBeacons(actual) if actual == id
    ));
    let mut foreign = context();
    foreign.socket.namespace = foreign.socket.namespace.saturating_add(1);
    assert_eq!(
        error(prepare(foreign, &request, 0, &registry, &frontend)),
        Some(Error::NO_DEVICE.linux())
    );
    let mut unprivileged = context();
    unprivileged.namespace_admin = false;
    unprivileged.global_admin = false;
    assert_eq!(
        error(prepare(unprivileged, &request, 0, &registry, &frontend)),
        Some(Error::PERMISSION.linux())
    );

    let original = context().socket;
    let replacement = Socket {
        incarnation: original.incarnation.saturating_add(1),
        ..original
    };
    let mut slots = [None; 1];
    let mut receivers = BeaconReceivers::new(&mut slots);
    checked(receivers.register(original))?;
    assert_eq!(receivers.register(original), Err(Error::ALREADY));
    assert_eq!(receivers.register(replacement), Err(Error::NO_SPACE));
    receivers.close_socket(replacement);
    assert_eq!(
        receivers.sockets(original.namespace).collect::<Vec<_>>(),
        [original]
    );
    assert_eq!(receivers.sockets(foreign.socket.namespace).count(), 0);
    receivers.close_socket(original);
    checked(receivers.register(replacement))?;
    assert_eq!(
        receivers.sockets(original.namespace).collect::<Vec<_>>(),
        [replacement]
    );
    Ok(())
}

#[test]
fn beacon_event_has_only_the_original_phy_and_air_metadata() -> TestResult {
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let wiphy = setup(&mut registry, Role::Ap)?.id().wiphy();
    let mut frame = [0; 36];
    frame[0] = 0x80;
    frame[4..10].fill(255);
    frame[10..16].copy_from_slice(&PEER);
    frame[16..22].copy_from_slice(&PEER);
    frame[32] = 100;
    let event = replies::BeaconRx {
        wiphy,
        frequency_khz: Some(2_412_000),
        signal_dbm: Some(-63),
        frame: &frame,
    };
    let mut bytes = [0; 1024];
    let len = checked(event.encode(replies::Encoding::new(&mut bytes, 0, false)))?;
    assert_eq!(bytes[0], u::NL80211_CMD_FRAME);
    assert_eq!(
        fields(&bytes[4..len])?,
        [
            (u::NL80211_ATTR_WIPHY, &wiphy.index().to_ne_bytes()[..]),
            (u::NL80211_ATTR_WIPHY_FREQ, &2412u32.to_ne_bytes()),
            (u::NL80211_ATTR_WIPHY_FREQ_OFFSET, &0u32.to_ne_bytes()),
            (u::NL80211_ATTR_RX_SIGNAL_DBM, &(-63i32).to_ne_bytes()),
            (u::NL80211_ATTR_FRAME, &frame),
        ]
    );
    frame[0] = 0x50;
    let probe = replies::BeaconRx {
        frame: &frame,
        wiphy,
        frequency_khz: None,
        signal_dbm: None,
    };
    assert_eq!(
        probe.encode(replies::Encoding::new(&mut bytes, 0, false)),
        Err(Error::INVALID)
    );
    Ok(())
}

#[test]
fn management_requests_accept_ap_subtypes_with_exact_shape_and_permissions() -> TestResult {
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let target = setup(&mut registry, Role::Ap)?;
    let frontend = Frontend::new(target.id().wiphy());
    let unexpected = message(u::NL80211_CMD_UNEXPECTED_FRAME, index)?;
    let unprivileged = Context {
        namespace_admin: false,
        global_admin: false,
        ..context()
    };
    assert_eq!(
        error(prepare(unprivileged, &unexpected, 0, &registry, &frontend)),
        Some(Error::PERMISSION.linux())
    );
    for subtype in [0x00, 0x20, 0x40, 0xa0, 0xb0, 0xc0, 0xd0] {
        let request = message(u::NL80211_CMD_REGISTER_FRAME, |attrs| {
            index(attrs)?;
            attrs.u16(u::NL80211_ATTR_FRAME_TYPE, subtype)?;
            attrs.push(u::NL80211_ATTR_FRAME_MATCH, &[4, 9])
        })?;
        let command = checked(prepare(context(), &request, 0, &registry, &frontend))?;
        assert!(matches!(
            command.operation,
            Operation::RegisterFrame(actual, registration)
                if actual.id() == target.id() && registration == checked(subscription(subtype, &[4, 9]))?
        ));
    }
    let request = message(u::NL80211_CMD_REGISTER_FRAME, |attrs| {
        index(attrs)?;
        attrs.push(u::NL80211_ATTR_FRAME_MATCH, &[])
    })?;
    assert!(matches!(
        checked(prepare(context(), &request, 0, &registry, &frontend))?.operation,
        Operation::RegisterFrame(
            _,
            Registration {
                subtype: Subtype::ACTION,
                prefix: []
            }
        )
    ));
    for (malformed, expected) in [
        (0xd4, Error::INVALID),
        (0xd1, Error::INVALID),
        (0x50, Error::INVALID),
    ] {
        let request = message(u::NL80211_CMD_REGISTER_FRAME, |attrs| {
            index(attrs)?;
            attrs.u16(u::NL80211_ATTR_FRAME_TYPE, malformed)?;
            attrs.push(u::NL80211_ATTR_FRAME_MATCH, &[])
        })?;
        assert_eq!(
            error(prepare(context(), &request, 0, &registry, &frontend)),
            Some(expected.linux())
        );
    }
    let missing_match = message(u::NL80211_CMD_REGISTER_FRAME, index)?;
    assert_eq!(
        error(prepare(context(), &missing_match, 0, &registry, &frontend)),
        Some(Error::INVALID.linux())
    );
    let multicast = message(u::NL80211_CMD_REGISTER_FRAME, |attrs| {
        index(attrs)?;
        attrs.flag(u::NL80211_ATTR_RECEIVE_MULTICAST)?;
        attrs.push(u::NL80211_ATTR_FRAME_MATCH, &[])
    })?;
    assert_eq!(
        error(prepare(context(), &multicast, 0, &registry, &frontend)),
        Some(Error::UNSUPPORTED.linux())
    );
    checked(registry.stop(target.activation.ok_or("original activation")?))?;
    assert!(matches!(
        checked(prepare(context(), &unexpected, 0, &registry, &frontend))?.operation,
        Operation::RegisterUnexpectedFrame(actual) if actual.id() == target.id()
    ));
    Ok(())
}

#[test]
fn receive_ownership_uses_body_prefix_and_socket_incarnation() -> TestResult {
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let interface = setup(&mut registry, Role::Ap)?.id();
    let original = context().socket;
    let replacement = Socket {
        incarnation: original.incarnation.saturating_add(1),
        ..original
    };
    let other_ns = original.namespace.saturating_add(1);
    let mut slots = [const { Slot::EMPTY }; 2];
    let mut registrations = Registrations::new(&mut slots);
    checked(registrations.register_frame(
        interface,
        original,
        checked(subscription(0xd0, &[4, 9]))?,
    ))?;
    assert_eq!(
        registrations.register_frame(interface, replacement, checked(subscription(0xd0, &[4]))?),
        Err(Error::ALREADY)
    );
    assert_eq!(
        registrations.register_frame(
            interface,
            replacement,
            checked(subscription(0xd0, &[4, 9, 10]))?
        ),
        Err(Error::ALREADY)
    );
    checked(registrations.register_unexpected(interface, original))?;
    assert_eq!(
        registrations.register_unexpected(interface, replacement),
        Err(Error::BUSY)
    );
    assert_eq!(
        registrations.register_frame(interface, replacement, checked(subscription(0xb0, &[]))?),
        Err(Error::NO_SPACE)
    );
    let mut frame = [0; 27];
    frame[0] = 0xd0;
    frame[24..].copy_from_slice(&[4, 9, 10]);
    let parsed = checked(Frame::parse(&frame))?;
    assert_eq!(
        registrations.frame_destination(interface, NS, parsed),
        Some(original)
    );
    assert_eq!(
        registrations.frame_destination(interface, other_ns, parsed),
        None
    );
    assert_eq!(
        registrations.unexpected_destination(interface, NS),
        Some(original)
    );
    frame[25] = 10;
    assert_eq!(
        registrations.frame_destination(interface, NS, checked(Frame::parse(&frame))?),
        None
    );
    registrations.close_socket(original);
    checked(registrations.register_unexpected(interface, replacement))?;
    registrations.close_socket(original);
    assert_eq!(
        registrations.unexpected_destination(interface, NS),
        Some(replacement)
    );
    registrations.close_interface(interface);
    assert_eq!(registrations.unexpected_destination(interface, NS), None);
    Ok(())
}

#[test]
fn set_bss_preserves_fields_and_rejects_an_unqualified_role() -> TestResult {
    for role in [Role::Ap, Role::Station] {
        let mut authority = authority()?;
        let mut registry = authority.registry();
        let target = setup(&mut registry, role)?;
        let frontend = Frontend::new(target.id().wiphy());
        let request = message(u::NL80211_CMD_SET_BSS, |attrs| {
            index(attrs)?;
            attrs.flag(u::NL80211_ATTR_BSS_PARAM)?;
            attrs.u8(u::NL80211_ATTR_BSS_CTS_PROT, 0)?;
            attrs.push(u::NL80211_ATTR_BSS_BASIC_RATES, &[0x8c, 0x98, 0xb0])?;
            attrs.u16(u::NL80211_ATTR_BSS_HT_OPMODE, 3)
        })?;
        let result = prepare(context(), &request, 0, &registry, &frontend);
        if role == Role::Station {
            assert_eq!(error(result), Some(Error::UNSUPPORTED.linux()));
            continue;
        }
        let Operation::SetBss(actual, LinkTarget::Legacy, params) = checked(result)?.operation
        else {
            return Err("wrong operation".into());
        };
        assert_eq!(actual.id(), target.id());
        assert_eq!(
            params,
            dispatch::ap::BssParameters {
                strict: true,
                cts_protection: Some(false),
                basic_rates: Some(&[0x8c, 0x98, 0xb0]),
                ht_operation: Some(3),
                ..Default::default()
            }
        );
    }
    Ok(())
}

fn fields(mut bytes: &[u8]) -> TestResult<Vec<(u16, &[u8])>> {
    let mut attrs = Vec::new();
    while !bytes.is_empty() {
        let header = bytes.get(..4).ok_or("short attribute")?;
        let length = usize::from(u16::from_ne_bytes([header[0], header[1]]));
        let kind = u16::from_ne_bytes([header[2], header[3]]);
        attrs.push((kind, bytes.get(4..length).ok_or("bad attribute length")?));
        bytes = bytes
            .get(length.next_multiple_of(4)..)
            .ok_or("short padding")?;
    }
    Ok(attrs)
}

#[test]
fn reply_and_events_have_distinct_stock_nl80211_destinations_and_shapes() -> TestResult {
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let interface = setup(&mut registry, Role::Ap)?.interface;
    let socket = context().socket;
    let cookie = NonZeroU64::MIN.saturating_add(42);
    let mut bytes = [0; 4096];
    let len = checked(replies::frame_cookie(
        cookie,
        replies::Encoding::new(&mut bytes, 0, false),
    ))?;
    assert_eq!(bytes[0], u::NL80211_CMD_FRAME);
    assert_eq!(
        fields(&bytes[4..len])?,
        [(u::NL80211_ATTR_COOKIE, &cookie.get().to_ne_bytes()[..])]
    );
    let mut frame = [0; 26];
    frame[0] = 0xd0;
    frame[24..].copy_from_slice(&[4, 9]);
    let rx = replies::ManagementRx {
        interface,
        socket,
        frequency_khz: 5_180_500,
        signal_dbm: Some(-63),
        flags: 1,
        link: None,
        frame: &frame,
    };
    let event = checked(rx.event(replies::Encoding::new(&mut bytes, 0, false)))?;
    assert_eq!(event.destination, replies::Destination::Unicast(socket));
    assert_eq!(bytes[0], u::NL80211_CMD_FRAME);
    let attrs = fields(&bytes[4..event.length])?;
    assert!(attrs.contains(&(
        u::NL80211_ATTR_WDEV,
        &interface.id.wire().get().to_ne_bytes()
    )));
    assert!(attrs.contains(&(u::NL80211_ATTR_WIPHY_FREQ_OFFSET, &500u32.to_ne_bytes())));
    assert!(attrs.contains(&(u::NL80211_ATTR_RX_SIGNAL_DBM, &(-63i32).to_ne_bytes())));
    assert!(attrs.contains(&(u::NL80211_ATTR_FRAME, &frame)));
    let mut status = replies::ManagementStatus {
        interface,
        namespace: NS,
        cookie,
        frame: Span::linear(&frame),
        acked: false,
    };
    for acked in [false, true] {
        status.acked = acked;
        let event = checked(status.event(replies::Encoding::new(&mut bytes, 0, false)))?;
        assert_eq!(
            event.destination,
            replies::Destination::Multicast(NS, Multicast::Mlme)
        );
        assert_eq!(bytes[0], u::NL80211_CMD_FRAME_TX_STATUS);
        let attrs = fields(&bytes[4..event.length])?;
        assert!(attrs.contains(&(u::NL80211_ATTR_COOKIE, &cookie.get().to_ne_bytes())));
        assert_eq!(attrs.contains(&(u::NL80211_ATTR_ACK, &[])), acked);
    }
    let event = checked(
        replies::UnexpectedFrame {
            interface,
            socket,
            kind: replies::UnexpectedKind::ClassThree,
            source: PEER,
            link: None,
        }
        .event(replies::Encoding::new(&mut bytes, 0, false)),
    )?;
    assert_eq!(event.destination, replies::Destination::Unicast(socket));
    assert_eq!(bytes[0], u::NL80211_CMD_UNEXPECTED_FRAME);
    assert_eq!(
        fields(&bytes[4..event.length])?,
        [
            (
                u::NL80211_ATTR_WIPHY,
                &interface.id.wiphy().index().to_ne_bytes()[..]
            ),
            (u::NL80211_ATTR_IFINDEX, &1u32.to_ne_bytes()),
            (u::NL80211_ATTR_MAC, &PEER),
        ],
    );
    Ok(())
}

#[test]
fn wiphy_advertises_exact_ap_management_subtypes() -> TestResult {
    let mut authority = authority()?;
    let mut registry = authority.registry();
    let interface = setup(&mut registry, Role::Ap)?.interface;
    let mut bytes = [0; 4096];
    let frontend = Frontend::new(interface.id.wiphy());
    let report = replies::Wiphy {
        id: interface.id.wiphy(),
        name: b"phy0",
        generation: 1,
        profile: &PROFILE,
        limits: frontend.limits(interface.id.wiphy()),
        bands: &[],
    };
    let len = checked(report.encode(
        Some(0),
        &frontend,
        replies::Encoding::new(&mut bytes, 0, false),
    ))?;
    let bands = fields(&bytes[4..len])?;
    let rx = bands
        .iter()
        .find(|(kind, _)| *kind == u::NL80211_ATTR_RX_FRAME_TYPES)
        .ok_or("RX subtype map")?;
    let roles = fields(rx.1)?;
    let ap = roles
        .iter()
        .find(|(kind, _)| *kind == Role::Ap as u16)
        .ok_or("AP subtype map")?;
    assert_eq!(
        fields(ap.1)?,
        [0u16, 0x20, 0x40, 0xa0, 0xb0, 0xc0, 0xd0]
            .iter()
            .map(|kind| (u::NL80211_ATTR_FRAME_TYPE, kind.to_ne_bytes()))
            .collect::<Vec<_>>()
            .iter()
            .map(|(kind, value)| (*kind, &value[..]))
            .collect::<Vec<_>>(),
    );
    Ok(())
}
