// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU32, NonZeroU64};
use wireless_cfg80211::{
    dispatch::operations::InterfaceConfig,
    inventory::capability::Role,
    nl80211::{
        Attributes, Error, Interface, MichaelEvent, Multicast,
        decoder::{Attribute, Features, INDEX_LEN, RequestHeader},
        uapi,
    },
};
use wireless_mac80211::{
    rx_fragments::PacketNumber,
    rx_security::{Algorithm, Install, Keys, Outcome, Scope, Traffic},
};

#[test]
fn attributes_pad_and_fail_without_mutation() -> Result<(), Error> {
    let mut bytes = [0xaa; 16];
    let mut attrs = Attributes::new(&mut bytes);
    attrs.push(6, &[1, 2, 3])?;
    assert_eq!(attrs.push(10, &[0; 5]), Err(Error::ShortOutput));
    assert_eq!(&bytes[..2], &7u16.to_ne_bytes());
    assert_eq!(&bytes[2..4], &6u16.to_ne_bytes());
    assert_eq!(&bytes[4..8], &[1, 2, 3, 0]);
    assert_eq!(&bytes[8..], &[0xaa; 8]);
    Ok(())
}

#[test]
fn set_interface_role_confirmation_rejects_all_unqualified_changes() {
    let update = InterfaceConfig {
        name: None,
        role: Role::Ap,
        address: None,
        four_addr: None,
        socket_owner: false,
        radio_mask: None,
        monitor_flags: None,
        mesh_id: None,
    };
    assert!(update.role_only(Role::Ap));
    assert!(!update.role_only(Role::Station));
    assert!(
        !InterfaceConfig {
            role: Role::Station,
            ..update
        }
        .role_only(Role::Ap)
    );
    assert!(
        !InterfaceConfig {
            address: Some([2, 0, 0, 0, 0, 1]),
            ..update
        }
        .role_only(Role::Ap)
    );
    assert!(
        !InterfaceConfig {
            four_addr: Some(false),
            ..update
        }
        .role_only(Role::Ap)
    );
}

#[test]
fn openwrt_startup_set_interface_frame_is_only_ap_role_confirmation() -> Result<(), String> {
    // Captured from complete-startup.netlink: nl80211 SET_INTERFACE,
    // NLM_F_REQUEST|NLM_F_ACK, WDEV=1 and IFTYPE=AP.
    let payload = [
        0x06, 0, 0, 0, 0x0c, 0, 0x99, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0x08, 0, 0x05, 0, 3, 0, 0, 0,
    ];
    let header = RequestHeader::parse(&payload, 0x0005, Features::default())
        .map_err(|error| format!("{error:?}"))?;
    assert_eq!(header.command(), uapi::NL80211_CMD_SET_INTERFACE);
    let mut index = [0; INDEX_LEN];
    let request = header
        .validate(&mut index)
        .map_err(|error| format!("{error:?}"))?;
    let wdev = request
        .get(uapi::NL80211_ATTR_WDEV)
        .and_then(Attribute::u64)
        .ok_or("missing WDEV")?;
    let iftype = request
        .get(uapi::NL80211_ATTR_IFTYPE)
        .and_then(Attribute::u32)
        .ok_or("missing IFTYPE")?;
    assert_eq!(wdev, 1);
    assert_eq!(iftype, u32::from(Role::Ap as u8));
    assert!(request.get(uapi::NL80211_ATTR_IFNAME).is_none());
    assert!(request.get(uapi::NL80211_ATTR_IFINDEX).is_none());
    assert!(request.get(uapi::NL80211_ATTR_MAC).is_none());
    assert!(request.get(uapi::NL80211_ATTR_4ADDR).is_none());
    Ok(())
}

#[test]
fn openwrt_startup_new_interface_frame_requests_an_ap_netdev() -> Result<(), String> {
    // Captured from complete-startup.netlink. 0x0405 is request, ACK,
    // and NLM_F_CREATE; the request names an AP, MAC, and WIPHY.
    let payload = [
        0x07, 0, 0, 0, 0x13, 0, 0x04, 0, b'w', b'a', b'v', b'e', b'7', b'-', b'd', b'i', b'a',
        b'g', b'-', b'a', b'p', b'0', 0, 0, 0x08, 0, 0x05, 0, 3, 0, 0, 0, 0x0a, 0, 0x06, 0, 0x02,
        0x12, 0x34, 0x56, 0x78, 0x9a, 0, 0, 0x08, 0, 0x01, 0, 0, 0, 0, 0,
    ];
    let header = RequestHeader::parse(&payload, 0x0405, Features::default())
        .map_err(|error| format!("{error:?}"))?;
    assert_eq!(header.command(), uapi::NL80211_CMD_NEW_INTERFACE);
    let mut index = [0; INDEX_LEN];
    let request = header
        .validate(&mut index)
        .map_err(|error| format!("{error:?}"))?;
    assert_eq!(
        request
            .get(uapi::NL80211_ATTR_WIPHY)
            .and_then(Attribute::u32),
        Some(0)
    );
    assert_eq!(
        request.get(uapi::NL80211_ATTR_IFNAME).map(Attribute::bytes),
        Some(&b"wave7-diag-ap0\0"[..])
    );
    assert_eq!(
        request
            .get(uapi::NL80211_ATTR_IFTYPE)
            .and_then(Attribute::u32),
        Some(u32::from(Role::Ap as u8))
    );
    assert_eq!(
        request.get(uapi::NL80211_ATTR_MAC).map(Attribute::bytes),
        Some(&[0x02, 0x12, 0x34, 0x56, 0x78, 0x9a][..])
    );
    Ok(())
}

#[test]
fn exact_michael_event_abi_and_transactional_short_output() -> Result<(), String> {
    let peer = NonZeroU64::MIN;
    for (scope, kind, index) in [
        (Scope::Pairwise { peer }, 1u32, 0),
        (Scope::Group { peer, link: peer }, 0u32, 2),
    ] {
        let mut keys = Keys::new(scope, true);
        let mut material = Some([42u8; 32]);
        let mut retired = None;
        let Install::Program(operation) = keys
            .stage(index, Algorithm::Tkip, None, &mut material, &mut retired)
            .map_err(|e| format!("{e:?}"))?
        else {
            return Err("install".into());
        };
        keys.finish_install(operation, Outcome::Accepted)
            .map_err(|e| format!("{e:?}"))?;
        let pn = PacketNumber::new(0x0605_0403_0201).ok_or("PN")?;
        let ticket = keys
            .preflight(operation.identity(), Traffic::NonQos, &[pn])
            .map_err(|e| format!("{e:?}"))?;
        let failure = keys
            .michael_failure(ticket, [2, 3, 4, 5, 6, 7])
            .map_err(|e| format!("{e:?}"))?;
        let event = MichaelEvent {
            interface: Interface {
                wiphy: 21,
                ifindex: NonZeroU32::MIN,
            },
            failure,
        };
        assert_eq!(MichaelEvent::GROUP, Multicast::Mlme);
        let mut output = [0xaa; MichaelEvent::PAYLOAD_BYTES + 1];
        for length in 0..MichaelEvent::PAYLOAD_BYTES {
            assert_eq!(event.encode(&mut output[..length]), Err(Error::ShortOutput));
            assert_eq!(output, [0xaa; MichaelEvent::PAYLOAD_BYTES + 1]);
        }
        assert_eq!(event.encode(&mut output), Ok(MichaelEvent::PAYLOAD_BYTES));
        let mut expected = vec![41, 1, 0, 0];
        let wiphy = 21u32.to_ne_bytes();
        let ifindex = 1u32.to_ne_bytes();
        let kind = kind.to_ne_bytes();
        for (attr, value) in [
            (1u16, &wiphy[..]),
            (3, &ifindex[..]),
            (6, &[2, 3, 4, 5, 6, 7]),
            (55, &kind[..]),
            (8, &[index]),
            (10, &[1, 2, 3, 4, 5, 6]),
        ] {
            let length = u16::try_from(value.len() + 4).map_err(|e| e.to_string())?;
            expected.extend(length.to_ne_bytes());
            expected.extend(attr.to_ne_bytes());
            expected.extend(value);
            expected.resize(expected.len().next_multiple_of(4), 0);
        }
        assert_eq!(&output[..MichaelEvent::PAYLOAD_BYTES], expected);
        assert_eq!(output[MichaelEvent::PAYLOAD_BYTES], 0xaa);
    }
    Ok(())
}

mod request {
    use wireless_cfg80211::nl80211::{
        decoder::{
            DecodeError, Diagnostic, Errno, Features, INDEX_LEN, NESTED, Permission, RequestHeader,
        },
        uapi,
    };

    fn attr(kind: u16, bytes: &[u8]) -> Result<Vec<u8>, String> {
        // Construct the Linux NLA independently of the production encoder.
        // A shared encoder/decoder mistake must not make a malformed fixture pass.
        let len = u16::try_from(bytes.len() + 4).map_err(|e| e.to_string())?;
        let mut wire = Vec::new();
        wire.extend(len.to_ne_bytes());
        wire.extend(kind.to_ne_bytes());
        wire.extend(bytes);
        wire.resize(usize::from(len).next_multiple_of(4), 0);
        Ok(wire)
    }

    fn header(command: u8, attrs: &[u8]) -> Vec<u8> {
        let mut request = vec![command, 1, 0, 0];
        request.extend_from_slice(attrs);
        request
    }

    type ErrorDetails = (Errno, Option<Diagnostic>, Option<usize>, u32);

    fn details(error: DecodeError) -> ErrorDetails {
        (
            error.errno,
            error.diagnostic,
            error.offset,
            error
                .policy
                .map_or(0, wireless_cfg80211::nl80211::decoder::PolicyRef::wire),
        )
    }

    const fn root_policy(attribute: u16) -> u32 {
        (23 << 16) | attribute as u32
    }

    const fn error(
        errno: Errno,
        diagnostic: Option<Diagnostic>,
        offset: Option<usize>,
        policy: u32,
    ) -> ErrorDetails {
        (errno, diagnostic, offset, policy)
    }

    #[test]
    fn header_operation_permissions_and_legacy_dump() -> Result<(), String> {
        let mut index = [0; INDEX_LEN];
        for length in 0..4 {
            assert_eq!(
                RequestHeader::parse(&[0; 4][..length], 1, Features::default())
                    .err()
                    .map(details),
                Some(error(Errno::Invalid, None, None, 0))
            );
        }
        let legacy = [uapi::NL80211_CMD_CONNECT, 99, 5, 6];
        let h = RequestHeader::parse(&legacy, 0x8001, Features::default())
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(h.version(), 99);
        assert_eq!(h.command(), uapi::NL80211_CMD_CONNECT);
        assert_eq!(h.permission(), Permission::NamespaceAdmin);
        assert!(!h.is_dump());
        assert_eq!(
            RequestHeader::parse(
                &[uapi::NL80211_CMD_SET_HW_TIMESTAMP, 1, 1, 0],
                1,
                Features::default()
            )
            .err()
            .map(details),
            Some(error(Errno::Invalid, Some(Diagnostic::Reserved), None, 0))
        );
        let modern = [uapi::NL80211_CMD_SET_HW_TIMESTAMP, 9, 0, 0];
        for flag in [0x100, 0x200, 0x400, 0x8000, 8] {
            assert_eq!(
                RequestHeader::parse(&modern, flag | 1, Features::default())
                    .err()
                    .map(details),
                Some(error(Errno::Invalid, Some(Diagnostic::Flags), None, 0))
            );
        }
        assert_eq!(
            RequestHeader::parse(&modern, 0x301, Features::default())
                .err()
                .map(details),
            Some(error(Errno::Unsupported, None, None, 0))
        );
        assert_eq!(
            RequestHeader::parse(
                &[uapi::NL80211_CMD_NEW_SCAN_RESULTS, 1, 0, 0],
                1,
                Features::default()
            )
            .err()
            .map(details),
            Some(error(Errno::Unsupported, None, None, 0))
        );
        let wowlan = [uapi::NL80211_CMD_GET_WOWLAN, 1, 0, 0];
        assert!(RequestHeader::parse(&wowlan, 1, Features::default()).is_err());
        assert!(
            RequestHeader::parse(
                &wowlan,
                1,
                Features {
                    power_management: true,
                    ..Features::default()
                }
            )
            .is_ok()
        );
        let request = header(
            uapi::NL80211_CMD_GET_WIPHY,
            &attr(uapi::NL80211_ATTR_WIPHY, &42u32.to_ne_bytes())?,
        );
        let h = RequestHeader::parse(&request, 0x301, Features::default())
            .map_err(|e| format!("{e:?}"))?;
        assert!(h.is_dump());
        assert!(h.unchecked_dump());
        assert_eq!(h.permission(), Permission::None);
        assert!(
            h.validate(&mut index)
                .map_err(|e| format!("{e:?}"))?
                .get(uapi::NL80211_ATTR_WIPHY)
                .is_none()
        );
        assert_eq!(
            h.validate_legacy_dump(&mut index)
                .map_err(|e| format!("{e:?}"))?
                .get(uapi::NL80211_ATTR_WIPHY)
                .and_then(wireless_cfg80211::nl80211::decoder::Attribute::u32),
            Some(42)
        );
        Ok(())
    }

    #[test]
    fn last_duplicate_is_borrowed_and_bad_earlier_duplicate_is_rejected() -> Result<(), String> {
        let mut attrs = attr(uapi::NL80211_ATTR_IFINDEX, &1u32.to_ne_bytes())?;
        attrs.extend(attr(uapi::NL80211_ATTR_IFINDEX, &2u32.to_ne_bytes())?);
        let request = header(uapi::NL80211_CMD_CONNECT, &attrs);
        let mut index = [0; INDEX_LEN];
        let parsed = RequestHeader::parse(&request, 1, Features::default())
            .and_then(|h| h.validate(&mut index))
            .map_err(|e| format!("{e:?}"))?;
        let last = parsed.get(uapi::NL80211_ATTR_IFINDEX).ok_or("ifindex")?;
        assert_eq!(last.u32(), Some(2));
        assert_eq!(last.offset(), 28);
        assert!(core::ptr::eq(last.bytes(), &raw const request[16..20]));
        assert_eq!(parsed.header().attributes().count(), 2);

        let mut attrs = attr(uapi::NL80211_ATTR_IFINDEX, &[1, 2])?;
        attrs.extend(attr(uapi::NL80211_ATTR_IFINDEX, &2u32.to_ne_bytes())?);
        let request = header(uapi::NL80211_CMD_CONNECT, &attrs);
        assert_eq!(
            RequestHeader::parse(&request, 1, Features::default())
                .and_then(|h| h.validate(&mut index))
                .err()
                .map(details),
            Some(error(
                Errno::Range,
                Some(Diagnostic::Policy),
                Some(20),
                root_policy(uapi::NL80211_ATTR_IFINDEX)
            ))
        );
        Ok(())
    }

    #[test]
    fn strict_policy_and_nested_extended_ack_offsets() -> Result<(), String> {
        let mut index = [0; INDEX_LEN];
        // Strict policy is applied to newer attribute IDs even on old commands.
        let child = attr(uapi::NL80211_ATTR_MLO_LINK_ID, &[255])?;
        let entry = attr(1, &child)?;
        let attrs = attr(uapi::NL80211_ATTR_MLO_LINKS | NESTED, &entry)?;
        for command in [uapi::NL80211_CMD_CONNECT, uapi::NL80211_CMD_ADD_LINK] {
            let request = header(command, &attrs);
            assert_eq!(
                RequestHeader::parse(&request, 1, Features::default())
                    .and_then(|h| h.validate(&mut index))
                    .err()
                    .map(details),
                Some(error(
                    Errno::Range,
                    Some(Diagnostic::IntegerRange),
                    Some(28),
                    root_policy(uapi::NL80211_ATTR_MLO_LINK_ID)
                ))
            );
        }
        let attrs = attr(uapi::NL80211_ATTR_MLO_LINKS, &entry)?;
        let request = header(uapi::NL80211_CMD_CONNECT, &attrs);
        assert_eq!(
            RequestHeader::parse(&request, 1, Features::default())
                .and_then(|h| h.validate(&mut index))
                .err()
                .map(details),
            Some(error(
                Errno::Invalid,
                Some(Diagnostic::NestedMissing),
                Some(20),
                root_policy(uapi::NL80211_ATTR_MLO_LINKS)
            ))
        );
        let attrs = attr(uapi::NL80211_ATTR_MAC, &[0; 7])?;
        for command in [uapi::NL80211_CMD_CONNECT, uapi::NL80211_CMD_ADD_LINK] {
            let request = header(command, &attrs);
            let result = RequestHeader::parse(&request, 1, Features::default())
                .and_then(|h| h.validate(&mut index));
            if command == uapi::NL80211_CMD_CONNECT {
                assert!(result.is_ok());
            } else {
                assert_eq!(
                    result.err().map(details),
                    Some(error(
                        Errno::Invalid,
                        Some(Diagnostic::Length),
                        Some(20),
                        root_policy(uapi::NL80211_ATTR_MAC)
                    ))
                );
            }
        }
        Ok(())
    }

    #[test]
    fn truncated_padding_is_accepted_but_positive_trailing_bytes_are_not_strict()
    -> Result<(), String> {
        let mut index = [0; INDEX_LEN];
        let mut attrs = attr(uapi::NL80211_ATTR_SSID, b"abc")?;
        attrs.truncate(7);
        let mut request = header(uapi::NL80211_CMD_ADD_LINK, &attrs);
        let result = RequestHeader::parse(&request, 1, Features::default())
            .and_then(|h| h.validate(&mut index))
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(result.warning(), None);
        assert_eq!(
            result
                .get(uapi::NL80211_ATTR_SSID)
                .map(wireless_cfg80211::nl80211::decoder::Attribute::bytes),
            Some(&b"abc"[..])
        );
        request.extend_from_slice(&[0, 1]);
        assert_eq!(
            RequestHeader::parse(&request, 1, Features::default())
                .and_then(|h| h.validate(&mut index))
                .err()
                .map(details),
            Some(error(Errno::Invalid, Some(Diagnostic::Trailing), None, 0))
        );
        request[0] = uapi::NL80211_CMD_CONNECT;
        let result = RequestHeader::parse(&request, 1, Features::default())
            .and_then(|h| h.validate(&mut index))
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(result.warning(), Some(Diagnostic::Trailing));
        Ok(())
    }

    // These are wire-contract vectors from nl80211 policy declarations and
    // IEEE information-element geometry. No legacy executable supplies an
    // expected result. The request is structurally validated, not dispatched.
    fn validate_field(kind: u16, bytes: &[u8], expected: Option<Errno>) -> Result<(), String> {
        let wire = header(uapi::NL80211_CMD_ADD_LINK, &attr(kind, bytes)?);
        let mut index = [0; INDEX_LEN];
        let result = RequestHeader::parse(&wire, 1, Features::default())
            .and_then(|h| h.validate(&mut index));
        if let Some(errno) = expected {
            let err = result.err().ok_or_else(|| {
                format!(
                    "accepted invalid attribute {kind} with {} bytes",
                    bytes.len()
                )
            })?;
            assert_eq!(err.errno, errno, "attribute {kind}, bytes {bytes:?}");
        } else {
            let parsed = result.map_err(|e| format!("rejected attribute {kind}: {e:?}"))?;
            let value = parsed.get(kind & 0x3fff).ok_or("lost accepted field")?;
            assert_eq!(value.bytes(), bytes);
            assert_eq!(value.raw_type(), kind);
            assert_eq!(value.offset(), 20);
        }
        Ok(())
    }

    #[test]
    fn strict_request_scalar_string_flag_and_binary_boundaries() -> Result<(), String> {
        // Interface names: at most 15 characters plus terminating NUL.
        // SSID is arbitrary binary up to 32 octets, including embedded NUL.
        let name = b"abcdefghijklmno\0";
        let long_name = b"abcdefghijklmnop\0";
        let ssid = [0xa5; 33];
        for (kind, bytes, expected) in [
            (uapi::NL80211_ATTR_IFNAME, &name[..], None),
            (uapi::NL80211_ATTR_IFNAME, &name[..15], Some(Errno::Invalid)),
            (
                uapi::NL80211_ATTR_IFNAME,
                &long_name[..],
                Some(Errno::Invalid),
            ),
            (uapi::NL80211_ATTR_SSID, &ssid[..32], None),
            (uapi::NL80211_ATTR_SSID, &ssid[..], Some(Errno::Range)),
            (uapi::NL80211_ATTR_SSID, &[0, 0xff, 0][..], None),
            (uapi::NL80211_ATTR_SOCKET_OWNER, &[][..], None),
            (
                uapi::NL80211_ATTR_SOCKET_OWNER,
                &[0][..],
                Some(Errno::Range),
            ),
            (uapi::NL80211_ATTR_KEY_IDX, &[0][..], None),
            (uapi::NL80211_ATTR_KEY_IDX, &[7][..], None),
            (uapi::NL80211_ATTR_KEY_IDX, &[8][..], Some(Errno::Range)),
            (
                uapi::NL80211_ATTR_WIPHY_RETRY_SHORT,
                &[0][..],
                Some(Errno::Range),
            ),
            (uapi::NL80211_ATTR_WIPHY_RETRY_SHORT, &[1][..], None),
            (uapi::NL80211_ATTR_WIPHY_RETRY_LONG, &[255][..], None),
            (uapi::NL80211_ATTR_MLO_LINK_ID, &[14][..], None),
            (
                uapi::NL80211_ATTR_MLO_LINK_ID,
                &[15][..],
                Some(Errno::Range),
            ),
        ] {
            validate_field(kind, bytes, expected)?;
        }
        for kind in [uapi::NL80211_ATTR_IFINDEX, uapi::NL80211_ATTR_WIPHY_FREQ] {
            validate_field(kind, &0x1234_5678u32.to_ne_bytes(), None)?;
            for size in [0, 1, 2, 3, 5, 8] {
                validate_field(kind, &[0; 8][..size], Some(Errno::Invalid))?;
            }
            validate_field(kind | NESTED, &1u32.to_ne_bytes(), Some(Errno::Invalid))?;
        }
        Ok(())
    }

    #[test]
    fn nested_link_arrays_reject_invalid_entries_at_the_wire_location() -> Result<(), String> {
        let first = attr(1, &attr(uapi::NL80211_ATTR_MLO_LINK_ID, &[0])?)?;
        let second = attr(2, &attr(uapi::NL80211_ATTR_MLO_LINK_ID, &[14])?)?;
        let mut children = first.clone();
        children.extend(&second);
        validate_field(uapi::NL80211_ATTR_MLO_LINKS | NESTED, &children, None)?;
        // A bad second member must not disappear behind the valid first one.
        let mut bad = first;
        bad.extend(attr(2, &attr(uapi::NL80211_ATTR_MLO_LINK_ID, &[15])?)?);
        let wire = header(
            uapi::NL80211_CMD_ADD_LINK,
            &attr(uapi::NL80211_ATTR_MLO_LINKS | NESTED, &bad)?,
        );
        let mut index = [0; INDEX_LEN];
        let err = RequestHeader::parse(&wire, 1, Features::default())
            .and_then(|h| h.validate(&mut index))
            .err()
            .ok_or("invalid second link accepted")?;
        assert_eq!(err.errno, Errno::Range);
        assert_eq!(err.diagnostic, Some(Diagnostic::IntegerRange));
        // Outer NLMSG(16)+GENL(4)+array NLA(4)+first entry(12)+second entry header(4).
        assert_eq!(err.offset, Some(40));
        for n in 1..4 {
            let entry = attr(1, &[0; 3][..n])?;
            validate_field(
                uapi::NL80211_ATTR_MLO_LINKS | NESTED,
                &entry,
                Some(Errno::Range),
            )?;
        }
        Ok(())
    }

    #[test]
    fn information_elements_must_have_complete_declared_payloads() -> Result<(), String> {
        // SSID "abc", supported rate 6 Mbps, then a zero-length element.
        let ies = [0, 3, b'a', b'b', b'c', 1, 1, 12, 3, 0];
        for end in 0..=ies.len() {
            let expected = if [0, 5, 8, 10].contains(&end) {
                None
            } else {
                Some(Errno::Invalid)
            };
            validate_field(uapi::NL80211_ATTR_IE, &ies[..end], expected)?;
        }
        let mut beacon = vec![0; 36];
        beacon[0] = 0x80; // management beacon, 24-byte header + 12 fixed bytes
        beacon.extend(&ies[..5]);
        validate_field(uapi::NL80211_ATTR_BEACON_HEAD, &beacon, None)?;
        for end in [0, 23, 24, 35, 37, 38, 40] {
            validate_field(
                uapi::NL80211_ATTR_BEACON_HEAD,
                &beacon[..end],
                Some(Errno::Invalid),
            )?;
        }
        Ok(())
    }

    #[test]
    fn he_capability_mcs_and_ppe_blocks_have_independent_length_vectors() -> Result<(), String> {
        // HE MAC(6), PHY(11), basic MCS/NSS(4); optional 160 and 80+80
        // maps add four bytes each. PPE carries 7 header bits plus 6
        // bits for each advertised NSS/RU pair.
        for (width, length) in [(0, 21), (8, 25), (16, 25), (24, 29)] {
            let mut he = vec![0; length];
            he[6] = width;
            validate_field(uapi::NL80211_ATTR_HE_CAPABILITY, &he, None)?;
            validate_field(
                uapi::NL80211_ATTR_HE_CAPABILITY,
                &he[..length - 1],
                Some(Errno::Invalid),
            )?;
        }
        // 1 NSS/one RU: 13 bits, 2 bytes; 2 NSS/four RUs: 55 bits, 7 bytes.
        // A 160-MHz map must precede the PPE header in the second fixture.
        for (width, header_offset, ppe_header, total) in [(0, 21, 0x08, 23), (8, 25, 0x79, 32)] {
            let mut he = vec![0; total];
            he[6] = width;
            he[12] = 0x80;
            he[header_offset] = ppe_header;
            validate_field(uapi::NL80211_ATTR_HE_CAPABILITY, &he, None)?;
            for cut in [header_offset, total - 1] {
                validate_field(
                    uapi::NL80211_ATTR_HE_CAPABILITY,
                    &he[..cut],
                    Some(Errno::Invalid),
                )?;
            }
        }
        Ok(())
    }

    #[test]
    fn uhr_operation_optional_blocks_must_be_present_when_advertised() -> Result<(), String> {
        // P802.11bn D1.3: fixed params+MCS set, optional DPS(4),
        // NPCA(4, optional bitmap 2), P-EDCA(3), DBE(1, bitmap 2).
        for (flag, size) in [(0, 6), (1, 10), (2, 10), (4, 9), (8, 7)] {
            let mut uhr = vec![0; size];
            uhr[0] = flag;
            validate_field(uapi::NL80211_ATTR_UHR_OPERATION, &uhr, None)?;
            validate_field(
                uapi::NL80211_ATTR_UHR_OPERATION,
                &uhr[..size - 1],
                Some(Errno::Invalid),
            )?;
        }
        // All four blocks, with NPCA and DBE disabled-subchannel bitmaps.
        let mut all = [0; 22];
        all[0] = 0x0f;
        all[12] = 0x80;
        all[19] = 0x08;
        validate_field(uapi::NL80211_ATTR_UHR_OPERATION, &all, None)?;
        for cut in 6..22 {
            validate_field(
                uapi::NL80211_ATTR_UHR_OPERATION,
                &all[..cut],
                Some(Errno::Invalid),
            )?;
        }
        Ok(())
    }

    #[test]
    fn nan_availability_and_ulw_length_fields_cannot_alias_following_data() -> Result<(), String> {
        let avail = [0x12, 3, 0, 1, 2, 3];
        validate_field(uapi::NL80211_ATTR_NAN_AVAIL_BLOB, &avail, None)?;
        for cut in 0..avail.len() {
            validate_field(
                uapi::NL80211_ATTR_NAN_AVAIL_BLOB,
                &avail[..cut],
                Some(Errno::Invalid),
            )?;
        }
        let mut wrong = avail;
        wrong[0] = 0x17;
        validate_field(
            uapi::NL80211_ATTR_NAN_AVAIL_BLOB,
            &wrong,
            Some(Errno::Invalid),
        )?;
        let mut ulw = Vec::new();
        for len in [16u8, 18, 21, 23] {
            let mut record = vec![0; 3 + usize::from(len)];
            record[..3].copy_from_slice(&[0x17, len, 0]);
            validate_field(uapi::NL80211_ATTR_NAN_ULW, &record, None)?;
            validate_field(
                uapi::NL80211_ATTR_NAN_ULW,
                &record[..record.len() - 1],
                Some(Errno::Invalid),
            )?;
            ulw.extend(record);
        }
        validate_field(uapi::NL80211_ATTR_NAN_ULW, &ulw, None)?;
        ulw.push(0x17);
        validate_field(uapi::NL80211_ATTR_NAN_ULW, &ulw, Some(Errno::Invalid))?;
        for len in [0u8, 15, 17, 19, 20, 22, 24] {
            let mut record = vec![0; 3 + usize::from(len)];
            record[..3].copy_from_slice(&[0x17, len, 0]);
            validate_field(uapi::NL80211_ATTR_NAN_ULW, &record, Some(Errno::Invalid))?;
        }
        Ok(())
    }
    #[test]
    fn bounded_nested_policy_accepts_shallow_input_and_rejects_excessive_depth()
    -> Result<(), String> {
        let kind = uapi::NL80211_ATTR_COLOR_CHANGE_ELEMS | NESTED;
        let mut inner = attr(uapi::NL80211_ATTR_IFINDEX, &7u32.to_ne_bytes())?;
        for depth in 1..=64 {
            inner = attr(kind, &inner)?;
            // Small ordinary nests are accepted; a maliciously deep nest
            // must be rejected rather than exhaust the kernel stack.
            if matches!(depth, 1 | 3) {
                let wire = header(uapi::NL80211_CMD_ADD_LINK, &inner);
                let mut index = [0; INDEX_LEN];
                assert!(
                    RequestHeader::parse(&wire, 1, Features::default())
                        .and_then(|h| h.validate(&mut index))
                        .is_ok()
                );
            }
        }
        let wire = header(uapi::NL80211_CMD_ADD_LINK, &inner);
        let mut index = [0; INDEX_LEN];
        let error = RequestHeader::parse(&wire, 1, Features::default())
            .and_then(|h| h.validate(&mut index))
            .err()
            .ok_or("excessive nesting accepted")?;
        assert_eq!(error.errno, Errno::Invalid);
        assert_eq!(error.diagnostic, Some(Diagnostic::Recursion));
        Ok(())
    }
}

#[test]
fn kernel_policy_callbacks_reject_malformed_payloads() -> Result<(), String> {
    use wireless_cfg80211::nl80211::decoder::{Errno, validate_custom_payload};
    let mut beacon = [0; 36];
    beacon[0] = 0x80;
    let cases: [(&[u8], &[u8], bool); 9] = [
        (&[], &[1, 2, 3], true),
        (&beacon, &[0], true),
        (&[0; 21], &[0; 20], false),
        (&[1, 0x7f], &[0x80], false),
        (&[0x50, 0x6f, 0x9a, 1, 0, 0], &[0; 6], true),
        (&[0x12, 0, 0], &[0x12, 1, 0], false),
        (&[], &[0x17, 16, 0], false),
        (&[0; 11], &[0; 10], false),
        (&[0; 6], &[0; 5], false),
    ];
    for (callback, (valid, invalid, identifies_attr)) in (0u8..).zip(cases) {
        assert_eq!(validate_custom_payload(callback, valid), Ok(()));
        let error = validate_custom_payload(callback, invalid)
            .err()
            .ok_or("invalid callback payload accepted")?;
        assert_eq!(error.errno, Errno::Invalid);
        assert_eq!(error.offset, identifies_attr.then_some(0));
        assert_eq!(error.policy, None);
    }
    assert!(validate_custom_payload(9, &[]).is_err());
    Ok(())
}
