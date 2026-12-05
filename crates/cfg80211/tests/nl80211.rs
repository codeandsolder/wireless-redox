// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU32, NonZeroU64};
use wireless_cfg80211::nl80211::{Attributes, Error, Interface, MichaelEvent, Multicast};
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

fn unprotected_frame(subtype: u8, body: usize) -> Vec<u8> {
    let mut frame = vec![0; 24 + body];
    frame[0] = subtype << 4;
    frame[4..10].fill(255);
    frame[10..16].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    frame[16..22].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    frame
}

#[test]
fn exact_unprotected_event_commands_alignment_and_transactionality() -> Result<(), String> {
    use wireless_cfg80211::nl80211::UnprotectedReporter;
    use wireless_mac80211::pmf::{Error as PmfError, Notice, Unprotected};
    let interface = Interface {
        wiphy: 21,
        ifindex: NonZeroU32::MIN,
    };
    let mut reporter = UnprotectedReporter::new(interface);
    for (subtype, reason, body, command) in [
        (12, Unprotected::Disconnect, 2, 70),
        (10, Unprotected::Disconnect, 3, 71),
        (8, Unprotected::Beacon, 13, 138),
    ] {
        let frame = unprotected_frame(subtype, body);
        let notice =
            Notice::from_rejection(&frame, PmfError::Unprotected(reason)).ok_or("notice")?;
        let size = 20 + (4 + frame.len()).next_multiple_of(4);
        let mut output = vec![0xaa; size + 1];
        for length in 0..size {
            assert_eq!(
                reporter.encode(0, notice, &mut output[..length]),
                Err(Error::ShortOutput)
            );
            assert!(output.iter().all(|b| *b == 0xaa));
        }
        assert_eq!(reporter.encode(0, notice, &mut output), Ok(Some(size)));
        let mut expected = vec![command, 1, 0, 0];
        let wiphy = 21u32.to_ne_bytes();
        let ifindex = 1u32.to_ne_bytes();
        for (attr, value) in [(1u16, &wiphy[..]), (3, &ifindex[..]), (51, &frame[..])] {
            let length = u16::try_from(value.len() + 4).map_err(|e| e.to_string())?;
            expected.extend(length.to_ne_bytes());
            expected.extend(attr.to_ne_bytes());
            expected.extend(value);
            expected.resize(expected.len().next_multiple_of(4), 0);
        }
        assert_eq!(&output[..size], expected);
        assert_eq!(output[size], 0xaa);
    }
    Ok(())
}

#[test]
fn only_beacon_notices_are_throttled_per_interface_with_wraparound() -> Result<(), String> {
    use wireless_cfg80211::nl80211::UnprotectedReporter;
    use wireless_mac80211::pmf::{Error as PmfError, Notice, Unprotected};
    let beacon = unprotected_frame(8, 12);
    let disconnect = unprotected_frame(12, 2);
    let beacon = Notice::from_rejection(&beacon, PmfError::Unprotected(Unprotected::Beacon))
        .ok_or("beacon")?;
    let disconnect =
        Notice::from_rejection(&disconnect, PmfError::Unprotected(Unprotected::Disconnect))
            .ok_or("disconnect")?;
    let interface = Interface {
        wiphy: 21,
        ifindex: NonZeroU32::MIN,
    };
    let mut reporter = UnprotectedReporter::new(interface);
    let mut other = UnprotectedReporter::new(interface);
    let mut output = [0xaa; 128];
    let start = u64::MAX - 5_000;
    assert!(matches!(
        reporter.encode(start, beacon, &mut output),
        Ok(Some(_))
    ));
    assert!(matches!(
        other.encode(start, beacon, &mut output),
        Ok(Some(_))
    ));
    output.fill(0xaa);
    assert_eq!(
        reporter.encode(start.wrapping_add(9_999), beacon, &mut output),
        Ok(None)
    );
    assert_eq!(output, [0xaa; 128]);
    assert!(matches!(
        reporter.encode(start.wrapping_add(9_999), disconnect, &mut output),
        Ok(Some(_))
    ));
    assert!(matches!(
        reporter.encode(start.wrapping_add(10_000), beacon, &mut output),
        Ok(Some(_))
    ));
    assert_eq!(reporter.encode(start, beacon, &mut output), Ok(None));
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
        let mut wire = vec![0; (bytes.len() + 4).next_multiple_of(4)];
        wireless_cfg80211::nl80211::Attributes::new(&mut wire)
            .push(kind, bytes)
            .map_err(|e| format!("{e:?}"))?;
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
        (21 << 16) | attribute as u32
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
}

#[test]
fn kernel_policy_callbacks_use_original_native_validators() -> Result<(), String> {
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
