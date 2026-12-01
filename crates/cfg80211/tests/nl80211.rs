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
