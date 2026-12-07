// SPDX-License-Identifier: GPL-2.0-only
//! Management admission and protection decisions expressed as wire scenarios,
//! rather than a transcript of the old driver's classification predicates.
use wireless_ieee80211::{
    frame::Frame,
    management::{Action, Error, Header, Kind, has_mmie, mmie_candidates},
};

type TestResult<T = ()> = Result<T, String>;

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> TestResult<T> {
    r.map_err(|e| format!("{e:?}"))
}

fn packet(subtype: u8, group: bool, plaintext: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 24];
    bytes[0] = subtype << 4;
    bytes[4..10].copy_from_slice(if group {
        &[255; 6]
    } else {
        &[2, 1, 2, 3, 4, 5]
    });
    bytes[10..16].copy_from_slice(&[4, 1, 2, 3, 4, 5]);
    bytes[16..22].copy_from_slice(&[6, 1, 2, 3, 4, 5]);
    bytes.extend_from_slice(plaintext);
    bytes
}

#[test]
fn management_admission_requires_complete_fixed_fields_and_unfragmented_header() -> TestResult {
    // IEEE 802.11 management fixed fields, not including optional IEs.
    let scenarios = [
        (0, 4, Kind::Association), // Association request: capabilities, listen interval.
        (1, 6, Kind::Association), // Association response: capabilities, status, AID.
        (2, 10, Kind::Association), // Reassociation request adds current AP.
        (3, 6, Kind::Association),
        (5, 12, Kind::Other), // Probe response: TSF, interval, capability.
        (8, 12, Kind::Beacon),
        (10, 2, Kind::Disconnect), // Disassociation reason.
        (11, 6, Kind::Other),      // Authentication algorithm, transaction, status.
        (12, 2, Kind::Disconnect), // Deauthentication reason.
        (
            13,
            2,
            Kind::Action(Action {
                category: 0,
                code: 0,
            }),
        ),
        (14, 2, Kind::Other),
    ];
    for (subtype, minimum, kind) in scenarios {
        let bytes = packet(subtype, subtype == 8, &[0; 14]);
        for length in 24..24 + minimum {
            let frame = check(Frame::parse(&bytes[..length]))?;
            assert_eq!(
                check(Header::parse(frame))?.kind(frame.body()),
                Err(Error::Truncated)
            );
        }
        let frame = check(Frame::parse(&bytes[..24 + minimum]))?;
        assert_eq!(check(Header::parse(frame))?.kind(frame.body()), Ok(kind));
        for (offset, mask) in [(1, 1), (1, 2), (1, 4), (22, 1)] {
            let mut invalid = bytes.clone();
            invalid[offset] |= mask;
            assert_eq!(
                Header::parse(check(Frame::parse(&invalid))?),
                Err(Error::Frame)
            );
        }
    }

    let unicast_beacon = packet(8, false, &[0; 12]);
    assert_eq!(
        Header::parse(check(Frame::parse(&unicast_beacon))?),
        Err(Error::InvalidBeacon)
    );
    let mut data = packet(0, false, &[0; 12]);
    data[0] = 8;
    assert_eq!(
        Header::parse(check(Frame::parse(&data))?),
        Err(Error::Frame)
    );
    Ok(())
}

#[test]
fn negotiated_management_protection_distinguishes_action_families() -> TestResult {
    // Category IDs from the IEEE management Action category assignments.
    // These are protocol roles, not an expectation generated from Linux.
    let robust = [
        (0, "spectrum management"),
        (1, "QoS"),
        (2, "DLS"),
        (3, "Block Ack"),
        (5, "radio measurement"),
        (6, "fast BSS transition"),
        (8, "SA Query"),
        (9, "protected dual public"),
        (10, "protected WNM"),
        (12, "TDLS"),
        (16, "DMG"),
        (17, "WMM"),
        (18, "FST"),
        (37, "protected EHT"),
        (43, "protected UHR"),
        (126, "protected vendor specific"),
    ];
    let unprotected = [
        (4, "public"),
        (7, "HT"),
        (11, "unprotected WNM"),
        (15, "self-protected mesh"),
        (20, "unprotected DMG"),
        (21, "VHT"),
        (22, "S1G"),
        (127, "vendor specific"),
    ];
    for (expected, families) in [(true, robust.as_slice()), (false, unprotected.as_slice())] {
        for &(category, name) in families {
            // Different action codes must not change the category's PMF class.
            for code in [0, 1, 31, 255] {
                let bytes = packet(13, false, &[category, code]);
                let frame = check(Frame::parse(&bytes))?;
                let header = check(Header::parse(frame))?;
                let kind = check(header.kind(frame.body()))?;
                assert!(!header.group());
                assert_eq!(kind, Kind::Action(Action { category, code }));
                assert_eq!(kind.robust(), expected, "{name}");
                assert!(!kind.group_privacy(), "{name}");
                let Kind::Action(action) = kind else {
                    return Err("not an action".into());
                };
                assert_eq!(action.protected_dual(), category == 9, "{name}");
            }
        }
    }
    for (category, name) in [(13, "mesh"), (14, "multihop")] {
        let bytes = packet(13, true, &[category, 0]);
        let frame = check(Frame::parse(&bytes))?;
        let header = check(Header::parse(frame))?;
        let kind = check(header.kind(frame.body()))?;
        assert!(header.group());
        assert!(kind.robust(), "{name}");
        assert!(kind.group_privacy(), "{name}");
    }
    for subtype in [10, 12] {
        let bytes = packet(subtype, true, &[7, 0]);
        let frame = check(Frame::parse(&bytes))?;
        let header = check(Header::parse(frame))?;
        assert!(header.group());
        assert!(check(header.kind(frame.body()))?.robust());
    }
    Ok(())
}

#[test]
fn public_action_protected_dual_is_negotiated_per_action() {
    // Public discovery/advertising actions that cannot be replaced with
    // protected-dual frames, even if a peer supports PMF.
    let public_only = [
        (0, "20/40 coexistence"),
        (3, "DSE regulatory location"),
        (7, "measurement pilot"),
        (9, "vendor specific"),
        (14, "TDLS discovery response"),
        (15, "location tracking"),
        (32, "FTM request"),
        (33, "FTM response"),
        (34, "FILS discovery"),
    ];
    let dual = [
        (1, "DSE enablement"),
        (2, "DSE deenablement"),
        (4, "extended channel switch"),
        (5, "DSE measurement request"),
        (6, "DSE measurement response"),
        (8, "DSE power constraint"),
        (10, "GAS initial request"),
        (11, "GAS initial response"),
        (12, "GAS comeback request"),
        (13, "GAS comeback response"),
        (16, "QAB request"),
        (24, "public key"),
        (31, "white space map"),
    ];
    for (expected, actions) in [(false, public_only.as_slice()), (true, dual.as_slice())] {
        for &(code, name) in actions {
            assert_eq!(
                Action { category: 4, code }.public_has_protected_dual(),
                expected,
                "{name}"
            );
            assert!(!Action { category: 9, code }.public_has_protected_dual());
        }
    }
}

#[test]
fn encrypted_action_body_is_classified_only_after_authentication() -> TestResult {
    // An encrypted action's first ciphertext octet must not be interpreted
    // as a public category before the upper layer supplies plaintext.
    let mut bytes = packet(13, false, &[4, 32, 0xa5, 0x5a]);
    bytes[1] = 0x40;
    let frame = check(Frame::parse(&bytes))?;
    let header = check(Header::parse(frame))?;
    assert!(header.control.protected());
    let authenticated_plaintext = [8, 1, 0x34, 0x12]; // SA Query response
    let kind = check(header.kind(&authenticated_plaintext))?;
    assert_eq!(
        kind,
        Kind::Action(Action {
            category: 8,
            code: 1
        })
    );
    assert!(kind.robust());
    Ok(())
}

#[test]
fn mmie_is_a_terminal_candidate_not_an_authenticated_key() {
    for (len, key) in [(16, 4u16), (24, 6)] {
        let mut element = vec![76, len];
        element.extend_from_slice(&key.to_le_bytes());
        element.resize(usize::from(len) + 2, 0);
        for (kind, fixed) in [
            (Kind::Beacon, 12),
            (Kind::Disconnect, 2),
            (
                Kind::Action(Action {
                    category: 8,
                    code: 0,
                }),
                2,
            ),
        ] {
            let mut body = vec![0; fixed];
            body.extend_from_slice(&element);
            assert_eq!(mmie_candidates(kind, &body).collect::<Vec<_>>(), [key]);
            assert!(has_mmie(kind, &body));
            assert!(!has_mmie(kind, &body[..body.len() - 1]));
            let last = body.len();
            body.push(0);
            assert!(!has_mmie(kind, &body));
            body.truncate(last);
            body[fixed + 1] ^= 1;
            assert!(!has_mmie(kind, &body));
            assert!(!has_mmie(Kind::Association, &body));
        }
    }
}
