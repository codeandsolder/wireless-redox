// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ieee80211::frame::Frame;
use wireless_mac80211::{
    bip::{Binding, Crypto, Input},
    pmf::{self, Decrypt, EncryptedInput, Error, Peer, Plan, Unprotected},
    rx_fragments::PacketNumber,
    rx_security::{Algorithm, BipAlgorithm, BipKeys, Install, Keys, Outcome, Scope, Traffic},
};

const ADDRESS: [u8; 6] = [2, 1, 2, 3, 4, 5];
const LOCAL: [u8; 6] = [2, 6, 7, 8, 9, 10];
const PAIR: Scope = Scope::Pairwise {
    peer: NonZeroU64::MIN,
};
const GROUP: Scope = Scope::Group {
    peer: NonZeroU64::MIN,
    link: NonZeroU64::MIN,
};
const BINDING: Binding = Binding {
    scope: GROUP,
    transmitter: ADDRESS,
    bssid: ADDRESS,
};
const ACTIVE: Peer = Peer::Known {
    associated: true,
    pmf: true,
    pairwise_required: true,
    beacon_required: false,
    encrypted_association: false,
};
const HANDSHAKE: Peer = Peer::Known {
    associated: true,
    pmf: true,
    pairwise_required: false,
    beacon_required: false,
    encrypted_association: false,
};
const LEGACY: Peer = Peer::Known {
    associated: true,
    pmf: false,
    pairwise_required: false,
    beacon_required: false,
    encrypted_association: false,
};
type TestResult = Result<(), String>;
fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}
fn frame(subtype: u8, group: bool, protected: bool, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 24];
    bytes[0] = subtype << 4;
    bytes[1] = u8::from(protected) << 6;
    bytes[4..10].copy_from_slice(if group { &[255; 6] } else { &LOCAL });
    bytes[10..16].copy_from_slice(&ADDRESS);
    bytes[16..22].copy_from_slice(&ADDRESS);
    bytes.extend(body);
    bytes
}
fn decide(subtype: u8, group: bool, body: &[u8], peer: Peer) -> Result<Plan, Error> {
    let bytes = frame(subtype, group, false, body);
    pmf::plan(
        Frame::parse(&bytes).map_err(|_| Error::InvalidCrypto)?,
        peer,
    )
}
#[test]
fn handshake_disconnects_and_beacon_protection_are_distinct() {
    for subtype in [10, 12] {
        assert_eq!(decide(subtype, false, &[1, 0], HANDSHAKE), Ok(Plan::Clear));
        assert_eq!(
            decide(subtype, false, &[1, 0], ACTIVE),
            Err(Error::Unprotected(Unprotected::Disconnect))
        );
        assert_eq!(
            decide(subtype, true, &[1, 0], HANDSHAKE),
            Err(Error::Unprotected(Unprotected::Disconnect))
        );
        assert_eq!(decide(subtype, true, &[1, 0], LEGACY), Ok(Plan::Clear));
    }
    for subtype in [0, 1, 2, 3] {
        let peer = Peer::Known {
            associated: false,
            pmf: true,
            pairwise_required: true,
            beacon_required: false,
            encrypted_association: true,
        };
        assert_eq!(
            decide(subtype, false, &[0; 12], peer),
            Err(Error::Unprotected(Unprotected::EncryptedAssociation))
        );
    }
    let peer = Peer::Known {
        associated: true,
        pmf: true,
        pairwise_required: true,
        beacon_required: true,
        encrypted_association: false,
    };
    assert_eq!(
        decide(8, true, &[0; 12], peer),
        Err(Error::Unprotected(Unprotected::Beacon))
    );
    assert_eq!(decide(8, true, &[0; 12], ACTIVE), Ok(Plan::Clear));
    assert_eq!(
        decide(13, true, &[13, 0], ACTIVE),
        Err(Error::Unprotected(Unprotected::GroupPrivacy))
    );
    assert!(matches!(
        decide(13, false, &[3], ACTIVE),
        Err(Error::Header(_))
    ));
    assert!(matches!(
        decide(8, false, &[0; 12], ACTIVE),
        Err(Error::Header(_))
    ));
}

#[derive(Debug)]
struct TestCrypto {
    calls: usize,
    fail: bool,
}
impl Decrypt<Vec<u8>> for TestCrypto {
    type Error = ();
    fn authenticate<'a>(
        &mut self,
        input: EncryptedInput<'a>,
        key: &Vec<u8>,
        _: &'a mut [u8],
    ) -> Result<&'a [u8], ()> {
        self.calls += 1;
        assert_eq!(input.link_addresses[1..], [ADDRESS, ADDRESS]);
        assert_eq!(key.len(), input.algorithm.key_bytes());
        if self.fail {
            return Err(());
        }
        let tag = if input.algorithm == Algorithm::Ccmp128 {
            8
        } else {
            16
        };
        input
            .frame
            .body()
            .get(8..input.frame.body().len() - tag)
            .ok_or(())
    }
}
impl Crypto<Vec<u8>> for TestCrypto {
    type Error = ();
    fn tag(&mut self, _: BipAlgorithm, _: &Vec<u8>, _: Input<'_>) -> Result<[u8; 16], ()> {
        self.calls += 1;
        if self.fail { Err(()) } else { Ok([0; 16]) }
    }
}
fn install(
    keys: &mut Keys<Vec<u8>>,
    algorithm: Algorithm,
) -> Result<wireless_mac80211::rx_security::Identity, String> {
    let mut proposed = Some(vec![0x42; algorithm.key_bytes()]);
    let mut retired = None;
    let Install::Program(op) = check(keys.stage(0, algorithm, None, &mut proposed, &mut retired))?
    else {
        return Err("stage".into());
    };
    check(keys.finish_install(op, Outcome::Accepted))?;
    Ok(op.identity())
}
fn encrypted_frame(algorithm: Algorithm, group: bool, category: u8) -> Vec<u8> {
    let mut body = vec![1, 0, 0, 0x20, 0, 0, 0, 0, category, 0];
    body.resize(
        body.len()
            + if algorithm == Algorithm::Ccmp128 {
                8
            } else {
                16
            },
        0,
    );
    frame(13, group, true, &body)
}
#[test]
fn modern_aead_management_replay_is_independent_and_authentication_precedes_commit() -> TestResult {
    for algorithm in [
        Algorithm::Ccmp128,
        Algorithm::Ccmp256,
        Algorithm::Gcmp128,
        Algorithm::Gcmp256,
    ] {
        let mut keys = Keys::new(PAIR, false);
        let id = install(&mut keys, algorithm)?;
        let bytes = encrypted_frame(algorithm, false, 8);
        let frame = check(Frame::parse(&bytes))?;
        let mut crypto = TestCrypto {
            calls: 0,
            fail: true,
        };
        let mut scratch = [0; 64];
        assert_eq!(check(pmf::plan(frame, ACTIVE))?, Plan::Encrypted);
        assert_eq!(
            pmf::encrypted(frame, ACTIVE, PAIR, &mut keys, &mut crypto, &mut scratch).err(),
            Some(Error::Authentication)
        );
        assert_eq!(
            check(keys.floor(id, Traffic::Management))?.map(PacketNumber::get),
            Some(0)
        );
        crypto.fail = false;
        let admitted = check(pmf::encrypted(
            frame,
            ACTIVE,
            PAIR,
            &mut keys,
            &mut crypto,
            &mut scratch,
        ))?;
        assert_eq!(admitted.body, &[8, 0]);
        let mut too_short = [0xff; 25];
        assert!(admitted.copy_frame(&mut too_short).is_none());
        assert_eq!(too_short, [0xff; 25]);
        let mut delivered = [0xff; 64];
        let delivered_frame = admitted.copy_frame(&mut delivered).ok_or("delivery")?;
        let delivered_frame = check(Frame::parse(delivered_frame))?;
        assert!(delivered_frame.control().protected());
        assert_eq!(delivered_frame.header(), frame.header());
        assert_eq!(delivered_frame.body(), &[8, 0]);
        assert_eq!(delivered[26..], [0xff; 38]);
        assert_eq!(
            admitted.proof.ok_or("proof")?.traffic(),
            Traffic::Management
        );
        assert_eq!(
            check(keys.floor(id, Traffic::Management))?.map(PacketNumber::get),
            Some(1)
        );
        assert_eq!(
            check(keys.floor(id, Traffic::NonQos))?.map(PacketNumber::get),
            Some(0)
        );
        assert_eq!(
            pmf::encrypted(frame, ACTIVE, PAIR, &mut keys, &mut crypto, &mut scratch).err(),
            Some(Error::Key(wireless_mac80211::rx_security::Error::Replay))
        );
        assert_eq!(crypto.calls, 2);
    }
    Ok(())
}
#[test]
fn encrypted_group_actions_cannot_substitute_for_bip() -> TestResult {
    let mut keys = Keys::new(GROUP, true);
    let id = install(&mut keys, Algorithm::Gcmp128)?;
    let mut crypto = TestCrypto {
        calls: 0,
        fail: false,
    };
    let mut scratch = [0; 64];
    for category in [3, 4, 8, 9, 15, 37] {
        let bytes = encrypted_frame(Algorithm::Gcmp128, true, category);
        assert_eq!(
            pmf::encrypted(
                check(Frame::parse(&bytes))?,
                ACTIVE,
                GROUP,
                &mut keys,
                &mut crypto,
                &mut scratch
            )
            .err(),
            Some(Error::InvalidCrypto)
        );
        assert_eq!(
            check(keys.floor(id, Traffic::Management))?.map(PacketNumber::get),
            Some(0)
        );
    }
    let bytes = encrypted_frame(Algorithm::Gcmp128, true, 13);
    let admitted = check(pmf::encrypted(
        check(Frame::parse(&bytes))?,
        ACTIVE,
        GROUP,
        &mut keys,
        &mut crypto,
        &mut scratch,
    ))?;
    assert_eq!(admitted.body, &[13, 0]);
    Ok(())
}
#[test]
fn missing_and_reprogramming_beacon_keys_never_reopen_clear_admission() -> TestResult {
    let mut keys = check(BipKeys::new_management(GROUP, true))?;
    let mut proposed = Some(vec![0; 16]);
    let mut retired = None;
    let Install::Program(op) =
        check(keys.stage(6, BipAlgorithm::Cmac128, None, &mut proposed, &mut retired))?
    else {
        return Err("stage".into());
    };
    let bytes = frame(8, true, false, &[0; 12]);
    let mut crypto = TestCrypto {
        calls: 0,
        fail: false,
    };
    assert_eq!(
        pmf::clear_or_bip(&bytes, ACTIVE, BINDING, Some(&mut keys), &mut crypto).err(),
        Some(Error::Unprotected(Unprotected::Beacon))
    );
    check(keys.finish_install(op, Outcome::Accepted))?;
    assert_eq!(
        pmf::clear_or_bip(&bytes, ACTIVE, BINDING, Some(&mut keys), &mut crypto).err(),
        Some(Error::Unprotected(Unprotected::Beacon))
    );
    let _retry = check(keys.reprogram_quiesced(op.identity()))?;
    assert_eq!(
        pmf::clear_or_bip(&bytes, ACTIVE, BINDING, Some(&mut keys), &mut crypto).err(),
        Some(Error::Unprotected(Unprotected::Beacon))
    );
    assert_eq!(crypto.calls, 0);
    Ok(())
}

#[test]
fn unprotected_notices_only_follow_reportable_rejections() -> TestResult {
    use wireless_mac80211::pmf::{Notice, NoticeKind};
    for (subtype, body, kind, reason) in [
        (12, 2, NoticeKind::Deauthentication, Unprotected::Disconnect),
        (10, 2, NoticeKind::Disassociation, Unprotected::Disconnect),
        (8, 12, NoticeKind::Beacon, Unprotected::Beacon),
    ] {
        let bytes = frame(subtype, true, false, &vec![0; body]);
        let notice = Notice::from_rejection(&bytes, Error::Unprotected(reason)).ok_or("notice")?;
        assert_eq!(notice.kind(), kind);
        assert_eq!(notice.bytes(), bytes);
        for error in [
            Error::Authentication,
            Error::MissingKey,
            Error::BeforeAssociation,
            Error::Unprotected(Unprotected::Robust),
        ] {
            assert_eq!(Notice::from_rejection(&bytes, error), None);
        }
        let protected = frame(subtype, true, true, &vec![0; body]);
        assert_eq!(
            Notice::from_rejection(&protected, Error::Unprotected(reason)),
            None
        );
    }
    Ok(())
}

#[test]
fn beacon_notices_follow_actual_admission() -> TestResult {
    use wireless_mac80211::pmf::{Notice, NoticeKind};
    let mut crypto = TestCrypto {
        calls: 0,
        fail: false,
    };
    let mut body = vec![0; 12];
    body.extend([76, 16, 4, 0]);
    body.extend([0; 14]);
    let bytes = frame(8, true, false, &body);
    let error = pmf::clear_or_bip(&bytes, ACTIVE, BINDING, None, &mut crypto)
        .err()
        .ok_or("wrong key class admitted")?;
    assert_eq!(error, Error::Unprotected(Unprotected::Beacon));
    assert_eq!(
        Notice::from_rejection(&bytes, error)
            .ok_or("notice")?
            .kind(),
        NoticeKind::Beacon
    );
    body[14] = 6;
    let bytes = frame(8, true, false, &body);
    assert!(
        check(pmf::clear_or_bip(
            &bytes,
            ACTIVE,
            BINDING,
            None,
            &mut crypto
        ))?
        .proof
        .is_none()
    );
    let required = Peer::Known {
        associated: true,
        pmf: true,
        pairwise_required: true,
        beacon_required: true,
        encrypted_association: false,
    };
    assert_eq!(
        pmf::clear_or_bip(&bytes, required, BINDING, None, &mut crypto).err(),
        Some(Error::MissingKey)
    );
    let bytes = frame(8, true, false, &[0; 12]);
    let error = pmf::clear_or_bip(&bytes, required, BINDING, None, &mut crypto)
        .err()
        .ok_or("unprotected beacon admitted")?;
    assert_eq!(
        Notice::from_rejection(&bytes, error)
            .ok_or("notice")?
            .kind(),
        NoticeKind::Beacon
    );
    assert_eq!(crypto.calls, 0);
    Ok(())
}

#[test]
fn per_interface_notice_gate_handles_zero_wrap_reconnect_and_disconnects() -> TestResult {
    use wireless_mac80211::pmf::{Notice, NoticeGate};
    let bytes = frame(8, true, false, &[0; 12]);
    let beacon =
        Notice::from_rejection(&bytes, Error::Unprotected(Unprotected::Beacon)).ok_or("beacon")?;
    let bytes = frame(12, true, false, &[0; 2]);
    let disconnect = Notice::from_rejection(&bytes, Error::Unprotected(Unprotected::Disconnect))
        .ok_or("disconnect")?;
    let mut gate = NoticeGate::new();
    let mut other = NoticeGate::new();
    assert!(gate.admit(beacon, 0));
    assert!(!gate.admit(beacon, 0));
    assert!(other.admit(beacon, 0));
    assert!(gate.admit(disconnect, 9_999));
    assert!(gate.admit(disconnect, 9_999));
    assert!(!gate.admit(beacon, 9_999));
    assert!(gate.admit(beacon, 10_000));
    gate.reset();
    let start = u64::MAX - 5_000;
    assert!(gate.admit(beacon, start));
    assert!(!gate.admit(beacon, start.wrapping_add(9_999)));
    assert!(gate.admit(beacon, start.wrapping_add(10_000)));
    assert!(!gate.admit(beacon, start));
    gate.reset();
    assert!(gate.admit(beacon, start));
    Ok(())
}

#[test]
fn plaintext_action_admission_by_protocol_category() {
    // IEEE action categories: HT, unprotected WNM, self-protected,
    // unprotected DMG, VHT, S1G, and vendor-specific plaintext actions.
    for category in [7, 11, 15, 20, 21, 22, 127] {
        for peer in [ACTIVE, HANDSHAKE, LEGACY, Peer::Unknown] {
            assert_eq!(decide(13, false, &[category, 0], peer), Ok(Plan::Clear));
        }
    }

    // Ordinary robust categories (spectrum, QoS, BA, radio measurements,
    // FT, SA Query, WNM, protected EHT/UHR, etc.) and unknown categories
    // must not be a loophole in negotiated PMF.
    for category in 0..=u8::MAX {
        if [4, 7, 9, 11, 13, 14, 15, 20, 21, 22, 127].contains(&category) {
            continue;
        }
        let body = [category, 0];
        assert_eq!(
            decide(13, false, &body, ACTIVE),
            Err(Error::Unprotected(Unprotected::Robust))
        );
        assert_eq!(
            decide(13, false, &body, HANDSHAKE),
            Err(Error::Unprotected(Unprotected::Robust))
        );
        assert_eq!(decide(13, false, &body, LEGACY), Ok(Plan::Clear));
        assert_eq!(
            decide(13, false, &body, Peer::Unknown),
            Err(Error::BeforeAssociation)
        );
        assert_eq!(
            decide(13, true, &body, ACTIVE),
            Err(Error::Unprotected(Unprotected::Robust))
        );
    }
    // Protected-dual frames cannot be delivered as cleartext even to a
    // legacy associated peer. The mesh/multihop group classes need privacy.
    for peer in [ACTIVE, HANDSHAKE, LEGACY] {
        assert_eq!(
            decide(13, false, &[9, 0], peer),
            Err(Error::Unprotected(Unprotected::ProtectedDual))
        );
    }
    assert_eq!(
        decide(13, false, &[9, 0], Peer::Unknown),
        Err(Error::BeforeAssociation)
    );
    for category in [13, 14] {
        assert_eq!(
            decide(13, true, &[category, 0], ACTIVE),
            Err(Error::Unprotected(Unprotected::GroupPrivacy))
        );
        assert_eq!(
            decide(13, false, &[category, 0], ACTIVE),
            Err(Error::Unprotected(Unprotected::Robust))
        );
    }
}

#[test]
fn public_action_protection_is_negotiated_per_peer_and_address_class() {
    // Public action codes that have no protected dual representation.
    let clear_only = [0, 3, 7, 9, 14, 15, 32, 33, 34];
    for code in 0..=u8::MAX {
        let body = [4, code];
        let expected = if clear_only.contains(&code) {
            Ok(Plan::Clear)
        } else {
            Err(Error::Unprotected(Unprotected::PublicAction))
        };
        assert_eq!(decide(13, false, &body, ACTIVE), expected);
        assert_eq!(decide(13, false, &body, LEGACY), Ok(Plan::Clear));
        assert_eq!(decide(13, false, &body, Peer::Unknown), Ok(Plan::Clear));
        assert_eq!(decide(13, true, &body, ACTIVE), Ok(Plan::Clear));
    }
}

#[test]
fn software_receive_integrity_rekey_is_atomic_and_does_not_reset_replay() -> TestResult {
    let scope = Scope::Group {
        peer: core::num::NonZeroU64::MIN,
        link: core::num::NonZeroU64::MIN,
    };
    let mut keys = check(BipKeys::new_management(scope, true))?;
    let mut retired = None;
    let initial = PacketNumber::new(30);
    let first = check(keys.install_receive_integrity(
        4,
        BipAlgorithm::Cmac128,
        initial,
        &mut Some([1; 16]),
        &mut retired,
    ))?;
    let epoch = keys.epoch(4).ok_or("first epoch")?;
    let same = check(keys.install_receive_integrity(
        4,
        BipAlgorithm::Cmac128,
        PacketNumber::new(1),
        &mut Some([1; 16]),
        &mut retired,
    ))?;
    assert_eq!(same, first);
    assert_eq!(keys.epoch(4), Some(epoch));
    assert_eq!(check(keys.floor(first, Traffic::Management))?, initial);
    let sibling = check(keys.install_receive_integrity(
        5,
        BipAlgorithm::Cmac128,
        None,
        &mut Some([2; 16]),
        &mut retired,
    ))?;
    let current = keys.epoch(4);
    let mut duplicate = Some([2; 16]);
    assert!(
        keys.install_receive_integrity(
            4,
            BipAlgorithm::Cmac128,
            None,
            &mut duplicate,
            &mut retired
        )
        .is_err()
    );
    assert_eq!(keys.epoch(4), current);
    assert_eq!(keys.live(5), Some(sibling));
    assert!(retired.is_none());
    assert!(duplicate.is_some());
    let replacement = check(keys.install_receive_integrity(
        4,
        BipAlgorithm::Cmac128,
        PacketNumber::new(5),
        &mut Some([3; 16]),
        &mut retired,
    ))?;
    assert_ne!(replacement, first);
    assert_eq!(retired, Some([1; 16]));
    assert_eq!(
        check(keys.floor(replacement, Traffic::Management))?,
        PacketNumber::new(5)
    );
    assert!(keys.check_epoch(epoch).is_err());
    Ok(())
}
