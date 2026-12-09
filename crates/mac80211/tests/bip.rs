// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_mac80211::{
    bip::{self, Binding, Crypto, Error, Input},
    rx_fragments::PacketNumber,
    rx_security::{BipAlgorithm, BipKeys, Identity, Install, Outcome, Scope, Traffic},
};

const SCOPE: Scope = Scope::Group {
    peer: NonZeroU64::MIN,
    link: NonZeroU64::MIN,
};
const ADDRESS: [u8; 6] = [2, 1, 2, 3, 4, 5];
const BINDING: Binding = Binding {
    scope: SCOPE,
    transmitter: ADDRESS,
    bssid: ADDRESS,
};
const IPN: u64 = 0x0102_0304_0506;
type TestResult = Result<(), String>;
fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}
fn pn(number: u64) -> Result<PacketNumber, String> {
    PacketNumber::new(number).ok_or_else(|| "IPN".to_owned())
}
// Independently specified suite geometry, including the truncated CMAC-128 tag.
const fn suite(algorithm: BipAlgorithm) -> (usize, usize, bool) {
    match algorithm {
        BipAlgorithm::Cmac128 => (16, 8, false),
        BipAlgorithm::Cmac256 => (32, 16, false),
        BipAlgorithm::Gmac128 => (16, 16, true),
        BipAlgorithm::Gmac256 => (32, 16, true),
    }
}
fn material(algorithm: BipAlgorithm) -> Vec<u8> {
    (0u8..32).take(suite(algorithm).0).collect()
}
fn install(
    keys: &mut BipKeys<Vec<u8>>,
    algorithm: BipAlgorithm,
    index: u8,
    initial: u64,
) -> Result<Identity, String> {
    let mut proposed = Some(material(algorithm));
    let mut retired = None;
    let Install::Program(op) = check(keys.stage(
        index,
        algorithm,
        Some(pn(initial)?),
        &mut proposed,
        &mut retired,
    ))?
    else {
        return Err("not new".into());
    };
    check(keys.finish_install(op, Outcome::Accepted))?;
    Ok(op.identity())
}
fn frame(beacon: bool) -> ([u8; 128], usize) {
    let mut bytes = [0; 128];
    bytes[..2].copy_from_slice(&[if beacon { 0x80 } else { 0xc0 }, 0x38]);
    bytes[2..4].copy_from_slice(&[0x34, 0x12]);
    bytes[4..10].fill(0xff);
    bytes[10..16].copy_from_slice(&ADDRESS);
    bytes[16..22].copy_from_slice(&ADDRESS);
    bytes[22..24].copy_from_slice(&[0x30, 0x12]);
    if beacon {
        bytes[24..36].copy_from_slice(&[
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x64, 0, 1, 0,
        ]);
        (bytes, 36)
    } else {
        bytes[24..26].copy_from_slice(&[7, 0]);
        (bytes, 26)
    }
}
#[derive(Debug)]
struct Known {
    algorithm: BipAlgorithm,
    beacon: bool,
    calls: usize,
    fail: bool,
}
impl Crypto<Vec<u8>> for Known {
    type Error = String;
    fn tag(
        &mut self,
        algorithm: BipAlgorithm,
        key: &Vec<u8>,
        input: Input<'_>,
    ) -> Result<[u8; 16], Self::Error> {
        self.calls += 1;
        if self.fail {
            return Err("injected failure".into());
        }
        assert_eq!(algorithm, self.algorithm);
        assert_eq!(*key, material(algorithm));
        let (bytes, length) = frame(self.beacon);
        let mut expected = vec![bytes[0], 0];
        expected.extend_from_slice(&bytes[4..22]);
        if self.beacon {
            expected.extend_from_slice(&[0; 8]);
            expected.extend_from_slice(&bytes[32..length]);
        } else {
            expected.extend_from_slice(&bytes[24..length]);
        }
        let (_, mic_bytes, gmac) = suite(algorithm);
        expected.extend_from_slice(&[
            76,
            if mic_bytes == 8 { 16 } else { 24 },
            if self.beacon { 6 } else { 4 },
            0,
            6,
            5,
            4,
            3,
            2,
            1,
        ]);
        expected.resize(expected.len() + mic_bytes, 0);
        let actual: Vec<_> = input.spans().into_iter().flatten().copied().collect();
        if actual != expected {
            return Err("authenticated transcript differs".into());
        }
        assert_eq!(
            input.nonce,
            gmac.then_some([2, 1, 2, 3, 4, 5, 1, 2, 3, 4, 5, 6])
        );
        // OpenSSL 3 CMAC/GMAC known-answer tags for the independent transcript.
        let tag: u128 = match (algorithm, self.beacon) {
            (BipAlgorithm::Cmac128, false) => 0x8b91_5911_e153_489b_a873_7ab7_f335_334f,
            (BipAlgorithm::Cmac256, false) => 0x42a2_0769_6803_dade_30bf_701c_bf0e_10b4,
            (BipAlgorithm::Gmac128, false) => 0xcddf_f96c_d270_0ee3_5413_3e22_1eb6_7261,
            (BipAlgorithm::Gmac256, false) => 0x027f_c4b6_71e6_4115_3382_1e9a_2fde_79f5,
            (BipAlgorithm::Cmac128, true) => 0x0221_1937_16b8_34c4_0a2e_0810_51be_9164,
            (BipAlgorithm::Cmac256, true) => 0x1d4f_bc98_9c77_fead_ec29_1590_03d3_c5f9,
            (BipAlgorithm::Gmac128, true) => 0x2c4f_e582_891d_4b19_4256_f0fa_ba0b_7473,
            (BipAlgorithm::Gmac256, true) => 0x2e63_f30d_c526_53de_0139_6d95_55e6_5125,
        };
        Ok(tag.to_be_bytes())
    }
}

#[test]
fn all_four_suites_and_both_key_classes_authenticate_exact_transcripts() -> TestResult {
    for algorithm in [
        BipAlgorithm::Cmac128,
        BipAlgorithm::Cmac256,
        BipAlgorithm::Gmac128,
        BipAlgorithm::Gmac256,
    ] {
        let (key_bytes, mic_bytes, gmac) = suite(algorithm);
        assert_eq!(
            (
                algorithm.key_bytes(),
                algorithm.mic_bytes(),
                algorithm.gmac()
            ),
            (key_bytes, mic_bytes, gmac)
        );
        for beacon in [false, true] {
            let index = if beacon { 6 } else { 4 };
            let mut tx = check(BipKeys::new_management(SCOPE, false))?;
            let mut rx = check(BipKeys::new_management(SCOPE, true))?;
            let transmit = install(&mut tx, algorithm, index, IPN - 1)?;
            let receive = install(&mut rx, algorithm, index, IPN - 1)?;
            let mut crypto = Known {
                algorithm,
                beacon,
                calls: 0,
                fail: false,
            };
            let (mut bytes, length) = frame(beacon);
            let total = check(bip::protect(
                &mut tx,
                BINDING,
                transmit,
                &mut bytes,
                length,
                &mut crypto,
            ))?;
            assert_eq!(total, length + 10 + mic_bytes);
            assert_eq!(
                &bytes[length..length + 10],
                &[
                    76,
                    if mic_bytes == 8 { 16 } else { 24 },
                    index,
                    0,
                    6,
                    5,
                    4,
                    3,
                    2,
                    1
                ]
            );
            bytes[1] ^= 0x38; // authenticated FC masks retry/power management/more data
            if beacon {
                bytes[24..32].fill(0x99);
            }
            for i in [total - mic_bytes, total - 1] {
                let mut tampered = bytes;
                tampered[i] ^= 1;
                assert_eq!(
                    bip::verify(&mut rx, BINDING, &tampered[..total], &mut crypto).err(),
                    Some(Error::Authentication)
                );
                assert_eq!(
                    check(rx.floor(receive, Traffic::Management))?,
                    Some(pn(IPN - 1)?)
                );
            }
            let mut tampered_body = bytes;
            tampered_body[if beacon { 32 } else { 24 }] ^= 1;
            assert!(bip::verify(&mut rx, BINDING, &tampered_body[..total], &mut crypto).is_err());
            assert_eq!(
                check(rx.floor(receive, Traffic::Management))?,
                Some(pn(IPN - 1)?)
            );
            let (stripped, proof) =
                check(bip::verify(&mut rx, BINDING, &bytes[..total], &mut crypto))?;
            assert_eq!(stripped, &bytes[..length]);
            assert_eq!(proof.range(), (pn(IPN)?, pn(IPN)?));
            assert_eq!(
                check(rx.floor(receive, Traffic::Management))?,
                Some(pn(IPN)?)
            );
            let authenticated_calls = crypto.calls;
            assert_eq!(
                bip::verify(&mut rx, BINDING, &bytes[..total], &mut crypto).err(),
                Some(Error::Key(wireless_mac80211::rx_security::Error::Replay))
            );
            // Replayed frames must not reach the cipher provider.
            assert_eq!(crypto.calls, authenticated_calls);
        }
    }
    Ok(())
}

#[derive(Default, Debug)]
struct Recording {
    numbers: Vec<u64>,
    fail: bool,
}
impl Crypto<Vec<u8>> for Recording {
    type Error = ();
    fn tag(&mut self, _: BipAlgorithm, _: &Vec<u8>, input: Input<'_>) -> Result<[u8; 16], ()> {
        let number = input.body.last_chunk::<6>().ok_or(())?;
        let [n0, n1, n2, n3, n4, n5] = *number;
        self.numbers
            .push(u64::from_le_bytes([n0, n1, n2, n3, n4, n5, 0, 0]));
        if self.fail { Err(()) } else { Ok([0x5a; 16]) }
    }
}
#[test]
fn transmission_never_reuses_ipn_after_failure_or_reprogramming() -> TestResult {
    let algorithm = BipAlgorithm::Gmac128;
    let mut tx = check(BipKeys::new_management(SCOPE, false))?;
    let identity = install(&mut tx, algorithm, 4, 0)?;
    let (mut bytes, length) = frame(false);
    let mut crypto = Recording {
        fail: true,
        ..Recording::default()
    };
    assert_eq!(
        bip::protect(
            &mut tx,
            BINDING,
            identity,
            &mut bytes[..length],
            length,
            &mut crypto
        ),
        Err(Error::ShortBuffer)
    );
    assert_eq!(crypto.numbers, [] as [u64; 0]);
    assert_eq!(
        bip::protect(&mut tx, BINDING, identity, &mut bytes, length, &mut crypto),
        Err(Error::Authentication)
    );
    assert!(bytes[length..length + 26].iter().all(|b| *b == 0));
    crypto.fail = false;
    check(bip::protect(
        &mut tx,
        BINDING,
        identity,
        &mut bytes,
        length,
        &mut crypto,
    ))?;
    let op = check(tx.reprogram_quiesced(identity))?;
    check(tx.finish_install(op, Outcome::Accepted))?;
    let mut proposed = Some(material(algorithm));
    let mut retired = None;
    assert_eq!(
        check(tx.stage(4, algorithm, Some(pn(0)?), &mut proposed, &mut retired))?,
        Install::Existing(identity)
    );
    check(bip::protect(
        &mut tx,
        BINDING,
        identity,
        &mut bytes,
        length,
        &mut crypto,
    ))?;
    assert_eq!(crypto.numbers, [1, 2, 3]);
    assert_eq!(check(tx.transmit_ipn(identity))?, pn(3)?);
    let remove = check(tx.begin_remove(identity))?;
    check(tx.finish_remove(remove, Outcome::Accepted))?;
    assert_eq!(
        bip::protect(&mut tx, BINDING, identity, &mut bytes, length, &mut crypto),
        Err(Error::WrongKey)
    );
    assert_eq!(
        tx.stage(4, algorithm, None, &mut proposed, &mut retired),
        Err(wireless_mac80211::rx_security::Error::KeyReuse)
    );
    let mut tx = check(BipKeys::new_management(SCOPE, false))?;
    let identity = install(&mut tx, algorithm, 4, (1 << 48) - 1)?;
    assert_eq!(
        bip::protect(&mut tx, BINDING, identity, &mut bytes, length, &mut crypto),
        Err(Error::Key(
            wireless_mac80211::rx_security::Error::GenerationExhausted
        ))
    );
    Ok(())
}

#[test]
fn wrong_link_class_direction_and_unprotected_management_are_rejected() -> TestResult {
    let algorithm = BipAlgorithm::Cmac128;
    let mut tx = check(BipKeys::new_management(SCOPE, false))?;
    let identity = install(&mut tx, algorithm, 4, 0)?;
    let mut rx = check(BipKeys::new_management(SCOPE, true))?;
    let _receive = install(&mut rx, algorithm, 4, 0)?;
    let mut crypto = Recording::default();
    let (mut bytes, length) = frame(true);
    assert_eq!(
        bip::protect(&mut tx, BINDING, identity, &mut bytes, length, &mut crypto),
        Err(Error::WrongKey)
    );
    let (mut bytes, length) = frame(false);
    assert_eq!(
        bip::verify(&mut rx, BINDING, &bytes[..length], &mut crypto).err(),
        Some(Error::MissingMmie)
    );
    let wrong = Binding {
        transmitter: [2; 6],
        ..BINDING
    };
    assert_eq!(
        bip::protect(&mut tx, wrong, identity, &mut bytes, length, &mut crypto),
        Err(Error::WrongScope)
    );
    assert_eq!(
        bip::protect(&mut rx, BINDING, identity, &mut bytes, length, &mut crypto),
        Err(Error::WrongScope)
    );
    bytes[4] = 2;
    assert_eq!(
        bip::protect(&mut tx, BINDING, identity, &mut bytes, length, &mut crypto),
        Err(Error::Frame)
    );
    bytes[4] = 255;
    bytes[0] = 0xd0;
    bytes[24] = 4;
    assert_eq!(
        bip::protect(&mut tx, BINDING, identity, &mut bytes, length, &mut crypto),
        Err(Error::Frame)
    );
    assert_eq!(crypto.numbers, [] as [u64; 0]);
    Ok(())
}
