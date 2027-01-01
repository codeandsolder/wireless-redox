// SPDX-License-Identifier: GPL-2.0-only
//! Admission and ownership tests. The scripted primitive is deliberately
//! not a cipher; independent wire fixtures and kernel KATs verify cipher inputs.
use core::num::NonZeroU64;
use wireless_ieee80211::{frame::Frame, scatter::Span};
use wireless_mac80211::{
    bip::{self, Crypto as _},
    crypto::{Direction, Engine, Error, Provider, Receive, TxBatch, aead},
    pmf::{self, Decrypt as _, EncryptedInput},
    rx_fragments::{Domain, PacketNumber, raw::michael_mic},
    rx_security::{
        Algorithm, BipAlgorithm, CapturedKey, Install, KeyEpoch, Keys, Outcome, Scope, Traffic,
    },
};

const SCOPE: Scope = Scope::Pairwise {
    peer: NonZeroU64::MIN,
};
const DOMAIN: Domain = Domain {
    peer: NonZeroU64::MIN,
    link: 0,
};

#[derive(Debug, Default)]
struct Primitive {
    fail: bool,
    management_vector: bool,
    calls: usize,
    erased: Vec<usize>,
}

impl Provider<Vec<u8>> for Primitive {
    type Error = ();

    fn aead(
        &mut self,
        key: &Vec<u8>,
        algorithm: Algorithm,
        input: &aead::Input,
        body: &mut [&mut [u8]],
        tag: &mut [u8],
        direction: Direction,
    ) -> Result<(), ()> {
        self.calls += 1;
        // Simulate providers which modify the destination before detecting failure.
        if self.fail {
            for span in body {
                span.fill(0x5a);
            }
            return Err(());
        }
        if self.management_vector {
            let [body] = body else { return Err(()) };
            if direction != Direction::Seal
                || algorithm != Algorithm::Ccmp128
                || key.as_slice() != MANAGEMENT_KEY
                || input.aad() != MANAGEMENT_AAD
                || input.nonce.bytes() != [1, 0x10, 4, 6, 7, 8, 9, 10, 1, 2, 3, 4, 5, 6, 0, 0]
                || *body != [8, 0, 1, 2]
            {
                return Err(());
            }
            body.copy_from_slice(&[0xc4, 0x85, 0x51, 0x49]);
            tag.copy_from_slice(&MANAGEMENT_TAG);
            return Ok(());
        }
        if direction == Direction::Open && !tag.iter().all(|&b| b == 0x55) {
            return Err(());
        }
        if direction == Direction::Seal {
            tag.fill(0x55);
        }
        Ok(())
    }

    fn bip(&mut self, _: &Vec<u8>, _: BipAlgorithm, _: &bip::Input<'_>) -> Result<[u8; 16], ()> {
        self.calls += 1;
        if self.fail { Err(()) } else { Ok([0x55; 16]) }
    }

    fn arc4(&mut self, _: &[u8; 16], _: &mut [&mut [u8]], _: &mut [u8; 4]) -> Result<(), ()> {
        self.calls += 1;
        if self.fail { Err(()) } else { Ok(()) }
    }

    fn crc32(&mut self, state: u32, bytes: &[u8]) -> u32 {
        // Reflected IEEE CRC-32, with the caller supplying the running
        // uncomplemented state. Unlike a byte sum this detects reordering.
        bytes.iter().fold(state, |mut crc, &byte| {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = if crc & 1 == 0 {
                    crc >> 1
                } else {
                    (crc >> 1) ^ 0xedb8_8320
                };
            }
            crc
        })
    }

    fn erase(&mut self, bytes: &mut [u8]) {
        self.erased.push(bytes.len());
        bytes.fill(0);
    }
}

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

fn pn(value: u64) -> Result<PacketNumber, String> {
    PacketNumber::new(value).ok_or_else(|| "invalid PN".to_owned())
}

fn install(keys: &mut Keys<Vec<u8>>, algorithm: Algorithm) -> Result<KeyEpoch, String> {
    let length = match algorithm {
        Algorithm::Ccmp128 | Algorithm::Gcmp128 => 16,
        Algorithm::Tkip | Algorithm::Ccmp256 | Algorithm::Gcmp256 => 32,
    };
    install_material(keys, algorithm, vec![0x31; length])
}

fn install_material(
    keys: &mut Keys<Vec<u8>>,
    algorithm: Algorithm,
    material: Vec<u8>,
) -> Result<KeyEpoch, String> {
    let mut key = Some(material);
    let mut retired = None;
    let Install::Program(operation) =
        check(keys.stage(0, algorithm, None, &mut key, &mut retired))?
    else {
        return Err("unexpected reinstall".to_owned());
    };
    check(keys.finish_install(operation, Outcome::Accepted))?;
    keys.epoch(0).ok_or_else(|| "missing epoch".to_owned())
}

fn header(fc: u16, sequence: u16) -> [u8; 36] {
    let mut bytes = [0; 36];
    bytes[..2].copy_from_slice(&fc.to_le_bytes());
    bytes[4..10].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    bytes[10..16].copy_from_slice(&[4, 6, 7, 8, 9, 10]);
    bytes[16..22].copy_from_slice(&[6, 11, 12, 13, 14, 15]);
    bytes[22..24].copy_from_slice(&sequence.to_le_bytes());
    bytes[24..30].copy_from_slice(&[8, 16, 17, 18, 19, 20]);
    bytes[30] = 0x85;
    bytes
}

fn receive(
    keys: &Keys<Vec<u8>>,
    algorithm: Algorithm,
    number: PacketNumber,
) -> Result<Receive, String> {
    Ok(Receive {
        captured: check(CapturedKey::capture(keys, 0, algorithm, number))?,
        domain: DOMAIN,
        link_generation: NonZeroU64::MIN,
        spp_amsdu: false,
        link_addresses: None,
    })
}

#[test]
fn aead_geometry_masks_mlo_and_spp_amsdu_exactly() -> Result<(), String> {
    let header_bytes = header(0xfb88, 0xabc7);
    let frame = check(Frame::parse(&header_bytes))?;
    let number = pn(0x0102_0304_0506)?;
    let ccmp = check(aead::input(Algorithm::Ccmp128, frame, number, true, None))?;
    assert_eq!(
        ccmp.aad(),
        &[
            0x88, 0x43, 2, 1, 2, 3, 4, 5, 4, 6, 7, 8, 9, 10, 6, 11, 12, 13, 14, 15, 7, 0, 8, 16,
            17, 18, 19, 20, 0x85, 0
        ]
    );
    assert_eq!(
        ccmp.nonce.bytes(),
        &[1, 0x85, 4, 6, 7, 8, 9, 10, 1, 2, 3, 4, 5, 6, 0, 0]
    );
    let gcmp = check(aead::input(Algorithm::Gcmp256, frame, number, false, None))?;
    assert_eq!(&gcmp.aad()[28..], &[5, 0]);
    assert_eq!(gcmp.nonce.bytes(), &[4, 6, 7, 8, 9, 10, 1, 2, 3, 4, 5, 6]);
    let management = header(0x40d0, 0);
    let management = check(Frame::parse(&management))?;
    let link_addresses = [[2; 6], [4; 6], [6; 6]];
    let input = check(aead::input(
        Algorithm::Ccmp256,
        management,
        number,
        false,
        Some(link_addresses),
    ))?;
    assert_eq!(
        &input.aad()[2..20],
        &[2, 2, 2, 2, 2, 2, 4, 4, 4, 4, 4, 4, 6, 6, 6, 6, 6, 6]
    );
    assert_eq!(input.nonce.bytes()[1], 0x10);
    assert_eq!(&input.nonce.bytes()[2..8], &[4; 6]);
    assert!(aead::input(Algorithm::Tkip, management, number, false, None).is_err());
    Ok(())
}

#[test]
fn failed_authentication_erases_spans_without_advancing_replay() -> Result<(), String> {
    let algorithm = Algorithm::Ccmp128;
    let mut keys = Keys::new(SCOPE, false);
    let epoch = install(&mut keys, algorithm)?;
    let bytes = header(0x4008, 0);
    let frame = check(Frame::parse(&bytes))?;
    let mut body1 = [1, 2, 3];
    let mut body2 = [4, 5];
    let iv = [1, 0, 0, 0x20, 0, 0, 0, 0];
    let mut tag = [0x55; 8];
    let rx = receive(&keys, algorithm, pn(1)?)?;
    let mut engine = Engine::new(Primitive {
        fail: true,
        ..Primitive::default()
    });
    assert!(matches!(
        engine.open_mpdu(
            &keys,
            rx,
            frame,
            iv,
            &mut [&mut body1, &mut body2],
            &mut tag
        ),
        Err(Error::Primitive(()))
    ));
    assert_eq!(body1, [0; 3]);
    assert_eq!(body2, [0; 2]);
    assert_eq!(tag, [0; 8]);
    assert_eq!(
        check(keys.floor(epoch.identity(), Traffic::NonQos))?,
        Some(pn(0)?)
    );
    assert_eq!(engine.into_provider().calls, 1);
    let mut engine = Engine::new(Primitive::default());
    let mut tag = [0x55; 8];
    let opened = check(engine.open_mpdu(
        &keys,
        rx,
        frame,
        iv,
        &mut [&mut body1, &mut body2],
        &mut tag,
    ))?;
    assert_eq!(
        check(keys.floor(epoch.identity(), Traffic::NonQos))?,
        Some(pn(0)?)
    );
    let spans: &[&[u8]] = &[&body1, &body2];
    let admitted = check(Engine::<Primitive>::finish(
        &mut keys,
        [opened],
        frame,
        check(Span::new(spans))?,
    ))?;
    assert_eq!(admitted.proof.range(), (pn(1)?, pn(1)?));
    assert_eq!(admitted.payload_bytes, 5);
    assert!(matches!(
        engine.open_mpdu(&keys, rx, frame, iv, &mut [&mut body1], &mut tag),
        Err(Error::Security(_))
    ));
    assert_eq!(engine.into_provider().calls, 1);
    Ok(())
}

#[test]
fn fragmented_ae_admission_is_all_or_nothing_and_epoch_bound() -> Result<(), String> {
    let algorithm = Algorithm::Gcmp256;
    let mut keys = Keys::new(SCOPE, false);
    let epoch = install(&mut keys, algorithm)?;
    let first_bytes = header(0x4408, 0x110);
    let last_bytes = header(0x4008, 0x111);
    let first = check(Frame::parse(&first_bytes))?;
    let last = check(Frame::parse(&last_bytes))?;
    let mut body1 = [1, 2];
    let mut body2 = [3, 4, 5];
    let mut tag = [0x55; 16];
    let mut engine = Engine::new(Primitive::default());
    let opened1 = check(engine.open_mpdu(
        &keys,
        receive(&keys, algorithm, pn(10)?)?,
        first,
        [10, 0, 0, 0x20, 0, 0, 0, 0],
        &mut [&mut body1],
        &mut tag,
    ))?;
    let opened2 = check(engine.open_mpdu(
        &keys,
        receive(&keys, algorithm, pn(11)?)?,
        last,
        [11, 0, 0, 0x20, 0, 0, 0, 0],
        &mut [&mut body2],
        &mut tag,
    ))?;
    let incomplete = check(engine.open_mpdu(
        &keys,
        receive(&keys, algorithm, pn(10)?)?,
        first,
        [10, 0, 0, 0x20, 0, 0, 0, 0],
        &mut [&mut body1],
        &mut tag,
    ))?;
    assert!(matches!(
        Engine::<Primitive>::finish(&mut keys, [incomplete], first, Span::linear(&body1)),
        Err(Error::Invalid)
    ));
    let opened = [opened1, opened2];
    let spans: &[&[u8]] = &[&body1, &body2];
    let plaintext = check(Span::new(spans))?;
    let admitted = check(Engine::<Primitive>::finish(
        &mut keys, opened, first, plaintext,
    ))?;
    assert_eq!(admitted.proof.range(), (pn(10)?, pn(11)?));
    let late_header = header(0x4008, 0x120);
    let late_frame = check(Frame::parse(&late_header))?;
    let late = check(engine.open_mpdu(
        &keys,
        receive(&keys, algorithm, pn(12)?)?,
        late_frame,
        [12, 0, 0, 0x20, 0, 0, 0, 0],
        &mut [&mut body1],
        &mut tag,
    ))?;
    let operation = check(keys.reprogram_quiesced(epoch.identity()))?;
    check(keys.finish_install(operation, Outcome::Accepted))?;
    assert!(matches!(
        Engine::<Primitive>::finish(&mut keys, [late], late_frame, Span::linear(&body1)),
        Err(Error::Security(_))
    ));
    Ok(())
}

#[test]
fn tkip_icv_is_not_michael_authentication() -> Result<(), String> {
    let algorithm = Algorithm::Tkip;
    let mut keys = Keys::new(SCOPE, false);
    let epoch = install(&mut keys, algorithm)?;
    let bytes = header(0x4008, 0);
    let frame = check(Frame::parse(&bytes))?;
    let mut data = [1, 2, 3, 4];
    let mut mic = 0x8c91_6b97_6e5a_c319u64.to_be_bytes();
    mic[0] ^= 1;
    // Independent CRC-32 (zlib) of 010203048d916b976e5ac319.
    let crc = 0xb03d_37cf_u32;
    let mut engine = Engine::new(Primitive::default());
    let iv = [0, 0x20, 1, 0x20, 0, 0, 0, 0];
    let rx = receive(&keys, algorithm, pn(1)?)?;
    let opened = check(engine.open_mpdu(
        &keys,
        rx,
        frame,
        iv,
        &mut [&mut data, &mut mic],
        &mut crc.to_le_bytes(),
    ))?;
    let spans: &[&[u8]] = &[&data, &mic];
    assert!(matches!(
        Engine::<Primitive>::finish(&mut keys, [opened], frame, check(Span::new(spans))?),
        Err(Error::Michael(_))
    ));
    assert_eq!(check(keys.floor(epoch.identity(), Traffic::NonQos))?, None);
    mic[0] ^= 1;
    // Correct Michael tag, with a different independently computed ICV.
    let crc = 0x7c97_3751_u32;
    // The same bytes in the wrong scatter order must not authenticate.
    // The replay floor must stay unchanged, permitting a correct retry.
    let mut reversed_data = data;
    let mut reversed_mic = mic;
    let mut reversed_icv = crc.to_le_bytes();
    assert!(matches!(
        engine.open_mpdu(
            &keys,
            rx,
            frame,
            iv,
            &mut [&mut reversed_mic, &mut reversed_data],
            &mut reversed_icv
        ),
        Err(Error::Icv)
    ));
    assert_eq!(reversed_data, [0; 4]);
    assert_eq!(reversed_mic, [0; 8]);
    assert_eq!(reversed_icv, [0; 4]);
    assert_eq!(check(keys.floor(epoch.identity(), Traffic::NonQos))?, None);
    let opened = check(engine.open_mpdu(
        &keys,
        rx,
        frame,
        iv,
        &mut [&mut data, &mut mic],
        &mut crc.to_le_bytes(),
    ))?;
    let spans: &[&[u8]] = &[&data, &mic];
    let admitted = check(Engine::<Primitive>::finish(
        &mut keys,
        [opened],
        frame,
        check(Span::new(spans))?,
    ))?;
    assert_eq!(admitted.payload_bytes, 4);
    assert_eq!(admitted.proof.range(), (pn(1)?, pn(1)?));
    let mut bad = [0; 4];
    let mut body = [1, 2, 3];
    let iv = [0, 0x20, 2, 0x20, 0, 0, 0, 0];
    let rx = receive(&keys, algorithm, pn(2)?)?;
    assert!(matches!(
        engine.open_mpdu(&keys, rx, frame, iv, &mut [&mut body], &mut bad),
        Err(Error::Icv)
    ));
    assert_eq!(body, [0; 3]);
    assert_eq!(
        check(keys.floor(epoch.identity(), Traffic::NonQos))?,
        Some(pn(1)?)
    );
    Ok(())
}

#[test]
fn transmit_numbers_are_exclusive_burned_and_contiguous_across_fragments() -> Result<(), String> {
    let algorithm = Algorithm::Ccmp128;
    let mut keys = Keys::new_software(SCOPE, false);
    let epoch = install(&mut keys, algorithm)?;
    let mut firmware = Keys::new(SCOPE, false);
    let firmware_epoch = install(&mut firmware, algorithm)?;
    let bytes = header(0x4008, 0);
    let frame = check(Frame::parse(&bytes))?;
    let first_bytes = header(0x4408, 0x10);
    let last_bytes = header(0x4008, 0x11);
    let first = check(Frame::parse(&first_bytes))?;
    let last = check(Frame::parse(&last_bytes))?;
    let mut body = [1, 2, 3];
    let mut tag = [0; 8];
    let mut engine = Engine::new(Primitive {
        fail: true,
        ..Primitive::default()
    });
    assert!(
        engine
            .seal_mpdu(
                &mut firmware,
                firmware_epoch,
                frame,
                false,
                &mut [&mut body],
                &mut tag
            )
            .is_err()
    );
    assert!(
        engine
            .seal_mpdu(&mut keys, epoch, frame, false, &mut [&mut body], &mut tag)
            .is_err()
    );
    let mut engine = Engine::new(Primitive::default());
    let mut batch = check(TxBatch::reserve(&mut keys, epoch, DOMAIN, first, 2))?;
    let iv = check(engine.seal_mpdu(&mut keys, epoch, frame, false, &mut [&mut body], &mut tag))?;
    assert_eq!(check(algorithm.packet_number(&iv, 0))?, pn(4)?);
    let iv =
        check(engine.seal_fragment(&keys, &mut batch, first, false, &mut [&mut body], &mut tag))?;
    assert_eq!(check(algorithm.packet_number(&iv, 0))?, pn(2)?);
    let iv =
        check(engine.seal_fragment(&keys, &mut batch, last, false, &mut [&mut body], &mut tag))?;
    assert_eq!(check(algorithm.packet_number(&iv, 0))?, pn(3)?);
    assert!(
        engine
            .seal_fragment(&keys, &mut batch, last, false, &mut [&mut body], &mut tag)
            .is_err()
    );
    let op = check(keys.reprogram_quiesced(epoch.identity()))?;
    check(keys.finish_install(op, Outcome::Accepted))?;
    assert!(
        engine
            .seal_mpdu(&mut keys, epoch, frame, false, &mut [&mut body], &mut tag)
            .is_err()
    );
    let next = keys.epoch(0).ok_or("missing epoch")?;
    let iv = check(engine.seal_mpdu(&mut keys, next, frame, false, &mut [&mut body], &mut tag))?;
    assert_eq!(check(algorithm.packet_number(&iv, 0))?, pn(5)?);
    Ok(())
}

#[test]
fn management_traits_dispatch_without_relaxing_authentication() -> Result<(), String> {
    let mut packet = vec![0; 24 + 8 + 3 + 8];
    packet[..24].copy_from_slice(&header(0x40d0, 0)[..24]);
    packet[24..32].copy_from_slice(&[1, 0, 0, 0x20, 0, 0, 0, 0]);
    packet[32..35].copy_from_slice(&[1, 2, 3]);
    packet[35..].fill(0x55);
    let frame = check(Frame::parse(&packet))?;
    let input = EncryptedInput {
        frame,
        algorithm: Algorithm::Ccmp128,
        number: pn(1)?,
        link_addresses: [[2; 6], [4; 6], [6; 6]],
    };
    let mut engine = Engine::new(Primitive::default());
    let mut scratch = [0; 3];
    assert_eq!(
        check(engine.authenticate(input, &vec![0; 16], &mut scratch))?,
        &[1, 2, 3]
    );
    let mut engine = Engine::new(Primitive {
        fail: true,
        ..Primitive::default()
    });
    assert!(
        engine
            .authenticate(input, &vec![0; 16], &mut scratch)
            .is_err()
    );
    assert_eq!(scratch, [0; 3]);
    let input = bip::Input {
        aad: [0; 20],
        nonce: None,
        timestamp: &[],
        body: &[1, 2],
        zero_mic: &[0; 8],
    };
    let mut engine = Engine::new(Primitive::default());
    assert!(
        engine
            .tag(BipAlgorithm::Gmac128, &vec![0; 16], input)
            .is_err()
    );
    assert_eq!(
        check(engine.tag(BipAlgorithm::Cmac128, &vec![0; 16], input))?,
        [0x55; 16]
    );
    assert_eq!(engine.into_provider().calls, 1);
    Ok(())
}

// RFC 3610 CCM format, evaluated independently with OpenSSL-backed AESCCM.
const MANAGEMENT_KEY: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const MANAGEMENT_AAD: [u8; 22] = [
    0xd0, 0x40, 2, 1, 2, 3, 4, 5, 4, 6, 7, 8, 9, 10, 6, 11, 12, 13, 14, 15, 0, 0,
];
const MANAGEMENT_TAG: [u8; 8] = [0x3a, 0xd8, 0xcc, 0xac, 0x9d, 0x0d, 0xd7, 0x3c];

#[test]
fn management_plaintext_with_retained_tag_requires_current_key_and_pn() -> Result<(), String> {
    let policy = pmf::Peer::Known {
        associated: true,
        pmf: true,
        pairwise_required: true,
        beacon_required: false,
        encrypted_association: false,
    };
    let mut packet = [0; 44];
    packet[..24].copy_from_slice(&header(0x40d0, 0)[..24]);
    packet[24..32].copy_from_slice(&[6, 5, 0, 0x20, 4, 3, 2, 1]);
    packet[32..36].copy_from_slice(&[8, 0, 1, 2]);
    packet[36..].copy_from_slice(&MANAGEMENT_TAG);
    let mut keys = Keys::new(SCOPE, false);
    let old = install_material(&mut keys, Algorithm::Ccmp128, MANAGEMENT_KEY.to_vec())?;
    let initial_management = check(keys.floor(old.identity(), Traffic::Management))?;
    let initial_data = check(keys.floor(old.identity(), Traffic::NonQos))?;
    let mut engine = Engine::new(Primitive {
        management_vector: true,
        ..Primitive::default()
    });
    let mut scratch = [0xa5; 4];
    let mut forged = packet;
    forged[43] ^= 0x80;
    assert_eq!(
        pmf::encrypted(
            check(Frame::parse(&forged))?,
            policy,
            SCOPE,
            &mut keys,
            &mut engine.retained_management_mic(),
            &mut scratch,
        )
        .err(),
        Some(pmf::Error::Authentication)
    );
    assert_eq!(
        check(keys.floor(old.identity(), Traffic::Management))?,
        initial_management
    );
    assert_eq!(scratch, [0; 4]);

    let frame = check(Frame::parse(&packet))?;
    let mut verifier = engine.retained_management_mic();
    let admitted = check(pmf::encrypted(
        frame,
        policy,
        SCOPE,
        &mut keys,
        &mut verifier,
        &mut scratch,
    ))?;
    assert_eq!(admitted.body, &[8, 0, 1, 2]);
    let proof = admitted.proof.ok_or("replay proof")?;
    assert_eq!(proof.identity(), old.identity());
    assert_eq!(
        check(keys.floor(old.identity(), Traffic::Management))?,
        Some(pn(0x0102_0304_0506)?)
    );
    assert_eq!(
        check(keys.floor(old.identity(), Traffic::NonQos))?,
        initial_data
    );
    assert!(matches!(
        pmf::encrypted(frame, policy, SCOPE, &mut keys, &mut verifier, &mut scratch),
        Err(pmf::Error::Key(_))
    ));

    let remove = check(keys.begin_remove(old.identity()))?;
    check(keys.finish_remove(remove, Outcome::Accepted))?;
    let next = install_material(&mut keys, Algorithm::Ccmp128, vec![0x64; 16])?;
    assert_ne!(old, next);
    let next_management = check(keys.floor(next.identity(), Traffic::Management))?;
    assert_eq!(
        pmf::encrypted(frame, policy, SCOPE, &mut keys, &mut verifier, &mut scratch).err(),
        Some(pmf::Error::Authentication)
    );
    assert_eq!(
        check(keys.floor(next.identity(), Traffic::Management))?,
        next_management
    );
    assert_eq!(scratch, [0; 4]);
    Ok(())
}

#[test]
fn group_scope_requires_exact_link_incarnation() -> Result<(), String> {
    let algorithm = Algorithm::Ccmp128;
    let link = NonZeroU64::new(2).ok_or("link identity")?;
    let mut keys = Keys::new(
        Scope::Group {
            peer: DOMAIN.peer,
            link,
        },
        false,
    );
    let epoch = install(&mut keys, algorithm)?;
    let mut bytes = header(0x4008, 0);
    bytes[4] |= 1;
    let frame = check(Frame::parse(&bytes))?;
    let mut body = [1, 2, 3];
    let mut tag = [0x55; 8];
    let mut rx = receive(&keys, algorithm, pn(1)?)?;
    let iv = [1, 0, 0, 0x20, 0, 0, 0, 0];
    let mut engine = Engine::new(Primitive::default());
    assert!(matches!(
        engine.open_mpdu(&keys, rx, frame, iv, &mut [&mut body], &mut tag),
        Err(Error::Invalid)
    ));
    rx.link_generation = link;
    let opened = check(engine.open_mpdu(&keys, rx, frame, iv, &mut [&mut body], &mut tag))?;
    let admitted = check(Engine::<Primitive>::finish(
        &mut keys,
        [opened],
        frame,
        Span::linear(&body),
    ))?;
    assert_eq!(admitted.proof.range(), (pn(1)?, pn(1)?));
    assert_eq!(
        check(keys.floor(epoch.identity(), Traffic::NonQos))?,
        Some(pn(1)?)
    );
    assert_eq!(engine.into_provider().calls, 1);
    Ok(())
}

#[test]
fn secret_comparison_has_exact_public_length_contract() {
    use wireless_mac80211::crypto::{bip_tag, equal};
    for width in [0, 1, 4, 7, 8, 15, 16, 24, 31, 32, 33, 64] {
        let expected = [0x6d; 64];
        let mut received = expected;
        assert!(equal(&expected[..width], &received[..width]));
        if width != 0 {
            for index in 0..width {
                received[index] ^= 0x80;
                assert!(!equal(&expected[..width], &received[..width]));
                received[index] ^= 0x80;
            }
            assert!(!equal(&expected[..width], &received[..width - 1]));
        }
    }
    let expected = [0x55; 16];
    for width in 0..=17 {
        for received in 0..=17 {
            let bytes = [0x55; 17];
            assert_eq!(
                bip_tag(&expected, &bytes[..received], width),
                matches!(width, 8 | 16) && received == width
            );
        }
    }
    for width in [8, 16] {
        let mut actual = expected;
        for i in [0, width - 1] {
            actual[i] ^= 1;
            assert!(!bip_tag(&expected, &actual[..width], width));
            actual[i] ^= 1;
        }
    }
}

#[test]
fn tkip_primitive_failure_clears_seed_and_writable_spans() -> Result<(), String> {
    let mut keys = Keys::new(SCOPE, false);
    let epoch = install(&mut keys, Algorithm::Tkip)?;
    let bytes = header(0x4008, 0);
    let frame = check(Frame::parse(&bytes))?;
    let rx = receive(&keys, Algorithm::Tkip, pn(1)?)?;
    let mut engine = Engine::new(Primitive {
        fail: true,
        ..Primitive::default()
    });
    let iv = [0, 0x20, 1, 0x20, 0, 0, 0, 0];
    let mut body = [0x55; 6];
    let mut tag = [0xaa; 4];
    assert!(matches!(
        engine.open_mpdu(&keys, rx, frame, iv, &mut [&mut body], &mut tag),
        Err(Error::Primitive(()))
    ));
    assert_eq!(body, [0; 6]);
    assert_eq!(tag, [0; 4]);
    assert_eq!(check(keys.floor(epoch.identity(), Traffic::NonQos))?, None);
    // The ephemeral ARC4 seed must be erased too. The order and grouping
    // of erasures is not part of the public security contract.
    assert!(engine.into_provider().erased.contains(&16));
    Ok(())
}

#[test]
fn tkip_michael_uses_distinct_transmit_and_receive_keys() -> Result<(), String> {
    let algorithm = Algorithm::Tkip;
    let mut keys = Keys::new_software(SCOPE, false);
    let mut material = vec![0x31; 32];
    material[16..24].fill(0x42);
    material[24..32].fill(0x73);
    let mut key = Some(material);
    let mut retired = None;
    let Install::Program(operation) =
        check(keys.stage(0, algorithm, None, &mut key, &mut retired))?
    else {
        return Err("unexpected reinstall".to_owned());
    };
    check(keys.finish_install(operation, Outcome::Accepted))?;
    let epoch = keys.epoch(0).ok_or("missing epoch")?;
    let bytes = header(0x4008, 0);
    let frame = check(Frame::parse(&bytes))?;
    let mut data = [1, 2, 3, 4];
    let engine = Engine::new(Primitive::default());
    let tx = check(Engine::<Primitive>::tx_michael(
        &keys,
        epoch,
        frame,
        Span::linear(&data),
    ))?;
    assert_eq!(tx, 0x9840_87af_f670_4ea3u64.to_be_bytes());
    let mut mic = 0x22e8_8322_01fa_1170u64.to_be_bytes();
    assert_ne!(tx, mic);
    // Independent CRC-32 (zlib) of 0102030422e8832201fa1170.
    let crc = 0xa5cd_8dc8_u32;
    let mut engine = engine;
    let rx = receive(&keys, algorithm, pn(1)?)?;
    let opened = check(engine.open_mpdu(
        &keys,
        rx,
        frame,
        [0, 0x20, 1, 0x20, 0, 0, 0, 0],
        &mut [&mut data, &mut mic],
        &mut crc.to_le_bytes(),
    ))?;
    let spans: &[&[u8]] = &[&data, &mic];
    let admitted = check(Engine::<Primitive>::finish(
        &mut keys,
        [opened],
        frame,
        check(Span::new(spans))?,
    ))?;
    assert_eq!(admitted.payload_bytes, 4);
    Ok(())
}

#[test]
fn tkip_published_key_mixing_vectors_and_iv_boundaries() -> Result<(), String> {
    use wireless_mac80211::crypto::tkip::{iv_prefix, seed};
    // IEEE Std 802.11i-2004 H.1.1, vectors 1–8, not generated by Linux.
    let vectors = [
        (
            0x0001_0203_0405_0607_0809_0a0b_0c0d_0e0fu128,
            [0x10, 0x22, 0x33, 0x44, 0x55, 0x66],
            0,
            0x0020_0033_ea8d_2f60_ca6d_1374_234a_660bu128,
        ),
        (
            0x0001_0203_0405_0607_0809_0a0b_0c0d_0e0f,
            [0x10, 0x22, 0x33, 0x44, 0x55, 0x66],
            1,
            0x0020_0190_ffdc_3143_89a9_d9d0_74fd_20aa,
        ),
        (
            0x6389_3b25_0840_b8ae_0bd0_fa7e_61d2_783e,
            [0x64, 0xf2, 0xea, 0xed, 0xdc, 0x25],
            0x20dc_fd43_ffff,
            0xff7f_ff93_810f_c6e5_8f5d_d326_2515_44ce,
        ),
        (
            0x6389_3b25_0840_b8ae_0bd0_fa7e_61d2_783e,
            [0x64, 0xf2, 0xea, 0xed, 0xdc, 0x25],
            0x20dc_fd44_0000,
            0x0020_0049_8ca4_71fc_fbfa_a16e_3610_f005,
        ),
        (
            0x983a_16ef_4fac_b351_aa9e_cc27_1d73_09e2,
            [0x50, 0x9c, 0x4b, 0x17, 0x27, 0xd9],
            0xf0a4_10fc_058c,
            0x0525_8cf4_d851_52f4_d9af_1a64_f1d0_7021,
        ),
        (
            0x983a_16ef_4fac_b351_aa9e_cc27_1d73_09e2,
            [0x50, 0x9c, 0x4b, 0x17, 0x27, 0xd9],
            0xf0a4_10fc_058d,
            0x0525_8d09_f815_43b7_6a59_6fc2_c673_8b30,
        ),
        (
            0xc8ad_c16a_8b4d_da3b_4dd5_b654_3835_9b05,
            [0x94, 0x5e, 0x24, 0x4e, 0x4d, 0x6e],
            0x8b15_73b7_30f8,
            0x3030_f865_0da0_73ea_614e_a8f4_74ee_0319,
        ),
        (
            0xc8ad_c16a_8b4d_da3b_4dd5_b654_3835_9b05,
            [0x94, 0x5e, 0x24, 0x4e, 0x4d, 0x6e],
            0x8b15_73b7_30f9,
            0x3030_f931_55ce_2934_37cc_7671_2716_ab8f,
        ),
    ];
    for (key, address, number, expected) in vectors {
        let mut actual = [0; 16];
        seed(&key.to_be_bytes(), address, pn(number)?, &mut actual);
        assert_eq!(actual, expected.to_be_bytes(), "TSC {number:012x}");
    }

    // Independent Annex H.1 calculation with algebraic AES S-box (checked
    // against published vectors 1 and 2), at the final two 48-bit TSCs.
    for (number, expected) in [
        (
            0xffff_ffff_fffe,
            0xff7f_fe2f_bd6c_70be_acf4_e653_3fa6_5ee3u128,
        ),
        (0xffff_ffff_ffff, 0xff7f_ff76_4bc7_ca6b_6a37_d816_8fe4_ede7),
    ] {
        let mut actual = [0; 16];
        seed(
            &0x0001_0203_0405_0607_0809_0a0b_0c0d_0e0fu128.to_be_bytes(),
            [0x10, 0x22, 0x33, 0x44, 0x55, 0x66],
            pn(number)?,
            &mut actual,
        );
        assert_eq!(actual, expected.to_be_bytes());
    }

    // Every possible low word, including the final representable 48-bit TSC.
    // The WEP seed's second octet must never be in the weak-IV range.
    for low in 0..=u16::MAX {
        let [first, second, third] = iv_prefix(pn(0xffff_ffff_0000 | u64::from(low))?);
        let [lsb, msb] = low.to_le_bytes();
        assert_eq!((first, third), (msb, lsb));
        assert_eq!(second & 0xa0, 0x20);
        assert_eq!(second & 0x5f, msb & 0x5f);
    }
    assert!(PacketNumber::new(1 << 48).is_none());
    Ok(())
}

#[test]
fn michael_known_answers_cover_address_roles_priority_and_padding() -> Result<(), String> {
    // Independently calculated from IEEE 802.11i H.2's Michael block function,
    // checked against the published zero-key empty-message result 82925c1ca1d130b8.
    // DA/SA for DS bits 00, 01, 10, 11 are A1/A2, A3/A2, A1/A3, A3/A4.
    // Each row covers payload lengths 0–5, including every padding residue.
    let vectors = [
        [
            [
                0x0797_fa51_821d_b767u64,
                0x6c5c_b519_d033_a817,
                0x7fbf_c281_568a_2fdf,
                0x58bd_1280_31a9_3c66,
                0x436c_4204_510a_921f,
                0x7172_101c_4932_c8ad,
            ],
            [
                0x1bac_909c_072d_d8e0,
                0x83b0_0e5b_fc98_18c6,
                0x7382_e40e_0237_0943,
                0x65bc_1cd9_65ea_ccea,
                0xbe71_c368_2ada_79b1,
                0x02d3_712b_fbd1_6577,
            ],
        ],
        [
            [
                0xfd61_b4af_2296_b7cf,
                0xb139_bcbb_d41b_91cf,
                0x4acd_f5cb_8c92_6198,
                0x0ffb_d12d_be4c_bb49,
                0x59e6_af0f_71d3_affe,
                0x0c8c_5dce_51af_34f4,
            ],
            [
                0xcb19_72bb_4666_e6f1,
                0x28ba_3d76_0680_adfd,
                0x893f_0a66_d745_7351,
                0x8dfb_72ec_0f4a_6d4d,
                0xcd38_390b_ee61_fefa,
                0x8afd_1059_2b0d_0d23,
            ],
        ],
        [
            [
                0xb56f_d1c1_57a9_f755,
                0x487c_45f1_71bd_0576,
                0xab42_7566_d5eb_5d69,
                0xbff6_a5fc_587f_19e3,
                0x5cf8_7e15_e4f3_9c56,
                0xb066_9201_341b_289a,
            ],
            [
                0x9fd6_4d54_3273_a751,
                0xb269_63bb_bc9b_39be,
                0x9481_3565_c36d_0c88,
                0x6465_3fd9_8406_d98d,
                0xe8c9_822d_5025_e869,
                0x885f_26bc_9a60_2112,
            ],
        ],
        [
            [
                0x4c55_07f0_7a55_0f19,
                0x0481_b89d_d100_3a3c,
                0x1c06_449c_3a60_d7d7,
                0x10b8_d8c4_9ffd_ab1b,
                0x745d_574f_ea0a_5f75,
                0x7085_9dc2_7a3a_e27e,
            ],
            [
                0x43b4_8c73_87e6_f0e0,
                0xfbc1_1d66_01d1_ba3f,
                0x491e_9af6_6313_042a,
                0x33a3_ce78_7cde_b0c8,
                0x77df_e5ee_bd29_f54b,
                0x598f_c563_3f7f_f1c1,
            ],
        ],
    ];
    let key = [1, 2, 3, 4, 5, 6, 7, 8];
    let payload = [1, 2, 3, 4, 5];
    for (ds, rows) in (0u16..4).zip(vectors) {
        for (priority, answers) in [0, 7].into_iter().zip(rows) {
            let mut bytes = header(0x4088 | (ds << 8), 0);
            bytes[if ds == 3 { 30 } else { 24 }] = priority;
            let frame = check(Frame::parse(&bytes))?;
            for (len, expected) in answers.into_iter().enumerate() {
                let body = &payload[..len];
                for split in 0..=len {
                    let spans: &[&[u8]] = &[&body[..split], &body[split..]];
                    assert_eq!(
                        check(michael_mic(key, frame, check(Span::new(spans))?))?,
                        expected.to_be_bytes(),
                        "DS {ds}, priority {priority}, length {len}, split {split}"
                    );
                }
            }
        }
    }
    Ok(())
}

#[test]
fn aead_three_address_and_group_management_wire_transcripts() -> Result<(), String> {
    let number = pn(0xffff_ffff_ffff)?;
    let bytes = header(0x7c08, 0x987f);
    let frame = check(Frame::parse(&bytes))?;
    // Non-QoS data: FC mask retains More Fragments and Protected,
    // sequence number is masked but fragment number is authenticated.
    let data_aad = [
        0x08, 0x44, 2, 1, 2, 3, 4, 5, 4, 6, 7, 8, 9, 10, 6, 11, 12, 13, 14, 15, 15, 0,
    ];
    let ccm = [1, 0, 4, 6, 7, 8, 9, 10, 255, 255, 255, 255, 255, 255, 0, 0];
    let gcm = [4, 6, 7, 8, 9, 10, 255, 255, 255, 255, 255, 255];
    let translated = Some([[0x12; 6], [0x24; 6], [0x36; 6]]);
    for algorithm in [
        Algorithm::Ccmp128,
        Algorithm::Ccmp256,
        Algorithm::Gcmp128,
        Algorithm::Gcmp256,
    ] {
        let input = check(aead::input(algorithm, frame, number, false, translated))?;
        assert_eq!(input.aad(), data_aad);
        assert_eq!(
            input.nonce.bytes(),
            if matches!(algorithm, Algorithm::Ccmp128 | Algorithm::Ccmp256) {
                ccm.as_slice()
            } else {
                gcm.as_slice()
            }
        );
    }

    let mut group = header(0x78d0, 0xabcf);
    group[4..10].fill(0xff);
    let group = check(Frame::parse(&group))?;
    let input = check(aead::input(
        Algorithm::Ccmp128,
        group,
        number,
        false,
        translated,
    ))?;
    // Group-addressed management retains the on-wire receiver/transmitter/BSSID
    // and its complete subtype, even when translated MLD addresses are supplied.
    assert_eq!(
        input.aad(),
        &[
            0xd0, 0x40, 255, 255, 255, 255, 255, 255, 4, 6, 7, 8, 9, 10, 6, 11, 12, 13, 14, 15, 15,
            0
        ]
    );
    assert_eq!(
        input.nonce.bytes(),
        &[
            1, 0x10, 4, 6, 7, 8, 9, 10, 255, 255, 255, 255, 255, 255, 0, 0
        ]
    );
    Ok(())
}
