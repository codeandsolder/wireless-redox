// SPDX-License-Identifier: GPL-2.0-only
//! Admission and ownership tests. The scripted primitive is deliberately
//! not a cipher; pinned C transcripts and kernel KATs verify cipher inputs.
use core::num::NonZeroU64;
use wireless_ieee80211::{frame::Frame, scatter::Span};
use wireless_mac80211::{
    bip::{self, Crypto as _},
    crypto::{Direction, Engine, Error, Provider, Receive, TxBatch, aead},
    pmf::{Decrypt as _, EncryptedInput},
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
    calls: usize,
    erased: Vec<usize>,
}

impl Provider<Vec<u8>> for Primitive {
    type Error = ();

    fn aead(
        &mut self,
        _: &Vec<u8>,
        _: Algorithm,
        _: &aead::Input,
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
        // Test the scatter update order, not the CRC polynomial.
        bytes
            .iter()
            .fold(state, |sum, &byte| sum.wrapping_add(u32::from(byte)))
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
    let mut key = Some(vec![0x31; algorithm.key_bytes()]);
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
    let mut mic = check(michael_mic([0x31; 8], frame, Span::linear(&data)))?;
    mic[0] ^= 1;
    let mut primitive = Primitive::default();
    let initial = primitive.crc32(!0, &data);
    let crc = !primitive.crc32(initial, &mic);
    let mut engine = Engine::new(primitive);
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
    let mut primitive = engine.into_provider();
    let initial = primitive.crc32(!0, &data);
    let crc = !primitive.crc32(initial, &mic);
    let mut engine = Engine::new(primitive);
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
    assert_eq!(engine.into_provider().erased, [16, 6, 4]);
    Ok(())
}

#[test]
fn tkip_michael_uses_distinct_transmit_and_receive_keys() -> Result<(), String> {
    let algorithm = Algorithm::Tkip;
    let mut keys = Keys::new_software(SCOPE, false);
    let mut material = vec![0x31; algorithm.key_bytes()];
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
    assert_eq!(
        tx,
        check(michael_mic([0x42; 8], frame, Span::linear(&data)))?
    );
    let mut mic = check(michael_mic([0x73; 8], frame, Span::linear(&data)))?;
    assert_ne!(tx, mic);
    let mut primitive = engine.into_provider();
    let initial = primitive.crc32(!0, &data);
    let crc = !primitive.crc32(initial, &mic);
    let mut engine = Engine::new(primitive);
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
