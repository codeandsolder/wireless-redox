// SPDX-License-Identifier: GPL-2.0-only
use std::num::NonZeroU64;
use wireless_ieee80211::frame::Frame;
use wireless_mac80211::rx_fragments::{
    Domain, FRAGMENTS, Progress, Set, Stored,
    raw::{Cipher, Context, Error, Key, michael_mic},
};

const DOMAIN: Domain = Domain {
    peer: NonZeroU64::MIN,
    link: 2,
};
const TEST_MIC: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}
fn context(cipher: Cipher) -> Context {
    Context {
        domain: DOMAIN,
        cipher,
        key: if cipher == Cipher::Open {
            None
        } else {
            Some(Key {
                generation: NonZeroU64::MIN,
                index: 2,
            })
        },
    }
}
fn frame(cipher: Cipher, number: u8, more: bool, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 26];
    let fc = 0x0088u16 | (u16::from(more) << 10) | (u16::from(cipher != Cipher::Open) << 14);
    bytes[..2].copy_from_slice(&fc.to_le_bytes());
    bytes[4..10].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    bytes[10..16].copy_from_slice(&[2, 6, 7, 8, 9, 10]);
    bytes[16..22].copy_from_slice(&[2, 11, 12, 13, 14, 15]);
    bytes[22..24].copy_from_slice(&(0x1230 | u16::from(number)).to_le_bytes());
    bytes[24] = 7;
    if cipher != Cipher::Open {
        bytes.extend_from_slice(&[100 + number, 0, 0, 0xa0, 0, 0, 0, 0]);
    }
    bytes.extend_from_slice(payload);
    let tail = match cipher {
        Cipher::Open => 4,
        Cipher::Tkip | Cipher::TkipMichael => 8,
        Cipher::Ccmp128 => 12,
        _ => 20,
    };
    bytes.resize(bytes.len() + tail, 0xa0 + number);
    bytes
}
fn insert(set: &mut Set<'_, Vec<u8>>, ctx: Context, bytes: Vec<u8>) -> Result<Progress, String> {
    let fragment = check(ctx.admit(&bytes))?;
    check(set.push(
        0,
        Stored {
            fragment,
            owner: bytes,
        },
    ))
}

#[test]
fn all_supported_layouts_preserve_only_first_iv_and_final_trailer() -> Result<(), String> {
    for cipher in [
        Cipher::Open,
        Cipher::Tkip,
        Cipher::Ccmp128,
        Cipher::Ccmp256,
        Cipher::Gcmp128,
        Cipher::Gcmp256,
    ] {
        let ctx = context(cipher);
        let mut storage: [Option<Stored<Vec<u8>>>; FRAGMENTS] = std::array::from_fn(|_| None);
        let mut set = check(Set::new(&mut storage, 64, NonZeroU64::MIN))?;
        let first = frame(cipher, 0, true, b"one");
        let last = frame(cipher, 1, false, b"two");
        assert_eq!(insert(&mut set, ctx, last.clone())?, Progress::Pending);
        assert_eq!(insert(&mut set, ctx, first.clone())?, Progress::Complete);
        let mut output = [0x55; 128];
        assert_eq!(
            set.materialize_raw(ctx, None, Vec::as_slice, &mut output[..1]),
            Err(Error::OutputTooSmall)
        );
        assert!(output.iter().all(|byte| *byte == 0x55));
        let result = check(set.materialize_raw(ctx, None, Vec::as_slice, &mut output))?;
        let head = if cipher == Cipher::Open { 26 } else { 34 };
        let mut expected = first[..head].to_vec();
        expected[1] &= !4;
        expected.extend_from_slice(b"onetwo");
        expected.extend_from_slice(&last[head + 3..]);
        assert_eq!(result.frame_bytes, expected.len());
        assert_eq!(result.payload_bytes, 6);
        assert_eq!(&output[..result.frame_bytes], expected);
        assert!(
            output[result.frame_bytes..]
                .iter()
                .all(|byte| *byte == 0x55)
        );
    }
    Ok(())
}

#[test]
fn michael_mic_can_cross_every_fragment_boundary() -> Result<(), String> {
    let ctx = context(Cipher::TkipMichael);
    let payload = b"eleven-byte payload";
    let header = frame(ctx.cipher, 0, true, b"");
    let mic = check(michael_mic(
        TEST_MIC,
        check(Frame::parse(&header))?,
        wireless_ieee80211::scatter::Span::linear(payload),
    ))?;
    let mut combined = payload.to_vec();
    combined.extend_from_slice(&mic);
    for split in 1..combined.len() {
        let mut storage: [Option<Stored<Vec<u8>>>; FRAGMENTS] = std::array::from_fn(|_| None);
        let mut set = check(Set::new(&mut storage, 128, NonZeroU64::MIN))?;
        insert(
            &mut set,
            ctx,
            frame(ctx.cipher, 1, false, &combined[split..]),
        )?;
        insert(
            &mut set,
            ctx,
            frame(ctx.cipher, 0, true, &combined[..split]),
        )?;
        let mut output = [0x55; 128];
        assert_eq!(
            set.materialize_raw(ctx, None, Vec::as_slice, &mut output),
            Err(Error::MissingMichaelKey)
        );
        assert_eq!(
            set.materialize_raw(ctx, Some([0; 8]), Vec::as_slice, &mut output),
            Err(Error::MichaelMismatch)
        );
        assert!(output.iter().all(|byte| *byte == 0x55));
        let result = check(set.materialize_raw(ctx, Some(TEST_MIC), Vec::as_slice, &mut output))?;
        assert_eq!(result.payload_bytes, payload.len());
        assert_eq!(&output[34..34 + combined.len()], combined);
        assert_eq!(result.frame_bytes, 34 + combined.len() + 8);
    }
    Ok(())
}

#[test]
fn reject_inconsistent_cipher_key_and_truncated_overhead() -> Result<(), String> {
    let ctx = context(Cipher::Ccmp128);
    let mut bytes = frame(ctx.cipher, 0, true, b"payload");
    for length in 0..46 {
        assert!(ctx.admit(&bytes[..length]).is_err());
    }
    bytes[29] = 0x60;
    assert_eq!(ctx.admit(&bytes), Err(Error::Key));
    bytes[29] = 0xa0;
    let mut storage: [Option<Stored<Vec<u8>>>; FRAGMENTS] = std::array::from_fn(|_| None);
    let mut set = check(Set::new(&mut storage, 128, NonZeroU64::MIN))?;
    insert(&mut set, ctx, bytes)?;
    let alternate = context(Cipher::Gcmp128);
    assert!(
        insert(
            &mut set,
            alternate,
            frame(alternate.cipher, 1, false, b"payload")
        )
        .is_err()
    );
    let last = frame(ctx.cipher, 1, false, b"payload");
    assert_eq!(insert(&mut set, ctx, last)?, Progress::Complete);
    let mut output = [0x55; 128];
    let changed = Context {
        key: Some(Key {
            generation: NonZeroU64::new(2).ok_or("zero")?,
            index: 2,
        }),
        ..ctx
    };
    assert_eq!(
        set.materialize_raw(changed, None, Vec::as_slice, &mut output),
        Err(Error::ChangedFragment)
    );
    assert!(output.iter().all(|byte| *byte == 0x55));
    Ok(())
}
