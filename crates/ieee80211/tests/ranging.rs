// SPDX-License-Identifier: GPL-2.0-only
//! Classic FTM feedback wire-format regressions.

use wireless_ieee80211::{
    frame::Frame,
    ranging::{Error, ErrorField, Ftm, MaximumError},
};

fn parse(bytes: &[u8]) -> Result<Ftm<'_>, Error> {
    Ftm::parse(Frame::parse(bytes).map_err(|_| Error::Header)?)
}

fn frame() -> [u8; 47] {
    let mut bytes = [0; 47];
    bytes[0] = 0xd0;
    bytes[4..10].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    bytes[10..16].copy_from_slice(&[2, 6, 7, 8, 9, 10]);
    bytes[24..28].copy_from_slice(&[4, 33, 99, 17]);
    bytes[28..34].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
    bytes[34..40].copy_from_slice(&[255; 6]);
    bytes[40..44].copy_from_slice(&[2, 128, 255, 127]);
    bytes[44..47].copy_from_slice(&[221, 1, 42]);
    bytes
}

#[test]
fn feedback_retains_original_fields_and_variable_elements() -> Result<(), Error> {
    let bytes = frame();
    let ftm = parse(&bytes)?;
    assert_eq!(ftm.dialog().map(core::num::NonZeroU8::get), Some(99));
    let feedback = ftm.feedback().ok_or(Error::Truncated)?;
    assert_eq!(feedback.token.get(), 17);
    assert_eq!(feedback.tod.ticks(), 0x0605_0403_0201);
    assert_eq!(feedback.toa.ticks(), (1 << 48) - 1);
    assert_eq!(feedback.tod.error().to_wire(), [2, 128]);
    assert!(feedback.tod.error().not_continuous());
    assert_eq!(feedback.toa.error().maximum(), MaximumError::Saturated);
    assert_eq!(ftm.fixed(), &bytes[24..44]);
    assert_eq!(ftm.element_bytes(), &bytes[44..]);
    assert_eq!(ftm.elements().count(), 1);
    Ok(())
}

#[test]
fn all_error_words_preserve_code_continuity_and_unbounded_values() {
    for word in 0..=u16::MAX {
        let field = ErrorField::from_wire(word.to_le_bytes());
        assert_eq!(field.to_wire(), word.to_le_bytes());
        assert_eq!(field.code(), word & 32767);
        assert_eq!(field.not_continuous(), word & 32768 != 0);
        match (word & 32767, field.maximum()) {
            (0, MaximumError::Unknown) | (32767, MaximumError::Saturated) => {}
            (code, MaximumError::Bounded(ps)) => {
                assert!((1..32767).contains(&code));
                assert_eq!(ps.get(), u32::from(code) * 100);
            }
            _ => panic!("incorrect error interpretation"),
        }
    }
}

#[test]
fn truncation_wrong_action_and_header_rejected() {
    let original = frame();
    for len in 0..44 {
        assert!(parse(&original[..len]).is_err());
    }
    for (offset, value) in [
        (0, 0xd1),
        (0, 0x80),
        (1, 1),
        (1, 2),
        (1, 4),
        (1, 64),
        (22, 1),
        (24, 9),
        (25, 32),
    ] {
        let mut bytes = original;
        bytes[offset] = value;
        assert!(parse(&bytes).is_err(), "offset {offset}, value {value}");
    }
}

#[test]
fn absent_follow_up_is_not_zero_timestamp_and_final_dialog_is_independent() -> Result<(), Error> {
    let mut bytes = frame();
    bytes[27] = 0;
    let absent = parse(&bytes)?;
    assert!(absent.feedback().is_none());
    assert_eq!(absent.fixed(), &bytes[24..44]);
    bytes[26] = 0;
    bytes[27] = 17;
    bytes[28..40].fill(0);
    let last = parse(&bytes)?;
    assert!(last.dialog().is_none());
    let feedback = last.feedback().ok_or(Error::Truncated)?;
    assert_eq!(feedback.tod.ticks(), 0);
    assert_eq!(feedback.toa.ticks(), 0);
    Ok(())
}
