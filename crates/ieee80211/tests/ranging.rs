// SPDX-License-Identifier: GPL-2.0-only
//! Classic FTM feedback wire-format regressions.

use wireless_ieee80211::{
    frame::Frame,
    ranging::{Error, ErrorField, ErrorKind, Ftm, MaximumError},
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
    assert_eq!(feedback.tod.error().not_continuous(), Some(true));
    assert_eq!(feedback.toa.error().not_continuous(), None);
    assert_eq!(feedback.toa.error().maximum(), MaximumError::Saturated);
    assert_eq!(ftm.fixed(), &bytes[24..44]);
    assert_eq!(ftm.element_bytes(), &bytes[44..]);
    assert_eq!(ftm.elements().count(), 1);
    Ok(())
}

#[test]
fn all_error_words_preserve_exponent_role_and_reserved_bits() -> Result<(), &'static str> {
    // Independent equation (9-4) values, including the two endpoints.
    let finite_ps = [
        1,
        2,
        4,
        8,
        16,
        32,
        64,
        128,
        256,
        512,
        1024,
        2048,
        4096,
        8192,
        16_384,
        32_768,
        65_536,
        131_072,
        262_144,
        524_288,
        1_048_576,
        2_097_152,
        4_194_304,
        8_388_608,
        16_777_216,
        33_554_432,
        67_108_864,
        134_217_728,
        268_435_456,
        536_870_912,
    ];
    for word in 0..=u16::MAX {
        for kind in [ErrorKind::Tod, ErrorKind::Toa] {
            let field = ErrorField::from_wire(word.to_le_bytes(), kind);
            assert_eq!(field.to_wire(), word.to_le_bytes());
            assert_eq!(u16::from(field.exponent()), word % 32);
            match kind {
                ErrorKind::Tod => {
                    assert_eq!(field.not_continuous(), Some(word >= 32_768));
                    assert_eq!(field.reserved_bits(), word & 0x7fe0);
                }
                ErrorKind::Toa => {
                    assert_eq!(field.not_continuous(), None);
                    assert_eq!(field.reserved_bits(), word & 0xffe0);
                }
            }
            let expected = match word % 32 {
                0 => MaximumError::Unknown,
                31 => MaximumError::Saturated,
                code => MaximumError::Bounded(
                    core::num::NonZeroU32::new(finite_ps[usize::from(code - 1)])
                        .ok_or("invalid golden exponent value")?,
                ),
            };
            assert_eq!(field.maximum(), expected);
        }
    }
    Ok(())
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

#[test]
fn only_version_zero_management_action_accepts_the_fixed_public_response() {
    let mut bytes = frame();
    // Enumerate all type/subtype/version combinations, not just adjacent
    // action types. An ordinary 24-byte management header needs 20 body bytes.
    for control in 0..=u8::MAX {
        bytes[0] = control;
        for len in 0..=bytes.len() {
            assert_eq!(
                parse(&bytes[..len]).is_ok(),
                control == 0xd0 && len >= 44,
                "frame control {control:#04x}, length {len}"
            );
        }
    }
}

#[test]
fn only_public_category_and_ftm_response_action_are_accepted() {
    let mut bytes = frame();
    for category in 0..=u8::MAX {
        for action in 0..=u8::MAX {
            bytes[24] = category;
            bytes[25] = action;
            assert_eq!(
                parse(&bytes[..44]).is_ok(),
                (category, action) == (4, 33),
                "category {category}, action {action}"
            );
        }
    }
}

#[test]
fn retry_and_ht_control_preserve_body_geometry() -> Result<(), Error> {
    let original = frame();
    let mut bytes = [0; 51];
    bytes[..24].copy_from_slice(&original[..24]);
    bytes[1] = 0x88;
    bytes[24..28].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    bytes[28..].copy_from_slice(&original[24..]);
    for len in 0..48 {
        assert!(parse(&bytes[..len]).is_err());
    }
    let decoded = parse(&bytes)?;
    assert_eq!(decoded.fixed(), &original[24..44]);
    assert_eq!(decoded.element_bytes(), &original[44..]);
    assert_eq!(decoded.header().addresses.receiver, [2, 1, 2, 3, 4, 5]);
    assert_eq!(decoded.header().addresses.transmitter, [2, 6, 7, 8, 9, 10]);
    for flag in [0x01, 0x02, 0x04, 0x40] {
        bytes[1] = 0x88 | flag;
        assert_eq!(parse(&bytes), Err(Error::Header));
    }
    bytes[1] = 0x88;
    for fragment in 1..16 {
        bytes[22] = 0xa0 | fragment;
        assert_eq!(parse(&bytes), Err(Error::Header));
    }
    Ok(())
}

#[test]
fn every_dialog_and_follow_up_token_combination_is_independent() -> Result<(), Error> {
    let mut bytes = frame();
    for dialog in 0..=u8::MAX {
        for follow_up in 0..=u8::MAX {
            bytes[26] = dialog;
            bytes[27] = follow_up;
            let decoded = parse(&bytes)?;
            assert_eq!(decoded.dialog(), core::num::NonZeroU8::new(dialog));
            assert_eq!(
                decoded.feedback().map(|f| f.token),
                core::num::NonZeroU8::new(follow_up)
            );
            assert_eq!(decoded.fixed(), &bytes[24..44]);
        }
    }
    Ok(())
}

#[test]
fn each_timestamp_bit_has_its_own_little_endian_lane() -> Result<(), Error> {
    let mut bytes = frame();
    // Walking ones and walking zeroes check all 48 bit positions in both
    // timestamps, including the upper sixteen bits absent from a u32.
    let max = (1_u64 << 48) - 1;
    for bit in 0..48 {
        let single = 1_u64 << bit;
        let complement = max ^ single;
        for (tod, toa) in [(single, complement), (complement, single)] {
            bytes[28..34].copy_from_slice(&tod.to_le_bytes()[..6]);
            bytes[34..40].copy_from_slice(&toa.to_le_bytes()[..6]);
            let feedback = parse(&bytes)?.feedback().ok_or(Error::Truncated)?;
            assert_eq!(feedback.tod.ticks(), tod);
            assert_eq!(feedback.toa.ticks(), toa);
            assert_eq!(feedback.tod.to_wire(), bytes[28..34]);
            assert_eq!(feedback.toa.to_wire(), bytes[34..40]);
        }
    }
    // Both error fields must be decoded at their separate wire offsets.
    for word in 0..=u16::MAX {
        let other = u16::MAX - word;
        bytes[40..42].copy_from_slice(&word.to_le_bytes());
        bytes[42..44].copy_from_slice(&other.to_le_bytes());
        let feedback = parse(&bytes)?.feedback().ok_or(Error::Truncated)?;
        assert_eq!(feedback.tod.error().to_wire(), word.to_le_bytes());
        assert_eq!(feedback.toa.error().to_wire(), other.to_le_bytes());
    }
    Ok(())
}

#[test]
fn optional_elements_are_borrowed_and_malformed_tail_is_not_lost() -> Result<(), Error> {
    use wireless_ieee80211::element::{Element, ElementError, ElementId};
    let mut bytes = frame()[..44].to_vec();
    bytes.extend_from_slice(&[221, 1, 42, 255, 2, 17, 99, 0, 0]);
    let valid_len = bytes.len();
    let ftm = parse(&bytes)?;
    let mut elements = ftm.elements();
    let first = Element {
        id: ElementId::Standard(221),
        payload: &[42],
    };
    let second = Element {
        id: ElementId::Extension(17),
        payload: &[99],
    };
    let third = Element {
        id: ElementId::Standard(0),
        payload: &[],
    };
    assert_eq!(elements.next(), Some(Ok(first)));
    assert_eq!(elements.next(), Some(Ok(second)));
    assert_eq!(elements.next(), Some(Ok(third)));
    assert_eq!(elements.next(), None);
    assert!(parse(&bytes[..44])?.elements().next().is_none());

    for (tail, error) in [
        (&[221][..], ElementError::TruncatedHeader),
        (&[221, 2, 1], ElementError::TruncatedPayload),
        (&[255, 0], ElementError::MissingExtensionId),
    ] {
        bytes.truncate(valid_len);
        bytes.extend_from_slice(tail);
        let decoded = parse(&bytes)?;
        assert_eq!(decoded.element_bytes(), &bytes[44..]);
        let mut elements = decoded.elements();
        assert_eq!(elements.next(), Some(Ok(first)));
        assert_eq!(elements.next(), Some(Ok(second)));
        assert_eq!(elements.next(), Some(Ok(third)));
        assert_eq!(elements.next(), Some(Err(error)));
        assert_eq!(elements.next(), None);
        assert_eq!(elements.next(), None);
    }
    Ok(())
}

#[test]
fn captured_single_burst_parameters_are_decoded_without_losing_wire_bits() -> Result<(), String> {
    use wireless_ieee80211::ranging::Parameters;
    // ap-test-Mzti4N, first captured FTM response IE 206.
    let wire = [0x01, 0xb0, 0xff, 0x02, 0x2d, 0x86, 0x24, 0, 0];
    let mut bytes = frame()[..44].to_vec();
    bytes.extend_from_slice(&[206, 9]);
    bytes.extend_from_slice(&wire);
    let response = parse(&bytes).map_err(|e| format!("{e:?}"))?;
    let p = response
        .parameters()
        .map_err(|e| format!("{e:?}"))?
        .ok_or("parameters")?;
    assert_eq!(p.to_wire(), wire);
    assert_eq!(p.status(), 1);
    assert_eq!(p.value(), 0);
    assert_eq!(p.burst_exponent(), 0);
    assert_eq!(p.burst_count(), Some(1));
    assert_eq!(p.burst_duration_code(), 11);
    assert_eq!(p.burst_duration_us(), Some(128_000));
    assert_eq!(p.min_delta_us(), 25_500);
    assert_eq!(p.partial_tsf(), 0x2d02);
    assert!(!p.partial_tsf_no_preference());
    assert!(p.asap_capable() && p.asap());
    assert_eq!(p.ftms_per_burst(), 16);
    assert_eq!(p.format_bandwidth(), 9);
    assert_eq!(p.burst_period_100ms(), 0);
    let raw = [0xfd, 0xff, 0x01, 0x34, 0x12, 0xff, 0xff, 0x78, 0x56];
    let p = Parameters::from_wire(raw);
    assert_eq!(p.to_wire(), raw);
    assert_eq!(p.status(), 1);
    assert_eq!(p.value(), 31);
    assert_eq!(p.burst_count(), None);
    assert_eq!(p.burst_duration_us(), None);
    assert_eq!(p.min_delta_us(), 100);
    assert_eq!(p.partial_tsf(), 0x1234);
    assert!(p.partial_tsf_no_preference());
    assert_eq!(p.ftms_per_burst(), 31);
    assert_eq!(p.format_bandwidth(), 63);
    assert_eq!(p.burst_period_100ms(), 0x5678);
    let mut output = [0; 11];
    assert_eq!(
        p.write(&mut output).map_err(|e| format!("{e:?}"))?,
        &[&[206, 9][..], &raw].concat()
    );
    Ok(())
}

#[test]
fn burst_duration_reserved_codes_are_not_durations() {
    use wireless_ieee80211::ranging::Parameters;
    let durations = [
        None,
        None,
        Some(250),
        Some(500),
        Some(1_000),
        Some(2_000),
        Some(4_000),
        Some(8_000),
        Some(16_000),
        Some(32_000),
        Some(64_000),
        Some(128_000),
        None,
        None,
        None,
        None,
    ];
    for (code, expected) in (0_u8..16).zip(durations) {
        let p = Parameters::from_wire([0, (code << 4) | code, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(p.burst_duration_us(), expected);
        assert_eq!(
            p.burst_count(),
            if code == 15 {
                None
            } else {
                Some(1_u16 << code)
            }
        );
    }
}

#[test]
fn requests_and_responses_share_checked_optional_parameter_geometry() -> Result<(), String> {
    use wireless_ieee80211::element::ElementError;
    use wireless_ieee80211::ranging::{
        Parameters, ParametersError, Request, RequestWriteError, Trigger, write_request,
    };
    let parameters = [0, 0x91, 25, 0, 0, 0x22, 0x24, 2, 0];
    let mut ies = vec![38, 3, 1, 0, 8, 206, 9];
    ies.extend_from_slice(&parameters);
    let mut body = [0; 32];
    let written =
        write_request(Trigger::StartOrContinue, &ies, &mut body).map_err(|e| format!("{e:?}"))?;
    assert_eq!(written, &[&[4, 32, 1][..], &ies].concat());
    let mut request = frame()[..24].to_vec();
    request.extend_from_slice(written);
    let decoded = Request::parse(Frame::parse(&request).map_err(|e| format!("{e:?}"))?)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(decoded.trigger(), Some(Trigger::StartOrContinue));
    assert_eq!(
        decoded.parameters(),
        Ok(Some(Parameters::from_wire(parameters)))
    );
    assert_eq!(decoded.element_bytes(), ies);
    let mut response = frame()[..44].to_vec();
    response.extend_from_slice(&ies);
    assert_eq!(
        parse(&response).map_err(|e| format!("{e:?}"))?.parameters(),
        decoded.parameters()
    );

    let stop = write_request(Trigger::Stop, &[], &mut body).map_err(|e| format!("{e:?}"))?;
    assert_eq!(stop, &[4, 32, 0]);
    request.truncate(24);
    request.extend_from_slice(stop);
    let decoded = Request::parse(Frame::parse(&request).map_err(|e| format!("{e:?}"))?)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(decoded.trigger(), Some(Trigger::Stop));
    assert_eq!(decoded.parameters(), Ok(None));
    request[26] = 2;
    let decoded = Request::parse(Frame::parse(&request).map_err(|e| format!("{e:?}"))?)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(decoded.trigger(), None);
    assert_eq!(decoded.fixed(), &[4, 32, 2]);
    assert!(parse(&request).is_err());
    request[1] = 0x40;
    assert_eq!(
        Request::parse(Frame::parse(&request).map_err(|e| format!("{e:?}"))?),
        Err(Error::Header)
    );

    let mut duplicate = ies.clone();
    duplicate.extend_from_slice(&ies[5..]);
    for (invalid, expected) in [
        (duplicate, ParametersError::Duplicate),
        (vec![206, 1, 0], ParametersError::Length),
        (
            [ies.as_slice(), &[1]].concat(),
            ParametersError::Element(ElementError::TruncatedHeader),
        ),
    ] {
        let mut untouched = [0xa5; 64];
        assert_eq!(
            write_request(Trigger::StartOrContinue, &invalid, &mut untouched),
            Err(RequestWriteError::Elements(expected))
        );
        assert_eq!(untouched, [0xa5; 64]);
        response.truncate(44);
        response.extend_from_slice(&invalid);
        assert_eq!(
            parse(&response).map_err(|e| format!("{e:?}"))?.parameters(),
            Err(expected)
        );
    }
    assert_eq!(
        write_request(Trigger::StartOrContinue, &ies, &mut [0; 4]),
        Err(RequestWriteError::BufferTooShort)
    );
    Ok(())
}
