// SPDX-License-Identifier: GPL-2.0-only
use core::fmt::Debug;
use wireless_cfg80211::{
    nl80211::{
        decoder::{Features, INDEX_LEN, NESTED, RequestHeader},
        uapi as u,
    },
    spatial_reuse::{Control, ControlConfig, Error, Parameters, Srg},
};

type Test<T = ()> = Result<T, String>;
fn checked<T, E: Debug>(value: Result<T, E>) -> Test<T> {
    value.map_err(|error| format!("{error:?}"))
}

#[test]
fn exact_ie_geometry_and_transactional_encoding() -> Test {
    for raw in 0u8..=255 {
        let control = Control::from_wire(raw);
        let value = checked(Parameters::new(
            control,
            (raw & 4 != 0).then_some(raw),
            (raw & 8 != 0).then_some(Srg {
                min_offset: raw,
                max_offset: raw.wrapping_add(1),
                colors: 0x8102_0408_1020_4080,
                partial_bssids: 0xfedc_ba98_7654_3210,
            }),
        ))?;
        let mut expected = vec![255, 0, 39, raw];
        if raw & 4 != 0 {
            expected.push(raw);
        }
        if raw & 8 != 0 {
            expected.extend([raw, raw.wrapping_add(1)]);
            expected.extend([0x80, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x81]);
            expected.extend([0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe]);
        }
        expected[1] = checked(u8::try_from(expected.len() - 2))?;
        let mut output = [0x55; 24];
        let len = checked(value.encode(&mut output))?;
        assert_eq!(len, expected.len());
        assert_eq!(control.body_len() + 3, expected.len());
        assert_eq!(&output[..len], expected);
        let decoded = checked(Parameters::decode(&expected))?;
        assert_eq!(decoded.control().wire(), raw);
        assert_eq!(decoded.non_srg(), (raw & 4 != 0).then_some(raw));
        assert_eq!(
            decoded.srg(),
            (raw & 8 != 0).then_some(Srg {
                min_offset: raw,
                max_offset: raw.wrapping_add(1),
                colors: 0x8102_0408_1020_4080,
                partial_bssids: 0xfedc_ba98_7654_3210,
            })
        );
        assert_eq!(Parameters::find(&expected), Ok(Some(value)));
        assert_eq!(output[len..], [0x55; 24][len..]);
        for short in 0..len {
            let mut dest = [0x55; 24];
            assert_eq!(value.encode(&mut dest[..short]), Err(Error::Space));
            assert_eq!(dest, [0x55; 24]);
            assert_eq!(Parameters::decode(&expected[..short]), Err(Error::Invalid));
        }
        let mut duplicate = expected.clone();
        duplicate.extend_from_slice(&expected);
        assert_eq!(Parameters::find(&duplicate), Err(Error::Invalid));
        assert_eq!(Parameters::decode(&output[..=len]), Err(Error::Invalid));
    }
    assert_eq!(Parameters::find(&[0, 0]), Ok(None));
    assert_eq!(Parameters::find(&[0, 2, 1]), Err(Error::Invalid));
    assert_eq!(
        Parameters::new(Control::from_wire(4), None, None),
        Err(Error::Invalid)
    );
    assert!(
        checked(Parameters::new(Control::from_wire(4), Some(0), None))?
            .qualify()
            .is_ok()
    );
    assert_eq!(
        checked(Parameters::new(Control::from_wire(4), Some(21), None))?.qualify(),
        Err(Error::Invalid)
    );
    assert_eq!(
        checked(Parameters::new(Control::from_wire(32), None, None))?.qualify(),
        Err(Error::Unsupported)
    );
    Ok(())
}

fn attr(output: &mut Vec<u8>, id: u16, bytes: &[u8]) -> Test {
    output.extend(checked(u16::try_from(bytes.len() + 4))?.to_ne_bytes());
    output.extend(id.to_ne_bytes());
    output.extend(bytes);
    output.resize(output.len().next_multiple_of(4), 0);
    Ok(())
}
fn control(fields: &[(u16, &[u8])], nested: bool) -> Test<Option<ControlConfig>> {
    let mut body = Vec::new();
    for &(id, bytes) in fields {
        attr(&mut body, id, bytes)?;
    }
    let mut wire = vec![u::NL80211_CMD_START_AP, 1, 0, 0];
    attr(
        &mut wire,
        u::NL80211_ATTR_HE_OBSS_PD | if nested { NESTED } else { 0 },
        &body,
    )?;
    let mut index = [0; INDEX_LEN];
    let request = checked(RequestHeader::parse(&wire, 1, Features::default()))?;
    let request = checked(request.validate(&mut index))?;
    checked(ControlConfig::from_request(&request))
}

#[test]
fn control_defaults_duplicates_and_validation() -> Test {
    use u::{
        NL80211_HE_OBSS_PD_ATTR_BSS_COLOR_BITMAP as COLOR,
        NL80211_HE_OBSS_PD_ATTR_MAX_OFFSET as MAX, NL80211_HE_OBSS_PD_ATTR_MIN_OFFSET as MIN,
        NL80211_HE_OBSS_PD_ATTR_NON_SRG_MAX_OFFSET as NON, NL80211_HE_OBSS_PD_ATTR_SR_CTRL as CTRL,
    };
    assert!(control(&[], true).is_err());
    let config = control(&[(CTRL, &[0])], true)?.ok_or("missing config")?;
    assert_eq!(
        config.fields(),
        Srg {
            min_offset: 0,
            max_offset: 0,
            colors: 0,
            partial_bssids: 0
        }
    );
    assert_eq!(config.non_srg_max(), 0);
    let config = control(
        &[
            (CTRL, &[0]),
            (CTRL, &[12]),
            (MIN, &[20]),
            (MIN, &[5]),
            (MAX, &[11]),
            (NON, &[20]),
            (COLOR, &[1, 0, 0, 0, 0, 0, 0, 128]),
        ],
        true,
    )?
    .ok_or("missing config")?;
    assert_eq!(config.control().wire(), 12);
    assert_eq!(config.fields().min_offset, 5);
    assert_eq!(config.fields().max_offset, 11);
    assert_eq!(config.fields().colors, (1 << 63) | 1);
    assert_eq!(checked(config.advertisement())?.non_srg(), Some(20));
    assert!(control(&[(CTRL, &[0]), (MIN, &[1])], true).is_err());
    for invalid in [0, 21, 255] {
        assert!(control(&[(CTRL, &[0]), (NON, &[invalid])], true).is_err());
    }
    assert!(control(&[(CTRL, &[0]), (COLOR, &[0; 7])], true).is_err());
    assert!(control(&[(CTRL, &[0]), (COLOR, &[0; 9])], true).is_err());
    assert!(control(&[(CTRL, &[0]), (200, &[0])], true).is_err());
    assert!(control(&[(CTRL, &[0])], false).is_err());
    let reserved = control(&[(CTRL, &[128])], true)?.ok_or("missing config")?;
    assert_eq!(reserved.advertisement(), Err(Error::Unsupported));
    Ok(())
}
