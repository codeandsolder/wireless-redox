// SPDX-License-Identifier: GPL-2.0-only
use wireless_mac80211::{
    link_reconfiguration::{
        Error,
        wire::{
            Element,
            probe::{Coverage, Timer, Timers, apply},
        },
    },
    mlme::topology::{Address, Scratch},
};

type Test = Result<(), String>;

fn address(n: u8) -> Result<Address, String> {
    Address::new([2, 0, 0, 0, 0, n]).ok_or_else(|| "unicast test address".into())
}

fn timer(link: u8, count: u16) -> Result<Timer, String> {
    Ok(Timer {
        mld: address(1)?,
        link,
        address: address(10 + link)?,
        count,
    })
}

fn common() -> Vec<u8> {
    vec![0x12, 0, 7, 2, 0, 0, 0, 0, 1]
}

fn ies(data: &[u8]) -> Result<Vec<u8>, String> {
    let first = data.len().min(254);
    let mut result = vec![
        1,
        1,
        0xaa,
        255,
        u8::try_from(first + 1).map_err(|error| error.to_string())?,
        107,
    ];
    result.extend_from_slice(&data[..first]);
    for part in data[first..].chunks(255) {
        result.extend_from_slice(&[
            242,
            u8::try_from(part.len()).map_err(|error| error.to_string())?,
        ]);
        result.extend_from_slice(part);
    }
    result.extend_from_slice(&[3, 1, 0xbb]);
    Ok(result)
}

fn profile(data: &mut Vec<u8>, link: u8, count: u16, mac: bool) {
    let [lo, hi] = count.to_le_bytes();
    if mac {
        data.extend_from_slice(&[0, 11, 0x60 | link, 0, 9, 2, 0, 0, 0, 0, 10 + link, lo, hi]);
    } else {
        data.extend_from_slice(&[0, 5, 0x40 | link, 0, 3, lo, hi]);
    }
}

fn collect(timers: &[Timer]) -> Result<Timers, Error> {
    let mut set = Timers::new(address(1).map_err(|_| Error::Wire)?);
    for timer in timers {
        set.insert(*timer)?;
    }
    Ok(set)
}

fn patch(ies: &mut [u8], timers: &[Timer]) -> Result<(), Error> {
    apply(
        ies,
        &collect(timers)?,
        Coverage::Selected,
        &mut Scratch {
            multi_link: &mut [0; 1024],
            profile: &mut [0; 512],
        },
    )
}

#[test]
fn patch_multiple_timers_preserves_other_profiles_and_elements() -> Test {
    let mut original = common();
    profile(&mut original, 0, 7, true);
    profile(&mut original, 2, 44, false);
    profile(&mut original, 1, 18, false);
    original.extend_from_slice(&[42, 3, 1, 2, 3]);
    let mut actual = ies(&original)?;
    patch(&mut actual, &[timer(1, 0x1234)?, timer(0, 0)?]).map_err(|e| format!("{e:?}"))?;
    let mut expected = common();
    profile(&mut expected, 0, 0, true);
    profile(&mut expected, 2, 44, false);
    profile(&mut expected, 1, 0x1234, false);
    expected.extend_from_slice(&[42, 3, 1, 2, 3]);
    assert_eq!(actual, ies(&expected)?);
    Ok(())
}

#[test]
fn timer_word_can_cross_outer_fragment_header() -> Test {
    let mut data = common();
    data.extend_from_slice(&[42, 237]);
    data.extend_from_slice(&[0x5a; 237]);
    assert_eq!(data.len(), 248);
    profile(&mut data, 1, 0x1234, false);
    let mut actual = ies(&data)?;
    patch(&mut actual, &[timer(1, 0xabcd)?]).map_err(|e| format!("{e:?}"))?;
    data[253..255].copy_from_slice(&0xabcdu16.to_le_bytes());
    assert_eq!(actual, ies(&data)?);
    Ok(())
}

#[test]
fn nested_profile_fragments_and_later_outer_fragments_are_preserved() -> Test {
    let mut data = common();
    data.extend_from_slice(&[0, 255, 0x40, 0, 3, 0x11, 0x22]);
    data.extend_from_slice(&[0xa5; 250]);
    data.extend_from_slice(&[254, 45]);
    data.extend_from_slice(&[0x5a; 45]);
    profile(&mut data, 1, 3, true);
    let mut actual = ies(&data)?;
    patch(&mut actual, &[timer(0, 9)?, timer(1, 0xbeef)?]).map_err(|e| format!("{e:?}"))?;
    data[14..16].copy_from_slice(&9u16.to_le_bytes());
    let last = data.len();
    data[last - 2..].copy_from_slice(&0xbeefu16.to_le_bytes());
    assert_eq!(actual, ies(&data)?);
    let mut outer = [0; 1024];
    let mut nested = [0; 512];
    let element = Element::find(&actual, &mut outer)
        .map_err(|e| format!("{e:?}"))?
        .ok_or("MLE")?;
    let mut profiles = element.profiles();
    assert_eq!(
        profiles
            .read(&mut nested)
            .map_err(|e| format!("{e:?}"))?
            .ok_or("first")?
            .timer,
        Some(9)
    );
    assert_eq!(
        profiles
            .read(&mut nested)
            .map_err(|e| format!("{e:?}"))?
            .ok_or("second")?
            .timer,
        Some(0xbeef)
    );
    Ok(())
}

#[test]
fn invalid_or_missing_observations_are_atomic() -> Test {
    let mut data = common();
    profile(&mut data, 0, 7, true);
    profile(&mut data, 1, 9, false);
    let original = ies(&data)?;
    for updates in [
        vec![timer(0, 3)?, timer(2, 0)?],
        vec![timer(0, 3)?, timer(0, 4)?],
        vec![Timer {
            address: address(99)?,
            ..timer(0, 3)?
        }],
        vec![Timer {
            mld: address(99)?,
            ..timer(0, 3)?
        }],
        vec![timer(15, 3)?],
    ] {
        let mut actual = original.clone();
        assert!(patch(&mut actual, &updates).is_err());
        assert_eq!(actual, original);
    }
    // A duplicate or malformed later profile cannot cause partial changes.
    let mut duplicated = data.clone();
    profile(&mut duplicated, 1, 4, false);
    let mut actual = ies(&duplicated)?;
    assert_eq!(patch(&mut actual, &[timer(0, 1)?]), Err(Error::Wire));
    assert_eq!(actual, ies(&duplicated)?);
    let mut malformed = original.clone();
    malformed.pop();
    let unchanged = malformed.clone();
    assert_eq!(patch(&mut malformed, &[timer(0, 1)?]), Err(Error::Wire));
    assert_eq!(malformed, unchanged);
    Ok(())
}

#[test]
fn omitted_timer_remains_immediate_and_absent_metadata_is_noop() -> Test {
    let mut data = common();
    data.extend_from_slice(&[0, 3, 1, 0, 1]);
    let original = ies(&data)?;
    let mut actual = original.clone();
    patch(&mut actual, &[]).map_err(|e| format!("{e:?}"))?;
    patch(&mut actual, &[timer(1, 0)?]).map_err(|e| format!("{e:?}"))?;
    assert_eq!(actual, original);
    assert_eq!(patch(&mut actual, &[timer(1, 1)?]), Err(Error::Wire));
    assert_eq!(actual, original);
    Ok(())
}

#[test]
fn insufficient_fragment_scratch_does_not_change_original() -> Test {
    let mut data = common();
    data.extend_from_slice(&[42, 248]);
    data.extend_from_slice(&[0; 248]);
    profile(&mut data, 1, 3, false);
    let mut actual = ies(&data)?;
    assert_eq!(
        apply(
            &mut actual,
            &collect(&[timer(1, 4)?]).map_err(|e| format!("{e:?}"))?,
            Coverage::Selected,
            &mut Scratch {
                multi_link: &mut [],
                profile: &mut []
            }
        ),
        Err(Error::Capacity)
    );
    assert_eq!(actual, ies(&data)?);
    Ok(())
}

#[test]
fn complete_coverage_never_advertises_an_unobserved_removal() -> Test {
    let mut data = common();
    profile(&mut data, 0, 7, false);
    profile(&mut data, 1, 9, false);
    // An unrelated reconfiguration operation need not have a removal count.
    data.extend_from_slice(&[0, 3, 0x82, 0, 1]);
    let original = ies(&data)?;
    let mut actual = original.clone();
    let mut set = collect(&[timer(0, 1)?]).map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        apply(
            &mut actual,
            &set,
            Coverage::Complete,
            &mut Scratch {
                multi_link: &mut [],
                profile: &mut [],
            }
        ),
        Err(Error::Wire)
    );
    assert_eq!(actual, original);
    set.insert(timer(1, 2)?).map_err(|e| format!("{e:?}"))?;
    apply(
        &mut actual,
        &set,
        Coverage::Complete,
        &mut Scratch {
            multi_link: &mut [],
            profile: &mut [],
        },
    )
    .map_err(|e| format!("{e:?}"))?;
    let mut expected = common();
    profile(&mut expected, 0, 1, false);
    profile(&mut expected, 1, 2, false);
    expected.extend_from_slice(&[0, 3, 0x82, 0, 1]);
    assert_eq!(actual, ies(&expected)?);
    let mut other = [1, 1, 0xaa];
    apply(
        &mut other,
        &Timers::new(address(1)?),
        Coverage::Complete,
        &mut Scratch {
            multi_link: &mut [],
            profile: &mut [],
        },
    )
    .map_err(|e| format!("{e:?}"))?;
    assert_eq!(other, [1, 1, 0xaa]);
    Ok(())
}
