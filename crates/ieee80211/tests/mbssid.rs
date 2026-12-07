// SPDX-License-Identifier: GPL-2.0-only
use wireless_ieee80211::{
    discovery::{
        Kind, Observation, Ssid,
        mbssid::{self, Error, Profiles, Support},
    },
    element::{ElementId, Elements},
};

type TestResult<T = ()> = Result<T, String>;
fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> TestResult<T> {
    r.map_err(|e| format!("{e:?}"))
}

fn tlv(dest: &mut Vec<u8>, tag: u8, payload: &[u8]) -> TestResult {
    dest.extend([tag, check(u8::try_from(payload.len()))?]);
    dest.extend(payload);
    Ok(())
}

fn mbssid(dest: &mut Vec<u8>, indicator: u8, subelements: &[&[u8]]) -> TestResult {
    let mut payload = vec![indicator];
    for sub in subelements {
        tlv(&mut payload, 0, sub)?;
    }
    tlv(dest, 71, &payload)
}

fn profile(index: u8, ssid: &[u8]) -> TestResult<Vec<u8>> {
    let mut bytes = vec![83, 2, 0x11, 0x22, 85, 1, index];
    tlv(&mut bytes, 0, ssid)?;
    Ok(bytes)
}

fn frame(ies: &[u8], probe: bool) -> Vec<u8> {
    let mut bytes = vec![0; 36];
    bytes[0] = if probe { 0x50 } else { 0x80 };
    bytes[4..10].fill(255);
    let bssid = [2, 1, 2, 3, 4, 0xfe];
    bytes[10..16].copy_from_slice(&bssid);
    bytes[16..22].copy_from_slice(&bssid);
    bytes[24..32].copy_from_slice(&42u64.to_le_bytes());
    bytes[32..34].copy_from_slice(&100u16.to_le_bytes());
    bytes[34..36].copy_from_slice(&1u16.to_le_bytes());
    bytes.extend(ies);
    bytes
}

#[test]
fn parent_order_profile_overrides_and_noninheritance() -> TestResult {
    let mut ies = vec![
        0, 3, b't', b'x', b'0', 1, 1, 0x82, 48, 2, 0x11, 0x22, 221, 1, 1, 255, 2, 35, 3, 221, 1, 2,
        255, 2, 42, 5,
    ];
    let mut child = profile(3, b"other")?;
    tlv(&mut child, 221, &[8])?;
    tlv(&mut child, 221, &[9])?;
    tlv(&mut child, 255, &[56, 1, 48, 1, 42])?;
    tlv(&mut child, 255, &[35, 4])?;
    tlv(&mut child, 50, &[0x84])?;
    let offset = ies.len() + 3;
    mbssid(&mut ies, 3, &[&child])?;
    let frame = frame(&ies, false);
    let source = check(Observation::parse(&frame))?;
    let mut profiles = Profiles::new(source, Support::HeOnly);
    let candidate = check(profiles.next().ok_or("missing")?)?;
    assert!(profiles.next().is_none());
    let mut scratch = [0; 512];
    let mut output = [0; 512];
    let derived = check(candidate.materialize(&mut scratch, &mut output))?;
    assert_eq!(derived.source.ies.as_ptr(), source.ies.as_ptr());
    assert_eq!(derived.source.kind, Kind::Beacon);
    assert_eq!(derived.source.timestamp, 42);
    assert_eq!(derived.source.capability, 1);
    assert_eq!(derived.capability, 0x2211);
    assert_eq!(derived.identity.transmitted, source.bssid);
    assert_eq!(derived.identity.bssid, [2, 1, 2, 3, 4, 0xf9]);
    assert_eq!(derived.identity.index, 3);
    assert_eq!(derived.identity.offset, offset);
    assert_eq!(derived.ssid, Ssid::Named(b"other"));
    assert_eq!(
        derived.ies,
        &[
            0, 5, b'o', b't', b'h', b'e', b'r', 1, 1, 0x82, 221, 1, 8, 221, 1, 9, 255, 2, 35, 4,
            85, 1, 3, 50, 1, 0x84,
        ]
    );
    assert_eq!(source.ies, &ies);
    assert!(Profiles::new(source, Support::Disabled).next().is_none());
    Ok(())
}

#[test]
fn split_profile_larger_than_one_octet_with_independent_following_profile() -> TestResult {
    let mut ies = vec![0, 2, b't', b'x', 1, 1, 0x82];
    let mut long = profile(1, b"long")?;
    tlv(&mut long, 221, &[0x33; 255])?;
    tlv(&mut long, 242, &[0x44; 7])?;
    let (first, rest) = long.split_at(252);
    mbssid(&mut ies, 3, &[first])?;
    // Continuation searches for the next MBSSID element, not merely next IE.
    tlv(&mut ies, 3, &[6])?;
    let next = profile(2, b"new")?;
    mbssid(&mut ies, 3, &[rest, &next])?;
    let bytes = frame(&ies, true);
    let source = check(Observation::parse(&bytes))?;
    assert!(Profiles::new(source, Support::HeOnly).next().is_none());
    let mut profiles = Profiles::new(source, Support::Enabled);
    let first = check(profiles.next().ok_or("first")?)?;
    let second = check(profiles.next().ok_or("second")?)?;
    assert!(profiles.next().is_none());
    let mut scratch = [0; 1024];
    let mut output = [0; 1024];
    let derived = check(first.materialize(&mut scratch, &mut output))?;
    assert_eq!(derived.source.kind, Kind::ProbeResponse);
    assert_eq!(derived.ssid, Ssid::Named(b"long"));
    assert_eq!(derived.identity.index, 1);
    let expected = &long[long.len() - 266..];
    assert!(derived.ies.ends_with(expected));
    let derived = check(second.materialize(&mut scratch, &mut output))?;
    assert_eq!(derived.identity.index, 2);
    assert_eq!(derived.ssid, Ssid::Named(b"new"));
    assert!(!Elements::new(derived.ies).any(|e| e.is_ok_and(|e| e.id == ElementId::Standard(221))));
    Ok(())
}

const fn basic_mle(id: u8, valid: bool) -> [u8; 11] {
    [107, 0, 2, if valid { 8 } else { 7 }, 2, 0, 0, 0, 0, 1, id]
}

#[test]
fn exact_basic_mle_and_fragment_runs() -> TestResult {
    let mut ies = vec![0, 1, b't'];
    tlv(&mut ies, 255, &basic_mle(2, true))?;
    tlv(&mut ies, 255, &basic_mle(1, false))?;
    tlv(&mut ies, 255, &basic_mle(1, true))?;
    tlv(&mut ies, 221, &[0x11; 255])?;
    tlv(&mut ies, 242, &[0x22; 255])?;
    tlv(&mut ies, 242, &[0x33; 3])?;
    tlv(&mut ies, 242, &[0x44; 2])?;
    let child = profile(1, b"p")?;
    mbssid(&mut ies, 2, &[&child])?;
    let bytes = frame(&ies, true);
    let source = check(Observation::parse(&bytes))?;
    let candidate = check(
        Profiles::new(source, Support::Enabled)
            .next()
            .ok_or("profile")?,
    )?;
    let mut scratch = [0; 512];
    let mut output = [0; 1024];
    let derived = check(candidate.materialize(&mut scratch, &mut output))?;
    let mut expected = vec![0, 1, b'p'];
    tlv(&mut expected, 255, &basic_mle(1, true))?;
    tlv(&mut expected, 221, &[0x11; 255])?;
    tlv(&mut expected, 242, &[0x22; 255])?;
    tlv(&mut expected, 242, &[0x33; 3])?;
    tlv(&mut expected, 85, &[1])?;
    assert_eq!(derived.ies, &expected);
    Ok(())
}

#[test]
fn invalid_index_geometry_and_capacity_are_not_published() -> TestResult {
    for index in [0, 4, 47] {
        let mut ies = vec![0, 1, b't'];
        mbssid(&mut ies, 2, &[&profile(index, b"p")?])?;
        let bytes = frame(&ies, false);
        let source = check(Observation::parse(&bytes))?;
        let candidate = check(
            Profiles::new(source, Support::Enabled)
                .next()
                .ok_or("candidate")?,
        )?;
        assert_eq!(
            candidate.materialize(&mut [0; 128], &mut [0; 128]).err(),
            Some(Error::Index)
        );
    }
    let mut child = profile(1, b"p")?;
    tlv(&mut child, 85, &[1])?;
    let mut ies = vec![0, 1, b't'];
    mbssid(&mut ies, 2, &[&child])?;
    let bytes = frame(&ies, false);
    let source = check(Observation::parse(&bytes))?;
    let candidate = check(
        Profiles::new(source, Support::Enabled)
            .next()
            .ok_or("candidate")?,
    )?;
    assert_eq!(
        candidate.materialize(&mut [0; 128], &mut [0; 128]).err(),
        Some(Error::Index)
    );
    let mut child = profile(1, b"p")?;
    tlv(&mut child, 255, &[56, 3, 48])?;
    let mut ies = vec![0, 1, b't'];
    mbssid(&mut ies, 2, &[&child])?;
    let bytes = frame(&ies, false);
    let source = check(Observation::parse(&bytes))?;
    let candidate = check(
        Profiles::new(source, Support::Enabled)
            .next()
            .ok_or("candidate")?,
    )?;
    assert_eq!(
        candidate.materialize(&mut [0; 128], &mut [0; 128]).err(),
        Some(Error::NonInheritance)
    );
    let mut ies = vec![0, 1, b't'];
    mbssid(&mut ies, 2, &[&profile(1, b"p")?])?;
    let bytes = frame(&ies, false);
    let source = check(Observation::parse(&bytes))?;
    let candidate = check(
        Profiles::new(source, Support::Enabled)
            .next()
            .ok_or("candidate")?,
    )?;
    let mut output = [0x55; 2];
    assert_eq!(
        candidate.materialize(&mut [0; 2], &mut output).err(),
        Some(Error::Capacity)
    );
    assert_eq!(
        candidate.materialize(&mut [0; 128], &mut output).err(),
        Some(Error::Capacity)
    );
    assert_eq!(output, [0x55; 2]);
    Ok(())
}

#[test]
fn changed_indicator_and_truncated_profile_are_rejected() -> TestResult {
    let mut ies = vec![0, 1, b't'];
    let mut child = profile(1, b"p")?;
    child.extend([221, 4, 0x55]);
    mbssid(&mut ies, 2, &[&child])?;
    mbssid(&mut ies, 3, &[&[0x55; 3]])?;
    let bytes = frame(&ies, false);
    let source = check(Observation::parse(&bytes))?;
    let candidate = check(
        Profiles::new(source, Support::Enabled)
            .next()
            .ok_or("candidate")?,
    )?;
    assert_eq!(
        candidate.materialize(&mut [0; 128], &mut [0; 128]).err(),
        Some(Error::Indicator)
    );
    let mut ies = vec![0, 1, b't'];
    mbssid(&mut ies, 2, &[&child])?;
    let bytes = frame(&ies, false);
    let source = check(Observation::parse(&bytes))?;
    let candidate = check(
        Profiles::new(source, Support::Enabled)
            .next()
            .ok_or("candidate")?,
    )?;
    assert!(matches!(
        candidate.materialize(&mut [0; 128], &mut [0; 128]),
        Err(Error::Element(_))
    ));
    // Malformed subelement extent is observable without corrupting the
    // next independent MBSSID element's profile iteration.
    let mut ies = vec![0, 1, b't'];
    tlv(&mut ies, 71, &[2, 0, 10, 83, 2])?;
    mbssid(&mut ies, 2, &[&profile(1, b"p")?])?;
    let bytes = frame(&ies, false);
    let source = check(Observation::parse(&bytes))?;
    let mut profiles = Profiles::new(source, Support::Enabled);
    assert!(matches!(profiles.next(), Some(Err(Error::Element(_)))));
    assert!(matches!(profiles.next(), Some(Ok(_))));
    assert!(profiles.next().is_none());
    Ok(())
}

#[test]
fn indicator_wrap_and_hidden_ssid_are_exact() -> TestResult {
    for indicator in 1..=8 {
        for index in 1..=mbssid::MAX_INDEX {
            if u16::from(index) >= (1u16 << indicator) {
                continue;
            }
            let mut ies = vec![0, 1, b't'];
            mbssid(&mut ies, indicator, &[&profile(index, &[0; 4])?])?;
            let bytes = frame(&ies, false);
            let source = check(Observation::parse(&bytes))?;
            let candidate = check(
                Profiles::new(source, Support::Enabled)
                    .next()
                    .ok_or("candidate")?,
            )?;
            let mut scratch = [0; 128];
            let mut output = [0; 128];
            let derived = check(candidate.materialize(&mut scratch, &mut output))?;
            let mask = ((1u16 << indicator) - 1).to_le_bytes()[0];
            assert_eq!(
                derived.identity.bssid[5],
                (0xfe & !mask) | (0xfeu8.wrapping_add(index) & mask)
            );
            assert_eq!(derived.ssid, Ssid::Hidden);
        }
    }
    Ok(())
}

#[test]
fn malformed_following_element_does_not_invalidate_complete_profile() -> TestResult {
    let mut ies = vec![0, 1, b't'];
    mbssid(&mut ies, 2, &[&profile(1, b"p")?])?;
    tlv(&mut ies, 71, &[2, 0, 20, 1, 2])?;
    let bytes = frame(&ies, false);
    let source = check(Observation::parse(&bytes))?;
    let mut profiles = Profiles::new(source, Support::Enabled);
    let candidate = check(profiles.next().ok_or("candidate")?)?;
    let mut scratch = [0; 128];
    let mut output = [0; 128];
    assert_eq!(
        check(candidate.materialize(&mut scratch, &mut output))?.ssid,
        Ssid::Named(b"p")
    );
    assert!(matches!(profiles.next(), Some(Err(Error::Element(_)))));
    assert!(profiles.next().is_none());
    Ok(())
}

#[test]
fn profile_exclusions_distinguish_standard_and_extended_element_namespaces() -> TestResult {
    // Standard ID 35 and extension ID 35 occupy different namespaces;
    // excluding one must not discard the other. The explicitly supplied
    // profile IE remains present even when the parent version is excluded.
    let mut ies = vec![0, 2, b't', b'x', 35, 1, 0x11, 255, 2, 35, 0x22, 48, 1, 0x33];
    let mut child = profile(1, b"p")?;
    tlv(&mut child, 255, &[56, 1, 35, 1, 35])?;
    tlv(&mut child, 255, &[35, 0x44])?;
    mbssid(&mut ies, 2, &[&child])?;
    let bytes = frame(&ies, false);
    let source = check(Observation::parse(&bytes))?;
    let candidate = check(
        Profiles::new(source, Support::Enabled)
            .next()
            .ok_or("profile")?,
    )?;
    // The independently specified reconstructed payload has exactly 13 octets:
    // SSID, child's HE extension, inherited RSN, and MBSSID index.
    let expected = [0, 1, b'p', 255, 2, 35, 0x44, 48, 1, 0x33, 85, 1, 1];
    let mut scratch = [0; 128];
    let mut short = [0x55; 12];
    assert_eq!(
        candidate.materialize(&mut scratch, &mut short).err(),
        Some(Error::Capacity)
    );
    assert_eq!(short, [0x55; 12]);
    let mut exact = [0x55; 13];
    let derived = check(candidate.materialize(&mut scratch, &mut exact))?;
    assert_eq!(derived.ies, &expected);
    assert_eq!(derived.ssid, Ssid::Named(b"p"));
    assert_eq!(source.ies, &ies);
    Ok(())
}

#[test]
fn excluding_one_namespace_leaves_the_other_untouched() -> TestResult {
    let cases: [(&[u8], &[u8]); 2] = [
        (&[56, 1, 35, 0], &[0, 1, b'p', 255, 2, 35, 0x22, 85, 1, 1]),
        (&[56, 0, 1, 35], &[0, 1, b'p', 35, 1, 0x11, 85, 1, 1]),
    ];
    for (noninheritance, expected) in cases {
        let mut ies = vec![0, 2, b't', b'x', 35, 1, 0x11, 255, 2, 35, 0x22];
        let mut child = profile(1, b"p")?;
        tlv(&mut child, 255, noninheritance)?;
        mbssid(&mut ies, 2, &[&child])?;
        let bytes = frame(&ies, false);
        let source = check(Observation::parse(&bytes))?;
        let candidate = check(
            Profiles::new(source, Support::Enabled)
                .next()
                .ok_or("profile")?,
        )?;
        let mut scratch = [0; 128];
        let mut output = [0; 128];
        assert_eq!(
            check(candidate.materialize(&mut scratch, &mut output))?.ies,
            expected
        );
    }
    Ok(())
}
