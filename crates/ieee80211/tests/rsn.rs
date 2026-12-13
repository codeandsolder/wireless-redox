// SPDX-License-Identifier: GPL-2.0-only
use wireless_ieee80211::security::rsn::{Error, ManagementProtection, Rsn};

const RSN: [u8; 42] = [
    1, 0, // version
    0, 15, 172, 4, // group CCMP
    1, 0, 0, 15, 172, 4, // pairwise CCMP
    1, 0, 0, 15, 172, 8, // SAE
    0xc0, 0, // MFPC and MFPR
    1, 0, // one PMKID
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 0, 15, 172, 6, // BIP-CMAC-128
];

#[test]
fn rsn_counted_fields_and_optional_boundaries() -> Result<(), Error> {
    let full = Rsn::parse(&RSN)?;
    assert_eq!(full.group, Some([0, 15, 172, 4]));
    assert_eq!(full.pairwise, Some(&[[0, 15, 172, 4]][..]));
    assert_eq!(full.akms, Some(&[[0, 15, 172, 8]][..]));
    assert_eq!(
        full.pmkids,
        Some(&[[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]][..])
    );
    assert_eq!(full.management_group, Some([0, 15, 172, 6]));
    assert_eq!(
        full.management_protection()?,
        ManagementProtection::Required
    );
    for length in 0..=RSN.len() {
        let parsed = Rsn::parse(&RSN[..length]);
        if [2, 6, 12, 18, 20, 38, 42].contains(&length) {
            assert!(parsed.is_ok(), "{length}: {parsed:?}");
        } else {
            assert_eq!(parsed, Err(Error::Truncated), "{length}");
        }
    }
    let mut invalid = RSN;
    invalid[6..8].copy_from_slice(&u16::MAX.to_le_bytes());
    assert_eq!(Rsn::parse(&invalid), Err(Error::Truncated));
    invalid = RSN;
    invalid[20..22].copy_from_slice(&u16::MAX.to_le_bytes());
    assert_eq!(Rsn::parse(&invalid), Err(Error::Truncated));
    invalid = RSN;
    invalid[18] = 0x40;
    assert_eq!(Rsn::parse(&invalid), Err(Error::Protection));
    invalid = RSN;
    invalid[0] = 2;
    assert_eq!(Rsn::parse(&invalid), Err(Error::Version));
    let trailing = [RSN.as_slice(), &[0]].concat();
    assert_eq!(Rsn::parse(&trailing), Err(Error::Trailing));
    Ok(())
}

#[test]
fn pmf_policy_is_distinct_from_peer_negotiation() -> Result<(), Error> {
    for (bits, expected, non_pmf, pmf) in [
        (0, ManagementProtection::Disabled, true, false),
        (0x80, ManagementProtection::Capable, true, true),
        (0xc0, ManagementProtection::Required, false, true),
    ] {
        let mut rsn = RSN;
        rsn[18..20].copy_from_slice(&u16::to_le_bytes(bits));
        let policy = Rsn::parse(&rsn)?.management_protection()?;
        assert_eq!(policy, expected);
        assert_eq!(policy.accepts(false), non_pmf);
        assert_eq!(policy.accepts(true), pmf);
    }
    Ok(())
}

#[test]
fn omitted_suites_keep_wire_presence_but_use_standard_defaults() -> Result<(), Error> {
    let omitted = Rsn::parse(&[1, 0])?;
    assert_eq!(omitted.group, None);
    assert_eq!(omitted.pairwise, None);
    assert_eq!(omitted.akms, None);
    assert_eq!(omitted.management_group, None);
    assert_eq!(omitted.group_cipher(), 0x000f_ac04);
    assert_eq!(omitted.pairwise_suites().collect::<Vec<_>>(), [0x000f_ac04]);
    assert_eq!(omitted.akm_suites().collect::<Vec<_>>(), [0x000f_ac01]);
    assert_eq!(omitted.management_cipher(), 0x000f_ac06);
    let explicit_empty = [1, 0, 0, 15, 172, 4, 0, 0];
    assert_eq!(Rsn::parse(&explicit_empty), Err(Error::EmptySuites));
    Ok(())
}
