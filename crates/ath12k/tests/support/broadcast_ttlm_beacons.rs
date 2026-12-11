// SPDX-License-Identifier: GPL-2.0-only
//! Complete group beacon qualification against original advertised TTLM.

use super::{SECOND, Test, check, full};
use wireless_ath12k::broadcast_ttlm::{
    Error,
    beacon::{self, Member},
};
use wireless_mac80211::{
    ap::BeaconTemplate,
    tid_link::{Direction, Element},
};

const A: [u8; 6] = [2, 1, 2, 3, 4, 5];
const B: [u8; 6] = [2, 1, 2, 3, 4, 6];

fn head(bssid: [u8; 6]) -> [u8; 36] {
    let mut bytes = [0; 36];
    bytes[0] = 0x80;
    bytes[4..10].fill(255);
    bytes[10..16].copy_from_slice(&bssid);
    bytes[16..22].copy_from_slice(&bssid);
    bytes[32] = 100;
    bytes
}

// Full TBTT form: offset, BSSID, short SSID, BSS parameters, PSD,
// original MLD ID zero and link/disabled field.
fn partner(id: u8, bssid: [u8; 6], disabled: bool) -> [u8; 22] {
    let mut rnr = [0; 22];
    rnr[..6].copy_from_slice(&[201, 20, 0, 16, 115, 36]);
    rnr[7..13].copy_from_slice(&bssid);
    rnr[19] = 0; // MLD ID
    rnr[20] = id;
    rnr[21] = if disabled { 0x20 } else { 0 };
    rnr
}

fn mapping(elements: &[Element]) -> Test<Vec<u8>> {
    let mut ies = Vec::new();
    for element in elements {
        let mut bytes = [0; 26];
        let len = check(element.encode_ie(&mut bytes))?;
        ies.extend_from_slice(&bytes[..len]);
    }
    Ok(ies)
}

fn validate(
    head_a: &[u8],
    tail_a: &[u8],
    head_b: &[u8],
    tail_b: &[u8],
    expected: &[Element],
    disabled: u16,
) -> Test<Result<(), Error>> {
    let members = [
        Member {
            ieee: 1,
            bssid: A,
            template: check(BeaconTemplate::new(head_a, tail_a))?,
        },
        Member {
            ieee: 4,
            bssid: B,
            template: check(BeaconTemplate::new(head_b, tail_b))?,
        },
    ];
    Ok(beacon::verify(&members.into_iter(), expected, disabled))
}

#[test]
fn complete_cohort_requires_same_ttlm_and_original_partner_disable_state() -> Test {
    let elements = [full(Direction::Both, SECOND, None, None)?];
    let mut a = mapping(&elements)?;
    let mut b = mapping(&elements)?;
    a.extend_from_slice(&partner(4, B, false));
    b.extend_from_slice(&partner(1, A, true));
    let disabled = 1 << 1;
    assert_eq!(
        validate(&head(A), &a, &head(B), &b, &elements, disabled)?,
        Ok(())
    );
    assert_eq!(
        validate(&head(A), &a, &head(B), &b, &elements, 0)?,
        Err(Error::Evidence)
    );
    assert_eq!(
        validate(
            &head(A),
            &a,
            &head(B),
            &mapping(&elements)?,
            &elements,
            disabled
        )?,
        Err(Error::Evidence)
    );
    assert_eq!(
        validate(&head(B), &a, &head(B), &b, &elements, disabled)?,
        Err(Error::Identity)
    );
    let mut wrong_b = mapping(&elements)?;
    wrong_b.extend_from_slice(&partner(1, B, true));
    assert_eq!(
        validate(&head(A), &a, &head(B), &wrong_b, &elements, disabled)?,
        Err(Error::Evidence)
    );
    let mut foreign = b.clone();
    foreign.extend_from_slice(&partner(3, [2, 9, 8, 7, 6, 5], false));
    assert_eq!(
        validate(&head(A), &a, &head(B), &foreign, &elements, disabled)?,
        Err(Error::Identity)
    );
    let mut duplicate = a.clone();
    duplicate.extend_from_slice(&mapping(&elements)?);
    assert_eq!(
        validate(&head(A), &duplicate, &head(B), &b, &elements, disabled)?,
        Err(Error::Evidence)
    );
    let mut conflict = head(A).to_vec();
    conflict.extend_from_slice(&partner(4, B, true));
    assert_eq!(
        validate(&conflict, &a, &head(B), &b, &elements, disabled)?,
        Err(Error::Evidence)
    );
    Ok(())
}

#[test]
fn pending_switch_and_duration_are_exact_across_head_tail_and_link_order() -> Test {
    let current = full(Direction::Both, SECOND, None, Some(8))?;
    let future = full(Direction::Both, SECOND, Some(110), Some(5))?;
    let elements = [current, future];
    let mut a = head(A).to_vec();
    a.extend_from_slice(&mapping(&[current])?);
    let mut tail_a = mapping(&[future])?;
    tail_a.extend_from_slice(&partner(4, B, false));
    let mut b = mapping(&[future, current])?;
    b.extend_from_slice(&partner(1, A, false));
    assert_eq!(validate(&a, &tail_a, &head(B), &b, &elements, 0)?, Ok(()));
    let wrong = full(Direction::Both, SECOND, Some(111), Some(5))?;
    let mut wrong_b = mapping(&[current, wrong])?;
    wrong_b.extend_from_slice(&partner(1, A, false));
    assert_eq!(
        validate(&a, &tail_a, &head(B), &wrong_b, &elements, 0)?,
        Err(Error::Evidence)
    );
    Ok(())
}

#[test]
fn original_partner_channel_agrees_across_distinct_reporting_aps() -> Test {
    const C: [u8; 6] = [2, 1, 2, 3, 4, 7];
    let elements = [full(Direction::Both, SECOND, None, None)?];
    let mut a = mapping(&elements)?;
    let mut b = mapping(&elements)?;
    let mut c = mapping(&elements)?;
    a.extend_from_slice(&partner(4, B, false));
    a.extend_from_slice(&partner(6, C, false));
    b.extend_from_slice(&partner(1, A, false));
    let offset = b.len();
    b.extend_from_slice(&partner(6, C, false));
    c.extend_from_slice(&partner(1, A, false));
    c.extend_from_slice(&partner(4, B, false));
    let heads = [head(A), head(B), head(C)];
    let verify = |tail_b: &[u8]| -> Test<Result<(), Error>> {
        let members = [
            Member {
                ieee: 1,
                bssid: A,
                template: check(BeaconTemplate::new(&heads[0], &a))?,
            },
            Member {
                ieee: 4,
                bssid: B,
                template: check(BeaconTemplate::new(&heads[1], tail_b))?,
            },
            Member {
                ieee: 6,
                bssid: C,
                template: check(BeaconTemplate::new(&heads[2], &c))?,
            },
        ];
        Ok(beacon::verify(&members.into_iter(), &elements, 0))
    };
    assert_eq!(verify(&b)?, Ok(()));
    // Both reporting APs individually contain the correct complete
    // cohort and disabled state, but disagree on C's channel.
    b[offset + 5] = 40;
    assert_eq!(verify(&b)?, Err(Error::Evidence));
    Ok(())
}
