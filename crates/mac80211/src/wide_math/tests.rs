// SPDX-License-Identifier: GPL-2.0-only
//! Independent host-native arithmetic oracles (never linked into Kbuild).

use super::*;
type TestResult = Result<(), &'static str>;

fn compare(n: u128, d: NonZeroU128) {
    let expected = (n / d, n % d);
    assert_eq!(div_rem(n, d), expected, "{n:#034x}/{:#034x}", d.get());
    assert_eq!(div(n, d), expected.0);
    assert_eq!(ceil(n, d), n.div_ceil(d.get()));
}

#[test]
fn full_width_and_limb_boundaries() -> TestResult {
    let mut values = [0; 386];
    let mut len = 0;
    for bit in 0..128 {
        let power = 1_u128 << bit;
        for value in [power - 1, power, power + 1] {
            values[len] = value;
            len += 1;
        }
    }
    values[len] = u128::MAX - 1;
    values[len + 1] = u128::MAX;
    for n in values {
        for d in values.into_iter().filter_map(NonZeroU128::new) {
            compare(n, d);
        }
    }
    for n in 0..256 {
        for d in 1..256 {
            compare(n, NonZeroU128::new(d).ok_or("divisor")?);
        }
    }
    Ok(())
}

fn random(state: &mut u128) -> u128 {
    *state ^= *state << 23;
    *state ^= *state >> 17;
    *state ^= *state << 26;
    *state
}

#[test]
fn mixed_width_randomized_oracle() -> TestResult {
    let mut state = 0x9e37_79b9_7f4a_7c15_d1b5_4a32_d192_ed03;
    for i in 0..131_072 {
        let n = random(&mut state);
        let d = random(&mut state);
        let d = NonZeroU128::new((d >> (i % 128)) | 1).ok_or("divisor")?;
        compare(n, d);
        let signed = i128::from_ne_bytes(n.to_ne_bytes());
        let signed_d = i128::try_from(d.get() >> 1 | 1).map_err(|_| "signed divisor")?;
        assert_eq!(
            signed_div(signed, signed_d, false),
            Some(signed.div_euclid(signed_d))
        );
        assert_eq!(
            signed_div(signed, signed_d, true),
            Some(signed.div_euclid(signed_d) + i128::from(signed.rem_euclid(signed_d) != 0))
        );
    }
    Ok(())
}

#[test]
fn signed_extremes_and_nonpositive_divisor() {
    for value in [
        i128::MIN,
        i128::MIN + 1,
        -3,
        -1,
        0,
        1,
        3,
        i128::MAX - 1,
        i128::MAX,
    ] {
        for divisor in [1, 2, 3, i128::from(u64::MAX), i128::MAX] {
            assert_eq!(
                signed_div(value, divisor, false),
                Some(value.div_euclid(divisor))
            );
            assert_eq!(
                signed_div(value, divisor, true),
                Some(value.div_euclid(divisor) + i128::from(value.rem_euclid(divisor) != 0))
            );
        }
        assert_eq!(signed_div(value, 0, false), None);
        assert_eq!(signed_div(value, -1, true), None);
    }
    assert_eq!(signed_magnitude(1 << 127, true), Some(i128::MIN));
    assert_eq!(signed_magnitude(1 << 127, false), None);
    assert_eq!(signed_magnitude(u128::MAX, true), None);
}
