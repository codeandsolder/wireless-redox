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

#[test]
fn interval_encloses_exact_discrete_sum_and_difference() -> TestResult {
    use super::interval::ClosedInterval;
    for a in -4_i64..=4 {
        for b in a..=4 {
            let lhs = ClosedInterval::<i64>::new(a, b).ok_or("ordered lhs")?;
            for c in -4_i64..=4 {
                for d in c..=4 {
                    let rhs = ClosedInterval::<i64>::new(c, d).ok_or("ordered rhs")?;
                    for subtract in [false, true] {
                        // Enumerate the actual attainable values, not the
                        // implementation's endpoint arithmetic.
                        let values = (a..=b).flat_map(|x| {
                            (c..=d).map(move |y| if subtract { x - y } else { x + y })
                        });
                        let lo = values.clone().min().ok_or("nonempty")?;
                        let hi = values.max().ok_or("nonempty")?;
                        let narrow = if subtract { lhs.sub(rhs) } else { lhs.add(rhs) }
                            .ok_or("small interval")?;
                        let wide = if subtract {
                            lhs.widen().sub(rhs.widen())
                        } else {
                            lhs.widen().add(rhs.widen())
                        }
                        .ok_or("small wide interval")?;
                        assert_eq!((narrow.lower(), narrow.upper()), (lo, hi));
                        assert_eq!(wide.narrow(), Some(narrow));
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn interval_limits_and_explicit_narrowing() -> TestResult {
    use super::interval::ClosedInterval;
    let full = ClosedInterval::<i128>::new(i128::MIN, i128::MAX).ok_or("full interval")?;
    let pos = ClosedInterval::point(1_i128);
    let neg = ClosedInterval::point(-1_i128);
    assert_eq!(full.width(), u128::MAX);
    assert!(full.contains(i128::MIN) && full.contains(i128::MAX));
    assert_eq!(full.add(pos), None);
    assert_eq!(full.add(neg), None);
    assert_eq!(full.sub(pos), None);
    assert_eq!(full.sub(neg), None);
    assert_eq!(full.narrow(), None);
    assert_eq!(ClosedInterval::<i128>::new(1, 0), None);
    assert_eq!(ClosedInterval::<i64>::new(1, 0), None);
    let min = ClosedInterval::point(i64::MIN);
    let max = ClosedInterval::point(i64::MAX);
    let narrow_full = ClosedInterval::<i64>::new(i64::MIN, i64::MAX).ok_or("full narrow")?;
    assert_eq!(narrow_full.midpoint(), 0);
    assert_eq!(narrow_full.widen().narrow(), Some(narrow_full));
    assert_eq!(min.sub(ClosedInterval::point(1)), None);
    assert_eq!(max.add(ClosedInterval::point(1)), None);
    assert_eq!(min.add(ClosedInterval::point(-1)), None);
    assert_eq!(max.sub(ClosedInterval::point(-1)), None);
    // An intermediate wide value outside i64 must be retained until final
    // narrowing; a following opposite correction can make it representable.
    let outside = max
        .widen()
        .add(ClosedInterval::point(1_i128))
        .ok_or("wide sum")?;
    assert_eq!(outside.narrow(), None);
    assert_eq!(
        outside
            .sub(ClosedInterval::point(1))
            .and_then(ClosedInterval::narrow),
        Some(max)
    );
    Ok(())
}

#[test]
fn interval_uncertainty_expansion_preserves_extrema() -> TestResult {
    use super::interval::ClosedInterval;
    let wide = ClosedInterval::around(i64::MIN, u64::MAX);
    assert_eq!(wide.lower(), i128::from(i64::MIN) - i128::from(u64::MAX));
    assert_eq!(wide.upper(), i128::from(i64::MIN) + i128::from(u64::MAX));
    let point = ClosedInterval::point(i128::MIN);
    assert_eq!(point.expanded_endpoints(1), None);
    let point = ClosedInterval::point(i128::MAX);
    assert_eq!(point.expanded_endpoints(1), None);
    let mixed = ClosedInterval::<i128>::new(-3, 5).ok_or("mixed")?;
    assert_eq!(mixed.expanded_endpoints(2), Some([-5, 7]));
    assert_eq!(mixed.expanded_endpoints(-4), Some([1, 1]));
    Ok(())
}
