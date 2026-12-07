// SPDX-License-Identifier: GPL-2.0-only
use wireless_ieee80211::channel::Band;
use wireless_mt7925::power::{Rates, SKU_LEN};

fn patterned(seed: u8) -> Rates {
    let mut rates = Rates::uniform(0);
    for (index, rate) in rates
        .cck
        .iter_mut()
        .chain(&mut rates.ofdm)
        .chain(rates.mcs.iter_mut().flatten())
        .chain(rates.he.iter_mut().flatten())
        .chain(rates.eht.iter_mut().flatten())
        .enumerate()
    {
        *rate = i8::from_ne_bytes([seed.wrapping_add(index.to_le_bytes()[0].wrapping_mul(17))]);
    }
    rates
}

#[test]
fn rate_ceiling_intersection_is_commutative_idempotent_and_monotonic() {
    for band in [Band::Ghz2, Band::Ghz5, Band::Ghz6] {
        for seed in 0..=u8::MAX {
            let first = patterned(seed);
            let second = patterned(seed.wrapping_mul(37).wrapping_add(11));
            let original: [i8; SKU_LEN] = core::array::from_fn(|index| {
                i8::from_ne_bytes([seed.wrapping_add(index.to_le_bytes()[0].wrapping_mul(29))])
            });
            let mut limits = original;
            first.restrict(band, &mut limits);
            assert!(limits.iter().zip(original).all(|(&new, old)| new <= old));
            let once = limits;
            first.restrict(band, &mut limits);
            assert_eq!(limits, once);
            second.restrict(band, &mut limits);
            assert!(limits.iter().zip(once).all(|(&new, old)| new <= old));
            let mut reversed = original;
            second.restrict(band, &mut reversed);
            first.restrict(band, &mut reversed);
            assert_eq!(reversed, limits);
            second.restrict(band, &mut limits);
            assert_eq!(limits, reversed);
        }
    }
}
