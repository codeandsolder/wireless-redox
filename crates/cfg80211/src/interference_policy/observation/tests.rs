// SPDX-License-Identifier: GPL-2.0-only

use super::*;
use crate::regulatory::Width;
use wireless_ieee80211::channel::{Band, Channel};

#[test]
fn marginal_bounds_contain_every_two_pattern_joint_history() -> Result<(), Error> {
    let geometry = ChannelDef::new(
        Channel {
            band: Band::Ghz6,
            number: 1,
        },
        Width::Mhz80,
        5_985_000,
        None,
        0,
    )
    .map_err(|_| Error::Invalid)?;
    let two = NonZeroU32::new(2).ok_or(Error::Invalid)?;
    for a in 0_u16..16 {
        for b in a..16 {
            let patterns = [
                Pattern {
                    clear: a,
                    units: if a == b { two } else { NonZeroU32::MIN },
                },
                Pattern {
                    clear: b,
                    units: NonZeroU32::MIN,
                },
            ];
            let joint = Survey::new(
                geometry,
                two,
                Samples::Joint {
                    observed: 15,
                    patterns: &patterns[..if a == b { 1 } else { 2 }],
                },
            )?;
            let clear = core::array::from_fn::<_, 4, _>(|i| {
                Some(u32::from(a & (1 << i) != 0) + u32::from(b & (1 << i) != 0))
            });
            let marginal = Survey::new(geometry, two, Samples::Marginal(&clear))?;
            for masks in [&[15][..], &[1, 3, 15], &[1, 3, 7], &[3, 15], &[1, 15]] {
                let exact = joint.score(masks);
                let bound = marginal.score(masks);
                let width = |clear| {
                    masks
                        .iter()
                        .filter(|mask| clear & **mask == **mask)
                        .map(|mask| mask.count_ones())
                        .max()
                        .unwrap_or(0)
                };
                assert_eq!(exact.lower, (width(a) + width(b)) * 10_000);
                assert_eq!(exact.lower, exact.upper);
                assert!(bound.lower <= exact.lower);
                assert!(bound.upper >= exact.upper);
                // No transmission can occupy more than the largest
                // candidate width, or operate while the primary is busy.
                let primary_clear = u32::from(a & 1 != 0) + u32::from(b & 1 != 0);
                let maximum = masks
                    .iter()
                    .map(|mask| mask.count_ones())
                    .max()
                    .unwrap_or(0);
                assert!(bound.upper <= maximum * primary_clear * 10_000);
                // Identical patterns imply every marginal is either
                // always busy or always clear: no joint uncertainty remains.
                if a == b {
                    assert_eq!(bound, exact);
                }
            }
        }
    }
    Ok(())
}
