// SPDX-License-Identifier: GPL-2.0-only
use wireless_ieee80211::scatter::{Error, Span};

#[test]
fn every_split_and_subrange_matches_linear_bytes() -> Result<(), Error> {
    let bytes = *b"0123456789abcdef";
    for first in 0..=bytes.len() {
        for second in first..=bytes.len() {
            let slices = [
                &bytes[..first],
                &[][..],
                &bytes[first..second],
                &bytes[second..],
            ];
            let span = Span::new(&slices)?;
            assert_eq!(span.len(), bytes.len());
            assert_eq!(span.read::<16>(0)?, bytes);
            for start in 0..=bytes.len() {
                for end in start..=bytes.len() {
                    let range = span.range(start, end - start)?;
                    let assembled = range.chunks().flatten().copied().collect::<Vec<_>>();
                    assert_eq!(assembled, bytes[start..end]);
                    assert_eq!(range.range(0, end - start)?, range);
                    assert_eq!(range.range(end - start + 1, 0), Err(Error::OutOfBounds));
                }
            }
            for start in 0..=12 {
                assert_eq!(span.read::<4>(start)?, bytes[start..start + 4]);
            }
            assert_eq!(span.read::<1>(16), Err(Error::OutOfBounds));
            assert_eq!(span.range(usize::MAX, 1), Err(Error::OutOfBounds));
        }
    }
    Ok(())
}
