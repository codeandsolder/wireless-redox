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

#[test]
fn logical_equality_and_debug_exclude_backing_geometry_and_unrelated_bytes() -> Result<(), Error> {
    let slices = [
        b"abcdef".as_slice(),
        b"ghi".as_slice(),
        b"private trailer".as_slice(),
    ];
    let span = Span::new(&slices)?.range(4, 4)?;
    assert_eq!(span, Span::linear(b"efgh"));
    assert_ne!(span, Span::linear(b"efgi"));
    let other = [b"e".as_slice(), b"fgh".as_slice()];
    assert_eq!(span, Span::new(&other)?);
    assert!(!format!("{span:?}").contains("private"));
    Ok(())
}
