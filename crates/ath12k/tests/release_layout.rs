// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::release_layout::{Error, Layout, QCN9274, Route, TxRelease, WAVE7};

#[test]
fn actual_wave7_and_nonconsecutive_reference_routes() -> Result<(), String> {
    for (layout, rings, rx, mask) in [
        (WAVE7, [0, 1, 2, 3], 5, 0x5e),
        (QCN9274, [0, 1, 2, 4], 3, 0x3e),
    ] {
        assert_eq!(Layout::new(&rings, rx + 5, rx, 8), Ok(layout));
        assert_eq!(layout.rx().refill(), rx + 5);
        assert_eq!(layout.rx().release(), rx + 5);
        assert_eq!(layout.rx().release_ring(), rx);
        assert_eq!(layout.conversion_mask(), mask);
        assert_eq!(layout.route(rx), Ok(Route::Rx));
        for (index, ring) in (0u8..).zip(rings) {
            assert_eq!(
                layout.tx(index),
                Ok(TxRelease {
                    ring,
                    manager: 5 + ring
                })
            );
            assert_eq!(layout.route(ring), Ok(Route::Tx(index)));
        }
        assert_eq!(layout.tx(4), Err(Error::InvalidRing));
        for ring in 0..=u8::MAX {
            if ring != rx && !rings.contains(&ring) {
                assert_eq!(layout.route(ring), Err(Error::InvalidRing));
            }
        }
    }
    let split = Layout::new(&[0, 2, 4], 6, 3, 8).map_err(|error| format!("{error:?}"))?;
    assert_eq!(split.rx().refill(), 6);
    assert_eq!(split.rx().release(), 8);
    assert_eq!(split.conversion_mask(), 0x3a);
    Ok(())
}

#[test]
fn conflicting_or_out_of_range_ring_assignments_are_rejected() {
    assert_eq!(Layout::new(&[], 10, 5, 8), Err(Error::InvalidTxCount));
    assert_eq!(
        Layout::new(&[0, 1, 2, 3, 4], 10, 5, 8),
        Err(Error::InvalidTxCount)
    );
    assert_eq!(Layout::new(&[0, 0], 10, 5, 8), Err(Error::DuplicateRing));
    assert_eq!(Layout::new(&[0, 5], 10, 5, 8), Err(Error::DuplicateRing));
    assert_eq!(Layout::new(&[0, 7], 10, 5, 8), Err(Error::InvalidRing));
    assert_eq!(Layout::new(&[0, 4], 10, 5, 5), Err(Error::InvalidRing));
    assert_eq!(Layout::new(&[0, 6], 10, 5, 6), Err(Error::InvalidRing));
    for manager in [0, 4, 12, 255] {
        assert_eq!(
            Layout::new(&[0, 1], manager, 5, 8),
            Err(Error::InvalidManager)
        );
    }
}
