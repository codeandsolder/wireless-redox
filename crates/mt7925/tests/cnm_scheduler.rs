// SPDX-License-Identifier: GPL-2.0-only
use std::collections::BTreeMap;
use wireless_mt7925::{
    board_policy::Digests,
    station::retirement::{BssObservation, Layout},
};

type Registers = BTreeMap<u32, u32>;

fn sample(name: &str) -> Result<Registers, ()> {
    include_str!("fixtures/cnm-scheduler-wyse.txt")
        .split("\n\n")
        .find_map(|section| section.strip_prefix(name)?.strip_prefix('\n'))
        .ok_or(())?
        .lines()
        .map(|line| {
            let (address, value) = line.split_once(' ').ok_or(())?;
            Ok((
                u32::from_str_radix(address, 16).map_err(|_| ())?,
                u32::from_str_radix(value, 16).map_err(|_| ())?,
            ))
        })
        .collect()
}

fn observe(layout: Layout, bss: u8, registers: &Registers) -> Result<BssObservation, ()> {
    layout.observe_cnm_scheduler(bss, |address| registers.get(&address).copied().ok_or(()))
}

#[test]
fn observed_radio_migration_and_bss_retirement() -> Result<(), ()> {
    let layout = Layout::qualify(Digests::WYSE).ok_or(())?;
    for (phase, expected) in [
        ("BEFORE 1", [false, true, true, true]),
        ("CONNECTED 1", [false, false, true, true]),
        ("AFTER_SCAN 1", [false, false, true, true]),
        ("DISCONNECTED 1", [false, true, true, true]),
        ("CONNECTED 2", [false, true, true, true]),
        ("DOWN", [true; 4]),
    ] {
        let registers = sample(phase)?;
        for (bss, retired) in (0..4).zip(expected) {
            assert_eq!(
                observe(layout, bss, &registers)?,
                if retired {
                    BssObservation::Clean
                } else {
                    BssObservation::Pending
                },
                "{phase}: BSS {bss}"
            );
        }
    }
    assert_eq!(
        layout.observe_cnm_scheduler(4, |_| Err::<u32, _>(())),
        Ok(BssObservation::InvalidBss)
    );
    Ok(())
}

#[test]
fn radio_membership_is_independent_of_fixed_group_and_row_ownership() -> Result<(), ()> {
    let layout = Layout::qualify(Digests::WYSE).ok_or(())?;
    for (phase, member, nonmember) in [("CONNECTED 1", 0, 1), ("AFTER_SCAN 1", 1, 0)] {
        let mut registers = sample(phase)?;
        // Both actual snapshots retained the whole MLO selector vector.
        assert_eq!(registers.get(&0x0225_e614), Some(&0x00ff_0100));
        // Isolate the observed radio list from these independent owners
        // to exercise a partially completed retirement.
        registers.insert(0x0225_e614, 0x00ff_ffff);
        registers.insert(0x0225_ec80, 0);
        assert_eq!(
            observe(layout, member, &registers)?,
            BssObservation::Pending
        );
        assert_eq!(
            observe(layout, nonmember, &registers)?,
            BssObservation::Clean
        );
    }
    Ok(())
}

#[test]
fn live_request_ownership_and_malformed_lists_block_retirement() -> Result<(), ()> {
    let layout = Layout::qualify(Digests::WYSE).ok_or(())?;
    for sentinel in [0x0225_e020, 0x0225_e054] {
        let mut registers = sample("DOWN")?;
        let node = 0x0224_0000;
        registers.extend([
            (sentinel, node),
            (sentinel + 4, node),
            (sentinel + 8, 1),
            (node, sentinel),
            (node + 4, sentinel),
            (node + 12, 0x0000_0100),
            (node + 16, 0),
        ]);
        assert_eq!(observe(layout, 1, &registers)?, BssObservation::Pending);
        assert_eq!(observe(layout, 0, &registers)?, BssObservation::Clean);
        registers.insert(node + 4, node);
        assert_eq!(observe(layout, 0, &registers)?, BssObservation::Pending);
        registers.insert(sentinel, 0xffff_fffc);
        assert_eq!(observe(layout, 0, &registers)?, BssObservation::Pending);
    }
    Ok(())
}

#[test]
fn unavailable_layout_changed_or_incomplete_observations_never_report_clean() -> Result<(), ()> {
    let layout = Layout::qualify(Digests::WYSE).ok_or(())?;
    let original = sample("DOWN")?;
    for (address, word, expected) in [
        (0x0223_0104, u32::MAX, BssObservation::Unavailable),
        (0x0223_0104, 0, BssObservation::LayoutMismatch),
        (0x0225_e30c, 0x0225_e0cc, BssObservation::Pending),
        (0x0225_e028, 17, BssObservation::Pending),
        (0x0225_e614, 0x00ff_01ff, BssObservation::Pending),
        (0x0225_ec80, 1, BssObservation::Pending),
    ] {
        let mut registers = original.clone();
        registers.insert(address, word);
        assert_eq!(
            observe(
                layout,
                if address == 0x0225_e614 { 1 } else { 0 },
                &registers
            )?,
            expected
        );
    }
    let mut reads = 0;
    assert_eq!(
        layout.observe_cnm_scheduler(0, |address| {
            if address == 0x0225_e30c {
                reads += 1;
                if reads == 2 {
                    return Ok(0x0225_e0cc);
                }
            }
            original.get(&address).copied().ok_or(())
        })?,
        BssObservation::Pending
    );
    Ok(())
}
