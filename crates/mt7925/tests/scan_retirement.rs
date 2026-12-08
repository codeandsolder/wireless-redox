// SPDX-License-Identifier: GPL-2.0-only
use wireless_mt7925::{
    board_policy::Digests,
    scan::retirement::{Layout, Observation},
};

// Values from the timestamped Wyse stock capture on 2026-12-08.
// Natural scan 0x97: idle sample at 8442659575607 ns.
// The input is an address/value inventory, independent of read order.
const IDLE: [(u32, u32); 13] = [
    (0x0221_62b8, 0xe005_201a),
    (0x0221_62bc, 0xe005_2096),
    (0x0224_acec, 0),
    (0x0224_ae98, 0x0001_0000),
    (0x0224_ace4, 6),
    (0x0224_acf0, 0),
    (0x0224_ae6c, 0x0224_ae6c),
    (0x0224_ae70, 0x0224_ae6c),
    (0x0224_ae74, 0),
    (0x0224_b2c0, 0),
    (0x0224_b2c4, 0),
    (0x0224_b2c8, 0),
    (0x0222_ff80, 0x0000_9700),
];

// Same scan while running, sample at 8442492253162 ns.
const RUNNING: [(u32, u32); 13] = [
    (0x0221_62b8, 0xe005_201a),
    (0x0221_62bc, 0xe005_2096),
    (0x0224_acec, 6),
    (0x0224_ae98, 0x0001_0097),
    (0x0224_ace4, 1),
    (0x0224_acf0, 6),
    (0x0224_ae6c, 0x0223_0acc),
    (0x0224_ae70, 0x0223_0acc),
    (0x0224_ae74, 1),
    (0x0224_b2c0, 0),
    (0x0224_b2c4, 0xe005_1b10),
    (0x0224_b2c8, 0),
    (0x0222_ff80, 0x0000_9701),
];

fn read(registers: &[(u32, u32)], address: u32) -> Result<u32, &'static str> {
    registers
        .iter()
        .find_map(|&(a, v)| (a == address).then_some(v))
        .ok_or("unexpected address")
}

fn layout() -> Result<Layout, &'static str> {
    Layout::qualify(Digests::WYSE).ok_or("known image rejected")
}

#[test]
fn captured_cleanup_matches_only_the_original_scan() -> Result<(), &'static str> {
    let layout = layout()?;
    assert_eq!(
        layout.observe(0x97, |a| read(&RUNNING, a))?,
        Observation::Pending
    );
    assert_eq!(
        layout.observe(0x97, |a| read(&IDLE, a))?,
        Observation::Clean
    );
    assert_eq!(
        layout.observe(0x17, |a| read(&IDLE, a))?,
        Observation::Pending
    );
    assert_eq!(
        layout.observe(0x98, |a| read(&IDLE, a))?,
        Observation::Pending
    );
    // Actual canceled-scan sample at 8443197868091 ns, followed by
    // the next completed scan at 8443586665927 ns. The remaining
    // observed cleanup fields are identical in both captures.
    for sequence in [0x98, 0x99] {
        assert_eq!(
            layout.observe(sequence, |a| {
                if a == 0x0222_ff80 {
                    Ok(u32::from(sequence) << 8)
                } else {
                    read(&IDLE, a)
                }
            })?,
            Observation::Clean
        );
    }
    Ok(())
}

#[test]
fn state_zero_is_not_cleanup_while_work_or_callback_remains() -> Result<(), &'static str> {
    let layout = layout()?;
    for (address, value) in [
        (0x0224_ace4, 1),
        (0x0224_acf0, 6),
        (0x0224_ae98, 0x0001_0097),
        (0x0224_ae6c, 0x0223_0acc),
        (0x0224_ae70, 0x0223_0acc),
        (0x0224_ae74, 1),
        (0x0224_b2c0, 1),
        (0x0224_b2c4, 0xe005_1b10),
        (0x0224_b2c8, 1),
        (0x0222_ff80, 0x0000_9701),
    ] {
        assert_eq!(
            layout.observe(0x97, |a| {
                if a == address {
                    Ok(value)
                } else {
                    read(&IDLE, a)
                }
            })?,
            Observation::Pending
        );
    }
    Ok(())
}

#[test]
fn changing_sample_and_unavailable_firmware_never_retire() -> Result<(), &'static str> {
    let layout = layout()?;
    for (address, changed) in [
        (0x0224_acec, 2),
        (0x0224_ae98, 0x0001_0098),
        (0x0222_ff80, 0x0000_9801),
    ] {
        let mut first = true;
        assert_eq!(
            layout.observe(0x97, |a| {
                if a == address {
                    if !first {
                        return Ok(changed);
                    }
                    first = false;
                }
                read(&IDLE, a)
            })?,
            Observation::Pending
        );
    }
    assert_eq!(
        layout.observe(0x97, |a| {
            if a == 0x0221_62bc {
                Ok(0)
            } else {
                read(&IDLE, a)
            }
        })?,
        Observation::LayoutMismatch
    );
    assert_eq!(
        layout.observe(0x97, |a| {
            if a == 0x0224_ae74 {
                Ok(u32::MAX)
            } else {
                read(&IDLE, a)
            }
        })?,
        Observation::Unavailable
    );
    assert_eq!(layout.observe(0x97, |_| Err::<u32, _>("bus")), Err("bus"));
    let mut foreign = Digests::WYSE;
    foreign.ram[0] ^= 1;
    assert_eq!(Layout::qualify(foreign), None);
    Ok(())
}
