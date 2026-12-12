// SPDX-License-Identifier: GPL-2.0-only
#[path = "support/recovery_guard.rs"]
mod recovery_guard;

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

// Actual 2026-12-08 capture, canceled request 0x9a, state zero.
// Byte one of the count word is a different counter (five); byte
// two is the retry count. The all-ones reason is the empty sentinel.
const RETRIES: [(u32, u32); 7] = [
    (0x0222_ff7c, 0x0000_0500),
    (0x0224_b468, 2),
    (0x0224_b46c, u32::MAX),
    (0x0224_b470, 0),
    (0x0224_b474, 2),
    (0x0224_b478, u32::MAX),
    (0x0224_b47c, 0),
];

fn read(registers: &[(u32, u32)], address: u32) -> Result<u32, &'static str> {
    registers
        .iter()
        .chain(&RETRIES)
        .find_map(|&(a, v)| (a == address).then_some(v))
        .or_else(|| recovery_guard::read(address))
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

#[test]
fn cleared_scan_with_retained_retry_cannot_retire() -> Result<(), &'static str> {
    let layout = layout()?;
    // The captured cancellation has nonzero adjacent byte one. It
    // must not be confused with the actual byte-two retry count.
    assert_eq!(
        layout.observe(0x9a, |a| {
            if a == 0x0222_ff80 {
                Ok(0x9a00)
            } else {
                read(&IDLE, a)
            }
        })?,
        Observation::Clean
    );
    for (address, value) in [
        (0x0222_ff7c, 0x0001_0500),
        (0x0224_b468, 1),
        (0x0224_b46c, 1),
        (0x0224_b470, 32),
        (0x0224_b474, 1),
        (0x0224_b478, 1),
        (0x0224_b47c, 32),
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
    let mut count_reads = 0;
    assert_eq!(
        layout.observe(0x97, |a| {
            if a == 0x0222_ff7c {
                count_reads += 1;
                return Ok(if count_reads == 1 { 0x500 } else { 0x10500 });
            }
            read(&IDLE, a)
        })?,
        Observation::Pending
    );
    assert_eq!(
        layout.observe(0x97, |a| {
            if a == 0x0224_b474 {
                Ok(u32::MAX)
            } else {
                read(&IDLE, a)
            }
        })?,
        Observation::Unavailable
    );
    Ok(())
}

#[test]
fn discovery_uses_only_the_qualified_firmware_forwarded_stream() -> Result<(), &'static str> {
    use wireless_mt7925::pci::RingKind;
    let layout = layout()?;
    // Full raw Wyse captures: channel 1, channel 36 and channel 6.
    for header in [0x3801_0177, 0x3801_0176, 0x3801_01e1, 0x3f81_0177] {
        assert!(layout.report_source(RingKind::RxMcu, header));
        assert!(!layout.report_source(RingKind::RxData, header));
        assert!(!layout.report_source(RingKind::TxMcu, header));
    }
    for header in [
        0x3800_0177,
        0x3802_0177,
        0x1000_0177,
        0x4000_0177,
        0x7801_0177,
        0x3811_0177,
    ] {
        assert!(!layout.report_source(RingKind::RxMcu, header));
    }
    Ok(())
}

#[test]
fn reset_cleaned_scan_cannot_retire_the_original_scan() -> Result<(), &'static str> {
    let layout = layout()?;
    for (address, value, expected) in [
        (0x0223_009c, 1, Observation::Recovery),
        (0x0223_009c, 2, Observation::Recovery),
        (0x0223_009c, 3, Observation::Recovery),
        (0x0223_009c, 0x100, Observation::Recovery),
        (0x0223_00c8, 3, Observation::Recovery),
        (0x0221_bfc0, 0, Observation::LayoutMismatch),
        (0x0221_bfbc, u32::MAX, Observation::Unavailable),
        (0x0221_62bc, 0, Observation::LayoutMismatch),
    ] {
        for changed_sample in [1, 2] {
            let mut seen = 0;
            assert_eq!(
                layout.observe(0x97, |a| {
                    if a == address {
                        seen += 1;
                        if seen == changed_sample {
                            return Ok(value);
                        }
                    }
                    read(&IDLE, a)
                })?,
                expected
            );
            assert_eq!(seen, changed_sample);
        }
    }
    Ok(())
}
