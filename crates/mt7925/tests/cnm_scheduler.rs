// SPDX-License-Identifier: GPL-2.0-only
use std::collections::BTreeMap;
use wireless_mt7925::{
    board_policy::Digests,
    station::retirement::{BssObservation, Layout},
};

#[path = "support/recovery_guard.rs"]
mod recovery_guard;

type Registers = BTreeMap<u32, u32>;

fn deferred(name: &str) -> Result<Registers, ()> {
    registers(include_str!("fixtures/cnm-deferred-wyse.txt"), name)
}

// Model the older six-list observations with an independently captured
// idle deferred state. Neither this composition nor the original captures
// establish a single atomic firmware snapshot or producer exclusion.
fn sample(name: &str) -> Result<Registers, ()> {
    let mut sample = registers(include_str!("fixtures/cnm-request-wyse.txt"), name)?;
    sample.extend(deferred("DOWN")?);
    sample.extend(member_timers()?);
    Ok(sample)
}

// Independent archived timer objects supplement the captured list/queue
// samples. This is a modeled composition, not a simultaneous capture.
fn member_timers() -> Result<Registers, ()> {
    registers(
        include_str!("fixtures/cnm-member-timers-archive.txt"),
        "ARCHIVE",
    )
}

fn registers(capture: &str, name: &str) -> Result<Registers, ()> {
    capture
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

// The independently captured recovery guard supplements the older CNM
// samples. Its presence does not make the samples one atomic capture.
fn read(registers: &Registers, address: u32) -> Result<u32, ()> {
    registers
        .get(&address)
        .copied()
        .or_else(|| recovery_guard::read(address))
        .ok_or(())
}

fn observe(layout: Layout, bss: u8, registers: &Registers) -> Result<BssObservation, ()> {
    layout.observe_cnm_scheduler(bss, |address| read(registers, address))
}

#[test]
fn observed_scheduler_references_and_bss_retirement() -> Result<(), ()> {
    let layout = Layout::qualify(Digests::WYSE).ok_or(())?;
    for (phase, expected) in [
        ("BEFORE 1", [false, true, true, true]),
        // Both BSSes remain in the original fixed selector vector
        // while the dynamic radio membership moves from 0 to 1.
        ("CONNECTED 1", [false, false, true, true]),
        ("AFTER_SCAN 1", [false, false, true, true]),
        ("DISCONNECTED 1", [false, true, true, true]),
        ("CONNECTED 2", [false, true, true, true]),
        ("DOWN", [true; 4]),
    ] {
        let mut registers = registers(include_str!("fixtures/cnm-scheduler-wyse.txt"), phase)?;
        registers.extend(deferred("DOWN")?);
        registers.extend(member_timers()?);
        for (bss, retired) in (0..4).zip(expected) {
            assert_eq!(
                observe(layout, bss, &registers),
                if retired {
                    // The older capture lacks the radio-root request lists.
                    // It cannot establish the absence of all known references.
                    Err(())
                } else {
                    Ok(BssObservation::Pending)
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
fn live_request_ownership_and_malformed_lists_block_retirement() -> Result<(), ()> {
    let layout = Layout::qualify(Digests::WYSE).ok_or(())?;
    for sentinel in [0x0225_e020, 0x0225_e054, 0x0225_e060, 0x0225_e338] {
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
        // The token may equal another BSS or lie outside BSS index space.
        for token in [1, 0x10, 0xff] {
            registers.insert(node + 12, token << 8);
            assert_eq!(observe(layout, 0, &registers)?, BssObservation::Pending);
            assert_eq!(observe(layout, 1, &registers)?, BssObservation::Clean);
        }
        registers.insert(node + 12, 0x0000_0002);
        assert_eq!(observe(layout, 0, &registers)?, BssObservation::Clean);
        assert_eq!(observe(layout, 2, &registers)?, BssObservation::Pending);
        registers.insert(node + 12, 0xff);
        assert_eq!(observe(layout, 0, &registers)?, BssObservation::Pending);
        registers.insert(node + 12, 2);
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
            observe(layout, u8::from(address == 0x0225_e614), &registers)?,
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
            read(&original, address)
        })?,
        BssObservation::Pending
    );
    Ok(())
}

#[test]
fn observed_scan_requests_are_independent_of_scheduler_membership() -> Result<(), ()> {
    let layout = Layout::qualify(Digests::WYSE).ok_or(())?;
    for phase in ["BEFORE 1", "SCAN 1 1", "SCAN 1 5", "SETTLED 1", "DOWN"] {
        let registers = sample(phase)?;
        for bss in 0..4 {
            assert_eq!(
                observe(layout, bss, &registers)?,
                if phase != "DOWN" && bss == 0 {
                    BssObservation::Pending
                } else {
                    BssObservation::Clean
                },
                "{phase}: BSS {bss}",
            );
        }
        // Model retirement of the fixed row independently of the real
        // captured request list. The request must still retain BSS 0.
        let mut after_row_retirement = registers;
        after_row_retirement.insert(0x0225_ec80, 0);
        assert_eq!(
            observe(layout, 0, &after_row_retirement)?,
            if phase.starts_with("SCAN") {
                BssObservation::Pending
            } else {
                BssObservation::Clean
            },
            "{phase}: independent request ownership",
        );
    }
    Ok(())
}

#[test]
fn scheduler_cleanup_cannot_cross_firmware_recovery() -> Result<(), ()> {
    let layout = Layout::qualify(Digests::WYSE).ok_or(())?;
    let original = sample("DOWN")?;
    assert_eq!(observe(layout, 0, &original)?, BssObservation::Clean);
    for (address, value, expected) in [
        (0x0223_009c, 1, BssObservation::Recovery),
        (0x0223_00c8, 2, BssObservation::Recovery),
        (0x0221_bfc0, 0, BssObservation::LayoutMismatch),
        (0x0223_009c, u32::MAX, BssObservation::Unavailable),
    ] {
        // Inject either before the observation or while reading the
        // retained scheduler state. The original clean list samples stay
        // unchanged; only the real recovery authority is invalidated.
        for transition in [false, true] {
            let mut observed_scheduler = !transition;
            assert_eq!(
                layout.observe_cnm_scheduler(0, |a| {
                    if a == 0x0225_e30c {
                        observed_scheduler = true;
                    }
                    if observed_scheduler && a == address {
                        Ok(value)
                    } else {
                        read(&original, a)
                    }
                })?,
                expected
            );
        }
    }
    assert_eq!(
        layout.observe_cnm_scheduler(0, |a| {
            if a == 0x0223_00c8 {
                Err(())
            } else {
                read(&original, a)
            }
        }),
        Err(())
    );
    Ok(())
}

#[test]
fn physical_deferred_messages_prevent_cleanup_even_without_local_references() -> Result<(), ()> {
    let layout = Layout::qualify(Digests::WYSE).ok_or(())?;
    let idle = sample("DOWN")?;
    for bss in 0..4 {
        assert_eq!(observe(layout, bss, &idle)?, BssObservation::Clean);
        for phase in ["ROM_KIND4", "ROM_KIND5", "ROM_UNLINK"] {
            let mut observed = idle.clone();
            // Replay the captured queue geometry independently of the
            // already-retired local owners. The kind-5 capture actually
            // had both timer-dispatch reads idle; for kind 4, additionally
            // model timer retirement to isolate its pending queue owner.
            observed.extend(deferred(phase)?);
            assert_eq!(observe(layout, bss, &observed)?, BssObservation::Pending);
            observed.insert(0x0222_fdc4, 0);
            assert_eq!(observe(layout, bss, &observed)?, BssObservation::Pending);
        }
    }
    Ok(())
}

#[test]
fn deferred_cleanup_requires_both_consistent_heads_and_idle_dispatch() -> Result<(), ()> {
    let layout = Layout::qualify(Digests::WYSE).ok_or(())?;
    let idle = sample("DOWN")?;
    // The second list was empty in the passive-scan capture. Model its
    // statically verified insertion/retirement shape, not a physical event.
    for (address, value, expected) in [
        (0x0224_9d34, 0x0223_0a8c, BssObservation::Pending),
        (0x0224_9d38, 0x0223_0a8c, BssObservation::Pending),
        (0x0224_9d3c, 1, BssObservation::Pending),
        (0x0224_9d34, u32::MAX, BssObservation::Unavailable),
        (0x0221_16f4, u32::MAX, BssObservation::Unavailable),
        (0x0221_1330, 0, BssObservation::LayoutMismatch),
        (0x0221_5eb0, 0, BssObservation::LayoutMismatch),
        (0x0221_5ec8, u32::MAX, BssObservation::Unavailable),
        (0x0222_fdc4, 0x100, BssObservation::Pending),
        (0x0222_fdc4, 0x200, BssObservation::LayoutMismatch),
        (0x0221_43c0, 0, BssObservation::LayoutMismatch),
    ] {
        let mut observed = idle.clone();
        observed.insert(address, value);
        assert_eq!(observe(layout, 0, &observed)?, expected, "{address:08x}");
    }
    // A transfer or new enqueue between the two head observations is
    // not clean even when the remaining scheduler data stays retired.
    for sentinel in [0x0221_16ec, 0x0224_9d34] {
        for changed_read in 1..=4 {
            let mut seen = 0;
            assert_eq!(
                layout.observe_cnm_scheduler(0, |address| {
                    if address == sentinel + 8 {
                        seen += 1;
                        if seen == changed_read {
                            return Ok(1);
                        }
                    }
                    read(&idle, address)
                })?,
                BssObservation::Pending
            );
            assert_eq!(seen, changed_read);
        }
    }
    for busy_read in 1..=4 {
        let mut seen = 0;
        assert_eq!(
            layout.observe_cnm_scheduler(0, |address| {
                if address == 0x0222_fdc4 {
                    seen += 1;
                    if seen == busy_read {
                        return Ok(0x100);
                    }
                }
                read(&idle, address)
            })?,
            BssObservation::Pending
        );
        assert_eq!(seen, busy_read);
    }
    // A capture without the new physical state is not a complete observation.
    assert_eq!(
        observe(
            layout,
            0,
            &registers(include_str!("fixtures/cnm-request-wyse.txt"), "DOWN")?
        ),
        Err(())
    );
    Ok(())
}

#[test]
fn detached_member_timer_retains_its_original_bss() -> Result<(), ()> {
    let layout = Layout::qualify(Digests::WYSE).ok_or(())?;
    for node in [
        0x0225_e0cc,
        0x0225_e18c,
        0x0225_e24c,
        0x0225_e3a4,
        0x0225_e464,
        0x0225_e524,
    ] {
        let mut sample = sample("DOWN")?;
        // Both membership lists are empty. Model an independently armed
        // timer whose callback still consumes two original BSS selectors.
        sample.extend([
            (node + 0x2c, 0x0223_0e8c),
            (node + 0x30, 0x0223_0e8c),
            (node + 0x34, 0x89ab_cdef),
            (node + 0xc, 0x0000_0200),
            (node + 0x10, 2),
        ]);
        assert_eq!(observe(layout, 0, &sample)?, BssObservation::Pending);
        assert_eq!(observe(layout, 2, &sample)?, BssObservation::Pending);
        assert_eq!(observe(layout, 1, &sample)?, BssObservation::Clean);
        sample.insert(node + 0x10, 5);
        assert_eq!(observe(layout, 1, &sample)?, BssObservation::Pending);
        sample.insert(node + 0x44, 0);
        assert_eq!(observe(layout, 1, &sample)?, BssObservation::LayoutMismatch);
        sample.insert(node + 0x44, u32::MAX);
        assert_eq!(observe(layout, 1, &sample)?, BssObservation::Unavailable);
    }
    Ok(())
}
