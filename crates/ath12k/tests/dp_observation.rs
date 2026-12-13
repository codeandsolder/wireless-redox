// SPDX-License-Identifier: GPL-2.0-only

use std::{collections::BTreeMap, num::NonZeroU64};
use wireless_ath12k::{
    dp_hw::{
        RING_COUNT,
        observation::{Error, Observation},
    },
    srng_hw::{ReadError, Register, Space},
    transport::BootIdentity,
};

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};

const FIXTURE: &str = include_str!("fixtures/wave7-umac-capture.txt");

// Exact stock HAL address pairs. Independent of the native ring table
// so a change to native geometry must still match physical evidence.
fn offsets(name: &str) -> Result<(u32, u32), String> {
    match name {
        "reo-destination-0" => Ok((0xa3_8500, 0xa3_b048)),
        "reo-destination-1" => Ok((0xa3_8578, 0xa3_b050)),
        "reo-destination-2" => Ok((0xa3_85f0, 0xa3_b058)),
        "reo-destination-3" => Ok((0xa3_8668, 0xa3_b060)),
        "link-release" => Ok((0xa3_437c, 0xa3_7010)),
        "tcl-0" => Ok((0xa4_4910, 0xa4_6000)),
        "tx-completion-0" => Ok((0xa3_4e08, 0xa3_70c8)),
        "tcl-1" => Ok((0xa4_4988, 0xa4_6008)),
        "tx-completion-1" => Ok((0xa3_4e80, 0xa3_70d0)),
        "tcl-2" => Ok((0xa4_4a00, 0xa4_6010)),
        "tx-completion-2" => Ok((0xa3_4ef8, 0xa3_70d8)),
        "tcl-3" => Ok((0xa4_4a78, 0xa4_6018)),
        "tx-completion-3" => Ok((0xa3_4f70, 0xa3_70e0)),
        "reinject" => Ok((0xa3_8320, 0xa3_b028)),
        "rx-release" => Ok((0xa3_5060, 0xa3_70f0)),
        "exception" => Ok((0xa3_88c0, 0xa3_b088)),
        "reo-command" => Ok((0xa3_82a8, 0xa3_b020)),
        "reo-status" => Ok((0xa3_8aa0, 0xa3_b0a8)),
        "idle-link" => Ok((0xa3_4d3c, 0xa3_70b8)),
        _ => Err(format!("unknown ring {name}")),
    }
}

fn capture(member: &str, phase: &str) -> Result<BTreeMap<u32, u32>, String> {
    let mut matched = false;
    let mut registers = BTreeMap::new();
    for line in FIXTURE.lines() {
        if line.starts_with("member=") {
            matched = line.starts_with(member) && line.contains(phase);
        } else if matched {
            let mut fields = line.split_whitespace();
            let pair = if let Some(name) = fields.next().and_then(|f| f.strip_prefix("umac=")) {
                Some(offsets(name)?)
            } else {
                fields = line.split_whitespace();
                None
            };
            for field in fields {
                let (key, value) = field.split_once('=').ok_or("missing field")?;
                let offset = match (pair, key) {
                    (Some((base, _)), "base_msb") => base + 4,
                    (Some((base, _)), "misc") => base + 0x10,
                    (Some((_, head)), "head") => head,
                    (Some((_, head)), "tail") => head + 4,
                    (None, "reo_enable") => 0xa3_8000,
                    (None, "idle_control") => 0xa3_4240,
                    (None, "idle_size") => 0xa3_4244,
                    _ => return Err(format!("unexpected field {key}")),
                };
                let value = u32::from_str_radix(value, 16).map_err(|e| e.to_string())?;
                if registers.insert(offset, value).is_some() {
                    return Err("duplicate register".into());
                }
            }
        }
    }
    if registers.len() != 19 * 4 + 3 {
        return Err("incomplete stock receipt".into());
    }
    Ok(registers)
}

fn observe(registers: &BTreeMap<u32, u32>) -> Result<Observation, Error<String>> {
    Observation::read(BOOT, |register| {
        if register.space != Space::Device {
            return Err("unexpected register space".into());
        }
        registers
            .get(&register.offset)
            .copied()
            .ok_or_else(|| format!("unobserved register {register:?}"))
    })
}

#[test]
fn actual_off_capture_preserves_every_common_ring_and_idle_link_list() -> Result<(), String> {
    for (member, tail) in [("member=c000000.wifi", 0x1d0), ("member=soc@0:wifi", 0x2d0)] {
        let before =
            observe(&capture(member, "phase=before-off")?).map_err(|e| format!("{e:?}"))?;
        let after = observe(&capture(member, "phase=after-off")?).map_err(|e| format!("{e:?}"))?;
        assert_eq!(before, after);
        assert_eq!(after.boot(), BOOT);
        assert_eq!(after.enabled(), (1 << RING_COUNT) - 1);
        assert!(after.rings.iter().all(|ring| ring.cursors_equal()));
        assert!(after.idle.enabled());
        assert!(!after.idle.cursors_equal());
        assert_eq!(after.idle.head, 0xfffe);
        assert_eq!(after.idle.tail, tail);
        assert_eq!(after.reo_enable, 0x007b_ff0d);
        assert_eq!(after.idle_control, 0x10);
        assert_eq!(after.idle_size, 0x0002_0002);
    }
    Ok(())
}

#[test]
fn enable_and_cursor_readbacks_are_independent() -> Result<(), String> {
    let mut registers = capture("member=c000000.wifi", "phase=after-off")?;
    registers.insert(0xa3_8510, 0x80);
    registers.insert(0xa3_b048, 0x20);
    let observed = observe(&registers).map_err(|e| format!("{e:?}"))?;
    assert_eq!(observed.enabled(), (1 << RING_COUNT) - 2);
    assert!(!observed.rings[0].enabled());
    assert!(!observed.rings[0].cursors_equal());
    assert!(observed.idle.enabled());
    Ok(())
}

#[test]
fn missing_or_inaccessible_idle_link_word_invalidates_the_inventory() -> Result<(), String> {
    let mut registers = capture("member=soc@0:wifi", "phase=after-off")?;
    let offset = 0xa3_70bc;
    registers.insert(offset, u32::MAX);
    assert_eq!(
        observe(&registers),
        Err(Error::Read(ReadError::Unavailable(Register {
            space: Space::Device,
            offset,
        })))
    );
    registers.remove(&offset);
    assert!(matches!(
        observe(&registers),
        Err(Error::Read(ReadError::Access(_)))
    ));
    Ok(())
}

fn idle_control_capture(member: &str) -> Result<BTreeMap<u32, u32>, String> {
    let capture = include_str!("fixtures/wave7-umac-idle-control.txt");
    let mut regs = BTreeMap::new();
    for line in capture.lines().filter(|line| line.contains(member)) {
        let field = |key| {
            line.split_whitespace()
                .find_map(|part| part.strip_prefix(key))
                .ok_or_else(|| format!("missing {key} in {line}"))
        };
        if let Ok(reg) = field("register=") {
            let addr = u32::from_str_radix(reg, 16).map_err(|e| e.to_string())?;
            let value = u32::from_str_radix(field("value=")?, 16).map_err(|e| e.to_string())?;
            if regs.insert(addr, value).is_some() {
                return Err("duplicate idle register".into());
            }
        }
    }
    Ok(regs)
}

fn idle_step(regs: &mut BTreeMap<u32, u32>, member: &str, phase: &str) -> Result<(), String> {
    let line = include_str!("fixtures/wave7-umac-idle-control.txt")
        .lines()
        .find(|line| {
            line.contains("idle-step")
                && line.contains(member)
                && line
                    .split_whitespace()
                    .any(|field| field.strip_prefix("phase=") == Some(phase))
        })
        .ok_or("missing idle sequencer sample")?;
    for (key, address) in [
        ("fsm=", 0xa4_2004),
        ("intf=", 0xa4_2008),
        ("err=", 0xa4_200c),
        ("signal=", 0xa4_00d8),
        ("nonempty=", 0xa4_00dc),
        ("wbm=", 0xa3_405c),
        ("sequence=", 0xa3_4070),
    ] {
        let word = line
            .split_whitespace()
            .find_map(|p| p.strip_prefix(key))
            .ok_or("missing sequencer sample word")?;
        regs.insert(
            address,
            u32::from_str_radix(word, 16).map_err(|e| e.to_string())?,
        );
    }
    Ok(())
}

fn assert_consistent_wbm_idle(
    regs: &mut BTreeMap<u32, u32>,
    sampled_status: u32,
    sample: impl Fn(
        &BTreeMap<u32, u32>,
    ) -> Result<wireless_ath12k::dp_hw::observation::IdleObservation, String>,
) -> Result<(), String> {
    // A hypothetical positive sample must still have the real request,
    // no queued command indication and mutually consistent WBM
    // group and sequence indicators.
    regs.insert(0xa4_00d8, 0x1f);
    let all_idle = sampled_status | 0xf000;
    regs.insert(0xa3_405c, all_idle);
    regs.insert(0xa3_4070, 0x10);
    assert!(sample(regs)?.aggregate_idle_indicated());
    for bit in 12..16 {
        regs.insert(0xa3_405c, all_idle & !(1 << bit));
        assert!(!sample(regs)?.aggregate_idle_indicated());
    }
    regs.insert(0xa3_405c, all_idle | (1 << 19));
    assert!(!sample(regs)?.aggregate_idle_indicated());
    regs.insert(0xa3_405c, all_idle);
    for sequence in [0, 0x20, 0x30, 0x50] {
        regs.insert(0xa3_4070, sequence);
        assert!(!sample(regs)?.aggregate_idle_indicated());
    }
    regs.insert(0xa3_4070, 0x10);
    Ok(())
}

#[test]
fn actual_idle_control_receipt_distinguishes_request_from_idle() -> Result<(), String> {
    use wireless_ath12k::dp_hw::observation::IdleObservation;
    let capture = include_str!("fixtures/wave7-umac-idle-control.txt");
    for member in ["c000000.wifi", "soc@0:wifi"] {
        let mut regs = idle_control_capture(member)?;
        let sample = |regs: &BTreeMap<u32, u32>| {
            IdleObservation::read(BOOT, |reg| {
                if reg.space != Space::Device {
                    return Err("unexpected register space".into());
                }
                regs.get(&reg.offset)
                    .copied()
                    .ok_or_else(|| format!("missing {reg:?}"))
            })
            .map_err(|e| format!("{e:?}"))
        };
        idle_step(&mut regs, member, "before")?;
        let before = sample(&regs)?;
        assert_eq!(before.sequencer.main_state(), Some(0));
        assert_eq!(before.sequencer.busy(), Some(false));
        assert_eq!(before.sequencer.interface, 0x0003_0000);
        idle_step(&mut regs, member, "restored")?;
        let restored = sample(&regs)?;
        assert_eq!(restored.sequencer.main_state(), Some(1));
        assert_eq!(restored.sequencer.busy(), Some(true));
        assert_eq!(restored.sequencer.interface, 0x0003_000f);
        assert_eq!(restored.boot(), BOOT);
        assert_eq!(restored.before.request, 0x7de);
        assert_eq!(restored.missing_signals(), Some(0xb));
        assert!(!restored.normal_request_held());
        assert!(!restored.aggregate_idle_indicated());
        // The held control and signal sample is recorded separately from
        // the restored control inventory. Replay the held sample with the
        // unchanged overrides and flush configuration checked by the lab
        // poll; this is a reconstruction, not an atomic hardware snapshot.
        let line = capture
            .lines()
            .find(|line| line.contains("idle-request") && line.contains(member))
            .ok_or("missing held request")?;
        for (key, address) in [
            ("ctrl=", 0xa4_00cc),
            ("signal=", 0xa4_00d8),
            ("wbm=", 0xa3_405c),
            ("seq=", 0xa3_4070),
        ] {
            let word = line
                .split_whitespace()
                .find_map(|p| p.strip_prefix(key))
                .ok_or("missing held word")?;
            regs.insert(
                address,
                u32::from_str_radix(word, 16).map_err(|e| e.to_string())?,
            );
        }
        idle_step(&mut regs, member, "held")?;
        let held = sample(&regs)?;
        idle_step(&mut regs, member, "final")?;
        assert_eq!(held, sample(&regs)?);
        assert_eq!(held.sequencer.main_state(), Some(1));
        assert_eq!(held.sequencer.busy(), Some(true));
        assert_eq!(held.sequencer.interface, 0x0063_000f);
        assert_eq!(held.sequencer.error_flags(), Some(0));
        assert!(held.normal_request_held());
        assert_eq!(held.nonempty, 0);
        assert_eq!(held.missing_signals(), Some(0xb));
        assert!(!held.aggregate_idle_indicated());

        assert_consistent_wbm_idle(&mut regs, held.wbm_status, sample)?;
        regs.insert(0xa4_200c, 1);
        assert!(!sample(&regs)?.aggregate_idle_indicated());
        regs.insert(0xa4_200c, 0);
        regs.insert(0xa4_00dc, 4);
        assert!(!sample(&regs)?.aggregate_idle_indicated());
        regs.insert(0xa4_00dc, 0);
        regs.insert(0xa4_00e0, 1);
        assert!(!sample(&regs)?.aggregate_idle_indicated());
        regs.insert(0xa4_00e0, 0);
        let mut count = 0;
        let lost = IdleObservation::read(BOOT, |reg| {
            if reg.offset == 0xa4_00cc {
                count += 1;
                if count == 2 {
                    return Ok(0x7de);
                }
            }
            regs.get(&reg.offset).copied().ok_or("missing word")
        })
        .map_err(|e| format!("{e:?}"))?;
        assert!(!lost.normal_request_held());
        assert!(!lost.aggregate_idle_indicated());

        regs.insert(0xa4_00d8, 0xdead_c0de);
        assert!(sample(&regs).is_err());
    }
    Ok(())
}

#[test]
fn block_idle_capture_uses_actual_chip_layout_and_exposes_residuals() -> Result<(), String> {
    use wireless_ath12k::{
        ce_hw::Chip,
        dp_hw::observation::{BlockIdleObservation, ReoIdleStatus},
    };

    let capture = include_str!("fixtures/wave7-umac-block-idle.txt");
    for (member, chip, expected_states, expected_log) in [
        (
            "c000000.wifi",
            Chip::Ipq5332,
            [0x4000_0000, 0],
            [0x71d1_e1a1, 0x71d1_f346, 0x71d1_0848],
        ),
        (
            "soc@0:wifi",
            Chip::Qcn6432,
            [0, 0x10],
            [0x71d1_e1a1, 0x71d1_6d3c, 0x71d1_ba8e],
        ),
    ] {
        for (phase, expected_sequence) in ["0", "1", "2"].into_iter().zip(expected_log) {
            let mut words = BTreeMap::new();
            for line in capture.lines() {
                let fields: BTreeMap<_, _> = line
                    .split_whitespace()
                    .filter_map(|field| field.split_once('='))
                    .collect();
                if fields.get("member") != Some(&member) || fields.get("phase") != Some(&phase) {
                    continue;
                }
                let register = u32::from_str_radix(fields.get("reg").ok_or("register")?, 16)
                    .map_err(|e| e.to_string())?;
                let value = u32::from_str_radix(fields.get("value").ok_or("value")?, 16)
                    .map_err(|e| e.to_string())?;
                if words.insert(register, value).is_some() {
                    return Err("duplicate register".into());
                }
            }
            // Replaying the exact sequential sample, not asserting that
            // physical state was unchanged between MMIO reads.
            let observed = BlockIdleObservation::read(BOOT, chip, |register| {
                words.get(&register.offset).copied().ok_or(register.offset)
            })
            .map_err(|e| format!("{e:?}"))?;
            assert_eq!(observed.boot(), BOOT);
            assert_eq!(observed.chip(), chip);
            assert_eq!(observed.signals, 0x14);
            assert_eq!(observed.reo_states, expected_states);
            assert_eq!(
                observed.reo_status(),
                Some(ReoIdleStatus {
                    all_states_idle: false,
                    in_idle: false,
                    entrance_not_empty: false,
                })
            );
            assert_eq!(observed.tqm_control, 0);
            assert_eq!(observed.tqm_sources, 0xfefe_f3ff);
            assert_eq!(observed.tqm_sequence, expected_sequence);
            assert!(observed.valid_status());
            assert!(!observed.tqm_debug().ok_or("invalid TQM control")?.requested);
            assert!(!observed.tqm_debug().ok_or("invalid TQM control")?.done);
            let log = observed.tqm_log().ok_or("invalid TQM log")?;
            assert_eq!(log.timers[0], ((expected_sequence >> 1) & 0x7fff) as u16);
            assert_eq!(log.timers[1], ((expected_sequence >> 16) & 0x7fff) as u16);
            assert_eq!(log.index, expected_sequence & 1 != 0);
            let wbm = observed.wbm_status().ok_or("invalid WBM status")?;
            assert!(!wbm.producer_rings_idle());
            assert!(!wbm.consumer_rings_idle());
            assert!(wbm.application_idle());
            assert!(!wbm.all_idle());
            assert_eq!(wbm.fifo_not_idle_mask(), 0);
            assert!(!wbm.in_idle());
            assert!(!wbm.release_ring_not_empty());
            assert_eq!(observed.before, observed.after);
            assert_eq!(
                observed.before.request_override,
                if phase == "1" { 0x199 } else { 0 }
            );
        }
    }
    Ok(())
}
