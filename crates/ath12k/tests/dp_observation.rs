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
