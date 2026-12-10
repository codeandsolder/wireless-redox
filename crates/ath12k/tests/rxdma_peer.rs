// SPDX-License-Identifier: GPL-2.0-only
use std::{collections::BTreeMap, num::NonZeroU64};
use wireless_ath12k::{
    dp_hw::peer::{
        Inventory, TopologyError,
        rxdma::{Producers, ReadError},
    },
    qmi::diagnostic::RegisterWord,
    transport::BootIdentity,
};

const BOOTS: [BootIdentity; 2] = [
    BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    },
    BootIdentity {
        device: NonZeroU64::MAX,
        generation: NonZeroU64::MIN,
    },
];

fn registers() -> Result<[BTreeMap<u32, u32>; 2], String> {
    let mut result = [BTreeMap::new(), BTreeMap::new()];
    let mut member = None;
    for line in include_str!("fixtures/wave7-qrtr-rxdma-peer.txt").lines() {
        if line.starts_with("WLFW instance=") {
            member = match line {
                "WLFW instance=00000201 node=7 port=4" => Some(0),
                "WLFW instance=00006101 node=7 port=5" => Some(1),
                _ => return Err(format!("foreign service {line}")),
            };
        } else {
            let member = member.ok_or("register before service identity")?;
            let (offset, value) = line
                .strip_prefix("diag offset=")
                .and_then(|line| line.split_once(" type=0 result=0 error=0 data=present value="))
                .ok_or_else(|| format!("invalid receipt {line}"))?;
            let offset = u32::from_str_radix(offset, 16).map_err(|e| e.to_string())?;
            let value = u32::from_str_radix(value, 16).map_err(|e| e.to_string())?;
            if result[member].insert(offset, value).is_some() {
                return Err("duplicate register".into());
            }
        }
    }
    if result.iter().any(|member| member.len() != 58) {
        return Err("incomplete register receipt".into());
    }
    Ok(result)
}

fn producers(member: usize, values: &BTreeMap<u32, u32>) -> Result<Producers, ReadError<String>> {
    Producers::read(BOOTS[member], |register| {
        values
            .get(&register.offset())
            .copied()
            .ok_or_else(|| format!("missing {register:?}"))
    })
}

fn samples() -> Result<([Producers; 2], [Inventory<2>; 2]), String> {
    let values = registers()?;
    let outputs = [
        producers(0, &values[0]).map_err(|e| format!("{e:?}"))?,
        producers(1, &values[1]).map_err(|e| format!("{e:?}"))?,
    ];
    let read = |member: usize| {
        Inventory::<2>::read_reo(BOOTS[member], |r| {
            values[member]
                .get(&r.offset)
                .copied()
                .ok_or_else(|| format!("missing {r:?}"))
        })
        .map_err(|e| format!("{e:?}"))
    };
    Ok((outputs, [read(0)?, read(1)?]))
}

#[test]
fn actual_rx_producers_match_opposite_reo_inputs_without_invented_cursors() -> Result<(), String> {
    let (outputs, inputs) = samples()?;
    for output in &outputs {
        output.validate_local().map_err(|e| format!("{e:?}"))?;
    }
    let topology =
        Producers::correlate(BOOTS, [&outputs[0], &outputs[1]], [&inputs[0], &inputs[1]])
            .map_err(|e| format!("{e:?}"))?;
    for (direction, address) in [0x4e0d_e0c0, 0x4e25_e0c0].into_iter().enumerate() {
        let link = topology.links[direction][direction].ok_or("missing producer link")?;
        assert_eq!(link.input, 1 - direction);
        assert_eq!(link.extent.address(), address);
        assert_eq!(link.extent.bytes(), 65_536);
        assert_eq!(outputs[direction].engines[direction], 0x000a_0415);
        assert_eq!(
            outputs[direction].endpoints[direction].available_words(),
            16_376
        );
        assert_eq!(outputs[direction].endpoints[direction].stride(), 8);
        assert_eq!(topology.links[direction][1 - direction], None);
    }
    assert_eq!(outputs[1].endpoints[0].route.doorbell, 0x0010_00a9_9114);
    assert!(!outputs[1].geometry[0].configured());
    assert_eq!(outputs[0].geometry[0].writeback, 0x4e0e_e100);
    assert_eq!(outputs[1].geometry[1].writeback, 0x4e26_e100);
    Ok(())
}

#[test]
fn mismatched_routes_geometry_and_boot_never_correlate() -> Result<(), String> {
    let (original, inputs) = samples()?;
    let correlate = |outputs: &[Producers; 2]| {
        Producers::correlate(BOOTS, [&outputs[0], &outputs[1]], [&inputs[0], &inputs[1]])
    };
    let mut outputs = original;
    outputs[0].endpoints[0].route.pointer_read += 4;
    assert_eq!(correlate(&outputs), Err(TopologyError::Geometry));
    let mut outputs = original;
    outputs[0].geometry[0].base_lsb += 4;
    assert_eq!(correlate(&outputs), Err(TopologyError::Unpaired));
    let mut outputs = original;
    outputs[0].endpoints[0].status = 1;
    assert_eq!(correlate(&outputs), Err(TopologyError::Geometry));
    let mut outputs = original;
    outputs[1].boot = BOOTS[0];
    assert_eq!(correlate(&outputs), Err(TopologyError::Foreign));
    let mut outputs = original;
    outputs[0].geometry[1] = outputs[0].geometry[0];
    assert_eq!(correlate(&outputs), Err(TopologyError::Overlap));
    Ok(())
}

#[test]
fn unavailable_or_missing_firmware_register_is_not_an_empty_ring() -> Result<(), String> {
    let mut values = registers()?;
    let offset = 0x0094_280c;
    for sentinel in [0xdead_c0de, u32::MAX] {
        values[0].insert(offset, sentinel);
        assert_eq!(
            producers(0, &values[0]),
            Err(ReadError::Unavailable(
                RegisterWord::new(offset).ok_or("bad register")?
            ))
        );
    }
    values[0].remove(&offset);
    assert!(matches!(
        producers(0, &values[0]),
        Err(ReadError::Access(_))
    ));
    // The local RXDMA cursor candidates are deliberately not consumed.
    let mut values = registers()?;
    for offset in 0x0094_3080..=0x0094_3094 {
        values[0].remove(&offset);
    }
    assert!(producers(0, &values[0]).is_ok());
    Ok(())
}
