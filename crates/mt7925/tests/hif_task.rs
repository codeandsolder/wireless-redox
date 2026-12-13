// SPDX-License-Identifier: GPL-2.0-only
//! Original stock task wait and context-switch evidence.
use std::collections::BTreeMap;
use wireless_mt7925::{
    board_policy::Digests,
    hif::{GateObservation, PcieGateLayout},
};

type Registers = BTreeMap<u32, u32>;

struct View {
    phase: String,
    pair: usize,
    pass: usize,
    registers: Registers,
}

fn numbers(words: &[&str]) -> Result<Vec<u32>, String> {
    words
        .iter()
        .map(|word| u32::from_str_radix(word, 16).map_err(|e| e.to_string()))
        .collect()
}

fn captures() -> Result<Vec<View>, String> {
    let mut identities = Registers::new();
    let mut state = Vec::new();
    let mut offsets = Vec::new();
    let mut views = Vec::new();
    for line in include_str!("fixtures/hif-task-wyse.txt").lines() {
        if line.starts_with('#') {
            continue;
        }
        let words = line.split_whitespace().collect::<Vec<_>>();
        match words.as_slice() {
            ["ID", rest @ ..] => {
                let [address, value]: [u32; 2] =
                    numbers(rest)?.try_into().map_err(|_| "identity width")?;
                identities.insert(address, value);
            }
            ["STATE", rest @ ..] => state = numbers(rest)?,
            ["OFFSETS", rest @ ..] => offsets = numbers(rest)?,
            ["VIEW", phase, pair, pass, rest @ ..] => {
                let values = numbers(rest)?;
                if values.len() != state.len() + 1 + offsets.len() {
                    return Err("view width".into());
                }
                let mut registers = identities.clone();
                let (words, stack) = values.split_at(state.len());
                registers.extend(state.iter().copied().zip(words.iter().copied()));
                let (&sp, context) = stack.split_first().ok_or("stack pointer")?;
                registers.extend(
                    offsets
                        .iter()
                        .map(|offset| sp + offset)
                        .zip(context.iter().copied()),
                );
                views.push(View {
                    phase: (*phase).into(),
                    pair: pair.parse::<usize>().map_err(|e| e.to_string())?,
                    pass: pass.parse::<usize>().map_err(|e| e.to_string())?,
                    registers,
                });
            }
            _ => return Err(format!("invalid capture: {line}")),
        }
    }
    Ok(views)
}

fn read(registers: &Registers, address: u32) -> Result<u32, u32> {
    registers.get(&address).copied().ok_or(address)
}

#[test]
fn actual_hif_cycles_reach_the_original_top_level_receive() -> Result<(), String> {
    let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("layout")?;
    let views = captures()?;
    assert_eq!(views.len(), 660);
    let mut confirmed = BTreeMap::new();
    let mut incomplete = 0;
    for [before, after] in views.as_chunks::<2>().0 {
        assert_eq!(before.phase, after.phase);
        assert_eq!(before.pair, after.pair);
        assert_eq!([before.pass, after.pass], [0, 1]);
        let suspended = before.phase.starts_with("HELD");
        let mut visits = BTreeMap::new();
        let result = layout.observe_wifi_receive_wait(suspended, |address| {
            let count = visits.entry(address).or_insert(0);
            let map = if *count == 0 {
                &before.registers
            } else {
                &after.registers
            };
            *count += 1;
            read(map, address)
        });
        let count = confirmed.entry(before.phase.as_str()).or_insert(0);
        match result {
            Ok(GateObservation::Confirmed) => *count += 1,
            Ok(GateObservation::Pending) => {}
            Err(address) => {
                // In a moving sample the reverse saved-SP projection
                // can omit the old stack address. This is not a new
                // physical MMIO fault and cannot qualify the pair.
                assert_ne!(
                    before.registers[&0x0220_22d0],
                    after.registers[&0x0220_22d0]
                );
                assert!(!after.registers.contains_key(&address));
                incomplete += 1;
            }
            other => return Err(format!("unexpected physical result {other:?}")),
        }
    }
    // Independently measured positive pair counts for all actual
    // transitions: three forced full-power, three original policy.
    assert_eq!(
        confirmed,
        BTreeMap::from([
            ("BASELINE", 13),
            ("HELD_0", 29),
            ("RESUMED_0", 19),
            ("HELD_1", 27),
            ("RESUMED_1", 17),
            ("HELD_2", 26),
            ("RESUMED_2", 17),
            ("HELD_3", 9),
            ("RESUMED_3", 19),
            ("HELD_4", 9),
            ("RESUMED_4", 19),
            ("HELD_5", 9),
            ("RESUMED_5", 19),
            ("RESTORED", 7),
        ])
    );
    assert!(incomplete < 330 - 239);
    Ok(())
}

#[test]
fn empty_mailbox_or_stale_saved_pc_cannot_qualify_an_executing_task() -> Result<(), String> {
    let layout = PcieGateLayout::qualify(Digests::WYSE).ok_or("layout")?;
    let views = captures()?;
    let idle = views
        .iter()
        .filter(|view| view.phase.starts_with("HELD"))
        .find(|view| {
            layout.observe_wifi_receive_wait(true, |a| read(&view.registers, a))
                == Ok(GateObservation::Confirmed)
        })
        .ok_or("actual held wait")?;
    let map = &idle.registers;
    let sp = map[&0x0220_22d0];
    for (address, value, expected) in [
        (0x0220_0378, 1, GateObservation::Pending), // executing IRQ
        (0x0220_82fc, 0x0220_22d0, GateObservation::Pending), // executing WIFI
        (0x0220_898c, 0x0220_22d0, GateObservation::Pending), // stale trap
        (0x0220_22e4, 0x0220_8600, GateObservation::Pending), // runnable
        (0x0220_22f8, 0, GateObservation::Pending), // detached waiter
        (0x0220_23c4, 0, GateObservation::Pending),
        (0x0220_23d0, 0x0220_23cc, GateObservation::Pending),
        (0x0220_23d4, 0x0220_23cc, GateObservation::Pending),
        (0x0220_23d8, 1, GateObservation::Pending), // queued work
        (0x0223_01a4, 0, GateObservation::Pending), // not HIF held
        (0x0222_fdc4, 0x100, GateObservation::Pending), // WM callback
        (0x0220_22d0, 0xffff_fffc, GateObservation::Pending), // out of stack
        (sp, 0x0080_b212, GateObservation::Pending), // other ecall
        (sp + 0xcc, 0x0080_bfea, GateObservation::Pending), // nested receive
        (sp + 0xfc, 0x0090_d8dc, GateObservation::Pending), // other caller
        (sp + 0x40, 100, GateObservation::Pending), // bounded wait
        (0x0220_9ee4, 0, GateObservation::LayoutMismatch), // queue identity
        (0x0220_23dc, 32, GateObservation::LayoutMismatch), // changed geometry
        (0x0223_009c, 1, GateObservation::Recovery),
    ] {
        for changed in [1, 2] {
            let mut visits = 0;
            let actual = layout.observe_wifi_receive_wait(true, |a| {
                if a == address {
                    visits += 1;
                    if visits == changed {
                        return Ok(value);
                    }
                }
                read(map, a)
            });
            assert_eq!(actual, Ok(expected), "{address:08x} pass {changed}");
        }
    }
    assert_eq!(
        layout.observe_wifi_receive_wait(true, |a| {
            if a == sp + 0xcc { Err(a) } else { read(map, a) }
        }),
        Err(sp + 0xcc)
    );
    assert_eq!(
        layout.observe_wifi_receive_wait(true, |a| {
            if a == sp + 0xfc {
                Ok(u32::MAX)
            } else {
                read(map, a)
            }
        }),
        Ok(GateObservation::Unavailable)
    );
    // Adjacent independent HIF and timer bytes are not task ownership.
    let mut visits = 0;
    assert_eq!(
        layout.observe_wifi_receive_wait(true, |a| {
            let word = read(map, a)?;
            if a == 0x0223_01a4 || a == 0x0222_fdc4 {
                visits += 1;
                return Ok::<u32, u32>(word ^ visits);
            }
            Ok(word)
        }),
        Ok(GateObservation::Confirmed)
    );
    Ok(())
}
