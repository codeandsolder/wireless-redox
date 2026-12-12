// SPDX-License-Identifier: GPL-2.0-only
use std::num::NonZeroU64;
use wireless_ath12k::{
    dp_hw::general_stop::{Error, Gate, Io, Sample, Session},
    transport::BootIdentity,
};

const BOOTS: [BootIdentity; 2] = [
    BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    },
    BootIdentity {
        device: NonZeroU64::MIN.saturating_add(1),
        generation: NonZeroU64::MIN,
    },
];

#[derive(Debug)]
struct Hardware {
    members: [Sample; 2],
    writes: Vec<(usize, Gate, u32)>,
    fail_after_write: Option<usize>,
}

impl Hardware {
    const fn new() -> Self {
        Self {
            members: [
                Sample {
                    boot: BOOTS[0],
                    wbm: 0x7d,
                    reo: 0x007b_ff0d,
                },
                Sample {
                    boot: BOOTS[1],
                    wbm: 0x7d,
                    reo: 0x007b_ff1d,
                },
            ],
            writes: Vec::new(),
            fail_after_write: None,
        }
    }
}

impl Io for Hardware {
    type Error = &'static str;

    fn sample(&mut self, member: usize) -> Result<Sample, Self::Error> {
        Ok(self.members[member])
    }

    fn clear(&mut self, member: usize, gate: Gate, expected: u32) -> Result<u32, Self::Error> {
        let word = match gate {
            Gate::Wbm => &mut self.members[member].wbm,
            Gate::Reo => &mut self.members[member].reo,
        };
        if *word != expected {
            return Err("changed");
        }
        // Independent expected device behavior for the two physical
        // register addresses, not a call to the production mask helper.
        let mask = match gate.register().offset {
            0x00a3_4000 => 0x1d,
            0x00a3_8000 => 1,
            _ => return Err("unexpected register"),
        };
        *word &= !mask;
        self.writes.push((member, gate, *word));
        if self.fail_after_write == Some(self.writes.len()) {
            return Err("uncertain write");
        }
        Ok(*word)
    }
}

#[test]
fn paired_firmware_general_gates_preserve_other_bits_and_do_not_republish() {
    let mut hw = Hardware::new();
    let mut stop = Session::new(BOOTS);
    assert_eq!(stop.close(&mut hw), Ok(()));
    assert_eq!(
        hw.writes,
        [
            (0, Gate::Wbm, 0x60),
            (1, Gate::Wbm, 0x60),
            (0, Gate::Reo, 0x007b_ff0c),
            (1, Gate::Reo, 0x007b_ff1c),
        ]
    );
    assert_eq!(stop.verify(&mut hw), Ok(()));
    assert_eq!(stop.close(&mut hw), Ok(()));
    assert_eq!(hw.writes.len(), 4);
}

#[test]
fn foreign_peer_or_unexpected_baseline_prevents_every_write() {
    let mutations: [fn(&mut Hardware); 3] = [
        |hw: &mut Hardware| hw.members[1].boot = BOOTS[0],
        |hw: &mut Hardware| hw.members[1].wbm = 0x60,
        |hw: &mut Hardware| hw.members[1].reo &= !1,
    ];
    for mutate in mutations {
        let mut hw = Hardware::new();
        mutate(&mut hw);
        let mut stop = Session::new(BOOTS);
        assert_eq!(stop.close(&mut hw), Err(Error::Changed));
        assert_eq!(hw.writes, []);
    }
}

#[test]
fn every_uncertain_write_retains_original_cursor_without_retry_or_reopen() {
    for index in 1..=4 {
        let mut hw = Hardware::new();
        let original = hw.members;
        hw.fail_after_write = Some(index);
        let mut stop = Session::new(BOOTS);
        assert_eq!(stop.close(&mut hw), Err(Error::Access("uncertain write")));
        assert_eq!(stop.original(), Some(original));
        assert_eq!(stop.expected(), Some(hw.members));
        assert_eq!(stop.close(&mut hw), Err(Error::WrongState));
        assert_eq!(stop.verify(&mut hw), Err(Error::WrongState));
        assert_eq!(hw.writes.len(), index);
    }
}

#[test]
fn changed_unrelated_field_after_stop_permanently_invalidates_the_hold() {
    let mut hw = Hardware::new();
    let mut stop = Session::new(BOOTS);
    assert_eq!(stop.close(&mut hw), Ok(()));
    hw.members[1].reo ^= 4;
    assert_eq!(stop.verify(&mut hw), Err(Error::Changed));
    hw.members[1].reo ^= 4;
    assert_eq!(stop.verify(&mut hw), Err(Error::WrongState));
    assert_eq!(hw.writes.len(), 4);
}
