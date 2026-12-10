// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use std::collections::BTreeMap;
use wireless_ath12k::{
    ce_hw::Chip,
    dp_hw::{
        observation::Error,
        tqm::{HeldPair, Observation, PairError, Status},
    },
    qmi_session::{Endpoint, Identity},
    srng_hw::ReadError,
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
const ORIGINS: [Identity; 2] = [
    Identity {
        boot: BOOTS[0],
        endpoint: Endpoint { node: 7, port: 4 },
        incarnation: NonZeroU64::MIN,
    },
    Identity {
        boot: BOOTS[1],
        endpoint: Endpoint { node: 7, port: 5 },
        incarnation: NonZeroU64::MIN,
    },
];
const CHIPS: [Chip; 2] = [Chip::Ipq5332, Chip::Qcn6432];

fn hex(field: Option<&str>, prefix: &str) -> Result<u32, String> {
    let value = field
        .and_then(|s| s.strip_prefix(prefix))
        .ok_or_else(|| format!("missing {prefix}"))?;
    u32::from_str_radix(value, 16).map_err(|e| e.to_string())
}

#[test]
fn actual_held_gate_survives_all_five_physical_stages() -> Result<(), String> {
    let mut phases_seen = [[false; 5]; 2];
    for line in include_str!("fixtures/wave7-tqm-prefetch.txt").lines() {
        let mut fields = line.split_whitespace();
        assert_eq!(fields.next(), Some("wave7-group:"));
        assert_eq!(fields.next(), Some("fw-tqm-sample"));
        let member = match fields.next() {
            Some("member=c000000.wifi") => 0,
            Some("member=soc@0:wifi") => 1,
            _ => return Err("wrong member".into()),
        };
        let phase = hex(fields.next(), "phase=")? as usize;
        assert!(phase < 5 && !phases_seen[member][phase]);
        phases_seen[member][phase] = true;
        assert_eq!(fields.next(), Some("valid=1"));
        let control = hex(fields.next(), "control=")?;
        let prefetch = hex(fields.next(), "prefetch=")?;
        let mut states = [0; 4];
        let values = fields
            .next()
            .and_then(|s| s.strip_prefix("states="))
            .ok_or("states")?;
        assert_eq!(values.split(':').count(), 4);
        for (state, word) in states.iter_mut().zip(values.split(':')) {
            *state = u32::from_str_radix(word, 16).map_err(|e| e.to_string())?;
        }
        // The lab receipt records one control read; verify its exact raw
        // sampled predicate, not an invented second hardware read.
        assert_eq!(control, 9);
        assert_eq!(prefetch, 8);
        assert_eq!(states, [0; 4]);
    }
    assert_eq!(phases_seen, [[true; 5]; 2]);
    Ok(())
}

// Independently exercise register layout and rejection behavior with
// explicit synthetic words; the physical receipt above contains OR values.
fn registers(member: usize) -> BTreeMap<u32, u32> {
    let mut result = BTreeMap::new();
    let shift = if member == 0 { 0 } else { 4 };
    for off in [
        0x78,
        0xf0,
        0x168,
        0x1e0,
        0x548 + shift,
        0x5d8 + shift,
        0x458,
        0x45c,
        0x460,
        0x464,
    ] {
        result.insert(0x00a3_c000 + off, 0);
    }
    result.insert(0x00a3_c000, 9);
    result.insert(0x00a3_c078, 8);
    result
}

fn read(member: usize, values: &BTreeMap<u32, u32>) -> Result<Observation, Error<u32>> {
    Observation::read(BOOTS[member], CHIPS[member], |register| {
        values.get(&register.offset).copied().ok_or(register.offset)
    })
}

#[test]
fn pair_rejects_lost_gate_nonempty_prefetch_and_wrong_incarnation() -> Result<(), String> {
    let values = [registers(0), registers(1)];
    let get =
        |member, values: &BTreeMap<u32, u32>| read(member, values).map_err(|e| format!("{e:?}"));
    let first = get(0, &values[0])?;
    let second = get(1, &values[1])?;
    assert_eq!(
        first.status(),
        Status {
            control: 9,
            prefetch: 8,
            states: [0; 4],
            control_after: 9
        }
    );
    let pair = HeldPair::new(ORIGINS, [first, second]).map_err(|e| format!("{e:?}"))?;
    assert_eq!(pair.origins(), ORIGINS);
    assert!(matches!(
        HeldPair::new(ORIGINS, [second, first]),
        Err(PairError::Foreign)
    ));
    assert!(matches!(
        HeldPair::new([ORIGINS[0]; 2], [first, second]),
        Err(PairError::Foreign)
    ));
    for (offset, value) in [(0, 1), (0x54c, 0x10000), (0x460, 1)] {
        let mut changed = values[1].clone();
        changed.insert(0x00a3_c000 + offset, value);
        let second = get(1, &changed)?;
        assert!(matches!(
            HeldPair::new(ORIGINS, [first, second]),
            Err(PairError::NotHeld)
        ));
    }
    let mut altered = values[1].clone();
    altered.insert(0x00a3_c54c, 0xdead_c0de);
    assert!(matches!(
        read(1, &altered),
        Err(Error::Read(ReadError::Unavailable(_)))
    ));
    altered.remove(&0x00a3_c54c);
    assert!(matches!(
        read(1, &altered),
        Err(Error::Read(ReadError::Access(0x00a3_c54c)))
    ));
    let mut reads = 0;
    let sample = Observation::read(BOOTS[0], CHIPS[0], |r| {
        if r.offset == 0x00a3_c000 {
            reads += 1;
            return Ok(if reads == 1 { 9 } else { 1 });
        }
        values[0].get(&r.offset).copied().ok_or(r.offset)
    })
    .map_err(|e| format!("{e:?}"))?;
    assert!(!sample.status().held_and_drained());
    Ok(())
}
