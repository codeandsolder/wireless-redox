// SPDX-License-Identifier: GPL-2.0-only
use std::{collections::BTreeMap, num::NonZeroU64};
use wireless_ath12k::{
    dp_hw::peer::{
        TopologyError,
        rxdma::admission::{Error, ReoSample, Sample, Session},
    },
    qmi::diagnostic::MloRing,
    qmi_session::{Endpoint, Identity},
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

fn field<'a>(fields: &mut impl Iterator<Item = &'a str>, prefix: &str) -> Result<&'a str, String> {
    fields
        .next()
        .and_then(|f| f.strip_prefix(prefix))
        .ok_or_else(|| format!("missing {prefix}"))
}

fn registers(kind: &str, phase: u8) -> Result<[BTreeMap<u32, u32>; 2], String> {
    let mut values = [BTreeMap::new(), BTreeMap::new()];
    let wanted = phase.to_string();
    for line in include_str!("fixtures/wave7-rxmlo-admission.txt").lines() {
        let mut fields = line.split_whitespace();
        assert_eq!(fields.next(), Some("wave7-group:"));
        if fields.next() != Some(kind) {
            continue;
        }
        let member = match field(&mut fields, "member=")? {
            "c000000.wifi" => 0,
            "soc@0:wifi" => 1,
            _ => return Err("unknown member".into()),
        };
        if field(&mut fields, "phase=")? != wanted {
            continue;
        }
        let index = field(&mut fields, "ring=")?
            .parse::<usize>()
            .map_err(|e| e.to_string())?;
        let ring = *MloRing::ALL.get(index).ok_or("ring")?;
        if kind == "rxmlo-reo" {
            assert_eq!(field(&mut fields, "held=")?, "1");
        }
        let raw = field(&mut fields, "words=")?;
        let base = ring.base();
        let registers = [
            base,
            base + 4,
            base + 8,
            base + 0xc,
            base + 0x10,
            ring.writeback(),
            ring.writeback() + 4,
            base + 0x74,
            base + 0x7c,
            base + 0x80,
            base + 0x84,
            base + 0x88,
        ];
        assert_eq!(raw.split(':').count(), registers.len());
        for (addr, value) in registers.into_iter().zip(raw.split(':')) {
            let word = u32::from_str_radix(value, 16).map_err(|e| e.to_string())?;
            assert!(values[member].insert(addr, word).is_none());
        }
    }
    let count = if kind == "rxmlo-reo" { 24 } else { 48 };
    assert!(values.iter().all(|member| member.len() == count));
    Ok(values)
}

fn samples(phase: u8) -> Result<[Sample; 2], String> {
    let values = registers("rxmlo-sample", phase)?;
    let read = |member: usize| {
        Sample::read(BOOTS[member], |r| {
            values[member].get(&r.offset()).copied().ok_or_else(|| r.offset())
        })
        .map_err(|e| format!("{e:?}"))
    };
    Ok([read(0)?, read(1)?])
}

fn reo(phase: u8) -> Result<[ReoSample; 2], String> {
    let values = registers("rxmlo-reo", phase)?;
    let read = |member: usize| {
        ReoSample::read(BOOTS[member], |r| {
            assert!(r.offset >= 0x00a3_8110 && r.offset <= 0x00a3_8228);
            values[member].get(&r.offset).copied().ok_or(r.offset)
        })
        .map_err(|e| format!("{e:?}"))
    };
    Ok([read(0)?, read(1)?])
}

#[test]
fn original_physical_peer_gates_close_source_first_and_reo_survives_off() -> Result<(), String> {
    let initial = samples(0)?;
    let held = samples(1)?;
    let mut session = Session::new(ORIGINS, initial).map_err(|e| format!("{e:?}"))?;
    let mut current = initial;
    assert!(!session.complete());
    for (member, index) in [(0, 0), (1, 1), (0, 2), (1, 3)] {
        let op = session
            .next(&current)
            .map_err(|e| format!("{e:?}"))?
            .ok_or("missing operation")?;
        assert_eq!(op.origin, ORIGINS[member]);
        assert_eq!(op.member, member);
        assert_eq!(op.control.ring(), MloRing::ALL[index]);
        assert_eq!(op.control.word(), 3);
        assert_eq!(session.pending(), Some(op));
        // A successful QMI result alone cannot advance the hardware sequence.
        assert_eq!(session.next(&current), Err(Error::NotHeld));
        assert_eq!(session.pending(), Some(op));
        current[member].endpoints[index] = held[member].endpoints[index];
    }
    assert_eq!(current, held);
    assert_eq!(session.next(&held), Ok(None));
    assert!(session.complete());
    for phase in [1, 2] {
        let independent = reo(phase)?;
        assert_eq!(session.verify_reo(&independent), Ok(()));
    }
    let mut changed = reo(2)?;
    changed[0].endpoints[0].geometry.misc |= 0x40;
    assert_eq!(session.verify_reo(&changed), Err(Error::NotHeld));
    changed = reo(2)?;
    changed[0].endpoints[0].progress.route.pointer_read += 4;
    assert_eq!(session.verify_reo(&changed), Err(Error::Changed));
    Ok(())
}

#[test]
fn no_further_write_after_reenable_busy_geometry_or_foreign_epoch() -> Result<(), String> {
    let initial = samples(0)?;
    let held = samples(1)?;
    let mut session = Session::new(ORIGINS, initial).map_err(|e| format!("{e:?}"))?;
    let first = session
        .next(&initial)
        .map_err(|e| format!("{e:?}"))?
        .ok_or("first")?;
    let mut current = initial;
    current[0].endpoints[0] = held[0].endpoints[0];
    let second = session
        .next(&current)
        .map_err(|e| format!("{e:?}"))?
        .ok_or("second")?;
    assert_eq!(first.member, 0);
    assert_eq!(second.member, 1);
    current[1].endpoints[1] = held[1].endpoints[1];
    let mut reenabled = current;
    reenabled[0].endpoints[0] = initial[0].endpoints[0];
    assert_eq!(session.next(&reenabled), Err(Error::NotHeld));
    let mut busy = current;
    busy[0].endpoints[0].engine |= 0x80;
    assert_eq!(session.next(&busy), Err(Error::Busy));
    let mut changed = current;
    changed[0].endpoints[2].geometry.base_lsb += 4;
    assert_eq!(session.next(&changed), Err(Error::Changed));
    let mut foreign = current;
    foreign[1].boot = BOOTS[0];
    assert_eq!(
        session.next(&foreign),
        Err(Error::Topology(TopologyError::Foreign))
    );
    assert_eq!(session.pending(), Some(second));
    assert!(!session.complete());
    let mut unpaired = initial;
    unpaired[0].endpoints[2].geometry.base_lsb += 4;
    assert!(matches!(
        Session::new(ORIGINS, unpaired),
        Err(Error::Topology(TopologyError::Unpaired))
    ));
    Ok(())
}
