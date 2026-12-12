// SPDX-License-Identifier: GPL-2.0-only
use std::{collections::BTreeMap, num::NonZeroU64};
use wireless_ath12k::{
    ce_hw::Chip,
    dp_hw::peer::{
        TopologyError,
        admission::{
            EndpointDifference, EndpointField, Error, HostEndpoints, HostSample, Sample, Session,
        },
    },
    qmi::diagnostic::PeerMlo,
    qmi_session::{Endpoint, Identity},
    transport::BootIdentity,
};

const CHIPS: [Chip; 2] = [Chip::Ipq5332, Chip::Qcn6432];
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

fn registers(family: PeerMlo, kind: &str, phase: u8) -> Result<[BTreeMap<u32, u32>; 2], String> {
    let mut values = [BTreeMap::new(), BTreeMap::new()];
    let wanted = phase.to_string();
    let fixture = match family {
        PeerMlo::RxDmaReo => include_str!("fixtures/wave7-rxmlo-admission.txt"),
        PeerMlo::Tqm => include_str!("fixtures/wave7-tqmmlo-admission.txt"),
    };
    for line in fixture.lines() {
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
        let ring = *family.rings(CHIPS[member]).get(index).ok_or("ring")?;
        if matches!(kind, "rxmlo-reo" | "tqmmlo-host") {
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

fn samples(family: PeerMlo, phase: u8) -> Result<[Sample; 2], String> {
    let kind = match family {
        PeerMlo::RxDmaReo => "rxmlo-sample",
        PeerMlo::Tqm => "tqmmlo-sample",
    };
    let values = registers(family, kind, phase)?;
    let read = |member: usize| {
        Sample::read(BOOTS[member], CHIPS[member], family, |r| {
            values[member]
                .get(&r.offset())
                .copied()
                .ok_or_else(|| r.offset())
        })
        .map_err(|e| format!("{e:?}"))
    };
    Ok([read(0)?, read(1)?])
}

fn host(family: PeerMlo, phase: u8) -> Result<[HostSample; 2], String> {
    let kind = match family {
        PeerMlo::RxDmaReo => "rxmlo-reo",
        PeerMlo::Tqm => "tqmmlo-host",
    };
    let values = registers(family, kind, phase)?;
    let read = |member: usize| {
        HostSample::read(BOOTS[member], CHIPS[member], family, |r| {
            assert!(r.offset >= 0x00a3_0000 && r.offset < 0x00a4_0000);
            values[member].get(&r.offset).copied().ok_or(r.offset)
        })
        .map_err(|e| format!("{e:?}"))
    };
    Ok([read(0)?, read(1)?])
}

fn check_physical_family(family: PeerMlo) -> Result<(), String> {
    let initial = samples(family, 0)?;
    let held = samples(family, 1)?;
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
        assert_eq!(op.control.ring(), family.rings(CHIPS[member])[index]);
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
        let independent = host(family, phase)?;
        assert_eq!(session.verify_host(&independent), Ok(()));
    }
    let mut changed = host(family, 2)?;
    let target = match &mut changed[0].endpoints {
        HostEndpoints::Reo(rings) => &mut rings[0],
        HostEndpoints::Tqm(rings) => &mut rings[0],
    };
    target.geometry.misc |= 0x40;
    assert_eq!(session.verify_host(&changed), Err(Error::NotHeld));
    changed = host(family, 2)?;
    let target = match &mut changed[0].endpoints {
        HostEndpoints::Reo(rings) => &mut rings[0],
        HostEndpoints::Tqm(rings) => &mut rings[0],
    };
    let original = target.progress.route.pointer_read;
    target.progress.route.pointer_read += 4;
    assert_eq!(
        session.verify_host(&changed),
        Err(Error::Changed {
            member: 0,
            ring: family.rings(CHIPS[0])[if family == PeerMlo::RxDmaReo { 2 } else { 0 }],
            difference: EndpointDifference {
                field: EndpointField::PointerRead,
                original,
                observed: original + 4
            },
        })
    );
    Ok(())
}

#[test]
fn original_physical_rx_and_tqm_gates_close_source_first_and_host_readback_survives_off()
-> Result<(), String> {
    check_physical_family(PeerMlo::RxDmaReo)?;
    check_physical_family(PeerMlo::Tqm)
}

#[test]
fn no_further_write_after_reenable_busy_geometry_or_foreign_epoch() -> Result<(), String> {
    let family = PeerMlo::Tqm;
    let initial = samples(family, 0)?;
    let held = samples(family, 1)?;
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
    assert_eq!(
        session.next(&changed),
        Err(Error::Changed {
            member: 0,
            ring: family.rings(CHIPS[0])[2],
            difference: EndpointDifference {
                field: EndpointField::BaseLow,
                original: u64::from(current[0].endpoints[2].geometry.base_lsb),
                observed: u64::from(changed[0].endpoints[2].geometry.base_lsb),
            },
        })
    );
    let mut foreign = current;
    foreign[1].boot = BOOTS[0];
    assert_eq!(
        session.next(&foreign),
        Err(Error::Topology(TopologyError::Foreign))
    );
    let mut wrong_layout = current;
    wrong_layout[1].chip = Chip::Ipq5332;
    assert_eq!(
        session.next(&wrong_layout),
        Err(Error::Topology(TopologyError::Foreign))
    );
    wrong_layout = current;
    wrong_layout[1].family = PeerMlo::RxDmaReo;
    assert_eq!(
        session.next(&wrong_layout),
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

#[test]
fn fourth_native_powered_capture_rejects_unpaired_rx_dma_producers() -> Result<(), String> {
    use wireless_ath12k::dp_hw::peer::{
        DescriptorGeometry, EndpointProgress, PeerRoute, admission::Endpoint as PeerEndpoint,
    };
    // Actual 2026-12-11 powered diagnostic terminal, before MLO setup was implemented.
    let mut samples = core::array::from_fn(|member| Sample {
        boot: BOOTS[member],
        chip: CHIPS[member],
        family: PeerMlo::RxDmaReo,
        endpoints: [PeerEndpoint::default(); 4],
    });
    let mut seen = [[false; 4]; 2];
    for line in include_str!("fixtures/wave7-native-rxdma-unpaired.txt").lines() {
        let mut parts = line.split_whitespace();
        let member = field(&mut parts, "member=")?
            .parse::<usize>()
            .map_err(|e| e.to_string())?;
        assert_eq!(field(&mut parts, "family=")?, "RxDmaReo");
        let ring = match field(&mut parts, "ring=")? {
            "RxDmaOut1" => 0,
            "RxDmaOut2" => 1,
            "ReoIn1" => 2,
            "ReoIn2" => 3,
            _ => return Err("unknown endpoint".into()),
        };
        let member_seen = seen.get_mut(member).ok_or("foreign member")?;
        assert!(!member_seen[ring]);
        member_seen[ring] = true;
        let number = |name: &str| -> Result<u64, String> {
            line.split_once(name)
                .ok_or_else(|| format!("missing {name}"))?
                .1
                .split([',', ' ', '}'])
                .next()
                .ok_or("missing value")?
                .parse::<u64>()
                .map_err(|e| e.to_string())
        };
        let word = |name| u32::try_from(number(name)?).map_err(|e| e.to_string());
        samples[member].endpoints[ring] = PeerEndpoint {
            geometry: DescriptorGeometry {
                base_lsb: word("base_lsb: ")?,
                base_msb: word("base_msb: ")?,
                misc: word("misc: ")?,
                writeback: number("writeback: ")?,
            },
            progress: EndpointProgress {
                id: word("id: ")?,
                status: word("status: ")?,
                route: PeerRoute {
                    doorbell: number("doorbell: ")?,
                    pointer_read: number("pointer_read: ")?,
                },
            },
            engine: word("engine: ")?,
        };
    }
    assert_eq!(seen, [[true; 4]; 2]);
    assert!(samples.iter().all(|sample| {
        sample.endpoints[2..]
            .iter()
            .all(|endpoint| !endpoint.geometry.configured())
    }));
    assert!(samples[0].endpoints[0].geometry.configured());
    assert!(samples[1].endpoints[1].geometry.configured());
    assert!(matches!(
        Session::new(ORIGINS, samples),
        Err(Error::Topology(TopologyError::Unpaired))
    ));
    Ok(())
}

#[test]
fn held_reo_reports_engine_change_without_confusing_idle_or_enable() -> Result<(), String> {
    let family = PeerMlo::RxDmaReo;
    let initial = samples(family, 0)?;
    let held = samples(family, 1)?;
    let mut session = Session::new(ORIGINS, initial).map_err(|e| format!("{e:?}"))?;
    let mut current = initial;
    while let Some(op) = session.next(&current).map_err(|e| format!("{e:?}"))? {
        let index = family
            .rings(CHIPS[op.member])
            .iter()
            .position(|&ring| ring == op.control.ring())
            .ok_or("ring")?;
        current[op.member].endpoints[index] = held[op.member].endpoints[index];
    }
    let mut changed = host(family, 2)?;
    let HostEndpoints::Reo(rings) = &mut changed[0].endpoints else {
        return Err("wrong endpoint family".into());
    };
    rings[0].geometry.misc ^= 0x80;
    assert_eq!(session.verify_host(&changed), Ok(()));
    let HostEndpoints::Reo(rings) = &mut changed[0].endpoints else {
        return Err("wrong endpoint family".into());
    };
    let original = rings[0].engine;
    rings[0].engine ^= 0x8000;
    assert_eq!(
        session.verify_host(&changed),
        Err(Error::Changed {
            member: 0,
            ring: family.rings(CHIPS[0])[2],
            difference: EndpointDifference {
                field: EndpointField::Engine,
                original: u64::from(original),
                observed: u64::from(original ^ 0x8000)
            },
        })
    );
    Ok(())
}
