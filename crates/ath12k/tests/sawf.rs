// SPDX-License-Identifier: GPL-2.0-only

use core::num::{NonZeroU32, NonZeroU64};
use wireless_ath12k::{
    htt::PeerMap,
    peer::{Generations, LinkSlot, LinkSpec, MLD_COUNT, Mode, Registry, StationSlot, WireEvent},
    platform_lifecycle::MAX_DEVICES,
    sawf::{
        self, Binding, Class, ClassId, Delta, Error, Extras, Mapping, PeerLatency, Qualification,
        QueueCommand, Report, Units,
    },
    transport::{BootIdentity, Radio, VifTarget},
    wmi_assoc::{Association, MAX_BYTES},
    wmi_peer::{Address, Event, Kind},
};
use wireless_ieee80211::qos::Tid;
use wireless_mac80211::{
    service_policy::{
        Authority, Capacity, Contract, Delegation, EntryView, Flow, Install, Observation,
        Operation, Phase, Policy, Resource, Slot, Targets,
    },
    telemetry::{Clock, Stamp},
};

type Test<T = ()> = Result<T, String>;
type Owner = Authority<Vec<Slot>>;
const ONE: NonZeroU64 = NonZeroU64::MIN;
const BOOT: BootIdentity = BootIdentity {
    device: ONE,
    generation: ONE,
};
const MAC: [u8; 6] = [2, 0x11, 0x22, 0x33, 0x44, 0x55];
const RESOURCE: Resource = Resource {
    device: ONE,
    domain: ONE,
};

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Test<T> {
    r.map_err(|e| format!("{e:?}"))
}
fn nz(x: u32) -> Test<NonZeroU32> {
    NonZeroU32::new(x).ok_or_else(|| "zero".into())
}
fn id(x: u32) -> Test<ClassId> {
    ClassId::new(nz(x)?).ok_or_else(|| "class".into())
}
const fn stamp(ticks: u64) -> Stamp {
    Stamp {
        clock: Clock {
            domain: ONE,
            hz: ONE.saturating_add(999_999),
        },
        ticks,
    }
}
fn qualification() -> Test<Qualification> {
    // Fixture-specific qualified scale evidence, not a production default.
    Ok(Qualification {
        boot: BOOT,
        classes: true,
        queues: true,
        peer_latency: true,
        units: Units {
            class_rate_bps: nz(1000)?,
            peer_interval_us: nz(1000)?,
            peer_delay_us: nz(1000)?,
            peer_rate_bps: nz(1000)?,
            peer_burst_max: nz(65_535)?,
        },
    })
}
fn target() -> Test<Contract> {
    Contract::new(
        ONE.saturating_add(999_999),
        Targets {
            minimum_bps: 1_000_000,
            interval_us: Some(nz(10_000)?),
            burst_bytes: Some(nz(1500)?),
            delay_us: Some(nz(25_000)?),
        },
    )
    .ok_or_else(|| "contract".into())
}
fn fixture(test: impl FnOnce(&mut Registry<'_>, &mut Owner, Binding, Operation) -> Test) -> Test {
    let mut generations = Generations::default();
    let mut stations = [StationSlot::default(); 2];
    let mut links = [LinkSlot::default(); 4];
    let mut by_link = vec![None; 1024];
    let mut by_mld = [None; MLD_COUNT];
    let mut boots = [None; MAX_DEVICES];
    boots[0] = Some(BOOT);
    let mut registry = check(Registry::new(
        &mut generations,
        boots,
        1024,
        &mut stations,
        &mut links,
        &mut by_link,
        &mut by_mld,
    ))?;
    let station = check(registry.create_station(MAC, Mode::Single))?;
    let vif = VifTarget {
        radio: Radio {
            boot: BOOT,
            firmware_pdev: 1,
        },
        vdev: 10,
        incarnation: ONE.saturating_add(23),
    };
    let link = check(registry.create_link(
        station,
        LinkSpec {
            device: 0,
            pdev: 1,
            hardware_link: 0,
            logical_link: 0,
            ieee_link: 0,
            vif,
            address: MAC,
        },
    ))?;
    let create = check(registry.prepare_create(link, Kind::Default, &mut [0; 36]))?;
    check(registry.publication(create.ticket()))?.commit();
    check(registry.map_link(
        0,
        BOOT,
        PeerMap {
            vdev: 10,
            address: MAC,
            peer: 42,
            hardware: None,
        },
    ))?;
    let assoc = check(registry.prepare_associate(
        link,
        &Association {
            nss: 1,
            new_assoc: true,
            ..Association::default()
        },
        &mut [0; MAX_BYTES],
    ))?;
    check(registry.publication(assoc.ticket()))?.commit();
    check(registry.receive(
        BOOT,
        WireEvent::Wmi(Event::Associated(Address {
            vdev: 10,
            peer: MAC,
        })),
    ))?;
    check(registry.activate(link))?;
    let binding = Binding {
        route: check(registry.live_link(link))?,
        interface: vif.incarnation,
        peer: ONE.saturating_add(57),
    };
    let (mut owner, install) = admit(binding)?;
    test(&mut registry, &mut owner, binding, install)
}
fn admit(binding: Binding) -> Test<(Owner, Operation)> {
    let flow = Flow {
        interface: binding.interface,
        peer: binding.peer,
        tid: Tid::new(5).ok_or("TID")?,
    };
    let policy = Policy::new(nz(1000)?, nz(1_000_000)?, 250, 200, nz(5000)?).ok_or("policy")?;
    let mut owner = check(Authority::new(
        RESOURCE,
        ONE,
        stamp(0).clock,
        policy,
        (0..4).map(|_| Slot::default()).collect::<Vec<_>>(),
    ))?;
    check(owner.capacity(
        Capacity {
            resource: RESOURCE,
            at: stamp(100_000),
            available_us_per_second: Some(800_000),
        },
        stamp(100_000),
    ))?;
    let install = check(owner.request(
        flow,
        target()?,
        Delegation::Firmware {
            class: id(128)?.shared(),
        },
        Observation {
            resource: RESOURCE,
            flow,
            start: stamp(0),
            end: stamp(100_000),
            acked_bytes: Some(125_000),
            airtime_us: Some(10_000),
            queued_bytes: 1500,
            oldest: Some(stamp(99_000)),
            last_service: Some(stamp(99_000)),
        },
        stamp(100_000),
    ))?;
    Ok((owner, install))
}
fn wire(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|x| x.to_le_bytes()).collect()
}
fn entry(owner: &Owner, op: Operation) -> Test<EntryView> {
    check(owner.view(op.ticket()))
}

#[test]
fn actual_class_projection_uses_class_index_and_exact_targets_without_rate_boost() -> Test {
    fixture(|registry, owner, binding, op| {
        let q = qualification()?;
        let class = check(Class::project(
            q,
            registry,
            binding,
            entry(owner, op)?,
            Extras {
                maximum_rate: Some(nz(3000)?),
                lifetime_wire: Some(nz(100)?),
                priority: Some(127),
                loss: 9,
                disabled_schedulers: 5,
            },
        ))?;
        assert_eq!(class.id(), id(128)?);
        assert_eq!(class.tid().get(), 5);
        assert_eq!(class.requested(), target()?);
        let mut out = [0xaa; 80];
        assert_eq!(class.encode(64, &mut out), Ok(64));
        assert_eq!(
            &out[..64],
            wire(&[
                0x49001,
                0x040a_0038,
                127,
                1000,
                3000,
                1500,
                10,
                25,
                100,
                127,
                5,
                9,
                5,
                0,
                0,
                0
            ])
        );
        assert_eq!(out[64..], [0xaa; 16]);
        assert_eq!(entry(owner, op)?.phase, Phase::Installing);
        assert_eq!(entry(owner, op)?.accepted, None);
        let mut short = [0xaa; 64];
        assert_eq!(class.encode(63, &mut short), Err(Error::Length));
        assert_eq!(short, [0xaa; 64]);
        assert_eq!(sawf::disable(q, id(128)?, 12, &mut out), Ok(12));
        assert_eq!(&out[..12], wire(&[0x49002, 0x040b_0004, 127]));
        Ok(())
    })
}

#[test]
fn invalid_units_or_global_parameters_cannot_silently_change_a_contract() -> Test {
    fixture(|registry, owner, binding, op| {
        let q = qualification()?;
        let original = entry(owner, op)?;
        let not_exact = Qualification {
            units: Units {
                class_rate_bps: nz(3000)?,
                ..q.units
            },
            ..q
        };
        assert_eq!(
            Class::project(not_exact, registry, binding, original, Extras::default()),
            Err(Error::Field)
        );
        for extras in [
            Extras {
                maximum_rate: Some(nz(999)?),
                ..Extras::default()
            },
            Extras {
                lifetime_wire: Some(nz(10_001)?),
                ..Extras::default()
            },
            Extras {
                priority: Some(128),
                ..Extras::default()
            },
            Extras {
                loss: 10_001,
                ..Extras::default()
            },
            Extras {
                disabled_schedulers: 16,
                ..Extras::default()
            },
        ] {
            assert_eq!(
                Class::project(q, registry, binding, original, extras),
                Err(Error::Field)
            );
        }
        let default_class = EntryView {
            delegation: Delegation::Firmware {
                class: id(1)?.shared(),
            },
            ..original
        };
        let default_projection = check(Class::project(
            q,
            registry,
            binding,
            default_class,
            Extras::default(),
        ))?;
        let mut default_bytes = [0; 64];
        check(default_projection.encode(64, &mut default_bytes))?;
        assert_eq!(&default_bytes[8..12], &[0; 4]);
        let class = check(Class::project(
            q,
            registry,
            binding,
            original,
            Extras::default(),
        ))?;
        let mut out = [0xff; 64];
        check(class.encode(64, &mut out))?;
        assert_eq!(
            &out[..64],
            wire(&[
                0x49001,
                0x040a_0038,
                127,
                1000,
                u32::MAX,
                1500,
                10,
                25,
                0,
                u32::MAX,
                5,
                0,
                0,
                0,
                0,
                0
            ])
        );
        assert!(ClassId::new(nz(129)?).is_none());
        Ok(())
    })
}

#[test]
fn class_and_queue_interface_preserve_shared_tids_and_distinguish_missing_report() -> Test {
    fixture(|registry, owner, binding, op| {
        let q = qualification()?;
        let e = entry(owner, op)?;
        let mut out = [0xaa; 12];
        assert_eq!(
            sawf::queue_command(q, registry, binding, e, QueueCommand::Map, 4, &mut out),
            Ok(4)
        );
        assert_eq!(&out[..4], &[0x1c, 127, 42, 0]);
        assert_eq!(out[4..], [0xaa; 8]);
        assert_eq!(
            sawf::queue_command(
                q,
                registry,
                binding,
                e,
                QueueCommand::Report(0xff),
                8,
                &mut out
            ),
            Ok(8)
        );
        assert_eq!(&out[..8], &[0x1e, 0xff, 42, 0, 0, 0, 0, 0]);
        let report = check(Report::parse(&[
            0x2d, 0, 42, 0, 0, 0xff, 0, 0, 5, 127, 0, 0,
        ]))?;
        assert_eq!(
            report.observe(BOOT, q, registry, binding, e),
            Ok(Some(Mapping::Mapped(id(128)?)))
        );
        let missing = check(Report::parse(&[0x2d, 0, 42, 0, 0, 0xff, 0, 0]))?;
        assert_eq!(missing.observe(BOOT, q, registry, binding, e), Ok(None));
        let unmapped = check(Report::parse(&[0x2d, 0, 42, 0, 5, 0xff, 0, 0]))?;
        assert_eq!(
            unmapped.observe(BOOT, q, registry, binding, e),
            Ok(Some(Mapping::Unmapped))
        );
        assert_eq!(entry(owner, op)?.phase, Phase::Installing);
        check(owner.finish_install(op, Install::Accepted(target()?), stamp(100_001)))?;
        let remove = check(owner.remove(op.ticket(), stamp(100_002)))?;
        assert_eq!(
            sawf::queue_command(
                q,
                registry,
                binding,
                entry(owner, remove)?,
                QueueCommand::Unmap,
                4,
                &mut out
            ),
            Ok(4)
        );
        assert_eq!(&out[..4], &[0x1d, 127, 42, 0]);
        Ok(())
    })
}

#[test]
fn relative_ul_update_uses_accepted_not_desired_removal_amount() -> Test {
    fixture(|registry, owner, binding, op| {
        let q = qualification()?;
        let e = entry(owner, op)?;
        let add = check(PeerLatency::project(q, registry, binding, e, Delta::Add))?;
        let mut out = [0xaa; 64];
        assert_eq!(add.encode(52, &mut out), Ok(52));
        // Hand-recovered WMI fields: interval, burst, delay, unused, rate,
        // followed by TID, AC=VI, UL-SCS, add and enable bits.
        assert_eq!(
            &out[..52],
            wire(&[
                0x47002,
                0x03b9_0004,
                1,
                0x0012_0024,
                0x03ba_0020,
                0x3322_1102,
                0x5544,
                10,
                1500,
                25,
                0,
                1000,
                0x0010_1a05
            ])
        );
        assert_eq!(out[52..], [0xaa; 12]);
        assert_eq!(
            PeerLatency::project(q, registry, binding, e, Delta::Subtract),
            Err(Error::Policy)
        );
        let accepted = Contract::new(
            ONE.saturating_add(1_999_999),
            Targets {
                minimum_bps: 2_000_000,
                interval_us: Some(nz(15_000)?),
                burst_bytes: Some(nz(2000)?),
                delay_us: Some(nz(30_000)?),
            },
        )
        .ok_or("accepted")?;
        check(owner.finish_install(op, Install::Accepted(accepted), stamp(100_001)))?;
        let removal = check(owner.remove(op.ticket(), stamp(100_002)))?;
        let sub = check(PeerLatency::project(
            q,
            registry,
            binding,
            entry(owner, removal)?,
            Delta::Subtract,
        ))?;
        check(sub.encode(52, &mut out))?;
        assert_eq!(
            &out[..52],
            wire(&[
                0x47002,
                0x03b9_0004,
                1,
                0x0012_0024,
                0x03ba_0020,
                0x3322_1102,
                0x5544,
                15,
                2000,
                30,
                0,
                2000,
                0x0010_2a05
            ])
        );
        Ok(())
    })
}

#[test]
fn unknown_install_does_not_invent_subtraction_or_accepted_qos() -> Test {
    fixture(|registry, owner, binding, op| {
        let q = qualification()?;
        check(owner.finish_install(op, Install::Unknown, stamp(100_001)))?;
        let removal = check(owner.remove(op.ticket(), stamp(100_002)))?;
        let e = entry(owner, removal)?;
        assert_eq!(e.accepted, None);
        assert_eq!(
            PeerLatency::project(q, registry, binding, e, Delta::Subtract),
            Err(Error::Policy)
        );
        assert_eq!(
            Class::project(q, registry, binding, e, Extras::default()),
            Err(Error::Policy)
        );
        Ok(())
    })
}

#[test]
fn all_commands_require_original_live_peer_and_independent_qualification() -> Test {
    fixture(|registry, owner, binding, op| {
        let q = qualification()?;
        let e = entry(owner, op)?;
        let old_boot = BootIdentity {
            generation: ONE.saturating_add(1),
            ..BOOT
        };
        let report = check(Report::parse(&[0x2d, 0, 42, 0, 5, 127, 0, 0]))?;
        assert_eq!(
            report.observe(old_boot, q, registry, binding, e),
            Err(Error::Identity)
        );
        let foreign = check(Report::parse(&[0x2d, 0, 43, 0, 5, 127, 0, 0]))?;
        assert_eq!(
            foreign.observe(BOOT, q, registry, binding, e),
            Err(Error::Identity)
        );
        let wrong_peer = Binding {
            peer: ONE,
            ..binding
        };
        assert_eq!(
            Class::project(q, registry, wrong_peer, e, Extras::default()),
            Err(Error::Identity)
        );
        assert_eq!(
            Class::project(
                Qualification {
                    classes: false,
                    ..q
                },
                registry,
                binding,
                e,
                Extras::default()
            ),
            Err(Error::Unsupported)
        );
        assert_eq!(
            PeerLatency::project(
                Qualification {
                    peer_latency: false,
                    ..q
                },
                registry,
                binding,
                e,
                Delta::Add
            ),
            Err(Error::Unsupported)
        );
        assert_eq!(
            report.observe(
                BOOT,
                Qualification { queues: false, ..q },
                registry,
                binding,
                e
            ),
            Err(Error::Unsupported)
        );
        assert_eq!(
            Class::project(
                q,
                registry,
                binding,
                EntryView {
                    delegation: Delegation::Host,
                    ..e
                },
                Extras::default()
            ),
            Err(Error::Policy)
        );
        check(registry.begin_delete(binding.route.link))?;
        assert!(Class::project(q, registry, binding, e, Extras::default()).is_err());
        assert!(report.observe(BOOT, q, registry, binding, e).is_err());
        Ok(())
    })
}

#[test]
fn map_reports_reject_invalid_entries_duplicates_and_partial_words() {
    for invalid in [
        vec![],
        vec![0x2d, 0, 42],
        vec![0x2e, 0, 42, 0],
        vec![0x2d, 0, 42, 0, 5, 128, 0, 0],
        vec![0x2d, 0, 42, 0, 8, 1, 0, 0],
        vec![0x2d, 0, 42, 0, 5, 1, 0, 0, 5, 2, 0, 0],
        vec![0x2d, 0, 42, 0, 5],
    ] {
        assert!(Report::parse(&invalid).is_err(), "{invalid:?}");
    }
}

#[test]
fn dynamic_queue_observations_keep_remapped_tid_and_qualified_layout() -> Test {
    use sawf::{DynamicMap, QueueLayout};
    fixture(|registry, owner, binding, op| {
        let q = qualification()?;
        let original = entry(owner, op)?;
        let header = 0x002a_022e;
        // TID 5 host queue, TID 7 firmware queue, group 3.
        let group = check(DynamicMap::parse(
            QueueLayout::Group,
            &wire(&[header, 0x1857]),
        ))?;
        assert_eq!(group.host_queue, 29);
        assert_eq!(group.mapped_tid.get(), 7);
        assert_eq!(group.queue_type, 2);
        // A banked queue: two-bit group 1 and bank 1 encode group 3.
        let banked = check(DynamicMap::parse(
            QueueLayout::Banked,
            &wire(&[header, 0x0557]),
        ))?;
        assert_eq!(banked.host_queue, 29);
        assert_eq!(banked.mapped_tid.get(), 7);
        assert_eq!(
            banked.observe(BOOT, q, registry, binding, original),
            Ok(banked)
        );
        let other_tid = check(DynamicMap::parse(
            QueueLayout::Banked,
            &wire(&[header, 0x0547]),
        ))?;
        assert_eq!(
            other_tid.observe(BOOT, q, registry, binding, original),
            Err(Error::Identity)
        );
        let other_boot = BootIdentity {
            generation: ONE.saturating_add(1),
            ..BOOT
        };
        assert_eq!(
            group.observe(other_boot, q, registry, binding, original),
            Err(Error::Identity)
        );
        // Neither the mapping nor its observation admits the contract.
        assert_eq!(entry(owner, op)?.accepted, None);
        for words in [
            vec![header],
            vec![0x002a_022d, 0x1857],
            vec![0x002a_012e, 0x1857],
            vec![header, 0x1887],
            vec![header, 0x1858],
            vec![header, 0x2057],
        ] {
            assert!(DynamicMap::parse(QueueLayout::Group, &wire(&words)).is_err());
        }
        Ok(())
    })
}
