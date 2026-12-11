// SPDX-License-Identifier: GPL-2.0-only

use core::num::NonZeroU64;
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
use wireless_mac80211::service_policy::{
    Contract, Delegation, EntryView, Install, Operation, Phase, Targets,
};

#[path = "support/sawf.rs"]
mod sawf_fixture;
use sawf_fixture::{
    Owner, admit, class_table, entry, id, nz, qualification, request, stamp, target,
};

type Test<T = ()> = Result<T, String>;
const ONE: NonZeroU64 = NonZeroU64::MIN;
const BOOT: BootIdentity = BootIdentity {
    device: ONE,
    generation: ONE,
};
const MAC: [u8; 6] = [2, 0x11, 0x22, 0x33, 0x44, 0x55];

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Test<T> {
    r.map_err(|e| format!("{e:?}"))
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
    let binding = bind_peer(&mut registry, MAC, 42, ONE.saturating_add(57))?;
    let (mut owner, install) = admit(binding)?;
    test(&mut registry, &mut owner, binding, install)
}

fn bind_peer(
    registry: &mut Registry<'_>,
    address: [u8; 6],
    firmware_peer: u16,
    incarnation: NonZeroU64,
) -> Test<Binding> {
    let station = check(registry.create_station(address, Mode::Single))?;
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
            address,
        },
    ))?;
    let create = check(registry.prepare_create(link, Kind::Default, &mut [0; 36]))?;
    check(registry.publication(create.ticket()))?.commit();
    check(registry.map_link(
        0,
        BOOT,
        PeerMap {
            vdev: 10,
            address,
            peer: firmware_peer,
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
            peer: address,
        })),
    ))?;
    check(registry.activate(link))?;
    Ok(Binding {
        route: check(registry.live_link(link))?,
        interface: vif.incarnation,
        peer: incarnation,
    })
}
fn wire(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|x| x.to_le_bytes()).collect()
}
#[test]
fn actual_class_projection_uses_class_index_and_exact_targets_without_rate_boost() -> Test {
    fixture(|registry, owner, binding, op| {
        let q = qualification(BOOT)?;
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
        let q = qualification(BOOT)?;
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
        let q = qualification(BOOT)?;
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
        let q = qualification(BOOT)?;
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
        let q = qualification(BOOT)?;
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
        let q = qualification(BOOT)?;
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
        let q = qualification(BOOT)?;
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

#[test]
fn soc_global_classes_share_exact_configuration_and_disable_only_after_last_consumer() -> Test {
    use sawf::class_owner::{Action, Error, Outcome};
    fixture(|registry, owner, first, install| {
        let second = bind_peer(
            registry,
            [2, 0x11, 0x22, 0x33, 0x44, 0x56],
            43,
            ONE.saturating_add(58),
        )?;
        let install_b = request(owner, second)?;
        let mut table = class_table(ONE, BOOT)?;
        let a = check(table.attach(registry, first, entry(owner, install)?, Extras::default()))?;
        assert_eq!(
            table.attach(registry, first, entry(owner, install)?, Extras::default()),
            Err(Error::Busy)
        );
        assert_eq!(
            table.attach(
                registry,
                second,
                entry(owner, install_b)?,
                Extras {
                    priority: Some(5),
                    ..Extras::default()
                }
            ),
            Err(Error::Conflict)
        );
        let b = check(table.attach(
            registry,
            second,
            entry(owner, install_b)?,
            Extras::default(),
        ))?;
        let mut bytes = [0xaa; 64];
        assert_eq!(
            table.prepare(a.class(), 63, &mut bytes),
            Err(Error::Projection(sawf::Error::Length))
        );
        assert_eq!(bytes, [0xaa; 64]);
        let create = check(table.prepare(a.class(), bytes.len(), &mut bytes))?.ok_or("create")?;
        assert_eq!(create.action(), Action::Create);
        assert_eq!(&bytes[..12], wire(&[0x49001, 0x040a_0038, 127]));
        assert_eq!(table.submitted(a), Ok(false));
        assert_eq!(table.submitted(b), Ok(false));
        assert_eq!(
            table.prepare(a.class(), bytes.len(), &mut bytes),
            Err(Error::Busy)
        );
        check(table.finish(create, Outcome::NotSubmitted))?;
        let retry = check(table.prepare(a.class(), bytes.len(), &mut bytes))?.ok_or("retry")?;
        assert_ne!(retry, create);
        assert_eq!(
            table.finish(create, Outcome::Submitted),
            Err(Error::Identity)
        );
        check(table.finish(retry, Outcome::Submitted))?;
        assert_eq!(table.submitted(a), Ok(true));
        assert_eq!(table.submitted(b), Ok(true));
        // A doorbell is not shared admission or actual firmware acceptance.
        assert_eq!(entry(owner, install)?.accepted, None);
        assert_eq!(entry(owner, install_b)?.accepted, None);
        assert_eq!(table.prepare(a.class(), bytes.len(), &mut bytes), Ok(None));
        check(table.retire_consumer(a))?;
        assert_eq!(table.retire_consumer(a), Err(Error::Identity));
        assert_eq!(table.prepare(b.class(), bytes.len(), &mut bytes), Ok(None));
        check(table.retire_consumer(b))?;
        let disable = check(table.prepare(b.class(), bytes.len(), &mut bytes))?.ok_or("disable")?;
        assert_eq!(disable.action(), Action::Disable);
        assert_eq!(&bytes[..12], wire(&[0x49002, 0x040b_0004, 127]));
        assert_eq!(
            table.attach(
                registry,
                second,
                entry(owner, install_b)?,
                Extras::default()
            ),
            Err(Error::Busy)
        );
        check(table.finish(disable, Outcome::NotSubmitted))?;
        let disable_retry =
            check(table.prepare(b.class(), bytes.len(), &mut bytes))?.ok_or("disable retry")?;
        check(table.finish(disable_retry, Outcome::Submitted))?;
        assert_eq!(table.prepare(b.class(), bytes.len(), &mut bytes), Ok(None));
        let c = check(table.attach(
            registry,
            second,
            entry(owner, install_b)?,
            Extras {
                priority: Some(5),
                ..Extras::default()
            },
        ))?;
        assert_ne!(c, b);
        assert_eq!(table.submitted(c), Ok(false));
        Ok(())
    })
}

#[test]
fn last_consumer_cancellation_cannot_publish_obsolete_create_or_reuse_foreign_ticket() -> Test {
    use sawf::class_owner::{Error, Outcome};
    fixture(|registry, owner, binding, install| {
        let mut table = class_table(ONE, BOOT)?;
        let mut foreign = class_table(ONE.saturating_add(1), BOOT)?;
        let original = entry(owner, install)?;
        let a = check(table.attach(registry, binding, original, Extras::default()))?;
        let b = check(foreign.attach(registry, binding, original, Extras::default()))?;
        let mut out = [0; 64];
        let ticket = check(table.prepare(a.class(), out.len(), &mut out))?.ok_or("create")?;
        let other =
            check(foreign.prepare(b.class(), out.len(), &mut out))?.ok_or("foreign create")?;
        assert_eq!(table.validate(other), Err(Error::Identity));
        assert_eq!(table.retire_consumer(b), Err(Error::Identity));
        check(table.retire_consumer(a))?;
        assert_eq!(table.validate(ticket), Err(Error::Busy));
        assert_eq!(table.finish(ticket, Outcome::Submitted), Err(Error::Busy));
        check(table.finish(ticket, Outcome::NotSubmitted))?;
        assert_eq!(table.prepare(a.class(), out.len(), &mut out), Ok(None));
        check(foreign.validate(other))?;
        Ok(())
    })
}

#[test]
fn uncertain_class_publication_prevents_replay_or_retirement_until_original_fence() -> Test {
    use sawf::class_owner::{Error, Outcome};
    fixture(|registry, owner, binding, install| {
        let mut table = class_table(ONE, BOOT)?;
        let original = entry(owner, install)?;
        let consumer = check(table.attach(registry, binding, original, Extras::default()))?;
        let mut out = [0; 64];
        let ticket =
            check(table.prepare(consumer.class(), out.len(), &mut out))?.ok_or("create")?;
        check(table.finish(ticket, Outcome::Unknown))?;
        assert_eq!(table.submitted(consumer), Err(Error::Closed));
        assert_eq!(
            table.attach(registry, binding, original, Extras::default()),
            Err(Error::Closed)
        );
        assert_eq!(
            table.prepare(consumer.class(), out.len(), &mut out),
            Err(Error::Closed)
        );
        assert_eq!(table.retire_consumer(consumer), Err(Error::Closed));
        assert_eq!(table.finish(ticket, Outcome::Submitted), Err(Error::Closed));
        Ok(())
    })
}

#[test]
fn ext2_queue_types_preserve_original_index_type_and_reserved_fields() -> Test {
    use sawf::QueueTypes;
    use wireless_ath12k::wmi::{Tag, Tlv};

    let mut bytes = Vec::new();
    for index in 0..=u8::MAX {
        bytes.extend([4, 0, 0xfa, 3, index, index ^ 0x55, 0xa5, 0x5a]);
    }
    let table = check(QueueTypes::parse(Tlv {
        tag: Tag::ARRAY_STRUCT,
        value: &bytes,
    }))?;
    assert_eq!(table.records().as_flattened(), bytes);
    for index in 0..=u8::MAX {
        assert_eq!(table.queue_type(index), Some(index ^ 0x55));
    }
    for (offset, value) in [(0, 8), (2, 0xf9), (12, 0)] {
        let mut malformed = bytes.clone();
        malformed[offset] = value;
        assert!(
            QueueTypes::parse(Tlv {
                tag: Tag::ARRAY_STRUCT,
                value: &malformed,
            })
            .is_err()
        );
    }
    assert!(
        QueueTypes::parse(Tlv {
            tag: Tag::ARRAY_STRUCT,
            value: &bytes[..63],
        })
        .is_err()
    );
    assert!(
        QueueTypes::parse(Tlv {
            tag: Tag::ARRAY_BYTE,
            value: &bytes[..64],
        })
        .is_err()
    );
    let short = check(QueueTypes::parse(Tlv {
        tag: Tag::ARRAY_STRUCT,
        value: &bytes[..64],
    }))?;
    assert_eq!(short.queue_type(7), Some(7 ^ 0x55));
    assert_eq!(short.queue_type(8), None);
    bytes.extend([4, 0, 0xfa, 3, 0, 0, 0, 0]);
    assert!(
        QueueTypes::parse(Tlv {
            tag: Tag::ARRAY_STRUCT,
            value: &bytes,
        })
        .is_err()
    );
    Ok(())
}

#[test]
fn ext2_queue_types_use_the_qualified_position_not_another_array() -> Test {
    use sawf::QueueTypes;
    use wireless_ath12k::{
        wmi::{Message, MessageId, Tag},
        wmi_startup::Extension2,
    };

    let mut message = MessageId::SERVICE_READY_EXT2.get().to_le_bytes().to_vec();
    let append = |message: &mut Vec<u8>, tag: Tag, value: &[u8]| -> Test {
        message.extend(check(u16::try_from(value.len()))?.to_le_bytes());
        message.extend(tag.0.to_le_bytes());
        message.extend(value);
        Ok(())
    };
    append(&mut message, Tag::SERVICE_READY_EXT2, &[0; 52])?;
    for _ in 1..=4 {
        append(&mut message, Tag::ARRAY_STRUCT, &[])?;
    }
    append(&mut message, Tag(0x222), &[])?;
    for _ in 6..=7 {
        append(&mut message, Tag::ARRAY_STRUCT, &[])?;
    }
    let extension = check(Extension2::parse(check(Message::parse(&message))?))?;
    assert_eq!(check(QueueTypes::from_stock_ext2(extension))?, None);

    let mut records = Vec::new();
    for index in 0..8 {
        records.extend([4, 0, 0xfa, 3, index, 7 - index, 0x12, 0x34]);
    }
    let mut empty = message.clone();
    append(&mut empty, Tag::ARRAY_STRUCT, &[])?;
    let extension = check(Extension2::parse(check(Message::parse(&empty))?))?;
    assert_eq!(check(QueueTypes::from_stock_ext2(extension))?, None);
    let mut wrong = message.clone();
    append(&mut wrong, Tag::ARRAY_STRUCT, &[4, 0, 0xf9, 3, 0, 1, 0, 0])?;
    append(&mut wrong, Tag::ARRAY_STRUCT, &records)?;
    let extension = check(Extension2::parse(check(Message::parse(&wrong))?))?;
    assert!(QueueTypes::from_stock_ext2(extension).is_err());

    append(&mut message, Tag::ARRAY_STRUCT, &records)?;
    append(
        &mut message,
        Tag::ARRAY_STRUCT,
        &[4, 0, 0xf9, 3, 0, 1, 0, 0],
    )?;
    let extension = check(Extension2::parse(check(Message::parse(&message))?))?;
    let table = check(QueueTypes::from_stock_ext2(extension))?.ok_or("missing queue types")?;
    assert_eq!(table.records().as_flattened(), records);
    assert_eq!(table.queue_type(0), Some(7));
    assert_eq!(table.queue_type(7), Some(0));
    assert_eq!(table.queue_type(8), None);
    Ok(())
}
