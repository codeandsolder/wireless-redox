// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    htt::PeerMap,
    peer::{
        Generations, LinkSlot, LinkSpec, MLD_COUNT, Mode, Registry, Resolved, StationSlot,
        WireEvent,
    },
    platform_lifecycle::MAX_DEVICES,
    transport::{BootIdentity, Radio, VifTarget},
    twt_dialog::{
        AcerRadioCommand, Ack, Add, Binding, Command, Dialog, Error, Event, NextTwt, Notification,
        Operation, Parameters, Prepared, Protection, RadioCommand, RadioEvent, RadioPolicy, Role,
    },
    wmi::{Message, Services},
    wmi_assoc::{Association, MAX_BYTES},
    wmi_peer::{Address, Event as PeerEvent, Kind},
};
use wireless_mac80211::{
    telemetry::{Clock, Scope, Stamp},
    twt::{
        Action, Agreement, Announcement, Applied, Authority, Completion, Features, Flow, Key,
        Owner, Recurrence, Schedule, Slot, State,
    },
};

type TestResult<T = ()> = Result<T, String>;
fn checked<T, E: core::fmt::Debug>(r: Result<T, E>) -> TestResult<T> {
    r.map_err(|e| format!("{e:?}"))
}
const fn nz(n: u64) -> NonZeroU64 {
    match NonZeroU64::new(n) {
        Some(n) => n,
        None => NonZeroU64::MIN,
    }
}
const PEER: [u8; 6] = [2, 1, 2, 3, 4, 5];
const DIALOG: Dialog = Dialog {
    vdev: 10,
    peer: PEER,
    id: 0,
};
const START: u64 = 0x1234_5678_9abc_def0;
const ADD: Add = Add {
    interval_us: 8192,
    mantissa: 32,
    duration_us: 1024,
    offset_us: 7,
    flags: 0x200,
    persistence: 0,
    recommendation: 0,
    tolerance: [4096, 16384, 256, 2048],
    tsf: START,
    tail: [0x1122_3344, 0x5566_7788, 0x99aa_bbcc, 0xddee_ff01],
};

#[test]
fn stock_extended_add_golden_and_atomic_failure() {
    // Stock 067 333d4..33514: 88-byte TLV including header.
    let golden = [
        3, 0xe0, 3, 0, 84, 0, 0xd7, 2, 10, 0, 0, 0, 2, 1, 2, 3, 4, 5, 0, 0, 0, 0, 0, 0, 0, 32, 0,
        0, 32, 0, 0, 0, 0, 4, 0, 0, 7, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0,
        64, 0, 0, 0, 1, 0, 0, 0, 8, 0, 0, 0xf0, 0xde, 0xbc, 0x9a, 0x78, 0x56, 0x34, 0x12, 0x44,
        0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55, 0xcc, 0xbb, 0xaa, 0x99, 1, 0xff, 0xee, 0xdd,
    ];
    let mut dst = [0x55; 96];
    for len in 0..92 {
        assert_eq!(
            Command::Add(ADD).encode(DIALOG, &mut dst[..len]),
            Err(Error::Length)
        );
        assert_eq!(dst, [0x55; 96]);
    }
    for bad in [
        Add { mantissa: 0, ..ADD },
        Add {
            interval_us: 8193,
            ..ADD
        },
        Add { mantissa: 3, ..ADD },
        Add {
            duration_us: 1023,
            ..ADD
        },
        Add {
            duration_us: 0,
            ..ADD
        },
        Add {
            duration_us: 8448,
            ..ADD
        },
        Add {
            tolerance: [8193, 16384, 256, 2048],
            ..ADD
        },
        Add { flags: 8, ..ADD },
    ] {
        assert_eq!(
            Command::Add(bad).encode(DIALOG, &mut dst),
            Err(Error::Parameter)
        );
        assert_eq!(dst, [0x55; 96]);
    }
    assert_eq!(Command::Add(ADD).encode(DIALOG, &mut dst), Ok(92));
    assert_eq!(&dst[..92], &golden);
    assert_eq!(&dst[92..], &[0x55; 4]);
}

fn words(bytes: &[u8]) -> Vec<u32> {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .copied()
        .map(u32::from_le_bytes)
        .collect()
}

#[test]
fn other_stock_commands_preserve_extension_words() -> TestResult {
    let mut dst = [0x55; 96];
    for (command, id, header, tail) in [
        (
            Command::Delete {
                persistence: 9,
                broadcast: true,
            },
            0x3e004,
            0x02d8_0018,
            vec![9, 1],
        ),
        (Command::Pause, 0x3e005, 0x02d9_0010, vec![]),
        (
            Command::Resume {
                offset_us: 512,
                size: NextTwt::Bits48,
            },
            0x3e006,
            0x02da_0018,
            vec![512, 2],
        ),
        (Command::Invite([5, 6]), 0x3e007, 0x032b_0018, vec![5, 6]),
        (Command::Remove([7, 8]), 0x3e008, 0x032c_0018, vec![7, 8]),
        (
            Command::Nudge {
                suspend_ms: 123,
                size: NextTwt::Bits64,
                extension: 0xdead_beef,
            },
            0x3e009,
            0x03ac_001c,
            vec![123, 3, 0xdead_beef],
        ),
    ] {
        let len = checked(command.encode(DIALOG, &mut dst))?;
        let mut expected = vec![id, header, 10, 0x0302_0102, 0x0504, 0];
        expected.extend(tail);
        assert_eq!(words(&dst[..len]), expected);
    }
    Ok(())
}

const fn radio_policy() -> RadioPolicy {
    RadioPolicy {
        sta_config_timer_ms: 100,
        mbss_support: true,
        default_slot_size: 102,
        congestion_setup: 3,
        congestion_teardown: 4,
        congestion_critical: 5,
        interference_teardown: 6,
        interference_setup: 7,
        min_stations_setup: 108,
        min_stations_teardown: 109,
        broadcast_multicast_slots: 10,
        min_twt_slots: 111,
        max_twt_stations: 112,
        mode_check_interval: 113,
        add_station_slot_interval: 114,
        remove_station_slot_interval: 115,
    }
}

#[test]
fn radio_commands_encode_named_policy_fields() -> TestResult {
    let mut dst = [0x55; 96];
    let policy = radio_policy();
    let len = checked(
        AcerRadioCommand::Enable {
            policy,
            flags: 0x69,
        }
        .encode(3, &mut dst),
    )?;
    let mut expected = vec![0x3e001, 0x02d5_0048, 3];
    expected.extend([
        100, 1, 102, 3, 4, 5, 6, 7, 108, 109, 10, 111, 112, 113, 114, 115,
    ]);
    expected.push(0x69);
    assert_eq!(words(&dst[..len]), expected);
    let len = checked(
        AcerRadioCommand::Disable {
            flags: 0x18,
            reason: 4,
        }
        .encode(3, &mut dst),
    )?;
    assert_eq!(words(&dst[..len]), [0x3e002, 0x02d6_000c, 3, 0x18, 4]);
    Ok(())
}

#[test]
fn invalid_radio_policy_leaves_destination_unchanged() {
    let policy = radio_policy();
    let mut dst = [0x55; 96];
    for invalid in [
        RadioPolicy {
            congestion_setup: 101,
            ..policy
        },
        RadioPolicy {
            congestion_teardown: 101,
            ..policy
        },
        RadioPolicy {
            congestion_critical: 101,
            ..policy
        },
        RadioPolicy {
            interference_setup: 101,
            ..policy
        },
        RadioPolicy {
            interference_teardown: 101,
            ..policy
        },
        RadioPolicy {
            min_stations_setup: 4097,
            ..policy
        },
        RadioPolicy {
            min_stations_teardown: 4097,
            ..policy
        },
        RadioPolicy {
            broadcast_multicast_slots: 101,
            ..policy
        },
        RadioPolicy {
            min_twt_slots: 1001,
            ..policy
        },
        RadioPolicy {
            max_twt_stations: 1001,
            ..policy
        },
    ] {
        let before = dst;
        assert_eq!(
            AcerRadioCommand::Enable {
                policy: invalid,
                flags: 0
            }
            .encode(3, &mut dst),
            Err(Error::Parameter)
        );
        assert_eq!(dst, before);
    }
}

const FIXED: [u8; 28] = [
    3, 0xe0, 3, 0, 20, 0, 0xdd, 2, 10, 0, 0, 0, 2, 1, 2, 3, 4, 5, 0xa5, 0x5a, 0, 0, 0, 0, 0, 0, 0,
    0,
];
const PARAMETER: [u8; 28] = [
    24, 0, 0x9c, 3, 4, 2, 0, 0, 0, 4, 0, 0, 0, 32, 0, 0, 7, 0, 0, 0, 0xf0, 0xde, 0xbc, 0x9a, 0x78,
    0x56, 0x34, 0x12,
];
fn parse(bytes: &[u8]) -> Result<Event<'_>, Error> {
    Event::parse(Message::parse(bytes).map_err(|_| Error::Wire)?)
}
fn accepted() -> Vec<u8> {
    let mut bytes = FIXED.to_vec();
    bytes.extend([28, 0, 18, 0]);
    bytes.extend(PARAMETER);
    bytes
}
#[test]
fn firmware_events_validate_all_nested_geometry_and_full_tsf() -> TestResult {
    let bytes = accepted();
    let result = checked(parse(&bytes))?;
    assert_eq!(result.dialog, DIALOG);
    assert_eq!(result.peer_padding, [0xa5, 0x5a]);
    assert_eq!(
        result.parameters().collect::<Vec<_>>(),
        [Parameters {
            flags: 0x204,
            duration_us: 1024,
            interval_us: 8192,
            offset_us: 7,
            tsf: START,
        }]
    );
    assert_eq!(checked(parse(&FIXED))?.parameters().count(), 0);
    for len in 0..bytes.len() {
        if len != FIXED.len() {
            assert!(parse(&bytes[..len]).is_err());
        }
    }
    for i in [4, 6, 7, 28, 30, 32, 34] {
        let mut bad = bytes.clone();
        bad[i] ^= 1;
        assert!(parse(&bad).is_err());
    }
    let mut multiple = bytes.clone();
    multiple[28] = 56;
    multiple.extend(PARAMETER);
    assert_eq!(checked(parse(&multiple))?.parameters().count(), 2);
    multiple[62] = 0;
    assert!(parse(&multiple).is_err());
    let mut nudge = FIXED.to_vec();
    nudge[0] = 10;
    nudge[4] = 28;
    nudge[6..8].copy_from_slice(&[0xad, 3]);
    nudge.extend(START.to_le_bytes());
    assert_eq!(checked(parse(&nudge))?.tsf, Some(START));
    assert_eq!(checked(parse(&nudge))?.operation, Operation::Nudge);
    Ok(())
}

#[test]
fn ack_notification_and_radio_completion_have_distinct_ids() -> TestResult {
    let mut ack = FIXED.to_vec();
    ack[0] = 12;
    ack[4] = 24;
    ack[6..8].copy_from_slice(&[0xec, 3]);
    ack[24..28].copy_from_slice(&[3, 0xe0, 3, 0]);
    ack.extend(0x1234_5678_u32.to_le_bytes());
    assert_eq!(
        checked(Ack::parse(checked(Message::parse(&ack))?))?,
        Ack {
            dialog: DIALOG,
            command: 0x3e003,
            status: 0x1234_5678,
        }
    );
    assert!(parse(&ack).is_err());
    let notify = [11, 0xe0, 3, 0, 8, 0, 0xbd, 3, 10, 0, 0, 0, 2, 0, 0, 0];
    assert_eq!(
        checked(Notification::parse(checked(Message::parse(&notify))?))?,
        Notification { vdev: 10, code: 2 }
    );
    for (id, tag, enable) in [(1, 0xdb, true), (2, 0xdc, false)] {
        let event = [id, 0xe0, 3, 0, 8, 0, tag, 2, 3, 0, 0, 0, 7, 0, 0, 0];
        assert_eq!(
            checked(RadioEvent::parse(checked(Message::parse(&event))?))?,
            RadioEvent {
                enable,
                pdev: 3,
                status: 7
            }
        );
    }
    Ok(())
}

const BOOT: BootIdentity = BootIdentity {
    device: nz(1),
    generation: nz(2),
};
const TSF: Clock = Clock {
    domain: nz(3),
    hz: nz(1_000_000),
};
const HOST: Clock = Clock {
    domain: nz(4),
    hz: nz(1_000_000_000),
};
const SUPPORT: Features = Features::INDIVIDUAL
    .union(Features::IMPLICIT)
    .union(Features::ANNOUNCED)
    .union(Features::FIRMWARE)
    .union(Features::TRIGGER)
    .union(Features::TERMINATE)
    .union(Features::PAUSE)
    .union(Features::RESUME)
    .union(Features::NUDGE);
const SCOPE: Scope = Scope {
    device: nz(10),
    radio: nz(11),
    interface: Some(nz(12)),
    link: Some(nz(13)),
    peer: Some(nz(14)),
};
fn agreement() -> TestResult<Agreement> {
    Ok(Agreement {
        schedule: checked(Schedule::new(
            Stamp {
                clock: TSF,
                ticks: START,
            },
            nz(8192),
            nz(1024),
            Recurrence::Implicit,
        ))?,
        owner: Owner::Firmware,
        announcement: Announcement::Announced,
        triggered: true,
        protected: false,
    })
}
fn with_peer(test: impl FnOnce(&mut Registry<'_>, Binding, Services) -> TestResult) -> TestResult {
    let mut generations = Generations::default();
    let mut stations = [StationSlot::default(); 2];
    let mut links = [LinkSlot::default(); 2];
    let mut by_link = [None; 256];
    let mut by_mld = [None; MLD_COUNT];
    let mut boots = [None; MAX_DEVICES];
    boots[0] = Some(BOOT);
    let mut registry = checked(Registry::new(
        &mut generations,
        boots,
        256,
        &mut stations,
        &mut links,
        &mut by_link,
        &mut by_mld,
    ))?;
    let station = checked(registry.create_station(PEER, Mode::Single))?;
    let link = checked(registry.create_link(
        station,
        LinkSpec {
            device: 0,
            pdev: 0,
            hardware_link: 0,
            logical_link: 0,
            ieee_link: 0,
            address: PEER,
            vif: VifTarget {
                radio: Radio {
                    boot: BOOT,
                    firmware_pdev: 0,
                },
                vdev: 10,
                incarnation: nz(12),
            },
        },
    ))?;
    let prepared = checked(registry.prepare_create(link, Kind::Default, &mut [0; 36]))?;
    checked(registry.publication(prepared.ticket()))?.commit();
    checked(registry.map_link(
        0,
        BOOT,
        PeerMap {
            vdev: 10,
            peer: 81,
            address: PEER,
            hardware: None,
        },
    ))?;
    let prepared = checked(registry.prepare_associate(
        link,
        &Association {
            nss: 1,
            new_assoc: true,
            ..Association::default()
        },
        &mut [0; MAX_BYTES],
    ))?;
    checked(registry.publication(prepared.ticket()))?.commit();
    checked(registry.receive(
        BOOT,
        WireEvent::Wmi(PeerEvent::Associated(Address {
            vdev: 10,
            peer: PEER,
        })),
    ))?;
    checked(registry.activate(link))?;
    let route: Resolved = checked(registry.live_link(link))?;
    let binding = checked(Binding::new(
        &registry,
        route,
        SCOPE,
        Role::Requester,
        Protection {
            command_set: true,
            event_set: true,
        },
    ))?;
    // Service-available offset 128, bit 24 is service 152.
    let service = [
        3, 0, 0, 0, 20, 0, 0x2f, 2, 128, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let mut services = Services::default();
    checked(services.service_available(checked(Message::parse(&service))?))?;
    test(&mut registry, binding, services)
}
const fn host(ticks: u64) -> Stamp {
    Stamp { clock: HOST, ticks }
}
fn completion(op: u8, tag: u8, status: u32) -> [u8; 28] {
    let mut result = FIXED;
    result[0] = op;
    result[6] = tag;
    result[24..28].copy_from_slice(&status.to_le_bytes());
    result
}

fn pause_resume(
    owner: &mut Authority<[Slot; 2]>,
    registry: &Registry<'_>,
    services: &Services,
    binding: Binding,
    id: wireless_mac80211::twt::Id,
) -> TestResult {
    let pause = checked(owner.begin(id, Action::Pause, host(2), nz(100)))?;
    let p = checked(Prepared::new(
        owner,
        registry,
        services,
        binding,
        pause.ticket,
        0,
        Command::Pause,
    ))?;
    let failure = completion(5, 0xdf, 11);
    checked(p.complete(
        owner,
        registry,
        BOOT,
        checked(parse(&failure))?,
        Completion::Unknown,
    ))?;
    assert_eq!(owner.view(id).ok_or("missing")?.state, State::Active);
    assert!(
        owner
            .view(id)
            .ok_or("missing")?
            .pending
            .ok_or("missing")?
            .uncertain
    );
    let success = completion(5, 0xdf, 0);
    checked(p.complete(
        owner,
        registry,
        BOOT,
        checked(parse(&success))?,
        Completion::Applied(Applied::Paused),
    ))?;
    let start = Stamp {
        clock: TSF,
        ticks: START + 8192,
    };
    let resume = checked(owner.begin(id, Action::Resume(start), host(3), nz(100)))?;
    let r = checked(Prepared::new(
        owner,
        registry,
        services,
        binding,
        resume.ticket,
        0,
        Command::Resume {
            offset_us: 8192,
            size: NextTwt::Bits64,
        },
    ))?;
    let event = completion(6, 0xe0, 0);
    checked(r.complete(
        owner,
        registry,
        BOOT,
        checked(parse(&event))?,
        Completion::Applied(Applied::Resumed(start)),
    ))?;
    assert_eq!(
        owner.view(id).ok_or("missing")?.agreement.schedule.start(),
        start
    );
    Ok(())
}
fn terminate(
    owner: &mut Authority<[Slot; 2]>,
    registry: &Registry<'_>,
    services: &Services,
    binding: Binding,
    id: wireless_mac80211::twt::Id,
) -> TestResult {
    let term = checked(owner.begin(id, Action::Terminate, host(4), nz(100)))?;
    let t = checked(Prepared::new(
        owner,
        registry,
        services,
        binding,
        term.ticket,
        0,
        Command::Delete {
            persistence: 0,
            broadcast: false,
        },
    ))?;
    let event = completion(4, 0xde, 0);
    checked(t.complete(
        owner,
        registry,
        BOOT,
        checked(parse(&event))?,
        Completion::Applied(Applied::Terminated),
    ))?;
    assert!(owner.view(id).is_none());
    Ok(())
}

fn reject_foreign_and_ambiguous(
    owner: &mut Authority<[Slot; 2]>,
    registry: &Registry<'_>,
    prepared: &Prepared,
    event_bytes: &[u8],
    actual: Applied,
) -> TestResult {
    let event = checked(parse(event_bytes))?;
    assert_eq!(
        prepared.complete(
            owner,
            registry,
            BootIdentity {
                generation: nz(99),
                ..BOOT
            },
            event,
            Completion::Applied(actual)
        ),
        Err(Error::Stale)
    );
    let mut duplicate = event_bytes.to_vec();
    duplicate[28] = 56;
    duplicate.extend(PARAMETER);
    assert_eq!(
        prepared.complete(
            owner,
            registry,
            BOOT,
            checked(parse(&duplicate))?,
            Completion::Applied(actual)
        ),
        Err(Error::Uncertain)
    );
    Ok(())
}

#[test]
fn shared_owner_counteroffer_uncertainty_and_exact_lifetimes() -> TestResult {
    with_peer(|registry, binding, services| {
        let mut owner = checked(Authority::new(nz(20), HOST, [Slot::EMPTY; 2]))?;
        let proposed = agreement()?;
        let pending = checked(owner.setup(
            checked(Key::new(SCOPE, Flow::Individual(5)))?,
            proposed,
            SUPPORT,
            host(1),
            nz(100),
        ))?;
        assert_eq!(
            Prepared::new(
                &owner,
                registry,
                &Services::default(),
                binding,
                pending.ticket,
                0,
                Command::Add(ADD)
            ),
            Err(Error::Unsupported)
        );
        let prepared = checked(Prepared::new(
            &owner,
            registry,
            &services,
            binding,
            pending.ticket,
            0,
            Command::Add(ADD),
        ))?;
        assert_eq!(prepared.dialog(), DIALOG); // IEEE flow 5 is not firmware dialog 0.
        checked(prepared.validate(&owner, registry))?;
        assert_eq!(
            owner.view(pending.ticket.id()).ok_or("missing")?.state,
            State::Negotiating
        );
        checked(prepared.complete(
            &mut owner,
            registry,
            BOOT,
            checked(parse(&FIXED))?,
            Completion::Unknown,
        ))?;
        assert!(
            owner
                .view(pending.ticket.id())
                .ok_or("missing")?
                .pending
                .ok_or("no pending")?
                .uncertain
        );
        assert_eq!(prepared.validate(&owner, registry), Err(Error::Stale));
        let actual = Applied::Setup {
            flow: Flow::Individual(6),
            agreement: proposed,
        };
        let event_bytes = accepted();
        let event = checked(parse(&event_bytes))?;
        reject_foreign_and_ambiguous(&mut owner, registry, &prepared, &event_bytes, actual)?;
        checked(prepared.complete(
            &mut owner,
            registry,
            BOOT,
            event,
            Completion::Applied(actual),
        ))?;
        let view = owner.view(pending.ticket.id()).ok_or("missing")?;
        assert_eq!(view.key.flow(), Flow::Individual(6));
        assert_eq!(view.state, State::Active);
        pause_resume(&mut owner, registry, &services, binding, view.id)?;
        terminate(&mut owner, registry, &services, binding, view.id)?;
        let next = checked(owner.setup(
            checked(Key::new(SCOPE, Flow::Individual(7)))?,
            proposed,
            SUPPORT,
            host(5),
            nz(100),
        ))?;
        assert_eq!(next.ticket.id().storage_index(), view.id.storage_index());
        assert_ne!(next.ticket.id(), view.id);
        assert_eq!(
            prepared.complete(
                &mut owner,
                registry,
                BOOT,
                checked(parse(&event_bytes))?,
                Completion::Applied(actual)
            ),
            Err(Error::Authority(wireless_mac80211::twt::Error::Stale))
        );
        checked(owner.complete(next.ticket, Completion::NoEffect))?;
        Ok(())
    })
}

#[test]
fn deleted_peer_cannot_publish_or_complete_old_dialog() -> TestResult {
    with_peer(|registry, binding, services| {
        let mut owner = checked(Authority::new(nz(20), HOST, [Slot::EMPTY; 1]))?;
        let a = agreement()?;
        let pending = checked(owner.setup(
            checked(Key::new(SCOPE, Flow::Individual(0)))?,
            a,
            SUPPORT,
            host(1),
            nz(100),
        ))?;
        let p = checked(Prepared::new(
            &owner,
            registry,
            &services,
            binding,
            pending.ticket,
            0,
            Command::Add(ADD),
        ))?;
        checked(registry.begin_delete(binding.route().link))?;
        assert_eq!(p.validate(&owner, registry), Err(Error::Stale));
        assert_eq!(
            p.complete(
                &mut owner,
                registry,
                BOOT,
                checked(parse(&accepted()))?,
                Completion::Applied(Applied::Setup {
                    flow: Flow::Individual(0),
                    agreement: a
                })
            ),
            Err(Error::Stale)
        );
        assert_eq!(
            owner.view(pending.ticket.id()).ok_or("missing")?.state,
            State::Negotiating
        );
        Ok(())
    })
}

#[test]
fn reassociation_cannot_revalidate_old_dialog_on_same_firmware_mapping() -> TestResult {
    with_peer(|registry, binding, services| {
        let mut owner = checked(Authority::new(nz(20), HOST, [Slot::EMPTY; 1]))?;
        let agreement = agreement()?;
        let pending = checked(owner.setup(
            checked(Key::new(SCOPE, Flow::Individual(0)))?,
            agreement,
            SUPPORT,
            host(1),
            nz(100),
        ))?;
        let original = checked(Prepared::new(
            &owner,
            registry,
            &services,
            binding,
            pending.ticket,
            0,
            Command::Add(ADD),
        ))?;
        let link = binding.route().link;
        let association = checked(registry.prepare_associate(
            link,
            &Association {
                nss: 1,
                new_assoc: false,
                ..Association::default()
            },
            &mut [0; MAX_BYTES],
        ))?;
        checked(registry.publication(association.ticket()))?.commit();
        assert_eq!(original.validate(&owner, registry), Err(Error::Stale));
        checked(registry.receive(
            BOOT,
            WireEvent::Wmi(PeerEvent::Associated(Address {
                vdev: 10,
                peer: PEER,
            })),
        ))?;
        assert_eq!(checked(registry.live_link(link))?, binding.route());
        assert!(checked(registry.associated(link))?);
        assert_eq!(original.validate(&owner, registry), Err(Error::Stale));
        assert_eq!(
            Prepared::new(
                &owner,
                registry,
                &services,
                binding,
                pending.ticket,
                0,
                Command::Add(ADD)
            ),
            Err(Error::Stale)
        );
        assert_eq!(
            original.complete(
                &mut owner,
                registry,
                BOOT,
                checked(parse(&accepted()))?,
                Completion::Applied(Applied::Setup {
                    flow: Flow::Individual(0),
                    agreement
                }),
            ),
            Err(Error::Stale)
        );
        assert_eq!(
            owner.view(pending.ticket.id()).ok_or("missing")?.state,
            State::Negotiating
        );
        Ok(())
    })
}

#[test]
fn fixed_only_success_needs_independent_evidence_and_rejection_is_explicit() -> TestResult {
    with_peer(|registry, binding, services| {
        let mut owner = checked(Authority::new(nz(20), HOST, [Slot::EMPTY; 2]))?;
        let a = agreement()?;
        let key = checked(Key::new(SCOPE, Flow::Individual(5)))?;
        let p = checked(owner.setup(key, a, SUPPORT, host(1), nz(100)))?;
        let bad_protection = checked(Binding::new(
            registry,
            binding.route(),
            SCOPE,
            Role::Requester,
            Protection {
                command_set: false,
                event_set: false,
            },
        ))?;
        assert_eq!(
            Prepared::new(
                &owner,
                registry,
                &services,
                bad_protection,
                p.ticket,
                0,
                Command::Add(ADD)
            ),
            Err(Error::Parameter)
        );
        let prepared = checked(Prepared::new(
            &owner,
            registry,
            &services,
            binding,
            p.ticket,
            0,
            Command::Add(ADD),
        ))?;
        let failure = completion(3, 0xdd, 7);
        let installed = Applied::Setup {
            flow: key.flow(),
            agreement: a,
        };
        assert_eq!(
            prepared.complete(
                &mut owner,
                registry,
                BOOT,
                checked(parse(&failure))?,
                Completion::Applied(installed)
            ),
            Err(Error::Action)
        );
        checked(prepared.complete(
            &mut owner,
            registry,
            BOOT,
            checked(parse(&failure))?,
            Completion::NoEffect,
        ))?;
        assert!(owner.view(p.ticket.id()).is_none());
        let next = checked(owner.setup(key, a, SUPPORT, host(2), nz(100)))?;
        let prepared = checked(Prepared::new(
            &owner,
            registry,
            &services,
            binding,
            next.ticket,
            0,
            Command::Add(ADD),
        ))?;
        checked(prepared.complete(
            &mut owner,
            registry,
            BOOT,
            checked(parse(&FIXED))?,
            Completion::Applied(installed),
        ))?;
        assert_eq!(
            owner.view(next.ticket.id()).ok_or("missing")?.state,
            State::Active
        );
        Ok(())
    })
}

#[test]
fn wave7_radio_commands_match_deployed_stock_binary_extent_and_words() -> TestResult {
    // Deployed ath12k.ko e748..e844 and e850..e904: the stock
    // allocations are 72 and 8 bytes including the TLV header.
    let policy = RadioPolicy {
        sta_config_timer_ms: 5000,
        mbss_support: false,
        default_slot_size: 10,
        congestion_setup: 50,
        congestion_teardown: 20,
        congestion_critical: 100,
        interference_teardown: 80,
        interference_setup: 50,
        min_stations_setup: 10,
        min_stations_teardown: 2,
        broadcast_multicast_slots: 2,
        min_twt_slots: 2,
        max_twt_stations: 500,
        mode_check_interval: 10000,
        add_station_slot_interval: 1000,
        remove_station_slot_interval: 5000,
    };
    let mut dst = [0x55; 92];
    let enable = RadioCommand::Enable(policy);
    for extent in 0..76 {
        assert_eq!(enable.encode(42, &mut dst[..extent]), Err(Error::Length));
        assert_eq!(dst, [0x55; 92]);
    }
    let bytes = checked(enable.encode(42, &mut dst))?;
    assert_eq!(bytes, 76);
    assert_eq!(
        words(&dst[..bytes]),
        [
            0x3e001,
            0x02d5_0044,
            42,
            5000,
            0,
            10,
            50,
            20,
            100,
            80,
            50,
            10,
            2,
            2,
            2,
            500,
            10000,
            1000,
            5000,
        ]
    );
    assert_eq!(&dst[bytes..], &[0x55; 16]);
    dst.fill(0x55);
    for extent in 0..12 {
        assert_eq!(
            RadioCommand::Disable.encode(42, &mut dst[..extent]),
            Err(Error::Length)
        );
        assert_eq!(dst, [0x55; 92]);
    }
    let bytes = checked(RadioCommand::Disable.encode(42, &mut dst))?;
    assert_eq!(words(&dst[..bytes]), [0x3e002, 0x02d6_0004, 42]);
    assert_eq!(&dst[bytes..], &[0x55; 80]);
    Ok(())
}
