// SPDX-License-Identifier: GPL-2.0-only
//! Independent MT7925 TWT wire and original-owner lifecycle checks.

use core::num::{NonZeroU8, NonZeroU64};
use wireless_mac80211::{
    telemetry::{Clock, Scope, Stamp},
    twt::{
        self, Action, Applied, Authority, Completion, Features, Flow, Key, Owner, Slot, State, wire,
    },
};
use wireless_mt7925::{
    control::{self, BasicBss, Bss, BssState, Connection, Plan, Selectors},
    mcu::{self, Command},
    session::Epoch,
    station::{Operation, Outcome, Registry},
    status::Station,
    twt_dialog::{self, Binding, Control, Diagnostic, Error, Record, Target},
};

type TestResult<T = ()> = Result<T, String>;

fn checked<T, E: core::fmt::Debug>(result: Result<T, E>) -> TestResult<T> {
    result.map_err(|error| format!("{error:?}"))
}

const fn nz(value: u64) -> NonZeroU64 {
    match NonZeroU64::new(value) {
        Some(value) => value,
        None => NonZeroU64::MIN,
    }
}

const TSF: Clock = Clock {
    domain: nz(1),
    hz: nz(1_000_000),
};
const HOST: Clock = Clock {
    domain: nz(2),
    hz: nz(1_000_000_000),
};
const EPOCH: Epoch = Epoch {
    device: nz(3),
    generation: nz(4),
};
const SCOPE: Scope = Scope {
    device: nz(10),
    radio: nz(11),
    interface: Some(nz(12)),
    link: Some(nz(13)),
    peer: Some(nz(14)),
};
const BASE: Features = Features::INDIVIDUAL
    .union(Features::IMPLICIT)
    .union(Features::ANNOUNCED)
    .union(Features::FIRMWARE)
    .union(Features::TERMINATE);
const SUPPORT: Features = BASE
    .union(Features::UNANNOUNCED)
    .union(Features::PROTECTED)
    .union(Features::TRIGGER)
    .union(Features::PAUSE);
const SELECTORS: Selectors = Selectors {
    own_mac: 5,
    radio: Some(0),
    wmm: 0,
    firmware_link: 0,
};
const MAC: [u8; 6] = [2, 1, 2, 3, 4, 5];
const TOKEN: NonZeroU8 = NonZeroU8::MIN;
const TSF_TARGET: u64 = 0xfedc_ba98_7654_3210;

fn response(
    flow: u8,
    flags: u16,
    control: u8,
    duration: u8,
    mantissa: u16,
    exponent: u8,
) -> TestResult<wire::Setup> {
    Ok(wire::Setup {
        token: TOKEN.get(),
        individual: checked(wire::Individual::new(
            control,
            wire::RequestType::from_raw(
                0x28 | (u16::from(flow) << 7) | (u16::from(exponent) << 10) | flags,
            ),
            TSF_TARGET,
            duration,
            mantissa,
            0,
        ))?,
    })
}

fn install_interface(
    registry: &mut Registry,
    connection: Connection,
    state: BssState,
) -> TestResult<Station> {
    let station = checked(registry.reserve_interface())?;
    let ticket = checked(registry.begin(station, Operation::Install))?;
    let target = checked(registry.target(ticket))?;
    let mut dev = [0; 16];
    let mut bss = [0; 64];
    let mut writer = checked(Bss::new(target, SELECTORS, &mut bss))?;
    checked(writer.basic(
        registry,
        BasicBss {
            connection,
            state,
            broadcast: station,
            station,
            bssid: MAC,
            beacon_interval: 100,
            dtim_period: 2,
            phy_mode: [3, 4],
            non_ht_phy: 1,
        },
    ))?;
    let requests = [
        checked(control::device(target, SELECTORS, MAC, true, &mut dev))?,
        checked(writer.finish())?,
    ];
    let plan = checked(Plan::new(registry, ticket, &requests))?;
    // Explicit synthetic firmware acceptance, not a physical test.
    checked(plan.complete(registry, Outcome::Accepted))?;
    checked(registry.activate(station))?;
    Ok(station)
}

fn install_peer(
    registry: &mut Registry,
    interface: Station,
    identity: NonZeroU64,
    link: u8,
    lifetime: NonZeroU64,
) -> TestResult<Station> {
    let station = checked(registry.reserve_peer(interface, identity, link, lifetime))?;
    let ticket = checked(registry.begin(station, Operation::Install))?;
    checked(registry.complete(ticket, Outcome::Accepted))?;
    checked(registry.activate(station))?;
    Ok(station)
}

fn fixture() -> TestResult<(Registry, Station, Station, Authority<[Slot; 4]>)> {
    let mut registry = Registry::new(EPOCH);
    let interface = install_interface(
        &mut registry,
        Connection::InfrastructureStation,
        BssState::Connected,
    )?;
    let peer = install_peer(&mut registry, interface, nz(14), 0, nz(13))?;
    let authority = checked(Authority::new(nz(100), HOST, [Slot::EMPTY; 4]))?;
    Ok((registry, interface, peer, authority))
}

fn setup(
    authority: &mut Authority<[Slot; 4]>,
    scope: Scope,
    flow: u8,
    support: Features,
) -> TestResult<twt::Pending> {
    let agreement = checked(
        response(flow, 0, 0, 4, 0x1234, 3)?
            .individual
            .accepted(TSF, Owner::Firmware),
    )?;
    checked(authority.setup(
        checked(Key::new(scope, Flow::Individual(flow)))?,
        agreement,
        support,
        Stamp {
            clock: HOST,
            ticks: 10,
        },
        nz(100),
    ))
}

#[test]
fn actual_unified_layout_golden_vector() -> TestResult {
    // Independent field placement from the Windows unified encoder;
    // not generated by the Rust codec or by its decoder.
    let target = checked(Target::new(15, 3, 63, 7, 13))?;
    let individual = response(7, 0x8010, 0, 0x34, 0x4567, 19)?.individual;
    let record = checked(target.encode_add(individual, TSF))?;
    let expected = [
        3, 0, 0, 0, 0, 0, 32, 0, 15, 0, 63, 7, 13, 0, 0x34, 3, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba,
        0xdc, 0xfe, 0x67, 0x45, 19, 0, 7, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert_eq!(record.bytes(), &expected);
    assert_eq!(checked(Record::decode(&expected))?, record);
    assert_eq!(record.target_tsf(), TSF_TARGET);
    assert_eq!(record.peer_selector(), 13);
    assert_eq!(record.control(), Control::Add);
    assert_eq!(
        twt_dialog::COMMAND,
        Command::Unified {
            id: 0x14,
            operation: mcu::Operation::Set
        }
    );
    let delete = target.encode_delete();
    assert_eq!(
        delete.bytes(),
        &[
            3, 0, 0, 0, 0, 0, 32, 0, 15, 2, 63, 7, 13, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0,
        ]
    );
    Ok(())
}

#[test]
fn independent_control_bits_and_exact_duration_conversion() -> TestResult {
    for flow in 0..8 {
        for table in 0..16 {
            for trigger in [false, true] {
                for announced in [false, true] {
                    for protected in [false, true] {
                        let flags = (if trigger { 0x10 } else { 0 })
                            | (if announced { 0 } else { 0x40 })
                            | (if protected { 0x8000 } else { 0 });
                        let target = checked(Target::new(table, 1, 5, flow, 2))?;
                        let record = checked(target.encode_add(
                            response(flow, flags, 0x20, 63, 1000, 10)?.individual,
                            TSF,
                        ))?;
                        let bitmap = match (trigger, announced, protected) {
                            (false, false, false) => 0,
                            (true, false, false) => 1,
                            (false, true, false) => 2,
                            (true, true, false) => 3,
                            (false, false, true) => 4,
                            (true, false, true) => 5,
                            (false, true, true) => 6,
                            (true, true, true) => 7,
                        };
                        assert_eq!(record.bytes()[28], bitmap);
                        assert_eq!(record.bytes()[14], 252);
                        assert_eq!(&record.bytes()[8..14], &[table, 0, 5, flow, 2, 0]);
                        assert_eq!(&record.bytes()[24..28], &[0xe8, 3, 10, 0]);
                    }
                }
            }
        }
    }
    let target = checked(Target::new(0, 0, 0, 0, 1))?;
    assert_eq!(
        target.encode_add(response(0, 0, 0x20, 64, 1000, 10)?.individual, TSF),
        Err(Error::Unsupported)
    );
    assert_eq!(
        checked(target.encode_add(response(0, 0, 0, 255, 1000, 10)?.individual, TSF))?.bytes()[14],
        255
    );
    Ok(())
}

#[test]
fn reject_invalid_wire_and_retain_unknown_diagnostics() -> TestResult {
    let mut bytes = *checked(Target::new(1, 2, 3, 4, 5))?.encode_delete().bytes();
    for len in 0..bytes.len() {
        assert_eq!(Record::decode(&bytes[..len]), Err(Error::Wire));
    }
    for index in [4, 5, 6, 7, 15] {
        let mut malformed = bytes;
        malformed[index] ^= 0x80;
        assert_eq!(Record::decode(&malformed), Err(Error::Wire));
    }
    for (code, expected) in [
        (1, Control::Other(1)),
        (2, Control::Delete),
        (3, Control::PeerTeardown),
        (4, Control::Reset),
        (5, Control::Other(5)),
        (255, Control::Other(255)),
    ] {
        bytes[9] = code;
        bytes[29] = 0xab;
        bytes[35] = 0xcd;
        let record = checked(Record::decode(&bytes))?;
        assert_eq!(record.control(), expected);
        assert_eq!(record.bytes(), &bytes);
    }
    for selectors in [
        (16, 0, 0, 0, 1),
        (0, 4, 0, 0, 1),
        (0, 0, 64, 0, 1),
        (0, 0, 0, 8, 1),
        (0, 0, 0, 0, 0),
        (0, 0, 0, 0, 14),
    ] {
        let (table, bss, mac, flow, wcid) = selectors;
        assert_eq!(Target::new(table, bss, mac, flow, wcid), Err(Error::Target));
    }
    Ok(())
}

#[test]
fn nonacceptance_and_unrepresentable_schedule_never_encode() -> TestResult {
    let target = checked(Target::new(0, 0, 0, 0, 1))?;
    let original = response(0, 0, 0, 4, 1000, 10)?.individual;
    for command in [0, 1, 2, 3, 5, 6, 7] {
        let mut value = original;
        value.request = wire::RequestType::from_raw(0x20 | (command << 1));
        assert_eq!(
            target.encode_add(value, TSF),
            Err(Error::Negotiation(twt::Error::State))
        );
    }
    let mut explicit = original;
    explicit.request = wire::RequestType::from_raw(8 | (10 << 10));
    assert_eq!(target.encode_add(explicit, TSF), Err(Error::Unsupported));
    assert_eq!(
        target.encode_add(response(1, 0, 0, 4, 1000, 10)?.individual, TSF),
        Err(Error::Target)
    );
    assert!(
        target
            .encode_add(response(0, 0, 0, 0, 1000, 10)?.individual, TSF)
            .is_err()
    );
    assert!(
        target
            .encode_add(response(0, 0, 0, 4, 1, 0)?.individual, TSF)
            .is_err()
    );
    assert!(target.encode_add(original, HOST).is_err());
    Ok(())
}

#[test]
fn setup_counteroffer_and_delete_preserve_original_authority() -> TestResult {
    let (registry, _, peer, mut authority) = fixture()?;
    let pending = setup(&mut authority, SCOPE, 1, SUPPORT)?;
    let id = pending.ticket.id();
    let binding = checked(Binding::new(&authority, id, &registry, peer, SCOPE))?;
    let accepted = response(3, 0x8010, 0x20, 3, 0x4567, 4)?;
    let mut wrong = accepted;
    wrong.token = 2;
    assert_eq!(
        binding.prepare_setup(&authority, &registry, pending.ticket, TOKEN, wrong),
        Err(Error::Action)
    );
    let before = authority.view(id);
    let prepared =
        checked(binding.prepare_setup(&authority, &registry, pending.ticket, TOKEN, accepted))?;
    assert_eq!(authority.view(id), before);
    assert_eq!(prepared.ticket(), pending.ticket);
    assert_eq!(
        &prepared.record().bytes()[8..16],
        &[0, 0, 5, 3, 1, 0, 12, 0]
    );
    checked(prepared.validate(&authority, &registry))?;
    let candidate = prepared
        .candidate()
        .ok_or("missing prospective setup result")?;
    // Independent synthetic installed evidence deliberately separate from encoding.
    checked(authority.complete(pending.ticket, Completion::Applied(candidate)))?;
    let active = authority.view(id).ok_or("agreement lost")?;
    assert_eq!(active.state, State::Active);
    assert_eq!(active.key.flow(), Flow::Individual(3));
    assert!(prepared.validate(&authority, &registry).is_err());
    let terminate = checked(authority.begin(
        id,
        Action::Terminate,
        Stamp {
            clock: HOST,
            ticks: 20,
        },
        nz(100),
    ))?;
    let remove = checked(binding.prepare_delete(&authority, &registry, terminate.ticket))?;
    assert_eq!(remove.candidate(), None);
    assert_eq!(&remove.record().bytes()[8..16], &[0, 2, 5, 3, 1, 0, 0, 0]);
    assert_eq!(
        authority.view(id).ok_or("premature deletion")?.state,
        State::Active
    );
    checked(authority.complete(terminate.ticket, Completion::Unknown))?;
    assert!(remove.validate(&authority, &registry).is_err());
    assert!(authority.view(id).is_some());
    checked(authority.complete(terminate.ticket, Completion::Applied(Applied::Terminated)))?;
    assert!(authority.view(id).is_none());
    Ok(())
}

#[test]
fn unsupported_or_conflicting_peer_counteroffer_never_prepares_command() -> TestResult {
    let (registry, _, peer, mut authority) = fixture()?;
    let pending = setup(&mut authority, SCOPE, 1, BASE)?;
    let id = pending.ticket.id();
    let binding = checked(Binding::new(&authority, id, &registry, peer, SCOPE))?;
    let before = authority.view(id);
    for flags in [0x10, 0x40, 0x8000] {
        assert_eq!(
            binding.prepare_setup(
                &authority,
                &registry,
                pending.ticket,
                TOKEN,
                response(1, flags, 0, 4, 1000, 10)?
            ),
            Err(Error::Negotiation(twt::Error::Unsupported))
        );
    }
    assert_eq!(authority.view(id), before);
    let other = setup(&mut authority, SCOPE, 3, SUPPORT)?;
    assert_eq!(
        binding.prepare_setup(
            &authority,
            &registry,
            pending.ticket,
            TOKEN,
            response(3, 0, 0, 4, 1000, 10)?
        ),
        Err(Error::Conflict)
    );
    assert_eq!(authority.view(id), before);
    let p = checked(binding.prepare_setup(
        &authority,
        &registry,
        pending.ticket,
        TOKEN,
        response(2, 0, 0, 4, 1000, 10)?,
    ))?;
    // A competing negotiation reserves the flow after the first preparation.
    let later = setup(&mut authority, SCOPE, 2, SUPPORT)?;
    assert_eq!(
        p.validate(&authority, &registry),
        Err(Error::Negotiation(twt::Error::Busy))
    );
    checked(authority.complete(other.ticket, Completion::NoEffect))?;
    checked(authority.complete(later.ticket, Completion::NoEffect))?;
    checked(p.validate(&authority, &registry))?;
    Ok(())
}

#[test]
fn stale_peer_activation_and_wrong_scope_are_rejected() -> TestResult {
    let (mut registry, interface, peer, mut authority) = fixture()?;
    let pending = setup(&mut authority, SCOPE, 1, SUPPORT)?;
    let id = pending.ticket.id();
    let other_peer = install_peer(&mut registry, interface, nz(15), 0, nz(16))?;
    assert!(Binding::new(&authority, id, &registry, other_peer, SCOPE).is_err());
    assert!(
        Binding::new(
            &authority,
            id,
            &registry,
            peer,
            Scope {
                link: Some(peer.incarnation),
                ..SCOPE
            },
        )
        .is_err()
    );
    assert!(
        Binding::new(
            &authority,
            id,
            &registry,
            peer,
            Scope {
                link: None,
                ..SCOPE
            }
        )
        .is_err()
    );
    let binding = checked(Binding::new(&authority, id, &registry, peer, SCOPE))?;
    let accepted = response(1, 0, 0, 4, 1000, 10)?;
    let prepared =
        checked(binding.prepare_setup(&authority, &registry, pending.ticket, TOKEN, accepted))?;
    checked(registry.close(peer))?;
    assert_eq!(prepared.validate(&authority, &registry), Err(Error::Stale));
    checked(registry.cancel_close(peer))?;
    checked(registry.activate(peer))?;
    assert_eq!(prepared.validate(&authority, &registry), Err(Error::Stale));
    assert_eq!(
        binding.prepare_setup(&authority, &registry, pending.ticket, TOKEN, accepted),
        Err(Error::Stale)
    );
    Ok(())
}

#[test]
fn only_connected_station_role_qualifies_and_diagnostic_flags_are_raw() -> TestResult {
    for (role, state) in [
        (Connection::InfrastructureStation, BssState::Disconnected),
        (Connection::InfrastructureAp, BssState::Connected),
    ] {
        let mut registry = Registry::new(EPOCH);
        let interface = install_interface(&mut registry, role, state)?;
        let peer = install_peer(&mut registry, interface, nz(14), 0, nz(13))?;
        let mut authority = checked(Authority::new(nz(100), HOST, [Slot::EMPTY; 4]))?;
        let p = setup(&mut authority, SCOPE, 1, SUPPORT)?;
        assert!(Binding::new(&authority, p.ticket.id(), &registry, peer, SCOPE).is_err());
    }
    // Both archived idle captures have this exact BSS 0 entry.
    let idle = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x67, 0x45, 0x23, 1, 0, 0, 0, 0, 0, 0,
        0xef, 0, 8, 0x10, 0x23, 2, 0x26, 0xbe, 9, 0xe0, 0xff, 0xff, 0, 0xff,
    ];
    let mut table = [0; 160];
    table[..40].copy_from_slice(&idle);
    let entry = checked(Diagnostic::decode(&table, 0))?;
    assert_eq!(entry.bytes(), &idle);
    assert_eq!(entry.agreement_flag(), 0);
    assert_eq!(entry.flow_ids(), [255, 255]);
    assert_eq!(entry.flow_count(), 0);
    table[121] = 0x9a;
    table[156..160].copy_from_slice(&[7, 1, 2, 0x67]);
    let other = checked(Diagnostic::decode(&table, 3))?;
    assert_eq!(other.agreement_flag(), 0x9a);
    assert_eq!(other.flow_ids(), [7, 1]);
    assert_eq!(other.flow_count(), 2);
    assert_eq!(Diagnostic::decode(&table, 4), Err(Error::Wire));
    assert_eq!(Diagnostic::decode(&table[..159], 0), Err(Error::Wire));
    Ok(())
}

#[test]
fn resume_readds_original_encoding_at_full_confirmed_target() -> TestResult {
    let (registry, _, peer, mut authority) = fixture()?;
    let pending = setup(&mut authority, SCOPE, 1, SUPPORT.union(Features::RESUME))?;
    let id = pending.ticket.id();
    let binding = checked(Binding::new(&authority, id, &registry, peer, SCOPE))?;
    let initial = checked(binding.prepare_setup(
        &authority,
        &registry,
        pending.ticket,
        TOKEN,
        response(5, 0x8010, 0x20, 3, 0x4567, 4)?,
    ))?;
    checked(authority.complete(
        pending.ticket,
        Completion::Applied(initial.candidate().ok_or("setup")?),
    ))?;
    for (time, ticks) in [(20, 0x1234_5678_fedc_ba98), (40, 0x0102_0304_ffff_ffff)] {
        let pause = checked(authority.begin(
            id,
            Action::Pause,
            Stamp {
                clock: HOST,
                ticks: time,
            },
            nz(100),
        ))?;
        let deletion = checked(binding.prepare_delete(&authority, &registry, pause.ticket))?;
        assert_eq!(deletion.record().control(), Control::Delete);
        assert_eq!(deletion.record().bytes()[11], 5);
        assert_eq!(deletion.candidate(), None);
        // Only independent completion evidence publishes suspension.
        checked(authority.complete(pause.ticket, Completion::Applied(Applied::Paused)))?;
        let proposed = Stamp {
            clock: TSF,
            ticks: 1,
        };
        let resume = checked(authority.begin(
            id,
            Action::Resume(proposed),
            Stamp {
                clock: HOST,
                ticks: time + 10,
            },
            nz(100),
        ))?;
        assert!(
            binding
                .prepare_resume(&authority, &registry, resume.ticket, &deletion, proposed)
                .is_err()
        );
        assert!(
            binding
                .prepare_resume(
                    &authority,
                    &registry,
                    resume.ticket,
                    &initial,
                    Stamp { clock: HOST, ticks }
                )
                .is_err()
        );
        let target = Stamp { clock: TSF, ticks };
        let readd = checked(binding.prepare_resume(
            &authority,
            &registry,
            resume.ticket,
            &initial,
            target,
        ))?;
        assert_eq!(readd.record().control(), Control::Add);
        assert_eq!(readd.record().target_tsf(), ticks);
        assert_eq!(
            &readd.record().bytes()[..16],
            &initial.record().bytes()[..16]
        );
        assert_eq!(
            &readd.record().bytes()[24..],
            &initial.record().bytes()[24..]
        );
        assert_eq!(authority.view(id).ok_or("agreement")?.state, State::Paused);
        checked(readd.validate(&authority, &registry))?;
        assert_eq!(readd.candidate(), Some(Applied::Resumed(target)));
        checked(authority.complete(resume.ticket, Completion::Applied(Applied::Resumed(target))))?;
        assert_eq!(
            authority
                .view(id)
                .ok_or("agreement")?
                .agreement
                .schedule
                .start(),
            target
        );
        assert!(readd.validate(&authority, &registry).is_err());
    }
    Ok(())
}

#[test]
fn peer_control_records_have_no_synthetic_flow_or_schedule() -> TestResult {
    use wireless_mt7925::twt_dialog::PeerTarget;
    let target = checked(PeerTarget::new(3, 13))?;
    let expected = [
        3, 0, 0, 0, 0, 0, 32, 0, 0, 3, 0, 0, 13, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ];
    let teardown = target.encode_teardown();
    assert_eq!(teardown.bytes(), &expected);
    assert_eq!(
        checked(Record::decode(&expected))?.control(),
        Control::PeerTeardown
    );
    let mut reset = expected;
    reset[9] = 4;
    assert_eq!(target.encode_reset().bytes(), &reset);
    assert_eq!(checked(Record::decode(&reset))?.control(), Control::Reset);
    for (bss, wcid) in [(4, 1), (0, 0), (0, 14)] {
        assert_eq!(PeerTarget::new(bss, wcid), Err(Error::Target));
    }
    Ok(())
}

#[test]
fn mac_info_query_and_report_keep_full_counter_and_selector() -> TestResult {
    use wireless_mt7925::twt_dialog::{TsfQuery, TsfReport};
    let query = checked(TsfQuery::new(3, 5))?;
    assert_eq!(query.bytes(), [0, 0, 0, 0, 0, 0, 8, 0, 255, 5, 3, 0]);
    assert_eq!(
        twt_dialog::TSF_COMMAND,
        Command::Unified {
            id: 0x1a,
            operation: mcu::Operation::Query
        }
    );
    assert_eq!(TsfQuery::new(4, 5), Err(Error::Target));
    // Related MAC-info schema, independently corroborated by the target
    // planner's consumption of both words. Not a captured live event.
    let mut report = [
        0xa5, 0, 0, 0, 0, 0, 16, 0, 2, 5, 0xbc, 0xde, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc,
        0xfe,
    ];
    assert_eq!(
        checked(query.decode_report(&report))?,
        TsfReport {
            radio_selector: 2,
            hardware_bssid: 5,
            reserved: [0xbc, 0xde],
            ticks: TSF_TARGET,
        }
    );
    for ticks in [0, 1, u64::MAX] {
        report[12..20].copy_from_slice(&ticks.to_le_bytes());
        assert_eq!(checked(query.decode_report(&report))?.ticks, ticks);
    }
    for len in 0..report.len() {
        assert_eq!(query.decode_report(&report[..len]), Err(Error::Wire));
    }
    assert_eq!(
        checked(TsfQuery::new(3, 6))?.decode_report(&report),
        Err(Error::Target)
    );
    let mut stream = report.to_vec();
    stream.extend_from_slice(&[0x77, 0, 5, 0, 0xab]);
    assert_eq!(checked(query.decode_report(&stream))?.ticks, u64::MAX);
    stream.extend_from_slice(&report[4..]);
    assert_eq!(query.decode_report(&stream), Err(Error::Wire));
    let mut malformed = report.to_vec();
    malformed.extend_from_slice(&[2, 0, 3, 0]);
    assert_eq!(query.decode_report(&malformed), Err(Error::Wire));
    Ok(())
}

#[test]
fn firmware_slot_is_owned_once_and_reused_only_after_definitive_retirement() -> TestResult {
    let (registry, _, peer, mut authority) = fixture()?;
    let first = setup(&mut authority, SCOPE, 1, SUPPORT)?;
    let first_binding = checked(Binding::new(
        &authority,
        first.ticket.id(),
        &registry,
        peer,
        SCOPE,
    ))?;
    let first_record = checked(first_binding.prepare_setup(
        &authority,
        &registry,
        first.ticket,
        TOKEN,
        response(1, 0, 0, 4, 1000, 10)?,
    ))?;
    assert_eq!(first_record.record().bytes()[8], 0);
    checked(authority.complete(first.ticket, Completion::Unknown))?;
    assert!(first_record.validate(&authority, &registry).is_err());
    let second = setup(&mut authority, SCOPE, 2, SUPPORT)?;
    let second_binding = checked(Binding::new(
        &authority,
        second.ticket.id(),
        &registry,
        peer,
        SCOPE,
    ))?;
    let second_record = checked(second_binding.prepare_setup(
        &authority,
        &registry,
        second.ticket,
        TOKEN,
        response(2, 0, 0, 4, 1000, 10)?,
    ))?;
    assert_eq!(second_record.record().bytes()[8], 1);
    // A definitive late no-effect response, not the timeout, releases slot zero.
    checked(authority.complete(first.ticket, Completion::NoEffect))?;
    let third = setup(&mut authority, SCOPE, 3, SUPPORT)?;
    let third_binding = checked(Binding::new(
        &authority,
        third.ticket.id(),
        &registry,
        peer,
        SCOPE,
    ))?;
    let third_record = checked(third_binding.prepare_setup(
        &authority,
        &registry,
        third.ticket,
        TOKEN,
        response(3, 0, 0, 4, 1000, 10)?,
    ))?;
    assert_eq!(third_record.record().bytes()[8], 0);
    assert_ne!(first.ticket.id(), third.ticket.id());
    assert_eq!(
        first_record.validate(&authority, &registry),
        Err(Error::Stale)
    );
    assert!(
        first_binding
            .prepare_setup(
                &authority,
                &registry,
                third.ticket,
                TOKEN,
                response(3, 0, 0, 4, 1000, 10)?
            )
            .is_err()
    );
    checked(second_record.validate(&authority, &registry))?;
    checked(third_record.validate(&authority, &registry))?;
    Ok(())
}
