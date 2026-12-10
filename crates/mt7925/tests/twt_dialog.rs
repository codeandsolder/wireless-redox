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
    twt_dialog::{
        self, Associated, Binding, Control, Diagnostic, Error, Prepared, Record, Target,
        negotiation::{Dialog, Mode},
    },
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
    selectors: Selectors,
) -> TestResult<Station> {
    let station = checked(registry.reserve_interface())?;
    let ticket = checked(registry.begin(station, Operation::Install))?;
    let target = checked(registry.target(ticket))?;
    let mut dev = [0; 16];
    let mut bss = [0; 64];
    let mut writer = checked(Bss::new(target, selectors, &mut bss))?;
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
        checked(control::device(target, selectors, MAC, true, &mut dev))?,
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
        SELECTORS,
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

const NEGOTIATION_TIME: Stamp = Stamp {
    clock: HOST,
    ticks: 10,
};

fn dialogue(
    registry: &Registry,
    peer: Station,
    authority: &mut Authority<[Slot; 4]>,
    binding: Binding,
    ticket: twt::Ticket,
    mode: Mode,
) -> Result<(Associated, Dialog), Error> {
    let (interface, _) = registry.interface(peer).map_err(|_| Error::Stale)?;
    let (station, route) =
        exchange::connected(registry, interface, peer).map_err(|_| Error::Stale)?;
    let associated = Associated::new(registry, route, route.source().link(), &station, SCOPE)?;
    let dialog = Dialog::new(&associated, binding, authority, registry, ticket, mode)?;
    Ok((associated, dialog))
}

fn arm_visible_dialog(
    dialog: &mut Dialog,
    associated: &Associated,
    authority: &mut Authority<[Slot; 4]>,
    registry: &Registry,
) -> Result<(), Error> {
    let mut bytes = [0; 24 + wire::SETUP_LEN];
    dialog.write_frame(&mut bytes)?;
    dialog.bind_packet(authority, nz(1))?;
    dialog.arm(
        associated,
        authority,
        registry,
        NEGOTIATION_TIME,
        nz(1),
        &bytes,
    )
}

// Ordinary fixture supplies definitive physical retirement separately
// from the request publication and independently admitted peer response.
fn arm_dialog(
    dialog: &mut Dialog,
    associated: &Associated,
    authority: &mut Authority<[Slot; 4]>,
    registry: &Registry,
) -> Result<(), Error> {
    arm_visible_dialog(dialog, associated, authority, registry)?;
    dialog.retired(authority, nz(1))
}

struct NoBip;
impl wireless_mac80211::bip::Crypto<()> for NoBip {
    type Error = ();
    fn tag(
        &mut self,
        _: wireless_mac80211::rx_security::BipAlgorithm,
        (): &(),
        _: wireless_mac80211::bip::Input<'_>,
    ) -> Result<[u8; 16], ()> {
        Err(())
    }
}

fn admit_reply<'a>(
    bytes: &'a [u8],
    associated: &Associated,
) -> Result<wireless_mac80211::pmf::Admitted<'a>, Error> {
    use wireless_mac80211::{bip, pmf, rx_security};
    let link = associated.route().source().link();
    pmf::clear_or_bip(
        bytes,
        pmf::Peer::Known {
            associated: true,
            pmf: true,
            pairwise_required: true,
            beacon_required: false,
            encrypted_association: false,
        },
        bip::Binding {
            scope: rx_security::Scope::Group {
                peer: link.peer,
                link: link.lifetime,
            },
            transmitter: link.addresses.peer,
            bssid: link.addresses.bssid,
        },
        None,
        &mut NoBip,
    )
    .map_err(|_| Error::Wire)
}

fn receive_reply(
    dialog: &mut Dialog,
    associated: &Associated,
    authority: &mut Authority<[Slot; 4]>,
    registry: &Registry,
    response: wire::Setup,
) -> Result<Option<Prepared>, Error> {
    let bytes = exchange::management_frame(13, &response.encode());
    dialog.receive(
        associated,
        authority,
        registry,
        NEGOTIATION_TIME,
        &admit_reply(&bytes, associated)?,
    )
}

fn prepare_setup(
    binding: Binding,
    authority: &mut Authority<[Slot; 4]>,
    registry: &Registry,
    peer: Station,
    ticket: twt::Ticket,
    mut response: wire::Setup,
) -> Result<Prepared, Error> {
    let (associated, mut dialog) =
        dialogue(registry, peer, authority, binding, ticket, Mode::Suggest)?;
    response.token = dialog.token();
    arm_dialog(&mut dialog, &associated, authority, registry)?;
    receive_reply(&mut dialog, &associated, authority, registry, response)?.ok_or(Error::Action)
}

#[test]
fn actual_unified_layout_golden_vector() -> TestResult {
    // Independent field placement from the Windows unified encoder;
    // not generated by the Rust codec or by its decoder.
    let target = checked(Target::new(7, 3, 31, 7, 13))?;
    let individual = response(7, 0x8010, 0, 0x34, 0x4567, 19)?.individual;
    let record = checked(target.encode_add(individual, TSF))?;
    let expected = [
        3, 0, 0, 0, 0, 0, 32, 0, 7, 0, 31, 7, 13, 0, 0x34, 3, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba,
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
            3, 0, 0, 0, 0, 0, 32, 0, 7, 2, 31, 7, 13, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0,
        ]
    );
    Ok(())
}

#[test]
fn independent_control_bits_and_exact_duration_conversion() -> TestResult {
    for flow in 0..8 {
        for table in 0..8 {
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
        (4, Control::GlobalReset),
        (5, Control::RadioSuspend),
        (6, Control::RadioResume),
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
        (8, 0, 0, 0, 1),
        (15, 0, 0, 0, 1),
        (16, 0, 0, 0, 1),
        (0, 4, 0, 0, 1),
        (0, 0, 32, 0, 1),
        (0, 0, 63, 0, 1),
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
fn setup_request_uses_exact_geometry_and_clear_s1g_header() -> TestResult {
    let (registry, _, peer, mut authority) = fixture()?;
    let proposal = checked(
        response(5, 0x8050, 0x20, 3, 0x1234, 16)?
            .individual
            .accepted(TSF, Owner::Firmware),
    )?;
    let pending = checked(authority.setup(
        checked(Key::new(SCOPE, Flow::Individual(5)))?,
        proposal,
        SUPPORT,
        NEGOTIATION_TIME,
        nz(100),
    ))?;
    let binding = checked(Binding::new(
        &authority,
        pending.ticket.id(),
        &registry,
        peer,
        SCOPE,
    ))?;
    let (associated, dialog) = checked(dialogue(
        &registry,
        peer,
        &mut authority,
        binding,
        pending.ticket,
        Mode::Demand,
    ))?;
    // The independently calculated canonical mantissa/exponent are
    // 0x91a0 and 13, with 12 units of 256 us. The service-protection
    // bit is set, but the management frame remains clear S1G.
    let mut bytes = [0; 24 + wire::SETUP_LEN];
    checked(dialog.write_frame(&mut bytes))?;
    let link = associated.route().source().link();
    assert_eq!(&bytes[..4], &[0xd0, 0, 0, 0]);
    assert_eq!(&bytes[4..10], &link.addresses.peer);
    assert_eq!(&bytes[10..16], &link.addresses.local);
    assert_eq!(&bytes[16..22], &link.addresses.bssid);
    assert_eq!(
        &bytes[24..],
        &[
            22,
            6,
            dialog.token(),
            216,
            15,
            0x10,
            0xf5,
            0xb6,
            0x10,
            0x32,
            0x54,
            0x76,
            0x98,
            0xba,
            0xdc,
            0xfe,
            12,
            0xa0,
            0x91,
            0
        ]
    );
    Ok(())
}

#[test]
fn request_leaves_target_to_responder_but_suggest_retains_proposed_target() -> TestResult {
    for (mode, command, target) in [
        (Mode::Request, wire::Command::Request, 0),
        (Mode::Suggest, wire::Command::Suggest, TSF_TARGET),
        (Mode::Demand, wire::Command::Demand, TSF_TARGET),
    ] {
        let (registry, _, peer, mut authority) = fixture()?;
        let pending = setup(&mut authority, SCOPE, 1, SUPPORT)?;
        let binding = checked(Binding::new(
            &authority,
            pending.ticket.id(),
            &registry,
            peer,
            SCOPE,
        ))?;
        let (_, dialog) = checked(dialogue(
            &registry,
            peer,
            &mut authority,
            binding,
            pending.ticket,
            mode,
        ))?;
        let body = dialog.body();
        let (request, remaining) = checked(wire::Setup::parse(&body))?;
        assert_eq!(remaining, []);
        assert_eq!(request.individual.request.command(), command);
        assert!(request.individual.request.request());
        assert_eq!(request.individual.target, target);
        assert_eq!(request.individual.min_duration, 4);
    }
    Ok(())
}

#[test]
fn private_dialogue_cannot_receive_and_visible_request_cannot_be_cancelled() -> TestResult {
    let (registry, _, peer, mut authority) = fixture()?;
    let pending = setup(&mut authority, SCOPE, 1, SUPPORT)?;
    let binding = checked(Binding::new(
        &authority,
        pending.ticket.id(),
        &registry,
        peer,
        SCOPE,
    ))?;
    let (associated, mut dialog) = checked(dialogue(
        &registry,
        peer,
        &mut authority,
        binding,
        pending.ticket,
        Mode::Suggest,
    ))?;
    assert!(matches!(
        Dialog::new(
            &associated,
            binding,
            &mut authority,
            &registry,
            pending.ticket,
            Mode::Suggest
        ),
        Err(Error::Negotiation(twt::Error::Busy))
    ));
    let mut reply = response(1, 0, 0, 4, 1000, 10)?;
    reply.token = dialog.token();
    assert_eq!(
        receive_reply(&mut dialog, &associated, &mut authority, &registry, reply),
        Err(Error::Stale)
    );
    let mut frame = [0; 24 + wire::SETUP_LEN];
    checked(dialog.write_frame(&mut frame))?;
    frame[26] ^= 0x80;
    assert_eq!(
        dialog.arm(
            &associated,
            &mut authority,
            &registry,
            NEGOTIATION_TIME,
            nz(1),
            &frame
        ),
        Err(Error::Wire)
    );
    checked(arm_visible_dialog(
        &mut dialog,
        &associated,
        &mut authority,
        &registry,
    ))?;
    assert_eq!(dialog.cancel(&mut authority), Err(Error::Action));
    checked(dialog.rollback(&mut authority, nz(1)))?;
    assert_eq!(dialog.cancel(&mut authority), Err(Error::Action));
    checked(dialog.discard_packet(&mut authority, nz(1)))?;
    assert_eq!(
        receive_reply(&mut dialog, &associated, &mut authority, &registry, reply),
        Err(Error::Stale)
    );
    checked(dialog.cancel(&mut authority))?;
    assert!(authority.view(pending.ticket.id()).is_none());
    Ok(())
}

#[test]
fn explicit_nonacceptance_retires_original_setup_without_firmware_installation() -> TestResult {
    for command in [3_u16, 5, 6, 7] {
        let (registry, _, peer, mut authority) = fixture()?;
        let pending = setup(&mut authority, SCOPE, 1, SUPPORT)?;
        let binding = checked(Binding::new(
            &authority,
            pending.ticket.id(),
            &registry,
            peer,
            SCOPE,
        ))?;
        let (associated, mut dialog) = checked(dialogue(
            &registry,
            peer,
            &mut authority,
            binding,
            pending.ticket,
            Mode::Suggest,
        ))?;
        checked(arm_dialog(
            &mut dialog,
            &associated,
            &mut authority,
            &registry,
        ))?;
        let mut reply = response(1, 0, 0, 4, 1000, 10)?;
        reply.token = dialog.token();
        reply.individual.request =
            wire::RequestType::from_raw((reply.individual.request.raw() & !0xe) | (command << 1));
        assert_eq!(
            receive_reply(&mut dialog, &associated, &mut authority, &registry, reply),
            Ok(None)
        );
        assert_eq!(dialog.answer(), Some(reply));
        assert!(authority.view(pending.ticket.id()).is_none());
        assert_eq!(
            receive_reply(&mut dialog, &associated, &mut authority, &registry, reply),
            Err(Error::Stale)
        );
    }
    Ok(())
}

#[test]
fn late_peer_acceptance_retains_actual_flow_without_publishing_installation() -> TestResult {
    let (registry, _, peer, mut authority) = fixture()?;
    let pending = setup(&mut authority, SCOPE, 1, SUPPORT)?;
    let binding = checked(Binding::new(
        &authority,
        pending.ticket.id(),
        &registry,
        peer,
        SCOPE,
    ))?;
    let (associated, mut dialog) = checked(dialogue(
        &registry,
        peer,
        &mut authority,
        binding,
        pending.ticket,
        Mode::Suggest,
    ))?;
    checked(arm_dialog(
        &mut dialog,
        &associated,
        &mut authority,
        &registry,
    ))?;
    let mut reply = response(3, 0, 0, 4, 1000, 10)?;
    reply.token = dialog.token();
    let bytes = exchange::management_frame(13, &reply.encode());
    assert_eq!(
        dialog.receive(
            &associated,
            &mut authority,
            &registry,
            pending.deadline,
            &checked(admit_reply(&bytes, &associated))?
        ),
        Err(Error::Action)
    );
    let retained = authority
        .view(pending.ticket.id())
        .ok_or("lost late acceptance")?;
    assert_eq!(retained.key.flow(), Flow::Individual(3));
    assert_eq!(retained.state, State::Negotiating);
    assert!(
        retained
            .pending
            .is_some_and(|pending| pending.uncertain && pending.setup_accepted)
    );
    assert_eq!(dialog.answer(), Some(reply));
    assert_eq!(
        authority.setup(
            checked(Key::new(SCOPE, Flow::Individual(3)))?,
            retained.agreement,
            SUPPORT,
            pending.deadline,
            nz(100)
        ),
        Err(twt::Error::Busy)
    );
    Ok(())
}

#[test]
fn foreign_receiver_or_ambiguous_second_twt_element_cannot_consume_dialogue() -> TestResult {
    let (registry, _, peer, mut authority) = fixture()?;
    let pending = setup(&mut authority, SCOPE, 1, SUPPORT)?;
    let binding = checked(Binding::new(
        &authority,
        pending.ticket.id(),
        &registry,
        peer,
        SCOPE,
    ))?;
    let (associated, mut dialog) = checked(dialogue(
        &registry,
        peer,
        &mut authority,
        binding,
        pending.ticket,
        Mode::Suggest,
    ))?;
    checked(arm_dialog(
        &mut dialog,
        &associated,
        &mut authority,
        &registry,
    ))?;
    let mut reply = response(1, 0, 0, 4, 1000, 10)?;
    reply.token = dialog.token();
    let body = reply.encode();
    let mut bytes = exchange::management_frame(13, &body);
    let before = authority.view(pending.ticket.id());
    bytes[9] ^= 0x20;
    assert_eq!(
        dialog.receive(
            &associated,
            &mut authority,
            &registry,
            NEGOTIATION_TIME,
            &checked(admit_reply(&bytes, &associated))?
        ),
        Err(Error::Wire)
    );
    bytes[9] ^= 0x20;
    bytes.extend_from_slice(&body[3..]);
    assert_eq!(
        dialog.receive(
            &associated,
            &mut authority,
            &registry,
            NEGOTIATION_TIME,
            &checked(admit_reply(&bytes, &associated))?
        ),
        Err(Error::Unsupported)
    );
    assert_eq!(authority.view(pending.ticket.id()), before);
    assert!(
        checked(receive_reply(
            &mut dialog,
            &associated,
            &mut authority,
            &registry,
            reply
        ))?
        .is_some()
    );
    Ok(())
}

#[test]
fn setup_counteroffer_and_delete_preserve_original_authority() -> TestResult {
    let (registry, _, peer, mut authority) = fixture()?;
    let pending = setup(&mut authority, SCOPE, 1, SUPPORT)?;
    let id = pending.ticket.id();
    let binding = checked(Binding::new(&authority, id, &registry, peer, SCOPE))?;
    let accepted = response(3, 0x8010, 0x20, 3, 0x4567, 4)?;
    let (associated, mut dialog) = checked(dialogue(
        &registry,
        peer,
        &mut authority,
        binding,
        pending.ticket,
        Mode::Suggest,
    ))?;
    checked(arm_dialog(
        &mut dialog,
        &associated,
        &mut authority,
        &registry,
    ))?;
    assert_eq!(dialog.token(), TOKEN.get());
    let mut wrong = accepted;
    wrong.token = 2;
    assert_eq!(
        receive_reply(&mut dialog, &associated, &mut authority, &registry, wrong),
        Err(Error::Action)
    );
    let before = authority.view(id);
    let Some(prepared) = checked(receive_reply(
        &mut dialog,
        &associated,
        &mut authority,
        &registry,
        accepted,
    ))?
    else {
        return Err("accepted response not prepared".into());
    };
    assert_eq!(
        receive_reply(
            &mut dialog,
            &associated,
            &mut authority,
            &registry,
            accepted
        ),
        Err(Error::Stale)
    );
    let reserved = authority.view(id).ok_or("accepted reservation")?;
    assert_eq!(reserved.state, State::Negotiating);
    assert_eq!(reserved.key.flow(), Flow::Individual(3));
    assert!(
        reserved
            .pending
            .is_some_and(|pending| pending.setup_accepted)
    );
    assert_eq!(
        reserved.pending.map(|pending| pending.action),
        before
            .and_then(|view| view.pending)
            .map(|pending| pending.action)
    );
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
fn unsupported_peer_acceptance_retains_uncertain_ownership() -> TestResult {
    for flags in [0x10, 0x40, 0x8000] {
        let (registry, _, peer, mut authority) = fixture()?;
        let pending = setup(&mut authority, SCOPE, 1, BASE)?;
        let id = pending.ticket.id();
        let binding = checked(Binding::new(&authority, id, &registry, peer, SCOPE))?;
        let (associated, mut dialog) = checked(dialogue(
            &registry,
            peer,
            &mut authority,
            binding,
            pending.ticket,
            Mode::Suggest,
        ))?;
        checked(arm_dialog(
            &mut dialog,
            &associated,
            &mut authority,
            &registry,
        ))?;
        let mut answer = response(1, flags, 0, 4, 1000, 10)?;
        answer.token = dialog.token();
        assert_eq!(
            receive_reply(&mut dialog, &associated, &mut authority, &registry, answer),
            Err(Error::Negotiation(twt::Error::Unsupported))
        );
        assert_eq!(dialog.answer(), Some(answer));
        let view = authority.view(id).ok_or("lost accepted ownership")?;
        assert_eq!(view.state, State::Negotiating);
        assert!(view.pending.is_some_and(|pending| pending.uncertain));
    }
    Ok(())
}

#[test]
fn conflicting_peer_acceptance_retains_uncertain_ownership() -> TestResult {
    let (registry, _, peer, mut authority) = fixture()?;
    let pending = setup(&mut authority, SCOPE, 1, BASE)?;
    let id = pending.ticket.id();
    let binding = checked(Binding::new(&authority, id, &registry, peer, SCOPE))?;
    let other = setup(&mut authority, SCOPE, 3, SUPPORT)?;
    assert_eq!(
        prepare_setup(
            binding,
            &mut authority,
            &registry,
            peer,
            pending.ticket,
            response(3, 0, 0, 4, 1000, 10)?
        ),
        Err(Error::Conflict)
    );
    assert!(
        authority
            .view(id)
            .and_then(|view| view.pending)
            .is_some_and(|pending| pending.uncertain)
    );
    assert!(authority.view(other.ticket.id()).is_some());
    let retained = authority
        .view(id)
        .and_then(|view| view.pending)
        .ok_or("lost conflict")?;
    assert_eq!(retained.peer_flow, Some(Flow::Individual(3)));
    checked(authority.complete(other.ticket, Completion::NoEffect))?;
    assert!(setup(&mut authority, SCOPE, 3, SUPPORT).is_err());
    Ok(())
}

#[test]
fn peer_assigned_flow_is_reserved_before_firmware_publication() -> TestResult {
    let (registry, _, peer, mut authority) = fixture()?;
    let pending = setup(&mut authority, SCOPE, 1, BASE)?;
    let binding = checked(Binding::new(
        &authority,
        pending.ticket.id(),
        &registry,
        peer,
        SCOPE,
    ))?;
    let prepared = checked(prepare_setup(
        binding,
        &mut authority,
        &registry,
        peer,
        pending.ticket,
        response(2, 0, 0, 4, 1000, 10)?,
    ))?;
    let reserved = authority
        .view(pending.ticket.id())
        .ok_or("accepted reservation")?;
    assert_eq!(reserved.state, State::Negotiating);
    assert_eq!(reserved.key.flow(), Flow::Individual(2));
    assert!(
        reserved
            .pending
            .is_some_and(|pending| pending.setup_accepted)
    );
    assert!(setup(&mut authority, SCOPE, 2, SUPPORT).is_err());
    let other = setup(&mut authority, SCOPE, 1, SUPPORT)?;
    assert_ne!(other.ticket.id(), pending.ticket.id());
    checked(prepared.validate(&authority, &registry))?;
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
    let prepared = checked(prepare_setup(
        binding,
        &mut authority,
        &registry,
        peer,
        pending.ticket,
        accepted,
    ))?;
    checked(registry.close(peer))?;
    assert_eq!(prepared.validate(&authority, &registry), Err(Error::Stale));
    checked(registry.cancel_close(peer))?;
    checked(registry.activate(peer))?;
    assert_eq!(prepared.validate(&authority, &registry), Err(Error::Stale));
    assert_eq!(
        prepare_setup(
            binding,
            &mut authority,
            &registry,
            peer,
            pending.ticket,
            accepted
        ),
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
        let interface = install_interface(&mut registry, role, state, SELECTORS)?;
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
    let initial = checked(prepare_setup(
        binding,
        &mut authority,
        &registry,
        peer,
        pending.ticket,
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
    assert_eq!(
        checked(Record::decode(&reset))?.control(),
        Control::GlobalReset
    );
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
    let first_record = checked(prepare_setup(
        first_binding,
        &mut authority,
        &registry,
        peer,
        first.ticket,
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
    let second_record = checked(prepare_setup(
        second_binding,
        &mut authority,
        &registry,
        peer,
        second.ticket,
        response(2, 0, 0, 4, 1000, 10)?,
    ))?;
    assert_eq!(second_record.record().bytes()[8], 1);
    // A firmware no-effect response cannot release an accepted peer flow.
    assert_eq!(
        authority.complete(first.ticket, Completion::NoEffect),
        Err(twt::Error::State)
    );
    let key = checked(Key::new(SCOPE, Flow::Individual(1)))?;
    assert_eq!(authority.close_flow(key), 1);
    // Independent peer reconciliation and local firmware/producer fence.
    checked(authority.fenced(first.ticket.id()))?;
    let third = setup(&mut authority, SCOPE, 3, SUPPORT)?;
    let third_binding = checked(Binding::new(
        &authority,
        third.ticket.id(),
        &registry,
        peer,
        SCOPE,
    ))?;
    let third_record = checked(prepare_setup(
        third_binding,
        &mut authority,
        &registry,
        peer,
        third.ticket,
        response(3, 0, 0, 4, 1000, 10)?,
    ))?;
    assert_eq!(third_record.record().bytes()[8], 0);
    assert_ne!(first.ticket.id(), third.ticket.id());
    assert_eq!(
        first_record.validate(&authority, &registry),
        Err(Error::Stale)
    );
    assert!(
        prepare_setup(
            first_binding,
            &mut authority,
            &registry,
            peer,
            third.ticket,
            response(3, 0, 0, 4, 1000, 10)?
        )
        .is_err()
    );
    checked(second_record.validate(&authority, &registry))?;
    checked(third_record.validate(&authority, &registry))?;
    Ok(())
}

mod exchange {
    use super::*;
    use std::{
        cell::{Cell, RefCell},
        collections::VecDeque,
        rc::Rc,
    };
    use wireless_mt7925::{
        descriptor::{Buffer, RawDescriptor},
        dma_link::{DmaLink, Mapping, Owners, Platform},
        mcu_rx::Sequencer,
        pci::{RingKind, RingMemory},
        ring::{Io, Ring, Slot as DmaSlot},
        session::Session,
        transport::{self, Observation, SessionTransport},
        twt_dialog::{CommandGate, ExchangeFailure, TsfBinding},
    };

    #[derive(Debug, Default)]
    struct Registers {
        producer: Cell<u32>,
        consumer: Cell<u32>,
        doorbells: Cell<usize>,
        fail_barrier: Cell<bool>,
    }

    #[derive(Clone, Debug, Default)]
    struct Backend(Rc<Registers>);

    impl Io for Backend {
        type Error = &'static str;

        fn write_descriptor(&mut self, _: usize, _: RawDescriptor) -> Result<(), Self::Error> {
            Ok(())
        }

        fn publish_barrier(&mut self) -> Result<(), Self::Error> {
            if self.0.fail_barrier.replace(false) {
                return Err("pre-doorbell barrier");
            }
            Ok(())
        }

        fn write_producer(&mut self, index: usize) -> Result<(), Self::Error> {
            self.0
                .producer
                .set(u32::try_from(index).map_err(|_| "producer")?);
            self.0.doorbells.set(self.0.doorbells.get() + 1);
            Ok(())
        }

        fn read_consumer(&mut self) -> Result<u32, Self::Error> {
            Ok(self.0.consumer.get())
        }

        fn consume_barrier(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }

        fn read_rx_descriptor(&mut self, _: usize) -> Result<RawDescriptor, Self::Error> {
            Err("not an RX ring")
        }
    }

    #[derive(Debug)]
    struct CloseDuringWait {
        authority: Rc<RefCell<Authority<[Slot; 4]>>>,
        ticket: twt::Ticket,
        key: Key,
    }

    #[derive(Debug, Default)]
    struct Wire {
        mcu: Backend,
        frames: VecDeque<(Epoch, Vec<u8>)>,
        writes: Vec<Vec<u8>>,
        events: Vec<u8>,
        clock: u64,
        ingress: Option<Sequencer>,
        close_during_wait: Option<CloseDuringWait>,
    }

    impl Platform for Wire {
        type Error = &'static str;
        type Mapping = usize;

        fn map(&mut self, first: &[u8], second: &[u8]) -> Result<Mapping<usize>, Self::Error> {
            let owner = self.writes.len();
            let address = 0x100_0000 + u64::try_from(owner).map_err(|_| "address")? * 0x4000;
            let buffer = Buffer::new(address, first.len() + second.len()).map_err(|_| "buffer")?;
            self.writes.push([first, second].concat());
            Ok(Mapping { buffer, owner })
        }

        fn reclaim(&mut self, _: usize) {}

        fn now_ms(&self) -> u64 {
            self.clock
        }

        fn wait_tx(&mut self, _: RingKind, _: u64) -> Result<(), Self::Error> {
            self.mcu.0.consumer.set(self.mcu.0.producer.get());
            Ok(())
        }

        fn receive(
            &mut self,
            scratch: &mut [u8],
            deadline: u64,
        ) -> Result<Option<transport::Received>, Self::Error> {
            self.mcu.0.consumer.set(self.mcu.0.producer.get());
            let Some((epoch, packet)) = self.frames.pop_front() else {
                self.clock = deadline;
                return Ok(None);
            };
            self.clock += 1;
            scratch
                .get_mut(..packet.len())
                .ok_or("scratch")?
                .copy_from_slice(&packet);
            let ingress = self.ingress.as_mut().ok_or("ingress")?;
            let origin = if ingress.boundary().epoch() == epoch {
                ingress.stamp(RingKind::RxMcu, self.clock)
            } else {
                Sequencer::new(
                    epoch,
                    Clock {
                        domain: epoch.device,
                        hz: nz(1000),
                    },
                )
                .stamp(RingKind::RxMcu, self.clock)
            }
            .map_err(|_| "ingress stamp")?;
            Ok(Some(transport::Received {
                origin,
                len: packet.len(),
            }))
        }

        fn event(&mut self, event: Observation<'_>) -> Result<(), Self::Error> {
            self.events.push(event.event().id);
            if let Some(close) = self.close_during_wait.take() {
                let mut authority = close
                    .authority
                    .try_borrow_mut()
                    .map_err(|_| "authority locked")?;
                let pending = authority
                    .view(close.ticket.id())
                    .and_then(|view| view.pending)
                    .ok_or("lost original")?;
                if pending.command != Some(twt::CommandStage::Armed) {
                    return Err("firmware command not armed");
                }
                if authority.close_flow(close.key) != 1
                    || authority.fenced(close.ticket.id()) != Err(twt::Error::State)
                {
                    return Err("premature retirement");
                }
            }
            Ok(())
        }
    }

    type TestRing<'a> = Ring<Backend, &'a mut [DmaSlot<Owners<usize>>]>;
    type TestTransport<'a, 'b, 'c> =
        SessionTransport<'a, DmaLink<'b, Backend, Wire, &'c mut [DmaSlot<Owners<usize>>]>>;

    fn ring(
        kind: RingKind,
        base: u64,
        slots: &mut [DmaSlot<Owners<usize>>],
        backend: Backend,
    ) -> TestResult<TestRing<'_>> {
        let memory = checked(RingMemory::new(kind, base, kind.spec().count * 16))?;
        checked(Ring::new_after_reset(memory, slots, 0, backend))
    }

    fn run<R>(
        wire: &mut Wire,
        epoch: Epoch,
        test: impl FnOnce(&mut TestTransport<'_, '_, '_>) -> TestResult<R>,
    ) -> TestResult<R> {
        let mut mcu_slots = (0..RingKind::TxMcu.spec().count)
            .map(|_| DmaSlot::empty())
            .collect::<Vec<_>>();
        let mut fw_slots = (0..RingKind::TxFirmware.spec().count)
            .map(|_| DmaSlot::empty())
            .collect::<Vec<_>>();
        let mut mcu = ring(RingKind::TxMcu, 0x10000, &mut mcu_slots, wire.mcu.clone())?;
        let mut firmware = ring(
            RingKind::TxFirmware,
            0x20000,
            &mut fw_slots,
            Backend::default(),
        )?;
        wire.ingress = Some(Sequencer::new(
            epoch,
            Clock {
                domain: epoch.device,
                hz: nz(1000),
            },
        ));
        let mut session = Session::new(epoch);
        let mut scratch = [0; 128];
        let mut link = checked(DmaLink::new(&mut mcu, &mut firmware, wire))?;
        let result = test(&mut SessionTransport::new(
            &mut session,
            &mut link,
            &mut scratch,
        ));
        checked(link.reap_completions())?;
        result
    }

    fn frame(epoch: Epoch, event: u8, sequence: u8, options: u8, body: &[u8]) -> (Epoch, Vec<u8>) {
        let mut packet = vec![0; mcu::RX_HEADER_LEN];
        packet[36] = event;
        packet[37] = sequence;
        packet[38] = options;
        packet.extend_from_slice(body);
        (epoch, packet)
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum OwnerGate {
        Reject,
        Rollback,
        Publish,
    }

    pub fn exercise_owner_gate<
        A: AsRef<[Slot]> + AsMut<[Slot]>,
        R: AsRef<[wireless_mt7925::twt_dialog::owner::ReceiptSlot]>
            + AsMut<[wireless_mt7925::twt_dialog::owner::ReceiptSlot]>,
    >(
        owner: &mut wireless_mt7925::twt_dialog::owner::Owner<A, R>,
        prepared: &Prepared,
        registry: &Registry,
        current: Option<&Associated>,
        expected: OwnerGate,
    ) -> TestResult {
        let owner = RefCell::new(owner);
        let mut wire = Wire {
            frames: VecDeque::from([frame(EPOCH, 1, 1, 2, &[0x14, 0, 0, 0, 0, 0, 0, 0])]),
            ..Wire::default()
        };
        wire.mcu.0.fail_barrier.set(expected == OwnerGate::Rollback);
        run(&mut wire, EPOCH, |transport| {
            let result = (*prepared).exchange(
                transport,
                |gate| {
                    owner
                        .borrow_mut()
                        .publish_command(gate, current, registry, NEGOTIATION_TIME)
                        .map_err(|_| wireless_mt7925::dma_link::Error::Platform("association"))
                },
                |join| owner.borrow_mut().join_command(join),
            );
            if expected == OwnerGate::Publish {
                assert_eq!(checked(result)?.prepared(), *prepared);
            } else {
                assert!(result.is_err_and(|error| error.definitely_unpublished()));
            }
            Ok(())
        })?;
        assert_eq!(
            wire.mcu.0.doorbells.get(),
            usize::from(expected == OwnerGate::Publish)
        );
        Ok(())
    }

    fn tsf_body(radio: u8, hardware_bssid: u8) -> [u8; 20] {
        let mut body = [0; 20];
        body[6] = 16;
        body[8] = radio;
        body[9] = hardware_bssid;
        body[12..].copy_from_slice(&TSF_TARGET.to_le_bytes());
        body
    }

    const REMOTE: [u8; 6] = [2, 6, 7, 8, 9, 10];
    const CHANNEL: wireless_ieee80211::channel::Channel = wireless_ieee80211::channel::Channel {
        band: wireless_ieee80211::channel::Band::Ghz5,
        number: 36,
    };

    pub fn connected(
        registry: &Registry,
        interface: Station,
        peer: Station,
    ) -> TestResult<(
        wireless_mac80211::mlme::Station,
        wireless_mt7925::management_rx::Binding,
    )> {
        use core::num::NonZeroU32;
        use wireless_mac80211::mlme::{self, AuthOwner, RequestKind, Security, Work, topology};
        use wireless_mt7925::{management_rx, rx_admission::Link, rx_normalize::Context};

        let mut station = mlme::Station::new(
            SCOPE.interface.ok_or("interface scope")?,
            mlme::Timing {
                reports_ack: true,
                firmware_sme: false,
                driver_ms: NonZeroU32::MIN.saturating_add(999),
                external_ms: NonZeroU32::MIN.saturating_add(999),
                firmware_ms: NonZeroU32::MIN.saturating_add(999),
            },
        );
        checked(station.up())?;
        let (_, effect) = checked(station.start(
            mlme::Request {
                target: checked(topology::Target::single(topology::Link {
                    lifetime: SCOPE.link.ok_or("link scope")?,
                    local: topology::Address::new(MAC).ok_or("local")?,
                    peer: topology::Address::new(REMOTE).ok_or("remote")?,
                    channel: CHANNEL,
                }))?,
                peer_lifetime: SCOPE.peer.ok_or("peer scope")?,
                ssid: mlme::Ssid::new(b"network").ok_or("SSID")?,
                authentication: AuthOwner::Open,
                kind: RequestKind::Connect,
                security: Security::Controlled,
            },
            0,
        ))?;
        let Work::Prepare(prep) = effect.work else {
            return Err("prepare".into());
        };
        checked(station.prepared(prep, true, 1))?;
        let source = checked(management_rx::Source::new(
            registry,
            Link {
                station: peer,
                peer: SCOPE.peer.ok_or("peer scope")?,
                id: 0,
                lifetime: SCOPE.link.ok_or("link scope")?,
                revision: nz(1),
                addresses: Context {
                    local: MAC,
                    peer: REMOTE,
                    bssid: REMOTE,
                },
            },
        ))?;
        let binding = checked(management_rx::Binding::new(source, interface, &station))?;
        let auth = management_frame(11, &[0, 0, 2, 0, 0, 0]);
        let Work::MarkAuthenticated(mark) = checked(station.receive(
            binding.rx(),
            &admitted(&auth)?,
            &mut topology::Scratch {
                multi_link: &mut [0; 2048],
                profile: &mut [0; 1024],
            },
            2,
        ))?
        .work
        else {
            return Err("authentication".into());
        };
        checked(station.authenticated(mark, true, 3))?;
        let assoc = management_frame(1, &[1, 0, 0, 0, 7, 0xc0]);
        let Work::InstallAssociation(install, _) = checked(station.receive(
            binding.rx(),
            &admitted(&assoc)?,
            &mut topology::Scratch {
                multi_link: &mut [0; 2048],
                profile: &mut [0; 1024],
            },
            4,
        ))?
        .work
        else {
            return Err("association".into());
        };
        checked(station.installed(install, true, 5))?;
        assert!(station.connected());
        Ok((station, binding))
    }

    pub fn management_frame(subtype: u8, body: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; 24];
        bytes[0] = subtype << 4;
        bytes[4..10].copy_from_slice(&MAC);
        bytes[10..16].copy_from_slice(&REMOTE);
        bytes[16..22].copy_from_slice(&REMOTE);
        bytes.extend(body);
        bytes
    }

    fn admitted(bytes: &[u8]) -> TestResult<wireless_mac80211::pmf::Admitted<'_>> {
        use wireless_ieee80211::{frame::Frame, management::Header};
        let frame = checked(Frame::parse(bytes))?;
        Ok(wireless_mac80211::pmf::Admitted {
            header: checked(Header::parse(frame))?,
            wire_header: frame.header(),
            body: frame.body(),
            proof: None,
        })
    }

    const HOST_DOMAIN: wireless_mac80211::clock_correlation::Domain =
        wireless_mac80211::clock_correlation::Domain {
            clock: HOST,
            class: wireless_mac80211::clock_correlation::Class::HostMonotonic(nz(30)),
        };

    fn observed(
        binding: TsfBinding,
        host: wireless_mac80211::clock_correlation::Domain,
        radio: u8,
        tsf: u64,
        before: u64,
        after: u64,
    ) -> TestResult<twt_dialog::clock::Observation> {
        let mut body = tsf_body(radio, 5);
        body[12..].copy_from_slice(&tsf.to_le_bytes());
        let mut wire = Wire {
            frames: VecDeque::from([frame(EPOCH, 0x1a, 1, 2, &body)]),
            ..Wire::default()
        };
        let count = Cell::new(0);
        let observation = run(&mut wire, EPOCH, |transport| {
            checked(binding.observe(
                transport,
                host,
                || {
                    let prior = count.get();
                    count.set(prior + 1);
                    if prior == 0 { before } else { after }
                },
                |doorbell| {
                    assert_eq!(count.get(), 1);
                    doorbell.commit();
                    Ok(())
                },
            ))
        })?;
        assert_eq!(count.get(), 2);
        assert_eq!(wire.mcu.0.doorbells.get(), 1);
        assert_eq!(observation.report().ticks, tsf);
        assert_eq!(
            observation.bracket(),
            [
                Stamp {
                    clock: host.clock,
                    ticks: before
                },
                Stamp {
                    clock: host.clock,
                    ticks: after
                },
            ]
        );
        Ok(observation)
    }

    const TSF_DOMAIN: wireless_mac80211::clock_correlation::Domain =
        wireless_mac80211::clock_correlation::Domain {
            clock: TSF,
            class: wireless_mac80211::clock_correlation::Class::Tsf {
                radio: wireless_mac80211::clock_correlation::Radio {
                    device: SCOPE.device,
                    radio: SCOPE.radio,
                },
                link: SCOPE.link,
            },
        };

    fn fitted_clock(
        associated: &twt_dialog::Associated,
        qualified: &twt_dialog::clock::Qualified,
    ) -> TestResult<wireless_mac80211::clock_correlation::Mapping> {
        use wireless_mac80211::clock_correlation::{
            Estimator, Limits, Slot as SampleSlot, Workspace,
        };
        let binding = associated.bss();
        let mut estimator = checked(Estimator::new(
            qualified.pair(),
            Stamp {
                clock: TSF,
                ticks: 10_000,
            },
            Stamp {
                clock: HOST,
                ticks: 100_000_000,
            },
            Limits {
                drift_ppb: 100_000,
                wander_ppb: 0,
                outliers: 0,
                min_span_ns: 1_000_000,
                extrapolation_ns: 1_000_000,
            },
            [SampleSlot::EMPTY; 2],
        ))?;
        for (tsf, host) in [(10_000, 100_000_000), (20_000, 110_000_000)] {
            let observation = observed(binding, HOST_DOMAIN, 0, tsf, host - 2_000, host + 3_000)?;
            let sample = checked(qualified.sample(*associated, observation, 0, 200))?;
            assert_eq!(sample.source.ns().lower(), -1000);
            assert_eq!(sample.source.ns().upper(), 1000);
            assert_eq!(sample.target.ns().lower(), -200);
            assert_eq!(sample.target.ns().upper(), 5200);
            checked(estimator.push(sample))?;
        }
        checked(estimator.fit(&mut [Workspace::EMPTY; 2]))
    }

    #[test]
    fn tsf_observations_use_original_shared_correlation_with_full_bounds() -> TestResult {
        use wireless_mac80211::clock_correlation::{CrossTime, Pair};
        use wireless_mt7925::twt_dialog::{Associated, clock::Qualified};

        let (registry, interface, peer, _) = fixture()?;
        let (station, route) = connected(&registry, interface, peer)?;
        let associated = checked(Associated::new(
            &registry,
            route,
            route.source().link(),
            &station,
            SCOPE,
        ))?;
        let qualified = checked(Qualified::new(
            associated,
            checked(Pair::new(TSF_DOMAIN, HOST_DOMAIN))?,
            0,
        ))?;
        let mapping = fitted_clock(&associated, &qualified)?;
        let range = checked(qualified.range(
            associated,
            mapping,
            CrossTime::point(Stamp {
                clock: HOST,
                ticks: 105_000_000,
            }),
        ))?;
        assert_eq!(range.earliest().clock, TSF);
        assert!(range.earliest().ticks <= 15_000 && range.latest().ticks >= 15_000);
        assert!(range.latest().ticks > range.earliest().ticks);
        assert!(
            qualified
                .range(
                    associated,
                    mapping,
                    CrossTime::point(Stamp {
                        clock: HOST,
                        ticks: 200_000_000
                    }),
                )
                .is_err()
        );

        Ok(())
    }

    #[test]
    fn tsf_mapping_rejects_replaced_association_or_clock_identity() -> TestResult {
        use wireless_mac80211::clock_correlation::{Class, CrossTime, Domain, Pair, Radio};
        use wireless_mt7925::twt_dialog::{
            Associated,
            clock::{Failure, Qualified},
        };

        let (registry, interface, peer, _) = fixture()?;
        let (station, route) = connected(&registry, interface, peer)?;
        let associated = checked(Associated::new(
            &registry,
            route,
            route.source().link(),
            &station,
            SCOPE,
        ))?;
        let binding = associated.bss();
        let domain = TSF_DOMAIN;
        let pair = checked(Pair::new(domain, HOST_DOMAIN))?;
        let qualified = checked(Qualified::new(associated, pair, 0))?;
        let mapping = fitted_clock(&associated, &qualified)?;
        let foreign = Domain {
            class: Class::HostMonotonic(nz(31)),
            ..HOST_DOMAIN
        };
        let observation = observed(binding, foreign, 0, 20_000, 110_000_000, 110_003_000)?;
        assert_eq!(
            qualified.sample(associated, observation, 0, 0),
            Err(Failure::Domain)
        );

        // A newly opened admission revision must not inherit the old mapping,
        // even when firmware WCID, interface and BSS revisions are unchanged.
        let source = route.source();
        let reopened = checked(wireless_mt7925::management_rx::Source::new(
            &registry,
            wireless_mt7925::rx_admission::Link {
                revision: nz(2),
                ..source.link()
            },
        ))?;
        let reopened = checked(wireless_mt7925::management_rx::Binding::new(
            reopened, interface, &station,
        ))?;
        let current_link = reopened.source().link();
        assert_eq!(
            Associated::new(&registry, route, current_link, &station, SCOPE),
            Err(twt_dialog::Error::Stale)
        );
        let current = checked(Associated::new(
            &registry,
            reopened,
            current_link,
            &station,
            SCOPE,
        ))?;
        assert_eq!(
            qualified.range(
                current,
                mapping,
                CrossTime::point(Stamp {
                    clock: HOST,
                    ticks: 105_000_000
                }),
            ),
            Err(Failure::Stale)
        );
        assert_eq!(
            Qualified::new(
                associated,
                checked(Pair::new(
                    Domain {
                        class: Class::Tsf {
                            radio: Radio {
                                device: SCOPE.device,
                                radio: nz(90)
                            },
                            link: SCOPE.link,
                        },
                        ..domain
                    },
                    HOST_DOMAIN
                ))?,
                0,
            ),
            Err(Failure::Domain)
        );
        assert_eq!(Qualified::new(associated, pair, 1), Err(Failure::Stale));
        Ok(())
    }

    #[test]
    fn tsf_observation_rejects_nonmonotonic_clock_and_reversed_bracket() -> TestResult {
        use wireless_mac80211::clock_correlation::{self, Class, Domain};
        let (registry, interface, _, _) = fixture()?;
        let binding = checked(TsfBinding::new(&registry, interface))?;
        let mut wire = Wire::default();
        run(&mut wire, EPOCH, |transport| {
            assert_eq!(
                binding.observe(
                    transport,
                    Domain {
                        class: Class::WlanGlobal(nz(30)),
                        ..HOST_DOMAIN
                    },
                    || 0,
                    |_| Ok(()),
                ),
                Err(ExchangeFailure::Clock(clock_correlation::Error::Clock))
            );
            Ok(())
        })?;
        assert_eq!(wire.mcu.0.doorbells.get(), 0);
        let mut wire = Wire {
            frames: VecDeque::from([frame(EPOCH, 0x1a, 1, 2, &tsf_body(0, 5))]),
            ..Wire::default()
        };
        let mut before = true;
        run(&mut wire, EPOCH, |transport| {
            assert_eq!(
                binding.observe(
                    transport,
                    HOST_DOMAIN,
                    || {
                        if core::mem::take(&mut before) {
                            200
                        } else {
                            100
                        }
                    },
                    |doorbell| {
                        doorbell.commit();
                        Ok(())
                    }
                ),
                Err(ExchangeFailure::Clock(clock_correlation::Error::Ambiguous))
            );
            Ok(())
        })?;
        assert_eq!(wire.mcu.0.doorbells.get(), 1);
        Ok(())
    }

    #[test]
    fn tsf_matches_epoch_event_sequence_and_physical_selectors() -> TestResult {
        let (registry, interface, _, _) = fixture()?;
        let binding = checked(TsfBinding::new(&registry, interface))?;
        let body = tsf_body(0, 5);
        let old_epoch = Epoch {
            generation: nz(2),
            ..EPOCH
        };
        let mut wire = Wire {
            frames: VecDeque::from([
                frame(old_epoch, 0x1a, 1, 2, &body),
                frame(EPOCH, 0x14, 1, 2, &body),
                frame(EPOCH, 0x1a, 2, 2, &body),
                frame(EPOCH, 0x1a, 1, 0, &body), // Foreign legacy response.
                frame(EPOCH, 0x1a, 1, 6, &body),
                frame(EPOCH, 0x1a, 1, 2, &body),
            ]),
            ..Wire::default()
        };
        let report = run(&mut wire, EPOCH, |transport| {
            checked(binding.exchange(transport, |doorbell| {
                checked(binding.validate(&registry))
                    .map_err(|_| wireless_mt7925::dma_link::Error::Platform("binding"))?;
                doorbell.commit();
                Ok(())
            }))
        })?;
        assert_eq!(report.ticks, TSF_TARGET);
        assert_eq!(report.hardware_bssid, 5);
        assert_eq!(wire.events, [0x1a]);
        assert_eq!(wire.mcu.0.doorbells.get(), 1);
        assert_eq!(wire.writes.len(), 1);
        let command = &wire.writes[0];
        assert_eq!(command[34], 0x1a);
        assert_eq!(command[43], 3);
        assert_eq!(
            &command[mcu::UNIFIED_HEADER_LEN..],
            &[0, 0, 0, 0, 0, 0, 8, 0, 0xff, 5, 0, 0]
        );
        for body in [tsf_body(0, 4), tsf_body(1, 5)] {
            let mut wire = Wire {
                frames: VecDeque::from([frame(EPOCH, 0x1a, 1, 2, &body)]),
                ..Wire::default()
            };
            run(&mut wire, EPOCH, |transport| {
                assert_eq!(
                    binding.exchange(transport, |doorbell| {
                        doorbell.commit();
                        Ok(())
                    }),
                    Err(ExchangeFailure::Report(Error::Target))
                );
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn tsf_uses_acknowledged_basic_hardware_bssid_not_own_mac() -> TestResult {
        let mut registry = Registry::new(EPOCH);
        // Extended own-MAC indices use hardware BSS zero in the BASIC command.
        let interface = install_interface(
            &mut registry,
            Connection::InfrastructureStation,
            BssState::Disconnected,
            Selectors {
                own_mac: 31,
                ..SELECTORS
            },
        )?;
        let binding = checked(TsfBinding::new(&registry, interface))?;
        let mut wire = Wire {
            frames: VecDeque::from([frame(EPOCH, 0x1a, 1, 2, &tsf_body(0, 0))]),
            ..Wire::default()
        };
        let report = run(&mut wire, EPOCH, |transport| {
            checked(binding.exchange(transport, |doorbell| {
                doorbell.commit();
                Ok(())
            }))
        })?;
        assert_eq!(report.hardware_bssid, 0);
        assert_eq!(wire.writes.len(), 1);
        assert_eq!(
            &wire.writes[0][mcu::UNIFIED_HEADER_LEN..],
            &[0, 0, 0, 0, 0, 0, 8, 0, 0xff, 0, 0, 0],
        );
        Ok(())
    }

    #[test]
    fn tsf_refuses_replaced_interface_and_foreign_session() -> TestResult {
        let mut registry = Registry::new(EPOCH);
        let interface = install_interface(
            &mut registry,
            Connection::InfrastructureStation,
            BssState::Connected,
            SELECTORS,
        )?;
        let binding = checked(TsfBinding::new(&registry, interface))?;
        checked(registry.close(interface))?;
        assert!(binding.validate(&registry).is_err());
        let mut wire = Wire::default();
        run(
            &mut wire,
            Epoch {
                generation: nz(6),
                ..EPOCH
            },
            |transport| {
                assert_eq!(
                    binding.exchange(transport, |_| Ok(())),
                    Err(ExchangeFailure::Admission)
                );
                Ok(())
            },
        )?;
        assert_eq!(wire.mcu.0.doorbells.get(), 0);
        Ok(())
    }

    fn prepared_fixture() -> TestResult<(Registry, Authority<[Slot; 4]>, Prepared)> {
        let (registry, _, peer, mut authority) = fixture()?;
        let pending = setup(&mut authority, SCOPE, 1, SUPPORT)?;
        let binding = checked(Binding::new(
            &authority,
            pending.ticket.id(),
            &registry,
            peer,
            SCOPE,
        ))?;
        let prepared = checked(prepare_setup(
            binding,
            &mut authority,
            &registry,
            peer,
            pending.ticket,
            response(1, 0, 0, 4, 1000, 10)?,
        ))?;
        Ok((registry, authority, prepared))
    }

    fn commit_gate(
        gate: &mut CommandGate<'_, '_>,
        authority: &RefCell<Authority<[Slot; 4]>>,
        registry: &Registry,
        now: Stamp,
    ) -> Result<(), wireless_mt7925::dma_link::Error<&'static str, &'static str>> {
        gate.commit(&mut authority.borrow_mut(), registry, now)
            .map_err(|_| wireless_mt7925::dma_link::Error::Platform("stale"))
    }

    #[test]
    fn agreement_ack_is_not_installation_and_never_republishes_unknown_action() -> TestResult {
        let (registry, authority, prepared) = prepared_fixture()?;
        let ticket = prepared.ticket();
        let authority = RefCell::new(authority);
        let mut wire = Wire {
            frames: VecDeque::from([
                frame(EPOCH, 1, 2, 2, &[0x15, 0, 0, 0, 0, 0, 0, 0]),
                frame(EPOCH, 0x14, 2, 2, &[0x14, 0, 0, 0, 0, 0, 0, 0]),
                frame(EPOCH, 1, 2, 2, &[0x14, 0, 0, 0, 0, 0, 0, 0]),
            ]),
            ..Wire::default()
        };
        run(&mut wire, EPOCH, |transport| {
            let failure = prepared.exchange(
                transport,
                |_| Err(wireless_mt7925::dma_link::Error::Platform("revoked")),
                |join| join.apply(&mut authority.borrow_mut()),
            );
            assert!(failure.is_err_and(|error| error.definitely_unpublished()));
            assert!(transport.is_idle());
            let view = authority.borrow().view(ticket.id()).ok_or("lost owner")?;
            assert!(
                view.pending
                    .is_some_and(|pending| !pending.uncertain && pending.command.is_none())
            );
            let ack = checked(prepared.exchange(
                transport,
                |gate| commit_gate(gate, &authority, &registry, NEGOTIATION_TIME),
                |join| join.apply(&mut authority.borrow_mut()),
            ))?;
            assert_eq!(ack.prepared(), prepared);
            let view = authority
                .borrow()
                .view(ticket.id())
                .ok_or("lost agreement")?;
            assert_eq!(view.state, State::Negotiating);
            assert!(view.pending.is_some_and(|pending| pending.uncertain
                && pending.command == Some(twt::CommandStage::AwaitingProof)));
            let duplicate = prepared.exchange(
                transport,
                |gate| commit_gate(gate, &authority, &registry, NEGOTIATION_TIME),
                |join| join.apply(&mut authority.borrow_mut()),
            );
            assert!(duplicate.is_err_and(|error| error.definitely_unpublished()));
            // The late independently established result uses the original ticket.
            checked(authority.borrow_mut().complete(
                ticket,
                Completion::Applied(prepared.candidate().ok_or("no candidate")?),
            ))?;
            assert_eq!(
                authority
                    .borrow()
                    .view(ticket.id())
                    .ok_or("lost agreement")?
                    .state,
                State::Active
            );
            Ok(())
        })?;
        assert_eq!(wire.mcu.0.doorbells.get(), 1);
        // The rejected duplicate may stage a descriptor, but no second doorbell.
        let command = wire.writes.get(1).ok_or("no command")?;
        assert_eq!(command[34], 0x14);
        assert_eq!(command[43], 7);
        assert_eq!(
            &command[mcu::UNIFIED_HEADER_LEN..],
            prepared.record().bytes()
        );
        Ok(())
    }

    #[test]
    fn timeout_or_nonzero_status_keeps_original_agreement_uncertain() -> TestResult {
        for status in [None, Some(7_u8)] {
            let (registry, authority, prepared) = prepared_fixture()?;
            let ticket = prepared.ticket();
            let authority = RefCell::new(authority);
            let mut wire = Wire::default();
            if let Some(status) = status {
                wire.frames
                    .push_back(frame(EPOCH, 1, 1, 2, &[0x14, 0, 0, 0, status, 0, 0, 0]));
            }
            run(&mut wire, EPOCH, |transport| {
                let result = prepared.exchange(
                    transport,
                    |gate| commit_gate(gate, &authority, &registry, NEGOTIATION_TIME),
                    |join| join.apply(&mut authority.borrow_mut()),
                );
                match status {
                    Some(status) => {
                        assert_eq!(result, Err(ExchangeFailure::Status(u32::from(status))));
                    }
                    None => assert_eq!(
                        result,
                        Err(ExchangeFailure::Transport(transport::Error::Timeout))
                    ),
                }
                let view = authority
                    .borrow()
                    .view(ticket.id())
                    .ok_or("lost uncertain agreement")?;
                assert_eq!(view.state, State::Negotiating);
                assert!(view.pending.is_some_and(|pending| pending.uncertain
                    && pending.command == Some(twt::CommandStage::AwaitingProof)));
                Ok(())
            })?;
            assert_eq!(wire.mcu.0.doorbells.get(), 1);
        }
        Ok(())
    }

    #[test]
    fn actual_unpublished_barrier_rollback_releases_only_original_command_arm() -> TestResult {
        let (registry, authority, prepared) = prepared_fixture()?;
        let ticket = prepared.ticket();
        let authority = RefCell::new(authority);
        let mut wire = Wire {
            frames: VecDeque::from([frame(EPOCH, 1, 2, 2, &[0x14, 0, 0, 0, 0, 0, 0, 0])]),
            ..Wire::default()
        };
        wire.mcu.0.fail_barrier.set(true);
        run(&mut wire, EPOCH, |transport| {
            let result = prepared.exchange(
                transport,
                |gate| commit_gate(gate, &authority, &registry, NEGOTIATION_TIME),
                |join| join.apply(&mut authority.borrow_mut()),
            );
            assert!(result.is_err_and(|error| error.definitely_unpublished()));
            let retained = authority
                .borrow()
                .view(ticket.id())
                .and_then(|view| view.pending)
                .ok_or("lost action")?;
            assert_eq!(retained.command, None);
            assert!(!retained.uncertain);
            assert!(retained.setup_accepted);
            checked(prepared.exchange(
                transport,
                |gate| commit_gate(gate, &authority, &registry, NEGOTIATION_TIME),
                |join| join.apply(&mut authority.borrow_mut()),
            ))?;
            Ok(())
        })?;
        assert_eq!(wire.mcu.0.doorbells.get(), 1);
        Ok(())
    }

    #[test]
    fn original_rx_can_close_flow_while_guarded_command_waits() -> TestResult {
        let (registry, authority, prepared) = prepared_fixture()?;
        let ticket = prepared.ticket();
        let key = authority.view(ticket.id()).ok_or("lost agreement")?.key;
        let authority = Rc::new(RefCell::new(authority));
        let mut wire = Wire {
            frames: VecDeque::from([
                frame(EPOCH, 0x14, 0, 6, &[]),
                frame(EPOCH, 1, 1, 2, &[0x14, 0, 0, 0, 0, 0, 0, 0]),
            ]),
            close_during_wait: Some(CloseDuringWait {
                authority: authority.clone(),
                ticket,
                key,
            }),
            ..Wire::default()
        };
        run(&mut wire, EPOCH, |transport| {
            checked(prepared.exchange(
                transport,
                |gate| commit_gate(gate, &authority, &registry, NEGOTIATION_TIME),
                |join| join.apply(&mut authority.borrow_mut()),
            ))?;
            let view = authority
                .borrow()
                .view(ticket.id())
                .ok_or("lost original")?;
            assert!(view.closing);
            assert_eq!(view.state, State::Negotiating);
            assert!(view.pending.is_some_and(|pending| pending.uncertain
                && pending.command == Some(twt::CommandStage::AwaitingProof)));
            // Only independent reconciliation may release this closed flow.
            assert_eq!(
                authority
                    .borrow_mut()
                    .complete(ticket, Completion::NoEffect),
                Err(twt::Error::State)
            );
            checked(authority.borrow_mut().fenced(ticket.id()))?;
            Ok(())
        })?;
        assert_eq!(wire.events, [0x14]);
        assert_eq!(wire.mcu.0.doorbells.get(), 1);
        Ok(())
    }

    #[test]
    fn command_deadline_is_rechecked_at_actual_producer_gate() -> TestResult {
        let (registry, authority, prepared) = prepared_fixture()?;
        let ticket = prepared.ticket();
        let authority = RefCell::new(authority);
        let deadline = authority
            .borrow()
            .view(ticket.id())
            .and_then(|view| view.pending)
            .ok_or("lost deadline")?
            .deadline;
        let mut wire = Wire::default();
        run(&mut wire, EPOCH, |transport| {
            let result = prepared.exchange(
                transport,
                |gate| commit_gate(gate, &authority, &registry, deadline),
                |join| join.apply(&mut authority.borrow_mut()),
            );
            assert!(result.is_err_and(|error| error.definitely_unpublished()));
            let pending = authority
                .borrow()
                .view(ticket.id())
                .and_then(|view| view.pending)
                .ok_or("lost action")?;
            assert!(pending.uncertain);
            assert!(pending.command.is_none());
            assert!(pending.setup_accepted);
            Ok(())
        })?;
        assert_eq!(wire.mcu.0.doorbells.get(), 0);
        Ok(())
    }
}

// Drive the admitted setup path, then supply independent synthetic
// installation evidence in the fixture (never an MCU ACK alone).
fn installed_fixture(
    registry: &Registry,
    peer: Station,
    authority: &mut Authority<[Slot; 4]>,
    accepted_flow: u8,
    support: Features,
) -> TestResult<(twt::Id, Binding, Associated)> {
    let original = setup(authority, SCOPE, 1, support)?;
    let id = original.ticket.id();
    let binding = checked(Binding::new(authority, id, registry, peer, SCOPE))?;
    let (associated, mut dialog) = checked(dialogue(
        registry,
        peer,
        authority,
        binding,
        original.ticket,
        Mode::Suggest,
    ))?;
    checked(arm_dialog(&mut dialog, &associated, authority, registry))?;
    let mut response = response(accepted_flow, 0, 0, 4, 1000, 10)?;
    response.token = dialog.token();
    let Some(prepared) = checked(receive_reply(
        &mut dialog,
        &associated,
        authority,
        registry,
        response,
    ))?
    else {
        return Err("missing installation".into());
    };
    checked(authority.complete(
        original.ticket,
        Completion::Applied(prepared.candidate().ok_or("candidate")?),
    ))?;
    Ok((id, binding, associated))
}

#[test]
fn admitted_peer_teardown_closes_exact_flow_without_retiring_firmware_slot() -> TestResult {
    use twt_dialog::teardown;
    let (registry, _, peer, mut authority) = fixture()?;
    let (id, binding, associated) = installed_fixture(&registry, peer, &mut authority, 3, SUPPORT)?;
    let sibling = setup(&mut authority, SCOPE, 2, SUPPORT)?;
    let body = checked(wire::teardown(Flow::Individual(3)))?;
    let mut bytes = exchange::management_frame(13, &body);
    let unchanged = authority.view(id);
    bytes[9] ^= 0x20;
    assert_eq!(
        teardown::receive(
            &associated,
            &mut authority,
            &registry,
            &checked(admit_reply(&bytes, &associated))?
        ),
        Err(Error::Wire)
    );
    bytes[9] ^= 0x20;
    bytes[26] |= 0x80;
    assert_eq!(
        teardown::receive(
            &associated,
            &mut authority,
            &registry,
            &checked(admit_reply(&bytes, &associated))?
        ),
        Err(Error::Negotiation(twt::Error::Unsupported))
    );
    assert_eq!(authority.view(id), unchanged);
    bytes[26] &= 0x7f;
    let frame = checked(admit_reply(&bytes, &associated))?;
    let observation = checked(teardown::receive(
        &associated,
        &mut authority,
        &registry,
        &frame,
    ))?;
    assert_eq!(
        observation.key,
        checked(Key::new(SCOPE, Flow::Individual(3)))?
    );
    assert_eq!(observation.closed, 1);
    assert_eq!(
        checked(teardown::receive(
            &associated,
            &mut authority,
            &registry,
            &frame
        ))?
        .closed,
        0
    );
    let closed = authority.view(id).ok_or("premature retirement")?;
    assert!(closed.closing);
    assert_eq!(closed.state, State::Active);
    assert!(
        !authority
            .view(sibling.ticket.id())
            .ok_or("lost sibling")?
            .closing
    );
    assert!(setup(&mut authority, SCOPE, 3, SUPPORT).is_err());
    let terminate = checked(authority.begin(id, Action::Terminate, NEGOTIATION_TIME, nz(100)))?;
    let deletion = checked(binding.prepare_delete(&authority, &registry, terminate.ticket))?;
    assert_eq!(&deletion.record().bytes()[8..16], &[0, 2, 5, 3, 1, 0, 0, 0]);
    checked(authority.complete(terminate.ticket, Completion::Unknown))?;
    assert!(authority.view(id).is_some());
    // Supply independent actual retirement evidence, not a received frame
    // or an MCU ACK.
    checked(authority.complete(terminate.ticket, Completion::Applied(Applied::Terminated)))?;
    assert!(authority.view(id).is_none());
    Ok(())
}

#[test]
fn peer_teardown_during_accepted_setup_revokes_unpublished_installation() -> TestResult {
    use twt_dialog::teardown;
    let (mut registry, _, peer, mut authority) = fixture()?;
    let original = setup(&mut authority, SCOPE, 1, SUPPORT)?;
    let binding = checked(Binding::new(
        &authority,
        original.ticket.id(),
        &registry,
        peer,
        SCOPE,
    ))?;
    let (associated, mut dialog) = checked(dialogue(
        &registry,
        peer,
        &mut authority,
        binding,
        original.ticket,
        Mode::Suggest,
    ))?;
    checked(arm_dialog(
        &mut dialog,
        &associated,
        &mut authority,
        &registry,
    ))?;
    let mut response = response(4, 0, 0, 4, 1000, 10)?;
    response.token = dialog.token();
    let Some(prepared) = checked(receive_reply(
        &mut dialog,
        &associated,
        &mut authority,
        &registry,
        response,
    ))?
    else {
        return Err("missing installation".into());
    };
    let bytes = exchange::management_frame(13, &checked(wire::teardown(Flow::Individual(4)))?);
    let frame = checked(admit_reply(&bytes, &associated))?;
    checked(prepared.validate(&authority, &registry))?;
    checked(teardown::receive(
        &associated,
        &mut authority,
        &registry,
        &frame,
    ))?;
    assert_eq!(prepared.validate(&authority, &registry), Err(Error::Action));
    let retained = authority
        .view(original.ticket.id())
        .ok_or("lost pending owner")?;
    assert!(retained.closing);
    assert_eq!(retained.state, State::Negotiating);
    assert_eq!(retained.pending.map(|p| p.ticket), Some(original.ticket));
    checked(registry.close(peer))?;
    assert_eq!(
        teardown::receive(&associated, &mut authority, &registry, &frame),
        Err(Error::Stale)
    );
    assert_eq!(authority.view(original.ticket.id()), Some(retained));
    Ok(())
}

#[test]
fn private_local_teardown_rollback_restores_service() -> TestResult {
    use twt_dialog::teardown::Local;
    let (registry, _, peer, mut authority) = fixture()?;
    let (id, binding, associated) = installed_fixture(&registry, peer, &mut authority, 3, SUPPORT)?;
    let first = checked(authority.begin(id, Action::Terminate, NEGOTIATION_TIME, nz(100)))?;
    let early = checked(binding.prepare_delete(&authority, &registry, first.ticket))?;
    let local = checked(Local::new(
        &associated,
        binding,
        &mut authority,
        &registry,
        first.ticket,
    ))?;
    assert_eq!(local.body(), [22, 7, 3]);
    assert!(matches!(
        Local::new(
            &associated,
            binding,
            &mut authority,
            &registry,
            first.ticket
        ),
        Err(Error::Negotiation(twt::Error::State))
    ));
    assert_eq!(early.validate(&authority, &registry), Err(Error::Action));
    let mut bytes = [0; 27];
    checked(local.write_frame(&mut bytes))?;
    let link = associated.route().source().link();
    assert_eq!(&bytes[..2], &[0xd0, 0]);
    assert_eq!(&bytes[4..10], &link.addresses.peer);
    assert_eq!(&bytes[10..16], &link.addresses.local);
    assert_eq!(&bytes[16..22], &link.addresses.bssid);
    bytes[26] ^= 1;
    assert_eq!(
        local.arm(
            &associated,
            &mut authority,
            &registry,
            NEGOTIATION_TIME,
            nz(1),
            &bytes
        ),
        Err(Error::Wire)
    );
    bytes[26] ^= 1;
    checked(local.bind_packet(&mut authority, nz(1)))?;
    checked(local.arm(
        &associated,
        &mut authority,
        &registry,
        NEGOTIATION_TIME,
        nz(1),
        &bytes,
    ))?;
    assert_eq!(local.cancel(&mut authority), Err(Error::Action));
    assert_eq!(early.validate(&authority, &registry), Err(Error::Action));
    checked(local.rollback(&mut authority, nz(1)))?;
    assert_eq!(local.cancel(&mut authority), Err(Error::Action));
    checked(local.discard_packet(&mut authority, nz(1)))?;
    checked(local.cancel(&mut authority))?;
    assert!(
        authority
            .view(id)
            .is_some_and(|view| !view.closing && view.pending.is_none())
    );

    Ok(())
}

#[test]
fn local_teardown_joins_original_packet_before_table_delete() -> TestResult {
    use twt_dialog::teardown::Local;
    let (registry, _, peer, mut authority) = fixture()?;
    let (id, binding, associated) = installed_fixture(&registry, peer, &mut authority, 3, SUPPORT)?;
    let mut bytes = [0; 27];
    let second = checked(authority.begin(id, Action::Terminate, NEGOTIATION_TIME, nz(100)))?;
    let local = checked(Local::new(
        &associated,
        binding,
        &mut authority,
        &registry,
        second.ticket,
    ))?;
    checked(local.write_frame(&mut bytes))?;
    checked(local.bind_packet(&mut authority, nz(1)))?;
    checked(local.arm(
        &associated,
        &mut authority,
        &registry,
        NEGOTIATION_TIME,
        nz(1),
        &bytes,
    ))?;
    assert_eq!(
        binding.prepare_delete(&authority, &registry, second.ticket),
        Err(Error::Action)
    );
    checked(local.retired(&mut authority, nz(1)))?;
    assert_eq!(
        local.rollback(&mut authority, nz(1)),
        Err(Error::Negotiation(twt::Error::State))
    );
    assert_eq!(local.cancel(&mut authority), Err(Error::Action));
    assert!(
        authority
            .view(id)
            .is_some_and(|view| view.closing && view.state == State::Active)
    );
    let deletion = checked(binding.prepare_delete(&authority, &registry, second.ticket))?;
    checked(deletion.validate(&authority, &registry))?;
    assert_eq!(&deletion.record().bytes()[8..16], &[0, 2, 5, 3, 1, 0, 0, 0]);
    checked(authority.complete(second.ticket, Completion::Unknown))?;
    assert!(authority.view(id).is_some());
    checked(authority.complete(second.ticket, Completion::Applied(Applied::Terminated)))?;
    assert!(authority.view(id).is_none());
    Ok(())
}

#[test]
fn paused_agreement_terminates_without_a_second_table_delete() -> TestResult {
    use twt_dialog::teardown::Local;
    let (registry, _, peer, mut authority) = fixture()?;
    let (id, binding, associated) = installed_fixture(
        &registry,
        peer,
        &mut authority,
        1,
        SUPPORT.union(Features::PAUSE),
    )?;
    let pause = checked(authority.begin(id, Action::Pause, NEGOTIATION_TIME, nz(100)))?;
    checked(binding.prepare_delete(&authority, &registry, pause.ticket))?;
    // Independent evidence that this paused table entry was removed.
    checked(authority.complete(pause.ticket, Completion::Applied(Applied::Paused)))?;
    let termination = checked(authority.begin(id, Action::Terminate, NEGOTIATION_TIME, nz(100)))?;
    let local = checked(Local::new(
        &associated,
        binding,
        &mut authority,
        &registry,
        termination.ticket,
    ))?;
    let mut bytes = [0; 27];
    checked(local.write_frame(&mut bytes))?;
    checked(local.bind_packet(&mut authority, nz(1)))?;
    checked(local.arm(
        &associated,
        &mut authority,
        &registry,
        NEGOTIATION_TIME,
        nz(1),
        &bytes,
    ))?;
    checked(local.retired(&mut authority, nz(1)))?;
    assert_eq!(
        binding.prepare_delete(&authority, &registry, termination.ticket),
        Err(Error::Action)
    );
    // The test supplies actual independent peer/firmware cleanup proof.
    checked(authority.complete(termination.ticket, Completion::Applied(Applied::Terminated)))?;
    assert!(authority.view(id).is_none());
    Ok(())
}

#[test]
fn setup_nonacceptance_before_tx_retirement_retains_original_slot_and_token() -> TestResult {
    let (registry, _, peer, mut authority) = fixture()?;
    let pending = setup(&mut authority, SCOPE, 1, SUPPORT)?;
    let id = pending.ticket.id();
    let binding = checked(Binding::new(&authority, id, &registry, peer, SCOPE))?;
    let (associated, mut dialog) = checked(dialogue(
        &registry,
        peer,
        &mut authority,
        binding,
        pending.ticket,
        Mode::Suggest,
    ))?;
    checked(arm_visible_dialog(
        &mut dialog,
        &associated,
        &mut authority,
        &registry,
    ))?;
    let mut reply = response(1, 0, 0, 4, 1000, 10)?;
    reply.token = dialog.token();
    reply.individual.request =
        wire::RequestType::from_raw((reply.individual.request.raw() & !0xe) | (7 << 1));
    assert_eq!(
        checked(receive_reply(
            &mut dialog,
            &associated,
            &mut authority,
            &registry,
            reply,
        ))?,
        None
    );
    let retained = authority
        .view(id)
        .and_then(|view| view.pending)
        .ok_or("lost original")?;
    assert_eq!(retained.ticket, pending.ticket);
    assert_eq!(retained.packet, Some(twt::PacketStage::Visible(nz(1))));
    assert!(retained.setup_rejected);
    assert_eq!(
        retained.dialog_token.map(core::num::NonZeroU8::get),
        Some(dialog.token())
    );
    assert_eq!(
        authority.complete(pending.ticket, Completion::NoEffect),
        Err(twt::Error::State)
    );
    assert_eq!(
        dialog.rollback(&mut authority, nz(1)),
        Err(Error::Negotiation(twt::Error::State))
    );
    assert!(setup(&mut authority, SCOPE, 1, SUPPORT).is_err());
    checked(dialog.retired(&mut authority, nz(1)))?;
    assert!(authority.view(id).is_none());
    let replacement = setup(&mut authority, SCOPE, 1, SUPPORT)?;
    assert_eq!(replacement.ticket.id().storage_index(), id.storage_index());
    assert_ne!(replacement.ticket.id(), id);
    assert_eq!(
        dialog.retired(&mut authority, nz(1)),
        Err(Error::Negotiation(twt::Error::Stale))
    );
    assert!(authority.view(replacement.ticket.id()).is_some());
    Ok(())
}

#[test]
fn early_setup_acceptance_reserves_peer_flow_but_not_firmware_installation() -> TestResult {
    let (registry, _, peer, mut authority) = fixture()?;
    let pending = setup(&mut authority, SCOPE, 1, SUPPORT)?;
    let id = pending.ticket.id();
    let binding = checked(Binding::new(&authority, id, &registry, peer, SCOPE))?;
    let (associated, mut dialog) = checked(dialogue(
        &registry,
        peer,
        &mut authority,
        binding,
        pending.ticket,
        Mode::Suggest,
    ))?;
    checked(arm_visible_dialog(
        &mut dialog,
        &associated,
        &mut authority,
        &registry,
    ))?;
    let mut reply = response(3, 0, 0, 4, 1000, 10)?;
    reply.token = dialog.token();
    let Some(prepared) = checked(receive_reply(
        &mut dialog,
        &associated,
        &mut authority,
        &registry,
        reply,
    ))?
    else {
        return Err("missing candidate".into());
    };
    let applied = prepared.candidate().ok_or("missing accepted parameters")?;
    assert_eq!(
        authority.view(id).ok_or("lost owner")?.key.flow(),
        Flow::Individual(3)
    );
    assert!(setup(&mut authority, SCOPE, 3, SUPPORT).is_err());
    assert_eq!(prepared.validate(&authority, &registry), Err(Error::Action));
    assert_eq!(
        authority.complete(pending.ticket, Completion::Applied(applied)),
        Err(twt::Error::State)
    );
    assert_eq!(
        dialog.rollback(&mut authority, nz(1)),
        Err(Error::Negotiation(twt::Error::State))
    );
    assert_eq!(
        dialog.retired(&mut authority, nz(2)),
        Err(Error::Negotiation(twt::Error::State))
    );
    assert_eq!(prepared.validate(&authority, &registry), Err(Error::Action));
    assert_eq!(
        authority.complete(pending.ticket, Completion::Applied(applied)),
        Err(twt::Error::State)
    );
    checked(dialog.retired(&mut authority, nz(1)))?;
    checked(prepared.validate(&authority, &registry))?;
    // The test supplies independent installation evidence after packet join.
    checked(authority.complete(pending.ticket, Completion::Applied(applied)))?;
    assert_eq!(
        authority.view(id).ok_or("lost installed agreement")?.state,
        State::Active
    );
    Ok(())
}

#[test]
fn native_setup_rejects_an_unrelated_teardown_receipt() -> TestResult {
    use twt_dialog::management::HostPacket;
    use wireless_mt7925::management_tx::Slot as NativeSlot;

    let (registry, interface, peer, mut authority) = fixture()?;
    let pending = setup(&mut authority, SCOPE, 1, SUPPORT)?;
    let id = pending.ticket.id();
    let binding = checked(Binding::new(&authority, id, &registry, peer, SCOPE))?;
    let (_, mut dialog) = checked(dialogue(
        &registry,
        peer,
        &mut authority,
        binding,
        pending.ticket,
        Mode::Suggest,
    ))?;
    let (station, route) = exchange::connected(&registry, interface, peer)?;
    assert_eq!(route, dialog.route());
    let mut frame = [0; 24 + wire::SETUP_LEN];
    checked(dialog.write_frame(&mut frame))?;
    let mut native = NativeSlot::default();
    let teardown = checked(wire::teardown(Flow::Individual(1)))?;
    let mut other = [0; 27];
    other[..24].copy_from_slice(&frame[..24]);
    other[24..].copy_from_slice(&teardown);
    let unrelated = checked(native.reserve_action(route, &station, None, &teardown, &other))?;
    {
        let host = HostPacket::Setup(&mut dialog);
        assert_eq!(
            host.bind(&mut authority, &unrelated, &other),
            Err(Error::Stale)
        );
    }
    checked(native.finish(unrelated, false))?;

    Ok(())
}

#[test]
fn actual_native_management_receipt_owns_setup_until_original_terminal_join() -> TestResult {
    use twt_dialog::management::HostPacket;
    use wireless_mt7925::management_tx::Slot as NativeSlot;

    let (registry, interface, peer, mut authority) = fixture()?;
    let pending = setup(&mut authority, SCOPE, 1, SUPPORT)?;
    let id = pending.ticket.id();
    let binding = checked(Binding::new(&authority, id, &registry, peer, SCOPE))?;
    let (associated, mut dialog) = checked(dialogue(
        &registry,
        peer,
        &mut authority,
        binding,
        pending.ticket,
        Mode::Suggest,
    ))?;
    let (mut station, route) = exchange::connected(&registry, interface, peer)?;
    assert_eq!(route, dialog.route());
    let body = dialog.body();
    let mut frame = [0; 24 + wire::SETUP_LEN];
    checked(dialog.write_frame(&mut frame))?;
    let mut native = NativeSlot::default();
    let original = checked(native.reserve_action(route, &station, None, &body, &frame))?;
    {
        let mut host = HostPacket::Setup(&mut dialog);
        let mut wrong = frame;
        wrong[26] ^= 0x80;
        assert_eq!(
            host.bind(&mut authority, &original, &wrong),
            Err(Error::Wire)
        );
        checked(host.bind(&mut authority, &original, &frame))?;
        assert_eq!(
            authority.complete(pending.ticket, Completion::NoEffect),
            Err(twt::Error::State)
        );
        checked(native.arm(original, route, &mut station))?;
        checked(host.arm(
            &mut authority,
            &original,
            &associated,
            &registry,
            NEGOTIATION_TIME,
            &frame,
        ))?;
        checked(native.rollback(original, &mut station))?;
        checked(host.rollback(&mut authority, &original))?;
        assert_eq!(
            authority.complete(pending.ticket, Completion::NoEffect),
            Err(twt::Error::State)
        );
        checked(native.check_finish(original, false))?;
        checked(host.finish(&mut authority, &original))?;
        checked(native.finish(original, false))?;
    }

    let replacement = checked(native.reserve_action(route, &station, None, &body, &frame))?;
    assert_ne!(replacement, original);
    {
        let mut host = HostPacket::Setup(&mut dialog);
        checked(host.bind(&mut authority, &replacement, &frame))?;
        checked(native.arm(replacement, route, &mut station))?;
        checked(host.arm(
            &mut authority,
            &replacement,
            &associated,
            &registry,
            NEGOTIATION_TIME,
            &frame,
        ))?;
        assert_eq!(host.finish(&mut authority, &original), Err(Error::Stale));
        assert_eq!(
            host.rollback(&mut authority, &original),
            Err(Error::Negotiation(twt::Error::State))
        );
        assert_eq!(
            authority.complete(pending.ticket, Completion::NoEffect),
            Err(twt::Error::State)
        );
        checked(native.check_finish(replacement, true))?;
        checked(host.finish(&mut authority, &replacement))?;
        checked(native.finish(replacement, true))?;
    }
    assert!(!native.occupied());
    let mut reply = response(3, 0, 0, 4, 1000, 10)?;
    reply.token = dialog.token();
    let prepared = checked(receive_reply(
        &mut dialog,
        &associated,
        &mut authority,
        &registry,
        reply,
    ))?
    .ok_or("missing installation candidate")?;
    checked(prepared.validate(&authority, &registry))?;
    assert_eq!(
        authority.view(id).ok_or("agreement")?.state,
        State::Negotiating
    );
    Ok(())
}

// Exercise the actual device-wide router and original associated management
// slot together, including callbacks arriving in either physical order.
mod owner_integration {
    use super::*;
    use exchange::OwnerGate;
    use wireless_mt7925::{
        management_tx::{Receipt, Slot as NativeSlot},
        twt_dialog::owner::{Ingress, Owner as DeviceOwner, ReceiptSlot, SetupRequest},
    };

    type Agreements = DeviceOwner<[Slot; 4], [ReceiptSlot; 4]>;

    struct Fixture {
        registry: Registry,
        station: wireless_mac80211::mlme::Station,
        associated: Associated,
        native: NativeSlot,
        owner: Agreements,
    }

    fn proposal(flow: u8) -> TestResult<SetupRequest> {
        Ok(SetupRequest {
            flow: Flow::Individual(flow),
            agreement: checked(
                response(flow, 0, 0, 4, 0x1234, 3)?
                    .individual
                    .accepted(TSF, Owner::Firmware),
            )?,
            support: SUPPORT.union(Features::RESUME),
            mode: Mode::Suggest,
            now: NEGOTIATION_TIME,
            timeout: nz(100),
        })
    }

    impl Fixture {
        fn new() -> TestResult<Self> {
            let (registry, interface, peer, _) = fixture()?;
            let (station, route) = exchange::connected(&registry, interface, peer)?;
            let associated = checked(Associated::new(
                &registry,
                route,
                route.source().link(),
                &station,
                SCOPE,
            ))?;
            let owner = checked(DeviceOwner::new(
                EPOCH,
                nz(100),
                HOST,
                [Slot::EMPTY; 4],
                core::array::from_fn(|_| ReceiptSlot::EMPTY),
            ))?;
            Ok(Self {
                registry,
                station,
                associated,
                native: NativeSlot::default(),
                owner,
            })
        }

        fn start(&mut self, flow: u8) -> TestResult<twt::Ticket> {
            checked(
                self.owner
                    .start(&self.associated, &self.registry, proposal(flow)?),
            )
        }

        fn reserve(&mut self, ticket: twt::Ticket) -> TestResult<(Receipt, Vec<u8>)> {
            let (route, extent) = checked(self.owner.frame(ticket))?;
            let mut frame = vec![0; extent];
            checked(self.owner.write_frame(ticket, &mut frame))?;
            let receipt = checked(self.native.reserve_action(
                route,
                &self.station,
                None,
                &frame[24..],
                &frame,
            ))?;
            checked(self.owner.bind_management(ticket, &receipt, &frame))?;
            Ok((receipt, frame))
        }

        fn arm(&mut self, receipt: Receipt, frame: &[u8]) -> TestResult {
            checked(
                self.native
                    .arm(receipt, self.associated.route(), &mut self.station),
            )?;
            checked(self.owner.arm_management(
                &receipt,
                &self.associated,
                &self.registry,
                NEGOTIATION_TIME,
                frame,
            ))
        }

        fn finish(&mut self, receipt: Receipt, ack: bool) -> TestResult<twt::Ticket> {
            checked(self.native.check_finish(receipt, ack))?;
            let ticket = checked(self.owner.finish_management(&receipt))?;
            checked(self.native.finish(receipt, ack))?;
            Ok(ticket)
        }

        fn receive(&mut self, body: &[u8]) -> Result<Ingress, Error> {
            let frame = exchange::management_frame(13, body);
            self.owner.receive(
                &self.associated,
                &self.registry,
                NEGOTIATION_TIME,
                &admit_reply(&frame, &self.associated)?,
            )
        }

        fn publish(&mut self, prepared: &Prepared) -> TestResult {
            use wireless_mt7925::twt_dialog::owner::CommandAdmission;
            let current = match checked(self.owner.command_admission(prepared.ticket()))? {
                CommandAdmission::Live(_) => Some(&self.associated),
                CommandAdmission::Cleanup => None,
            };
            exchange::exercise_owner_gate(
                &mut self.owner,
                prepared,
                &self.registry,
                current,
                OwnerGate::Publish,
            )
        }

        fn install(&mut self, flow: u8) -> TestResult<twt::Id> {
            let ticket = self.start(flow)?;
            let (receipt, frame) = self.reserve(ticket)?;
            self.arm(receipt, &frame)?;
            let mut accepted = response(flow, 0, 0, 4, 1000, 10)?;
            accepted.token = frame[26];
            assert_eq!(
                checked(self.receive(&accepted.encode()))?,
                Ingress::Setup {
                    ticket,
                    accepted: true
                }
            );
            assert_eq!(self.finish(receipt, true)?, ticket);
            let prepared = checked(self.owner.setup_command(ticket.id(), &self.registry))?
                .ok_or("missing candidate")?;
            self.publish(&prepared)?;
            // Independent installation proof, not an ACK.
            checked(self.owner.complete(
                ticket,
                Completion::Applied(prepared.candidate().ok_or("candidate")?),
            ))?;
            Ok(ticket.id())
        }
    }

    #[test]
    fn device_owner_rejects_another_device_or_boot_before_reservation() -> TestResult {
        let f = Fixture::new()?;
        for boot in [
            Epoch {
                device: nz(EPOCH.device.get() + 1),
                ..EPOCH
            },
            Epoch {
                generation: nz(EPOCH.generation.get() + 1),
                ..EPOCH
            },
        ] {
            let mut owner: Agreements = checked(DeviceOwner::new(
                boot,
                nz(101),
                HOST,
                [Slot::EMPTY; 4],
                core::array::from_fn(|_| ReceiptSlot::EMPTY),
            ))?;
            assert_eq!(owner.boot(), boot);
            assert_eq!(
                owner.start(&f.associated, &f.registry, proposal(1)?),
                Err(Error::Stale)
            );
            assert!(owner.drained());
        }
        Ok(())
    }

    #[test]
    fn exact_boot_retirement_retains_original_visible_management_until_joined() -> TestResult {
        let mut f = Fixture::new()?;
        // The outstanding native packet occupies an earlier table slot
        // than the unrelated installed agreement.
        let pending = f.start(2)?;
        let installed = f.install(1)?;
        assert!(pending.id().storage_index() < installed.storage_index());
        let (receipt, frame) = f.reserve(pending)?;
        f.arm(receipt, &frame)?;
        let foreign = Epoch {
            generation: nz(EPOCH.generation.get() + 1),
            ..EPOCH
        };
        assert_eq!(f.owner.retire_boot(foreign), Err(Error::Stale));
        assert!(
            f.owner
                .authority()
                .view(installed)
                .is_some_and(|view| !view.closing)
        );
        assert!(f.owner.retire_boot(EPOCH).is_err());
        assert!(
            f.owner
                .authority()
                .view(pending.id())
                .is_some_and(|view| view.closing)
        );
        assert!(!f.owner.drained());
        assert!(f.owner.authority().view(installed).is_none());
        assert_eq!(f.finish(receipt, false)?, pending);
        checked(f.owner.retire_boot(EPOCH))?;
        assert!(f.owner.drained());
        assert!(f.start(3).is_err());
        assert_eq!(f.owner.finish_management(&receipt), Err(Error::Stale));
        Ok(())
    }

    #[test]
    fn device_owner_cannot_exceed_recovered_firmware_capacity() -> TestResult {
        let _owner = checked(DeviceOwner::new(
            EPOCH,
            nz(100),
            HOST,
            [Slot::EMPTY; 8],
            core::array::from_fn::<_, 8, _>(|_| ReceiptSlot::EMPTY),
        ))?;
        assert!(matches!(
            DeviceOwner::new(
                EPOCH,
                nz(100),
                HOST,
                [Slot::EMPTY; 9],
                core::array::from_fn::<_, 9, _>(|_| ReceiptSlot::EMPTY),
            ),
            Err(Error::Target)
        ));
        Ok(())
    }

    #[test]
    fn exact_slot_routes_two_dialogues_and_early_reply_without_second_tx_owner() -> TestResult {
        let mut f = Fixture::new()?;
        let first = f.start(1)?;
        let second = f.start(2)?;
        assert_ne!(first.id(), second.id());
        let (receipt, frame) = f.reserve(first)?;
        let (_, second_len) = checked(f.owner.frame(second))?;
        let mut second_frame = vec![0; second_len];
        checked(f.owner.write_frame(second, &mut second_frame))?;
        assert_ne!(frame[26], second_frame[26]);
        f.arm(receipt, &frame)?;
        let mut accepted = response(3, 0, 0, 4, 1000, 10)?;
        accepted.token = second_frame[26];
        assert_eq!(f.receive(&accepted.encode()), Err(Error::Stale));
        accepted.token = frame[26];
        assert_eq!(
            checked(f.receive(&accepted.encode()))?,
            Ingress::Setup {
                ticket: first,
                accepted: true
            }
        );
        assert_eq!(
            checked(f.owner.setup_command(first.id(), &f.registry))?,
            None
        );
        assert!(f.start(3).is_err());
        assert_eq!(f.finish(receipt, true)?, first);
        let prepared =
            checked(f.owner.setup_command(first.id(), &f.registry))?.ok_or("missing candidate")?;
        assert_eq!(prepared.record().bytes()[11], 3);
        assert_eq!(f.owner.published_table(first), Err(Error::Action));
        f.publish(&prepared)?;
        let publication = checked(f.owner.published_table(first))?;
        assert_eq!(publication.ticket(), first);
        assert_eq!(publication.binding(), f.associated.bss());
        assert_eq!(publication.record(), prepared.record());
        let sample = diagnostic_observation::vacant_publication(&publication)?;
        assert_eq!(
            checked(f.owner.compare_table(first, &sample))?,
            twt_dialog::diagnostic::TableComparison::Vacant
        );
        assert_eq!(
            f.owner
                .authority()
                .view(first.id())
                .ok_or("agreement")?
                .state,
            State::Negotiating
        );
        checked(f.owner.complete(
            first,
            Completion::Applied(prepared.candidate().ok_or("candidate")?),
        ))?;
        assert_eq!(f.owner.frame(first), Err(Error::Stale));
        let (next_receipt, next_frame) = f.reserve(second)?;
        assert_ne!(receipt, next_receipt);
        assert_eq!(f.owner.finish_management(&receipt), Err(Error::Stale));
        f.arm(next_receipt, &next_frame)?;
        let mut rejected = response(2, 0, 0, 4, 1000, 10)?;
        rejected.token = next_frame[26];
        rejected.individual.request =
            wire::RequestType::from_raw((rejected.individual.request.raw() & !0xe) | (7 << 1));
        assert_eq!(
            checked(f.receive(&rejected.encode()))?,
            Ingress::Setup {
                ticket: second,
                accepted: false
            }
        );
        assert!(f.owner.authority().view(second.id()).is_some());
        assert_eq!(f.finish(next_receipt, false)?, second);
        assert!(f.owner.authority().view(second.id()).is_none());
        let replacement = f.start(2)?;
        assert_eq!(
            replacement.id().storage_index(),
            second.id().storage_index()
        );
        assert_ne!(replacement.id(), second.id());
        assert_eq!(f.owner.finish_management(&next_receipt), Err(Error::Stale));
        checked(f.owner.cancel(replacement))?;
        assert_eq!(
            f.owner
                .authority()
                .view(first.id())
                .ok_or("lost first")?
                .state,
            State::Active
        );
        Ok(())
    }

    #[test]
    fn firmware_gate_requires_original_live_association_and_allows_closed_cleanup() -> TestResult {
        let mut f = Fixture::new()?;
        let ticket = f.start(1)?;
        let (receipt, frame) = f.reserve(ticket)?;
        f.arm(receipt, &frame)?;
        let mut accepted = response(1, 0, 0, 4, 1000, 10)?;
        accepted.token = frame[26];
        checked(f.receive(&accepted.encode()))?;
        assert_eq!(f.finish(receipt, true)?, ticket);
        let prepared =
            checked(f.owner.setup_command(ticket.id(), &f.registry))?.ok_or("missing candidate")?;
        let result = Completion::Applied(prepared.candidate().ok_or("candidate")?);
        assert_eq!(f.owner.complete(ticket, result), Err(Error::Action));
        exchange::exercise_owner_gate(
            &mut f.owner,
            &prepared,
            &f.registry,
            None,
            OwnerGate::Reject,
        )?;
        exchange::exercise_owner_gate(
            &mut f.owner,
            &prepared,
            &f.registry,
            Some(&f.associated),
            OwnerGate::Rollback,
        )?;
        assert_eq!(f.owner.complete(ticket, result), Err(Error::Action));
        assert_eq!(
            checked(f.owner.setup_command(ticket.id(), &f.registry))?,
            Some(prepared)
        );
        exchange::exercise_owner_gate(
            &mut f.owner,
            &prepared,
            &f.registry,
            Some(&f.associated),
            OwnerGate::Publish,
        )?;
        checked(f.owner.complete(
            ticket,
            Completion::Applied(prepared.candidate().ok_or("candidate")?),
        ))?;
        let close = checked(wire::teardown(Flow::Individual(1)))?;
        checked(f.receive(&close))?;
        let remove = checked(f.owner.begin_firmware_action(
            ticket.id(),
            Action::Terminate,
            NEGOTIATION_TIME,
            nz(100),
        ))?;
        let delete = checked(f.owner.prepare_delete(remove, &f.registry))?;
        exchange::exercise_owner_gate(
            &mut f.owner,
            &delete,
            &f.registry,
            Some(&f.associated),
            OwnerGate::Reject,
        )?;
        exchange::exercise_owner_gate(
            &mut f.owner,
            &delete,
            &f.registry,
            None,
            OwnerGate::Publish,
        )?;
        checked(
            f.owner
                .complete(remove, Completion::Applied(Applied::Terminated)),
        )?;
        assert!(f.owner.drained());
        Ok(())
    }

    #[test]
    fn joined_publications_can_reconcile_retained_closing_bss() -> TestResult {
        let mut f = Fixture::new()?;
        let ticket = f.start(1)?;
        let (receipt, frame) = f.reserve(ticket)?;
        f.arm(receipt, &frame)?;
        let mut accepted = response(1, 0, 0, 4, 1000, 10)?;
        accepted.token = frame[26];
        checked(f.receive(&accepted.encode()))?;
        assert_eq!(f.finish(receipt, true)?, ticket);
        let prepared =
            checked(f.owner.setup_command(ticket.id(), &f.registry))?.ok_or("candidate")?;
        f.publish(&prepared)?;
        let add = checked(f.owner.published_table(ticket))?;
        checked(add.validate(&f.registry))?;
        let close = checked(wire::teardown(Flow::Individual(1)))?;
        checked(f.receive(&close))?;
        let source = f.associated.route().source();
        let interface = source.interface();
        let peer = source.link().station;
        checked(f.registry.close(peer))?;
        checked(f.registry.close(interface))?;
        // Reconcile an add that was visible before the peer and BSS closed.
        // This is a read of old ownership, never new admission.
        checked(add.validate(&f.registry))?;
        assert!(
            f.owner
                .authority()
                .view(ticket.id())
                .is_some_and(|view| view.closing)
        );
        checked(f.owner.complete(
            ticket,
            Completion::Applied(prepared.candidate().ok_or("candidate")?),
        ))?;
        assert!(
            f.owner
                .authority()
                .view(ticket.id())
                .is_some_and(|view| view.closing && view.state == State::Active)
        );
        assert_eq!(f.associated.bss().validate(&f.registry), Err(Error::Stale));
        let remove = checked(f.owner.begin_firmware_action(
            ticket.id(),
            Action::Terminate,
            NEGOTIATION_TIME,
            nz(100),
        ))?;
        let delete = checked(f.owner.prepare_delete(remove, &f.registry))?;
        f.publish(&delete)?;
        let publication = checked(f.owner.published_table(remove))?;
        checked(publication.validate(&f.registry))?;
        let mut foreign = Registry::new(Epoch {
            generation: nz(EPOCH.generation.get() + 1),
            ..EPOCH
        });
        install_interface(
            &mut foreign,
            Connection::InfrastructureStation,
            BssState::Connected,
            SELECTORS,
        )?;
        assert_eq!(publication.validate(&foreign), Err(Error::Stale));
        // Peer removal does not by itself replace the BSS binding.
        let pending = checked(f.registry.begin(peer, Operation::Remove))?;
        checked(publication.validate(&f.registry))?;
        checked(f.registry.complete(pending, Outcome::Accepted))?;
        checked(f.registry.release_after_fence(peer))?;
        // A BSS firmware operation is no longer the retained closing
        // revision whose physical scheduler row was sampled.
        let _pending = checked(
            f.registry
                .begin_interface(interface, Operation::Remove, None),
        )?;
        assert_eq!(publication.validate(&f.registry), Err(Error::Stale));
        Ok(())
    }

    #[test]
    fn native_terminal_routes_to_closed_original_without_reopening_association() -> TestResult {
        for visible in [false, true] {
            let mut f = Fixture::new()?;
            let ticket = f.start(1)?;
            let (receipt, frame) = f.reserve(ticket)?;
            if visible {
                f.arm(receipt, &frame)?;
            }
            f.owner.close_peer(SCOPE.device, SCOPE.peer.ok_or("peer")?);
            assert_eq!(
                f.owner.fenced(ticket.id()),
                Err(Error::Negotiation(twt::Error::State))
            );
            if !visible {
                assert!(
                    f.owner
                        .arm_management(
                            &receipt,
                            &f.associated,
                            &f.registry,
                            NEGOTIATION_TIME,
                            &frame
                        )
                        .is_err()
                );
            }
            assert_eq!(f.finish(receipt, false)?, ticket);
            checked(f.owner.fenced(ticket.id()))?;
            assert!(f.owner.drained());
            assert_eq!(f.owner.finish_management(&receipt), Err(Error::Stale));
        }
        Ok(())
    }

    #[test]
    fn invalid_setup_rolls_back_original_table_slot_before_any_native_reservation() -> TestResult {
        let mut f = Fixture::new()?;
        let mut invalid = proposal(1)?;
        invalid.agreement.owner = Owner::Host;
        assert!(f.owner.start(&f.associated, &f.registry, invalid).is_err());
        assert!(f.owner.drained());
        let ticket = f.start(1)?;
        assert_eq!(ticket.id().storage_index(), 0);
        checked(f.owner.cancel(ticket))?;
        assert!(f.owner.drained());
        Ok(())
    }

    #[test]
    fn local_termination_routes_original_receipt_before_firmware_delete() -> TestResult {
        let mut f = Fixture::new()?;
        let id = f.install(3)?;
        let ticket = checked(f.owner.begin_local_teardown(
            id,
            &f.associated,
            &f.registry,
            NEGOTIATION_TIME,
            nz(100),
        ))?;
        let (receipt, frame) = f.reserve(ticket)?;
        assert_eq!(&frame[24..], &[wire::CATEGORY, wire::TEARDOWN_ACTION, 3]);
        f.arm(receipt, &frame)?;
        assert_eq!(
            f.owner.prepare_delete(ticket, &f.registry),
            Err(Error::Action)
        );
        assert_eq!(f.finish(receipt, true)?, ticket);
        let delete = checked(f.owner.prepare_delete(ticket, &f.registry))?;
        assert_eq!(
            delete.record().bytes()[8],
            u8::try_from(id.storage_index()).map_err(|_| "index")?
        );
        assert_eq!(delete.record().bytes()[11], 3);
        assert_eq!(
            f.owner
                .complete(ticket, Completion::Applied(Applied::Terminated)),
            Err(Error::Action)
        );
        f.publish(&delete)?;
        checked(
            f.owner
                .complete(ticket, Completion::Applied(Applied::Terminated)),
        )?;
        assert!(f.owner.drained());
        Ok(())
    }

    #[test]
    fn peer_teardown_and_pause_resume_keep_exact_original_setup_record() -> TestResult {
        let mut f = Fixture::new()?;
        let first = f.install(1)?;
        let second = f.install(2)?;
        let peer_close = checked(wire::teardown(Flow::Individual(1)))?;
        assert!(
            matches!(checked(f.receive(&peer_close))?, Ingress::Teardown(observed) if observed.closed == 1)
        );
        assert!(
            f.owner
                .authority()
                .view(first)
                .is_some_and(|view| view.closing)
        );
        assert!(
            f.owner
                .authority()
                .view(second)
                .is_some_and(|view| !view.closing)
        );
        assert_eq!(
            f.owner
                .begin_firmware_action(second, Action::Terminate, NEGOTIATION_TIME, nz(100)),
            Err(Error::Unsupported)
        );
        let remove = checked(f.owner.begin_firmware_action(
            first,
            Action::Terminate,
            NEGOTIATION_TIME,
            nz(100),
        ))?;
        let delete = checked(f.owner.prepare_delete(remove, &f.registry))?;
        assert_eq!(delete.record().bytes()[11], 1);
        f.publish(&delete)?;
        checked(
            f.owner
                .complete(remove, Completion::Applied(Applied::Terminated)),
        )?;
        let pause = checked(f.owner.begin_firmware_action(
            second,
            Action::Pause,
            NEGOTIATION_TIME,
            nz(100),
        ))?;
        let delete = checked(f.owner.prepare_delete(pause, &f.registry))?;
        assert_eq!(
            f.owner
                .complete(pause, Completion::Applied(Applied::Paused)),
            Err(Error::Action)
        );
        f.publish(&delete)?;
        checked(
            f.owner
                .complete(pause, Completion::Applied(Applied::Paused)),
        )?;
        let target = Stamp {
            clock: TSF,
            ticks: TSF_TARGET.wrapping_add(1_000_000),
        };
        let resume = checked(f.owner.begin_firmware_action(
            second,
            Action::Resume(target),
            NEGOTIATION_TIME,
            nz(100),
        ))?;
        let record = checked(f.owner.prepare_resume(resume, &f.registry, target))?;
        assert_eq!(record.record().bytes()[11], 2);
        assert_eq!(record.record().target_tsf(), target.ticks);
        let other_target = Stamp {
            ticks: target.ticks + 1024,
            ..target
        };
        let other = checked(f.owner.prepare_resume(resume, &f.registry, other_target))?;
        assert_ne!(other.record(), record.record());
        assert_eq!(
            f.owner
                .complete(resume, Completion::Applied(Applied::Resumed(target))),
            Err(Error::Action)
        );
        f.publish(&record)?;
        assert_eq!(
            f.owner
                .complete(resume, Completion::Applied(Applied::Resumed(other_target))),
            Err(Error::Action)
        );
        checked(
            f.owner
                .complete(resume, Completion::Applied(Applied::Resumed(target))),
        )?;
        assert_eq!(
            f.owner.authority().view(second).ok_or("lost second")?.state,
            State::Active
        );
        Ok(())
    }
    #[test]
    fn old_publication_read_cannot_satisfy_identical_later_delete() -> TestResult {
        let mut f = Fixture::new()?;
        let id = f.install(1)?;
        let pause =
            checked(
                f.owner
                    .begin_firmware_action(id, Action::Pause, NEGOTIATION_TIME, nz(100)),
            )?;
        let delete = checked(f.owner.prepare_delete(pause, &f.registry))?;
        f.publish(&delete)?;
        let previous = checked(f.owner.published_table(pause))?;
        let sample = diagnostic_observation::vacant_publication(&previous)?;
        let mut scratch = twt_dialog::diagnostic::scheduler::Scratch::new();
        let scheduler_sample = diagnostic_observation::vacant_scheduler(&previous, &mut scratch)?;
        assert_eq!(
            checked(f.owner.compare_scheduler(pause, &scheduler_sample))?,
            twt_dialog::diagnostic::TableComparison::Vacant
        );
        assert_eq!(
            checked(f.owner.compare_table(pause, &sample))?,
            twt_dialog::diagnostic::TableComparison::Vacant
        );
        checked(
            f.owner
                .complete(pause, Completion::Applied(Applied::Paused)),
        )?;
        let target = Stamp {
            clock: TSF,
            ticks: TSF_TARGET.wrapping_add(1_000_000),
        };
        let resume = checked(f.owner.begin_firmware_action(
            id,
            Action::Resume(target),
            NEGOTIATION_TIME,
            nz(100),
        ))?;
        let add = checked(f.owner.prepare_resume(resume, &f.registry, target))?;
        f.publish(&add)?;
        assert_eq!(f.owner.compare_table(resume, &sample), Err(Error::Stale));
        checked(
            f.owner
                .complete(resume, Completion::Applied(Applied::Resumed(target))),
        )?;
        let next =
            checked(
                f.owner
                    .begin_firmware_action(id, Action::Pause, NEGOTIATION_TIME, nz(100)),
            )?;
        let next_delete = checked(f.owner.prepare_delete(next, &f.registry))?;
        assert_eq!(delete.record(), next_delete.record());
        f.publish(&next_delete)?;
        let current = checked(f.owner.published_table(next))?;
        assert_ne!(previous.ticket(), current.ticket());
        assert_eq!(previous.binding(), current.binding());
        assert_eq!(previous.record(), current.record());
        assert_eq!(f.owner.compare_table(next, &sample), Err(Error::Stale));
        assert_eq!(
            f.owner.compare_scheduler(next, &scheduler_sample),
            Err(Error::Stale)
        );
        let scheduler_sample = diagnostic_observation::vacant_scheduler(&current, &mut scratch)?;
        assert_eq!(
            checked(f.owner.compare_scheduler(next, &scheduler_sample))?,
            twt_dialog::diagnostic::TableComparison::Vacant
        );
        let delayed = diagnostic_observation::vacant_publication(&previous)?;
        assert_eq!(f.owner.compare_table(next, &delayed), Err(Error::Stale));
        let fresh = diagnostic_observation::vacant_publication(&current)?;
        assert_eq!(
            checked(f.owner.compare_table(next, &fresh))?,
            twt_dialog::diagnostic::TableComparison::Vacant
        );
        assert_eq!(
            f.owner.authority().view(id).ok_or("lost agreement")?.state,
            State::Active
        );
        checked(f.owner.complete(next, Completion::Applied(Applied::Paused)))?;
        Ok(())
    }

    #[test]
    fn paused_termination_uses_confirmed_absence_but_still_requires_peer_close() -> TestResult {
        let mut f = Fixture::new()?;
        let id = f.install(1)?;
        let pause =
            checked(
                f.owner
                    .begin_firmware_action(id, Action::Pause, NEGOTIATION_TIME, nz(100)),
            )?;
        let delete = checked(f.owner.prepare_delete(pause, &f.registry))?;
        f.publish(&delete)?;
        checked(
            f.owner
                .complete(pause, Completion::Applied(Applied::Paused)),
        )?;
        let terminate = checked(f.owner.begin_local_teardown(
            id,
            &f.associated,
            &f.registry,
            NEGOTIATION_TIME,
            nz(100),
        ))?;
        let (receipt, frame) = f.reserve(terminate)?;
        f.arm(receipt, &frame)?;
        assert_eq!(
            f.owner
                .complete(terminate, Completion::Applied(Applied::Terminated)),
            Err(Error::Action)
        );
        assert_eq!(f.finish(receipt, true)?, terminate);
        assert_eq!(
            f.owner.prepare_delete(terminate, &f.registry),
            Err(Error::Action)
        );
        checked(
            f.owner
                .complete(terminate, Completion::Applied(Applied::Terminated)),
        )?;
        assert!(f.owner.drained());
        Ok(())
    }
}

// Independent raw words from the retained August firmware capture.
// The second BSS row has a different timer context from the first.
mod diagnostic_observation {
    use super::*;
    use wireless_mt7925::{
        board_policy::Digests,
        twt_dialog::{
            TsfBinding,
            diagnostic::{Layout, Observation},
        },
    };

    const IDLE_BSS1: [u32; 10] = [
        0,
        0,
        0,
        0,
        0x0123_4567,
        0,
        0x00ef_0000,
        0x0223_1114,
        0xe009_be26,
        0xff00_ffff,
    ];

    fn second_bss() -> TestResult<TsfBinding> {
        bss_on_radio(Some(1))
    }

    fn bss_on_radio(radio: Option<u8>) -> TestResult<TsfBinding> {
        let mut registry = Registry::new(EPOCH);
        install_interface(
            &mut registry,
            Connection::InfrastructureStation,
            BssState::Disconnected,
            SELECTORS,
        )?;
        let interface = install_interface(
            &mut registry,
            Connection::InfrastructureStation,
            BssState::Disconnected,
            Selectors {
                own_mac: 0x11,
                radio,
                ..SELECTORS
            },
        )?;
        checked(TsfBinding::new(&registry, interface))
    }

    fn word(address: u32) -> TestResult<u32> {
        match address {
            0x0221_bfc4 => Ok(0x14),
            0x0221_bfc8 => Ok(0xe002_e834),
            0x0222_8858 => Ok(0x5f74_7774),
            0x0222_885c => Ok(0x0061_7473),
            0x0222_8878 => Ok(0xe009_bebc),
            0x0226_4e60..=0x0226_4e84 if address.is_multiple_of(4) => {
                Ok(IDLE_BSS1[((address - 0x0226_4e60) / 4) as usize])
            }
            _ => Err(format!("unexpected physical address {address:#x}")),
        }
    }

    pub fn vacant_publication(
        publication: &twt_dialog::diagnostic::Publication,
    ) -> TestResult<twt_dialog::diagnostic::PublishedSample> {
        let layout = Layout::qualify(EPOCH, Digests::WYSE).ok_or("layout")?;
        let index = publication.record().bytes()[8];
        let base = 0x0226_4300 + u32::from(index) * 80;
        let mut reads = 0;
        let Observation::Sample(sample) = layout.observe_publication(publication, |address| {
            if (base..base + 80).contains(&address) && address.is_multiple_of(4) {
                reads += 1;
                // Seeded slot identity at offset 0x2b (word at 0x28).
                Ok(if address == base + 0x28 {
                    u32::from(index) << 24
                } else {
                    0
                })
            } else {
                word(address)
            }
        })?
        else {
            return Err("missing publication observation".into());
        };
        assert_eq!(reads, 40);
        assert_eq!(sample.publication(), publication);
        Ok(sample)
    }

    pub fn vacant_scheduler<'a>(
        publication: &twt_dialog::diagnostic::Publication,
        scratch: &'a mut twt_dialog::diagnostic::scheduler::Scratch,
    ) -> TestResult<twt_dialog::diagnostic::scheduler::PublishedSample<'a>> {
        let layout = Layout::qualify(EPOCH, Digests::WYSE).ok_or("layout")?;
        let index = publication.record().bytes()[8];
        let base = 0x0226_4300 + u32::from(index) * 80;
        let Observation::Sample(sample) =
            layout.observe_published_scheduler(publication, scratch, |address| {
                if (base..base + 80).contains(&address) && address.is_multiple_of(4) {
                    Ok(if address == base + 0x28 {
                        u32::from(index) << 24
                    } else {
                        0
                    })
                } else if matches!(
                    address,
                    0x0226_4630
                        | 0x0226_4634
                        | 0x0226_4688
                        | 0x0226_4694
                        | 0x0226_4698
                        | 0x0226_469c
                        | 0x0226_4c20
                        | 0x0226_4e28
                ) {
                    Ok(0)
                } else {
                    word(address)
                }
            })?
        else {
            return Err("missing publication scheduler sample".into());
        };
        assert_eq!(sample.publication(), publication);
        Ok(sample)
    }

    pub fn table_sample(
        binding: TsfBinding,
        index: u8,
        before: &[u8; 80],
        after: &[u8; 80],
    ) -> TestResult<twt_dialog::diagnostic::TableSample> {
        let layout = Layout::qualify(EPOCH, Digests::WYSE).ok_or("layout")?;
        let base = 0x0226_4300 + u32::from(index) * 80;
        let mut reads = 0;
        let Observation::Sample(sample) = layout.observe_table(binding, index, |address| {
            if (base..base + 80).contains(&address) && address.is_multiple_of(4) {
                let row = if reads < 20 { before } else { after };
                reads += 1;
                let offset = usize::try_from(address - base).map_err(|e| e.to_string())?;
                Ok(u32::from_le_bytes(
                    row[offset..offset + 4].try_into().map_err(|_| "word")?,
                ))
            } else {
                word(address)
            }
        })?
        else {
            return Err("missing table sample".into());
        };
        assert_eq!(reads, 40);
        assert_eq!(sample.index(), index);
        assert_eq!(sample.binding(), binding);
        Ok(sample)
    }

    #[test]
    fn scheduler_configuration_matches_exact_command_not_dynamic_windows() -> TestResult {
        use twt_dialog::diagnostic::TableComparison as C;
        let binding = second_bss()?;
        let target = checked(Target::new(7, 1, 17, 7, 13))?;
        let record =
            checked(target.encode_add(response(7, 0x8010, 0, 0x34, 0x4567, 19)?.individual, TSF))?;
        let mut active = [0; 80];
        // Field offsets and values come from the firmware stores, not the
        // decoder or encoder under test. Interval exceeds 32 bits.
        active[0x10..0x18].copy_from_slice(&0xfedc_ba98_7654_3210_u64.to_le_bytes());
        active[0x18..0x20].copy_from_slice(&0x0002_2b38_0000_u64.to_le_bytes());
        active[0x20..0x2e].copy_from_slice(&[1, 17, 13, 0, 0, 0x34, 0, 0, 7, 3, 1, 7, 0, 7]);
        let mut later = active;
        later[0..16].fill(0x55);
        let sample = table_sample(binding, 7, &active, &later)?;
        assert_eq!(sample.entries()[1].bytes(), &later);
        assert_eq!(sample.compare(record), C::MatchesAdd);
        assert_eq!(
            sample.compare(target.encode_delete()),
            C::DeleteTargetPresent
        );
        let foreign = checked(Target::new(6, 1, 17, 7, 13))?.encode_delete();
        assert_eq!(sample.compare(foreign), C::Foreign);
        for offset in [0x10, 0x18, 0x21, 0x22, 0x24, 0x28, 0x2a, 0x2c, 0x2d] {
            let mut changed = active;
            changed[offset] ^= 1;
            assert_eq!(
                table_sample(binding, 7, &active, &changed)?.compare(record),
                C::Changing
            );
            assert_eq!(
                table_sample(binding, 7, &changed, &changed)?.compare(record),
                C::Different
            );
        }
        let mut vacant = active;
        vacant[0x20] = 0;
        assert_eq!(
            table_sample(binding, 7, &active, &vacant)?.compare(record),
            C::Changing
        );
        assert_eq!(
            table_sample(binding, 7, &vacant, &vacant)?.compare(record),
            C::Vacant
        );
        let mut wrong = active;
        wrong[0x2b] = 6;
        assert_eq!(
            table_sample(binding, 7, &wrong, &wrong)?.compare(record),
            C::Unsupported
        );
        wrong = active;
        wrong[0x20] = 2;
        assert_eq!(
            table_sample(binding, 7, &wrong, &wrong)?.compare(record),
            C::Unsupported
        );
        let mut unsupported = *record.bytes();
        unsupported[28] |= 0x80;
        assert_eq!(
            sample.compare(checked(Record::decode(&unsupported))?),
            C::Unsupported
        );
        Ok(())
    }

    #[test]
    fn scheduler_reader_rejects_outside_table_and_guard_changes() -> TestResult {
        let binding = second_bss()?;
        let layout = Layout::qualify(EPOCH, Digests::WYSE).ok_or("layout")?;
        assert_eq!(
            layout.observe_table(binding, 8, |_| Err::<u32, _>("unexpected read")),
            Ok(Observation::InvalidIndex)
        );
        let base = 0x0226_4300 + 7 * 80;
        let mut guards = 0;
        assert_eq!(
            layout.observe_table(binding, 7, |address| {
                if address == 0x0221_bfc8 {
                    guards += 1;
                    if guards == 2 {
                        return Ok(0);
                    }
                }
                if (base..base + 80).contains(&address) {
                    Ok(0)
                } else {
                    word(address)
                }
            })?,
            Observation::LayoutMismatch
        );
        assert_eq!(
            layout.observe_table(binding, 7, |address| {
                if (base..base + 80).contains(&address) {
                    Ok(u32::MAX)
                } else {
                    word(address)
                }
            })?,
            Observation::Unavailable
        );
        Ok(())
    }

    const SCHEDULER_ROW: u32 = 0x0226_4530;
    const SCHEDULER_TIMER: u32 = 0x0226_4568;
    const SCHEDULER_CONTEXT: u32 = 0x0226_47a0;
    const SCHEDULER_DEADLINE: u64 = 0xfedc_ba98_7654_3210;

    fn scheduler_word(address: u32) -> TestResult<u32> {
        // Independent recovered absolute addresses: slot 7, context 3,
        // heap 1 position 1. The timer is embedded at row offset 0x38.
        let mut row = [0; 80];
        row[0x20..0x2e].copy_from_slice(&[1, 17, 13, 0, 0, 0x34, 0, 0, 7, 3, 1, 7, 0, 7]);
        row[0x38..0x40].copy_from_slice(&SCHEDULER_DEADLINE.to_le_bytes());
        row[0x40..0x44].copy_from_slice(&1_u32.to_le_bytes());
        row[0x44..0x48].copy_from_slice(&0x0226_4530_u32.to_le_bytes());
        if (SCHEDULER_ROW..SCHEDULER_ROW + 80).contains(&address) {
            let offset = usize::try_from(address - SCHEDULER_ROW).map_err(|e| e.to_string())?;
            return Ok(u32::from_le_bytes(
                row[offset..offset + 4].try_into().map_err(|_| "row")?,
            ));
        }
        match address {
            a if a == SCHEDULER_CONTEXT + 0x10 => Ok(1),
            a if a == SCHEDULER_CONTEXT + 0x14 => Ok(0x0101_1100),
            a if a == SCHEDULER_CONTEXT + 0x68 => Ok(SCHEDULER_ROW),
            a if a == SCHEDULER_CONTEXT + 0x74 => Ok(13),
            a if a == SCHEDULER_CONTEXT + 0x78 => Ok(0x0300_0000),
            a if a == SCHEDULER_CONTEXT + 0x7c => Ok(7),
            0x0226_4c20 => Ok(1),
            0x0226_4a28 => Ok(0xdead_beef),
            0x0226_4e28 => Ok(2),
            0x0226_4c30 => Ok(0x0226_4620),
            0x0226_4c40 => Ok(SCHEDULER_TIMER),
            0x0226_4c38 => Ok(0x7654_3210),
            0x0226_4c3c => Ok(0xfedc_ba98),
            _ => word(address),
        }
    }

    #[test]
    fn scheduler_context_and_timer_membership_rejoin_original_row() -> TestResult {
        use twt_dialog::diagnostic::scheduler::{HeapMatch, Scratch, TimerPresence};
        let layout = Layout::qualify(EPOCH, Digests::WYSE).ok_or("layout")?;
        let binding = second_bss()?;
        let mut scratch = Scratch::new();
        let read = scheduler_word;
        let Observation::Sample(sample) =
            layout.observe_scheduler(binding, 7, &mut scratch, read)?
        else {
            return Err("missing scheduler observation".into());
        };
        let expected = HeapMatch {
            radio: 1,
            position: 1,
            deadline: SCHEDULER_DEADLINE,
        };
        for snapshot in sample.snapshots() {
            assert!(snapshot.context_matches());
            assert_eq!(snapshot.context().ok_or("context")?.allocated(), (3, 1, 1));
            assert_eq!(snapshot.timer(), TimerPresence::Present(expected));
            assert_eq!(snapshot.linked_timer(), Some(expected));
            assert_eq!(
                snapshot.embedded_timer(),
                (SCHEDULER_DEADLINE, 1, SCHEDULER_ROW)
            );
        }
        let Observation::Sample(foreign) =
            layout.observe_scheduler(binding, 7, &mut scratch, |address| {
                if address == SCHEDULER_CONTEXT + 0x68 {
                    Ok(0x0226_4300)
                } else {
                    read(address)
                }
            })?
        else {
            return Err("missing foreign sample".into());
        };
        assert_eq!(
            foreign.snapshots()[0].timer(),
            TimerPresence::Present(expected)
        );
        assert_eq!(foreign.snapshots()[0].linked_timer(), None);
        let Observation::Sample(wrong_role) =
            layout.observe_scheduler(binding, 7, &mut scratch, |address| {
                if address == SCHEDULER_CONTEXT + 0x14 {
                    Ok(0x0101_1101)
                } else {
                    read(address)
                }
            })?
        else {
            return Err("missing role mismatch sample".into());
        };
        assert_eq!(wrong_role.snapshots()[0].linked_timer(), None);
        Ok(())
    }

    #[test]
    fn original_bss_radio_must_match_the_timer_heap() -> TestResult {
        use twt_dialog::diagnostic::scheduler::{HeapMatch, Scratch, TimerPresence};
        let layout = Layout::qualify(EPOCH, Digests::WYSE).ok_or("layout")?;
        let mut scratch = Scratch::new();
        for radio in [Some(0), Some(1), Some(2), None] {
            let binding = bss_on_radio(radio)?;
            let Observation::Sample(sample) =
                layout.observe_scheduler(binding, 7, &mut scratch, scheduler_word)?
            else {
                return Err("missing scheduler observation".into());
            };
            let expected = HeapMatch {
                radio: 1,
                position: 1,
                deadline: SCHEDULER_DEADLINE,
            };
            for snapshot in sample.snapshots() {
                assert!(snapshot.context_matches());
                assert_eq!(snapshot.timer(), TimerPresence::Present(expected));
                assert_eq!(
                    snapshot.linked_timer(),
                    (radio == Some(1)).then_some(expected)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn scheduler_heap_observation_distinguishes_duplicate_changing_and_unavailable() -> TestResult {
        use twt_dialog::diagnostic::scheduler::{Scratch, TimerPresence};
        let layout = Layout::qualify(EPOCH, Digests::WYSE).ok_or("layout")?;
        let binding = second_bss()?;
        let mut scratch = Scratch::new();
        let read = scheduler_word;
        let Observation::Sample(duplicate) =
            layout.observe_scheduler(binding, 7, &mut scratch, |address| match address {
                0x0226_4a28 => Ok(SCHEDULER_TIMER),
                0x0226_4a20 => Ok(0x7654_3210),
                0x0226_4a24 => Ok(0xfedc_ba98),
                _ => read(address),
            })?
        else {
            return Err("missing duplicate sample".into());
        };
        assert_eq!(duplicate.snapshots()[0].timer(), TimerPresence::Multiple);
        assert_eq!(duplicate.snapshots()[0].linked_timer(), None);
        let mut heap_header_reads = 0;
        let Observation::Sample(changing) =
            layout.observe_scheduler(binding, 7, &mut scratch, |address| {
                if address == 0x0226_4e28 {
                    heap_header_reads += 1;
                    return Ok(if heap_header_reads % 2 == 0 { 1 } else { 2 });
                }
                read(address)
            })?
        else {
            return Err("missing changed sample".into());
        };
        assert_eq!(changing.snapshots()[0].timer(), TimerPresence::Changing);
        let Observation::Sample(absent) =
            layout.observe_scheduler(binding, 7, &mut scratch, |address| {
                if matches!(address, 0x0226_4c20 | 0x0226_4e28) {
                    Ok(0)
                } else {
                    read(address)
                }
            })?
        else {
            return Err("missing absent sample".into());
        };
        assert_eq!(absent.snapshots()[0].timer(), TimerPresence::Absent);
        assert!(absent.snapshots()[0].context_matches());
        assert_eq!(absent.snapshots()[0].linked_timer(), None);
        for (count, expected) in [
            (33, TimerPresence::Unsupported),
            (u32::MAX, TimerPresence::Unavailable),
        ] {
            let Observation::Sample(bad) =
                layout.observe_scheduler(binding, 7, &mut scratch, |address| {
                    if address == 0x0226_4c20 {
                        Ok(count)
                    } else {
                        read(address)
                    }
                })?
            else {
                return Err("missing invalid count sample".into());
            };
            assert_eq!(bad.snapshots()[0].timer(), expected);
        }
        let Observation::Sample(unavailable) =
            layout.observe_scheduler(binding, 7, &mut scratch, |address| {
                if address == 0x0226_4a28 {
                    Ok(u32::MAX)
                } else {
                    read(address)
                }
            })?
        else {
            return Err("missing unavailable pointer sample".into());
        };
        assert_eq!(
            unavailable.snapshots()[0].timer(),
            TimerPresence::Unavailable
        );
        Ok(())
    }

    #[test]
    fn exact_original_bss_row_is_read_not_its_hardware_bssid() -> TestResult {
        let binding = second_bss()?;
        let layout = Layout::qualify(EPOCH, Digests::WYSE).ok_or("layout")?;
        let Observation::Sample(sample) = layout.observe(binding, word)? else {
            return Err("missing guarded sample".into());
        };
        assert_eq!(sample.binding(), binding);
        assert!(sample.fields_match());
        let [before, after] = sample.entries();
        let raw: Vec<_> = IDLE_BSS1.into_iter().flat_map(u32::to_le_bytes).collect();
        assert_eq!(before.bytes().as_slice(), raw);
        assert_eq!(before, after);
        assert_eq!(before.flow_ids(), [255, 255]);
        assert_eq!(before.flow_count(), 0);
        Ok(())
    }

    #[test]
    fn raw_diagnostic_changes_are_preserved_without_claiming_installation() -> TestResult {
        let binding = second_bss()?;
        let layout = Layout::qualify(EPOCH, Digests::WYSE).ok_or("layout")?;
        let mut reads = 0;
        let Observation::Sample(sample) = layout.observe(binding, |address| {
            if address == 0x0226_4e84 {
                reads += 1;
                if reads == 2 {
                    return Ok(0xff01_ff03);
                }
            }
            word(address)
        })?
        else {
            return Err("missing raw sample".into());
        };
        assert!(!sample.fields_match());
        let [before, after] = sample.entries();
        assert_eq!((before.flow_ids(), before.flow_count()), ([255, 255], 0));
        assert_eq!((after.flow_ids(), after.flow_count()), ([3, 255], 1));
        Ok(())
    }

    #[test]
    fn image_epoch_and_both_live_dispatch_guards_are_required() -> TestResult {
        let binding = second_bss()?;
        assert!(
            Layout::qualify(
                EPOCH,
                Digests {
                    ram: [0; 32],
                    ..Digests::WYSE
                }
            )
            .is_none()
        );
        let foreign = Layout::qualify(
            Epoch {
                generation: nz(5),
                ..EPOCH
            },
            Digests::WYSE,
        )
        .ok_or("layout")?;
        assert_eq!(
            foreign.observe(binding, |_| Err::<u32, _>("foreign epoch read")),
            Ok(Observation::ForeignEpoch),
        );
        let layout = Layout::qualify(EPOCH, Digests::WYSE).ok_or("layout")?;
        assert_eq!(
            layout.observe(binding, |address| {
                if address == 0x0221_bfc8 {
                    return Ok(0);
                }
                if (0x0226_4e60..=0x0226_4e84).contains(&address) {
                    return Err("read before layout qualified".into());
                }
                word(address)
            })?,
            Observation::LayoutMismatch,
        );
        let mut seen = 0;
        assert_eq!(
            layout.observe(binding, |address| {
                if address == 0x0222_8878 {
                    seen += 1;
                    if seen == 2 {
                        return Ok(0);
                    }
                }
                word(address)
            })?,
            Observation::LayoutMismatch,
        );
        assert_eq!(
            layout.observe(binding, |address| {
                if address == 0x0222_8878 {
                    return Ok(u32::MAX);
                }
                word(address)
            })?,
            Observation::Unavailable,
        );
        Ok(())
    }

    #[test]
    fn unavailable_row_or_bus_error_cannot_be_a_diagnostic_sample() -> TestResult {
        let binding = second_bss()?;
        let layout = Layout::qualify(EPOCH, Digests::WYSE).ok_or("layout")?;
        assert_eq!(
            layout.observe(binding, |address| {
                if (0x0226_4e60..=0x0226_4e84).contains(&address) {
                    return Ok(u32::MAX);
                }
                word(address)
            })?,
            Observation::Unavailable,
        );
        assert_eq!(
            layout.observe(binding, |address| {
                if address == 0x0226_4e60 {
                    return Err("bus error".into());
                }
                word(address)
            }),
            Err("bus error".into()),
        );
        Ok(())
    }
}
