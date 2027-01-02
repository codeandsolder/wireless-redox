// SPDX-License-Identifier: GPL-2.0-only
#[path = "support/mcu_rx.rs"]
mod mcu_rx;
#[path = "support/transport.rs"]
mod scripted;

use core::num::NonZeroU64;
use wireless_mac80211::telemetry::Clock;
use wireless_mt7925::{
    cnm_residency::{self, Absence, Binding, Error, Ingest, Link, Owner, Report, Update},
    mcu_rx::{Origin, Sequencer},
    pci::RingKind,
    session::{Epoch, Event, Session},
    station::{Operation, Outcome, Registry},
    status::Station,
    transport::{Observation, Received, Routed},
};

const EPOCH: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const CLOCK: Clock = Clock {
    domain: NonZeroU64::MIN,
    hz: NonZeroU64::MIN,
};
const ABSENT: [u8; 12] = [0, 0x11, 0x22, 0x33, 0, 0, 8, 0, 1, 2, 0x44, 0x55];
const PRESENT: [u8; 12] = [0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0];

const fn event(payload: &[u8]) -> Event<'_> {
    Event {
        ring: wireless_mt7925::pci::RingKind::RxMcu,
        id: 0x29,
        extended_id: 0,
        sequence: 0,
        options: 6,
        source_destination: 0,
        payload,
    }
}

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

fn number(n: u64) -> Result<NonZeroU64, String> {
    NonZeroU64::new(n).ok_or_else(|| "zero identity".into())
}

fn interface_config(registry: &mut Registry) -> Result<wireless_mt7925::interface::Config, String> {
    let station = check(registry.reserve_interface())?;
    let config = check(wireless_mt7925::interface::Config::new(
        registry,
        station,
        [2, 1, 2, 3, 4, 5],
        wireless_mt7925::control::Connection::InfrastructureStation,
    ))?;
    let ticket = check(registry.begin_interface(station, Operation::Install, None))?;
    ack_interface(registry, config, ticket)?;
    check(registry.activate(station))?;
    Ok(config)
}

fn interface(registry: &mut Registry) -> Result<Station, String> {
    Ok(interface_config(registry)?.station())
}

fn associate(
    registry: &mut Registry,
    interface: Station,
    id: Option<u8>,
    lifetime: u64,
    primary: Option<(Station, Station, NonZeroU64)>,
) -> Result<Station, String> {
    associate_on(registry, interface, id, lifetime, primary, None)
}

fn associate_on(
    registry: &mut Registry,
    interface: Station,
    id: Option<u8>,
    lifetime: u64,
    primary: Option<(Station, Station, NonZeroU64)>,
    channel: Option<wireless_mt7925::control::ChannelContext>,
) -> Result<Station, String> {
    use wireless_ieee80211::channel::Band;
    use wireless_mt7925::control::{
        BasicBss, BasicStation, Bss, BssMembership, BssMode, BssState, Connection, Distribution,
        PeerPhy, Plan, Sta, StationState,
    };
    let group = primary.map_or(number(lifetime)?, |(_, _, group)| group);
    let peer = check(registry.reserve_peer(interface, group, id.unwrap_or(0), number(lifetime)?))?;
    let ticket = check(registry.begin(peer, Operation::Install))?;
    let target = check(registry.target(ticket))?;
    let selectors = check(registry.tx_bss_ref(interface))?
        .ok_or("missing interface BASIC")?
        .selectors;
    let mut bss_bytes = [0; 128];
    let mut sta_bytes = [0; 256];
    let mut bss = check(Bss::new(target, selectors, &mut bss_bytes))?;
    let mac = [2, 3, 4, 5, 6, 7];
    check(bss.basic(
        registry,
        BasicBss {
            connection: Connection::InfrastructureStation,
            state: BssState::Connected,
            broadcast: interface,
            station: peer,
            bssid: mac,
            beacon_interval: 100,
            dtim_period: 2,
            phy_mode: [3, 4],
            non_ht_phy: 1,
        },
    ))?;
    if let Some(channel) = channel {
        check(bss.channel(channel))?;
    }
    let (primary_bss, primary_peer, _) = primary.unwrap_or((interface, peer, group));
    check(bss.mld(
        registry,
        BssMembership {
            mode: id.map_or(BssMode::Single, |link| BssMode::Multi {
                primary: primary_bss,
                link,
                eml: true,
            }),
            mac: [2, 1, 2, 3, 4, 5],
        },
    ))?;
    let mut sta = check(Sta::new(target, selectors, &mut sta_bytes))?;
    check(sta.basic(BasicStation {
        connection: Connection::InfrastructureAp,
        address: mac,
        aid: 42,
        qos: true,
        newly: true,
    }))?;
    let band = channel.map_or(Band::Ghz5, |channel| channel.control.band);
    check(sta.phy(PeerPhy {
        band,
        basic_rates: 0x15,
        modes: 2,
        ampdu_exponent: 0,
        ampdu_density: 0,
    }))?;
    check(sta.rates(band, 0xff, None))?;
    check(sta.state(StationState::Associated, None))?;
    check(sta.translation(Distribution::ToDs, true))?;
    if id.is_some() {
        let links = [primary_peer, peer];
        let count = if primary_peer == peer { 1 } else { 2 };
        check(sta.mld(registry, mac, primary_peer, &links[..count]))?;
    }
    let requests = [check(bss.finish())?, check(sta.finish())?];
    check(check(Plan::new(registry, ticket, &requests))?.complete(registry, Outcome::Accepted))?;
    check(registry.activate(peer))?;
    Ok(peer)
}

fn activate(registry: &mut Registry, id: u8, lifetime: u64) -> Result<Station, String> {
    let interface = interface(registry)?;
    associate(registry, interface, Some(id), lifetime, None)
}

fn retire_peer(registry: &mut Registry, peer: Station) -> Result<Station, String> {
    let (interface, _) = check(registry.interface(peer))?;
    check(registry.close(peer))?;
    let remove = check(registry.begin(peer, Operation::Remove))?;
    let mut output = [0; 64];
    let request = check(wireless_mt7925::control::Sta::peer_removal(
        registry,
        remove,
        &mut output,
    ))?;
    check(
        check(wireless_mt7925::control::Plan::new(
            registry,
            remove,
            &[request],
        ))?
        .complete(registry, Outcome::Accepted),
    )?;
    // Model an externally qualified physical event fence, not ACK-only reuse.
    check(registry.release_after_fence(peer))?;
    Ok(interface)
}

fn bind(
    owner: &mut Owner,
    registry: &Registry,
    station: Station,
    id: u8,
    incarnation: u64,
    ingress: &Sequencer,
) -> Result<Binding, String> {
    check(owner.bind_after_fence(
        registry,
        station,
        Link {
            id: Some(id),
            incarnation: number(incarnation)?,
        },
        ingress.boundary(),
    ))
}

fn route<T>(
    event: Event<'_>,
    origin: Origin,
    consume: impl FnOnce(Observation<'_>) -> Result<T, Error>,
) -> Result<Option<T>, Error> {
    let mut packet = vec![0; wireless_mt7925::mcu::RX_HEADER_LEN];
    packet[36] = event.id;
    packet[37] = event.sequence;
    packet[38] = event.options;
    packet[40] = event.extended_id;
    packet[43] = event.source_destination;
    packet.extend_from_slice(event.payload);
    let received = Received {
        origin,
        len: packet.len(),
    };
    let mut session = Session::new(origin.epoch());
    match received
        .route(&mut session, &packet)
        .map_err(|_| Error::Geometry)?
    {
        Routed::Event(observation) => consume(observation).map(Some),
        _ => Ok(None),
    }
}

fn capture(
    owner: &Owner,
    registry: &Registry,
    event: Event<'_>,
    origin: Origin,
) -> Result<Option<cnm_residency::Receipt>, Error> {
    Ok(route(event, origin, |observation| {
        owner.capture(registry, observation)
    })?
    .flatten())
}

fn ingest(
    owner: &mut Owner,
    registry: &Registry,
    event: Event<'_>,
    origin: Origin,
) -> Result<Ingest, Error> {
    route(event, origin, |observation| {
        owner.ingest(registry, observation)
    })?
    .ok_or(Error::Geometry)
}

#[test]
fn attribution_requires_acknowledged_association_and_exact_link() -> Result<(), String> {
    let mut registry = Registry::new(EPOCH);
    let mut owner = Owner::new(EPOCH, CLOCK);
    let ingress = Sequencer::new(EPOCH, CLOCK);
    let bss = interface(&mut registry)?;
    let legacy = Link {
        id: None,
        incarnation: number(1)?,
    };
    assert_eq!(
        owner.bind_after_fence(&registry, bss, legacy, ingress.boundary()),
        Err(Error::Target)
    );
    let unprogrammed = check(registry.reserve_peer(bss, number(3)?, 0, number(3)?))?;
    assert_eq!(
        owner.bind_after_fence(
            &registry,
            unprogrammed,
            Link {
                incarnation: number(3)?,
                ..legacy
            },
            ingress.boundary()
        ),
        Err(Error::Target)
    );
    check(registry.cancel(unprogrammed))?;
    let peer = associate(&mut registry, bss, None, 1, None)?;
    assert_eq!(
        owner.bind_after_fence(
            &registry,
            peer,
            Link {
                incarnation: number(2)?,
                ..legacy
            },
            ingress.boundary()
        ),
        Err(Error::Link)
    );
    assert_eq!(
        owner.bind_after_fence(
            &registry,
            peer,
            Link {
                id: Some(0),
                ..legacy
            },
            ingress.boundary()
        ),
        Err(Error::Link)
    );
    let binding = check(owner.bind_after_fence(&registry, peer, legacy, ingress.boundary()))?;
    assert_eq!(binding.station(), bss);
    assert_eq!(binding.peer(), peer);
    Ok(())
}

#[test]
fn secondary_link_receipts_cannot_survive_primary_reactivation() -> Result<(), String> {
    let mut registry = Registry::new(EPOCH);
    let primary = interface(&mut registry)?;
    let first = associate(&mut registry, primary, Some(3), 100, None)?;
    let secondary = interface(&mut registry)?;
    let second = associate(
        &mut registry,
        secondary,
        Some(11),
        101,
        Some((primary, first, number(100)?)),
    )?;
    let mut owner = Owner::new(EPOCH, CLOCK);
    let mut ingress = Sequencer::new(EPOCH, CLOCK);
    let original = bind(&mut owner, &registry, second, 11, 101, &ingress)?;
    let mut payload = ABSENT;
    payload[0] = original.bss;
    let receipt = check(capture(
        &owner,
        &registry,
        event(&payload),
        check(ingress.stamp(RingKind::RxMcu, 1))?,
    ))?
    .ok_or("receipt")?;
    check(owner.observe(&registry, receipt))?;
    assert_eq!(owner.latest(&registry, original), Some(receipt));
    check(registry.close(first))?;
    assert_eq!(owner.latest(&registry, original), None);
    assert_eq!(owner.observe(&registry, receipt), Err(Error::Target));
    check(registry.cancel_close(first))?;
    check(registry.activate(first))?;
    assert_eq!(owner.latest(&registry, original), None);
    assert_eq!(owner.observe(&registry, receipt), Err(Error::Target));
    // The host lifecycle models a completed external producer fence here.
    let replacement = bind(&mut owner, &registry, second, 11, 101, &ingress)?;
    assert_ne!(replacement, original);
    assert_eq!(owner.latest(&registry, replacement), None);
    assert_eq!(owner.observe(&registry, receipt), Err(Error::Target));
    Ok(())
}

#[test]
fn raw_fields_and_unknown_records_remain_distinct() -> Result<(), String> {
    let bytes = [
        0, 0x11, 0x22, 0x33, 0xaa, 0xbb, 5, 0, 0xfe, 0, 0, 8, 0, 1, 2, 0x44, 0x55, 9, 0, 4, 0,
    ];
    let input = Event {
        extended_id: 0xef,
        sequence: 15,
        source_destination: 7,
        ..event(&bytes)
    };
    let decoded = check(cnm_residency::decode(input))?.ok_or("report missing")?;
    assert_eq!(decoded.event, input);
    assert_eq!(
        decoded.report,
        Report {
            bss: 0,
            prefix: [0x11, 0x22, 0x33],
            flag: 1,
            quota: 2,
            reserved: [0x44, 0x55]
        }
    );
    assert_eq!(decoded.report.absence(), Absence::Absent);
    for flag in 0..=u8::MAX {
        let mut bytes = PRESENT;
        bytes[8] = flag;
        bytes[9] = 255;
        let decoded = check(cnm_residency::decode(event(&bytes)))?.ok_or("report missing")?;
        assert_eq!(decoded.report.quota, 255);
        assert_eq!(
            decoded.report.absence(),
            match flag {
                0 => Absence::Present,
                1 => Absence::Absent,
                value => Absence::Unknown(value),
            }
        );
    }
    assert_eq!(cnm_residency::decode(Event { id: 14, ..input }), Ok(None));
    assert_eq!(
        cnm_residency::decode(Event {
            options: 4,
            ..input
        }),
        Ok(None)
    );
    assert_eq!(
        cnm_residency::decode_payload(&bytes),
        Ok(Some(decoded.report))
    );
    assert_eq!(
        cnm_residency::decode(Event {
            options: 2,
            ..input
        }),
        Ok(None)
    );
    Ok(())
}

#[test]
fn entire_tlv_stream_must_validate() {
    for length in 0..ABSENT.len() {
        let result = cnm_residency::decode(event(&ABSENT[..length]));
        if length == 4 {
            assert_eq!(result, Ok(None));
        } else {
            assert!(result.is_err());
        }
    }
    let mut bytes = ABSENT.to_vec();
    bytes.extend_from_slice(&ABSENT[4..]);
    assert_eq!(cnm_residency::decode(event(&bytes)), Err(Error::Geometry));
    bytes[12] = 1;
    bytes[14] = 9;
    assert!(cnm_residency::decode(event(&bytes)).is_err());
    let mut long = ABSENT.to_vec();
    long[6] = 9;
    long.push(0);
    assert_eq!(cnm_residency::decode(event(&long)), Err(Error::Geometry));
    assert_eq!(
        cnm_residency::decode(event(&[7, 0, 0, 0, 9, 0, 4, 0])),
        Ok(None)
    );
}

#[test]
fn ingress_identity_and_duplicate_ordering() -> Result<(), String> {
    let mut registry = Registry::new(EPOCH);
    let first = activate(&mut registry, 9, 21)?;
    let second = activate(&mut registry, 2, 22)?;
    let mut owner = Owner::new(EPOCH, CLOCK);
    let mut ingress = Sequencer::new(EPOCH, CLOCK);
    let binding = bind(&mut owner, &registry, first, 9, 21, &ingress)?;
    assert_eq!(binding.bss, 0);
    assert_eq!(binding.link.id, Some(9));
    assert_eq!(
        owner.bind_after_fence(&registry, second, binding.link, ingress.boundary()),
        Err(Error::Link)
    );
    assert_eq!(
        owner.bind_after_fence(
            &registry,
            second,
            Link {
                id: Some(15),
                incarnation: number(22)?
            },
            ingress.boundary(),
        ),
        Err(Error::Link)
    );
    let b2 = bind(&mut owner, &registry, second, 2, 22, &ingress)?;
    assert_eq!(b2.bss, 1);
    let a = check(capture(
        &owner,
        &registry,
        event(&ABSENT),
        check(ingress.stamp(RingKind::RxMcu, u64::MAX - 2))?,
    ))?
    .ok_or("missing receipt")?;
    let b = check(capture(
        &owner,
        &registry,
        event(&PRESENT),
        check(ingress.stamp(RingKind::RxMcu, 1))?,
    ))?
    .ok_or("missing receipt")?;
    assert_eq!(owner.observe(&registry, a), Ok(Update::Observed));
    assert_eq!(owner.observe(&registry, a), Ok(Update::Duplicate));
    let conflict = check(capture(&owner, &registry, event(&PRESENT), a.received()))?
        .ok_or("missing receipt")?;
    assert_eq!(owner.observe(&registry, conflict), Err(Error::Order));
    assert_eq!(owner.observe(&registry, b), Ok(Update::Observed));
    assert_eq!(owner.observe(&registry, a), Err(Error::Order));
    assert_eq!(owner.latest(&registry, binding), Some(b));
    let repeat = check(capture(
        &owner,
        &registry,
        event(&PRESENT),
        check(ingress.stamp(RingKind::RxMcu, 1))?,
    ))?
    .ok_or("missing receipt")?;
    assert_eq!(owner.observe(&registry, repeat), Ok(Update::Observed));
    let backwards = check(capture(
        &owner,
        &registry,
        event(&ABSENT),
        check(ingress.stamp(RingKind::RxMcu, 0))?,
    ))?
    .ok_or("missing receipt")?;
    assert_eq!(owner.observe(&registry, backwards), Err(Error::Order));
    assert_eq!(owner.latest(&registry, binding), Some(repeat));
    assert_eq!(owner.latest(&registry, b2), None);
    assert_eq!(
        check(owner.bind_after_fence(&registry, first, binding.link, ingress.boundary()))?,
        binding
    );
    assert_eq!(owner.latest(&registry, binding), Some(repeat));
    let mut unknown = ABSENT;
    unknown[0] = 255;
    assert_eq!(
        capture(
            &owner,
            &registry,
            event(&unknown),
            check(ingress.stamp(RingKind::RxMcu, 2))?
        ),
        Ok(None)
    );
    let mut other = Sequencer::new(
        EPOCH,
        Clock {
            domain: number(2)?,
            ..CLOCK
        },
    );
    let other_clock = check(other.stamp(RingKind::RxMcu, 2))?;
    assert_eq!(
        capture(&owner, &registry, event(&ABSENT), other_clock),
        Err(Error::Clock)
    );
    Ok(())
}

#[test]
fn close_reopen_reuse_and_reset_never_rebind_old_receipts() -> Result<(), String> {
    let mut registry = Registry::new(EPOCH);
    let config = interface_config(&mut registry)?;
    let station = associate(&mut registry, config.station(), Some(8), 10, None)?;
    let mut owner = Owner::new(EPOCH, CLOCK);
    let mut ingress = Sequencer::new(EPOCH, CLOCK);
    let initial = bind(&mut owner, &registry, station, 8, 10, &ingress)?;
    let old = check(capture(
        &owner,
        &registry,
        event(&ABSENT),
        check(ingress.stamp(RingKind::RxMcu, 1))?,
    ))?
    .ok_or("receipt")?;
    check(owner.observe(&registry, old))?;
    check(registry.close(station))?;
    assert_eq!(owner.latest(&registry, initial), None);
    assert_eq!(
        capture(
            &owner,
            &registry,
            event(&ABSENT),
            check(ingress.stamp(RingKind::RxMcu, 2))?
        ),
        Ok(None)
    );
    assert_eq!(owner.observe(&registry, old), Err(Error::Target));
    check(registry.cancel_close(station))?;
    check(registry.activate(station))?;
    let reopened = bind(&mut owner, &registry, station, 8, 10, &ingress)?;
    assert_ne!(reopened, initial);
    assert_eq!(owner.latest(&registry, reopened), None);
    assert_eq!(owner.observe(&registry, old), Err(Error::Target));
    let queued = check(capture(
        &owner,
        &registry,
        event(&PRESENT),
        check(ingress.stamp(RingKind::RxMcu, 3))?,
    ))?
    .ok_or("receipt")?;
    let interface = retire_peer(&mut registry, station)?;
    check(registry.close(interface))?;
    let remove = check(registry.begin_interface(interface, Operation::Remove, None))?;
    ack_interface(&mut registry, config, remove)?;
    check(registry.release_after_fence(interface))?;
    let replacement = activate(&mut registry, 11, 12)?;
    let current = bind(&mut owner, &registry, replacement, 11, 12, &ingress)?;
    assert_eq!(current.bss, initial.bss);
    assert_ne!(replacement, station);
    assert_eq!(owner.observe(&registry, queued), Err(Error::Target));
    assert_eq!(owner.latest(&registry, current), None);
    let epoch = Epoch {
        generation: number(2)?,
        ..EPOCH
    };
    let mut next = Registry::new(epoch);
    let next_station = activate(&mut next, 11, 13)?;
    let mut next_owner = Owner::new(epoch, CLOCK);
    let next_ingress = Sequencer::new(epoch, CLOCK);
    let next_binding = bind(&mut next_owner, &next, next_station, 11, 13, &next_ingress)?;
    assert_eq!(
        capture(
            &next_owner,
            &next,
            event(&ABSENT),
            check(ingress.stamp(RingKind::RxMcu, 4))?
        ),
        Err(Error::Target)
    );
    assert_eq!(next_owner.observe(&next, queued), Err(Error::Target));
    assert_eq!(next_owner.latest(&next, next_binding), None);
    Ok(())
}

#[test]
fn shared_telemetry_inverts_absence_without_inventing_rf_availability() -> Result<(), String> {
    use wireless_mac80211::telemetry::{Activity, Event as Telemetry, Scope};
    let mut registry = Registry::new(EPOCH);
    let station = activate(&mut registry, 13, 30)?;
    let mut owner = Owner::new(EPOCH, CLOCK);
    let mut ingress = Sequencer::new(EPOCH, CLOCK);
    let scope = Scope {
        device: EPOCH.device,
        radio: number(101)?,
        interface: Some(number(102)?),
        link: Some(number(30)?),
        peer: None,
    };
    let _binding = bind(&mut owner, &registry, station, 13, 30, &ingress)?;
    for (serial, flag, quota, expected) in [
        (1, 0, 0, Some(1)),
        (2, 1, 2, Some(0)),
        (3, 1, 255, Some(0)),
        (4, 2, 0, None),
    ] {
        let mut bytes = PRESENT;
        bytes[8] = flag;
        bytes[9] = quota;
        let origin = check(ingress.stamp(RingKind::RxMcu, serial))?;
        let receipt = check(ingest(&mut owner, &registry, event(&bytes), origin))?
            .observed()
            .ok_or("missing receipt")?;
        assert_eq!(
            check(receipt.telemetry(scope))?.map(|sample| sample.event),
            expected.map(|state| Telemetry::State {
                activity: Activity::Residency,
                id: 0,
                state,
                detail: u32::from(quota)
            })
        );
        assert_eq!(receipt.received().stamp().ticks, serial);
    }
    Ok(())
}

#[test]
fn recorder_samples_use_original_ingress_and_never_repeat_unbound_or_duplicate_events()
-> Result<(), String> {
    use wireless_mac80211::telemetry::{Activity, Event as Telemetry, Recorder, Scope};
    let mut registry = Registry::new(EPOCH);
    let station = activate(&mut registry, 13, 30)?;
    let mut owner = Owner::new(EPOCH, CLOCK);
    let mut ingress = Sequencer::new(EPOCH, CLOCK);
    let scope = Scope {
        device: EPOCH.device,
        radio: number(101)?,
        interface: Some(number(102)?),
        link: Some(number(30)?),
        peer: None,
    };
    let unbound = check(ingress.stamp(RingKind::RxMcu, 1))?;
    assert_eq!(
        check(ingest(&mut owner, &registry, event(&ABSENT), unbound))?.observed(),
        None
    );
    let binding = bind(&mut owner, &registry, station, 13, 30, &ingress)?;
    let original = check(ingress.stamp(RingKind::RxData, 2))?;
    let receipt = check(ingest(&mut owner, &registry, event(&ABSENT), original))?
        .observed()
        .ok_or("missing observation")?;
    assert_eq!(owner.latest(&registry, binding), Some(receipt));
    assert_eq!(
        receipt.telemetry(Scope {
            device: number(100)?,
            ..scope
        }),
        Err(Error::Target)
    );
    assert_eq!(
        receipt.telemetry(Scope {
            link: Some(number(31)?),
            ..scope
        }),
        Err(Error::Link)
    );
    assert_eq!(
        receipt.telemetry(Scope {
            peer: Some(number(30)?),
            ..scope
        }),
        Err(Error::Link)
    );
    assert_eq!(
        receipt.telemetry(Scope {
            interface: None,
            ..scope
        }),
        Err(Error::Link)
    );
    let sample = check(receipt.telemetry(scope))?.ok_or("missing sample")?;
    assert_eq!(sample.at, original.stamp());
    assert_eq!(sample.scope, scope);
    assert_eq!(
        sample.event,
        Telemetry::State {
            activity: Activity::Residency,
            id: 0,
            state: 0,
            detail: 2
        }
    );
    let mut slots = [None; 2];
    let mut recorder =
        Recorder::new(number(103)?, &mut slots[..]).map_err(|(error, _)| format!("{error:?}"))?;
    check(recorder.record(sample))?;
    assert_eq!(
        check(ingest(&mut owner, &registry, event(&ABSENT), original))?.observed(),
        None
    );
    let mut unknown = PRESENT;
    unknown[8] = 2;
    let next = check(ingress.stamp(RingKind::RxMcu, 3))?;
    let raw = check(ingest(&mut owner, &registry, event(&unknown), next))?
        .observed()
        .ok_or("unknown flag must remain an observation")?;
    assert_eq!(raw.report().flag, 2);
    assert_eq!(check(raw.telemetry(scope))?, None);
    assert_eq!(recorder.pop().ok_or("missing record")?.sample, sample);
    assert!(recorder.pop().is_none());
    Ok(())
}

#[test]
fn queued_raw_events_cannot_cross_binding_boundaries() -> Result<(), String> {
    let mut registry = Registry::new(EPOCH);
    let station = activate(&mut registry, 1, 21)?;
    let second = activate(&mut registry, 2, 22)?;
    let mut owner = Owner::new(EPOCH, CLOCK);
    let mut ingress = Sequencer::new(EPOCH, CLOCK);

    // An unparsed record was queued before any binding existed.
    let unbound = check(ingress.stamp(RingKind::RxMcu, 10))?;
    let first = bind(&mut owner, &registry, station, 1, 21, &ingress)?;
    let second_binding = bind(&mut owner, &registry, second, 2, 22, &ingress)?;
    assert_eq!(
        capture(&owner, &registry, event(&ABSENT), unbound),
        Ok(None)
    );
    let pending = check(ingress.stamp(RingKind::RxMcu, 11))?;
    let old_boundary = ingress.boundary();
    let another_pending = check(ingress.stamp(RingKind::RxMcu, 12))?;
    let mut second_event = ABSENT;
    second_event[0] = second_binding.bss;
    let other_pending = check(ingress.stamp(RingKind::RxMcu, 12))?;

    // Close and reopen while both records are still unparsed in the queue.
    check(registry.close(station))?;
    check(registry.cancel_close(station))?;
    check(registry.activate(station))?;
    let reopened = bind(&mut owner, &registry, station, 1, 21, &ingress)?;
    assert_ne!(first, reopened);
    assert_eq!(
        capture(&owner, &registry, event(&ABSENT), pending),
        Ok(None)
    );
    assert_eq!(
        capture(&owner, &registry, event(&ABSENT), another_pending),
        Ok(None)
    );
    // The other active BSS retains its own boundary and can still observe.
    let other = check(capture(
        &owner,
        &registry,
        event(&second_event),
        other_pending,
    ))?
    .ok_or("unrelated BSS lost")?;
    check(owner.observe(&registry, other))?;
    assert_eq!(owner.latest(&registry, second_binding), Some(other));

    let fresh = check(ingress.stamp(RingKind::RxMcu, 13))?;
    let new =
        check(capture(&owner, &registry, event(&PRESENT), fresh))?.ok_or("fresh event lost")?;
    assert_eq!(new.binding(), reopened);
    assert_eq!(new.received().serial(), fresh.serial());
    assert_eq!(new.received().stamp().ticks, 13);
    check(owner.observe(&registry, new))?;
    assert_eq!(owner.latest(&registry, reopened), Some(new));
    let old_link = check(ingress.stamp(RingKind::RxMcu, 14))?;
    let parent = retire_peer(&mut registry, station)?;
    let station = associate(&mut registry, parent, Some(3), 23, None)?;
    assert_eq!(
        owner.bind_after_fence(
            &registry,
            station,
            Link {
                id: Some(3),
                incarnation: number(23)?
            },
            old_boundary,
        ),
        Err(Error::Order)
    );
    let changed = bind(&mut owner, &registry, station, 3, 23, &ingress)?;
    assert_eq!(
        capture(&owner, &registry, event(&ABSENT), old_link),
        Ok(None)
    );
    assert_eq!(owner.observe(&registry, new), Err(Error::Target));
    assert_eq!(owner.latest(&registry, changed), None);

    let wrong = Sequencer::new(
        Epoch {
            generation: number(2)?,
            ..EPOCH
        },
        CLOCK,
    );
    assert_eq!(
        owner.bind_after_fence(&registry, station, changed.link, wrong.boundary()),
        Err(Error::Target)
    );
    let wrong = Sequencer::new(
        EPOCH,
        Clock {
            domain: number(2)?,
            ..CLOCK
        },
    );
    assert_eq!(
        owner.bind_after_fence(&registry, station, changed.link, wrong.boundary()),
        Err(Error::Clock)
    );
    Ok(())
}

#[test]
fn raw_diagnostic_ingress_never_creates_or_rebinds_link_authority() -> Result<(), String> {
    let mut registry = Registry::new(EPOCH);
    let station = activate(&mut registry, 0, 1)?;
    let mut owner = Owner::new(EPOCH, CLOCK);
    let mut ingress = Sequencer::new(EPOCH, CLOCK);
    let stale_boundary = ingress.boundary();
    let first = check(ingress.stamp(RingKind::RxData, 11))?;
    assert_eq!(
        check(ingest(&mut owner, &registry, event(&ABSENT), first))?,
        Ingest::Unbound
    );
    let raw = owner.latest_raw(0).ok_or("missing raw observation")?;
    assert_eq!(raw.received(), first);
    assert_eq!(raw.header(), [0, 0, 6, 0]);
    assert_eq!(raw.report().absence(), Absence::Absent);
    assert_eq!(raw.report().quota, 2);
    let link = Link {
        id: Some(0),
        incarnation: number(1)?,
    };
    assert_eq!(
        owner.bind_after_fence(&registry, station, link, stale_boundary),
        Err(Error::Order)
    );
    let binding = check(owner.bind_after_fence(&registry, station, link, ingress.boundary()))?;
    assert_eq!(owner.latest(&registry, binding), None);
    assert_eq!(
        check(ingest(&mut owner, &registry, event(&ABSENT), first))?,
        Ingest::Duplicate
    );
    assert_eq!(owner.latest(&registry, binding), None);
    assert_eq!(
        ingest(&mut owner, &registry, event(&PRESENT), first),
        Err(Error::Order)
    );

    let second = check(ingress.stamp(RingKind::RxMcu, 12))?;
    let Ingest::Observed(receipt) = check(ingest(&mut owner, &registry, event(&PRESENT), second))?
    else {
        return Err("missing original qualified receipt".into());
    };
    assert_eq!(owner.latest(&registry, binding), Some(receipt));
    assert_eq!(receipt.received(), second);
    let qualified = owner
        .latest(&registry, binding)
        .ok_or("missing qualified observation")?;
    assert_eq!(qualified.received(), second);
    assert_eq!(qualified.report().absence(), Absence::Present);
    assert_eq!(owner.latest_raw(0).ok_or("missing raw")?.received(), second);

    // Rebinding cannot resurrect already consumed or queued raw observations.
    let queued = check(ingress.stamp(RingKind::RxData, 13))?;
    check(registry.close(station))?;
    check(registry.cancel_close(station))?;
    check(registry.activate(station))?;
    let replacement = check(owner.bind_after_fence(&registry, station, link, ingress.boundary()))?;
    assert_ne!(replacement, binding);
    assert_eq!(
        check(ingest(&mut owner, &registry, event(&ABSENT), queued))?,
        Ingest::Unbound
    );
    assert_eq!(owner.latest(&registry, binding), None);
    assert_eq!(owner.latest(&registry, replacement), None);
    assert_eq!(
        owner.latest_raw(0).ok_or("missing queued raw")?.received(),
        queued
    );

    let latest = check(ingress.stamp(RingKind::RxMcu, 14))?;
    let Ingest::Observed(receipt) = check(ingest(&mut owner, &registry, event(&ABSENT), latest))?
    else {
        return Err("missing original qualified receipt".into());
    };
    assert_eq!(owner.latest(&registry, replacement), Some(receipt));
    assert_eq!(receipt.received(), latest);
    assert_eq!(
        owner
            .latest(&registry, replacement)
            .ok_or("missing replacement")?
            .received(),
        latest
    );
    Ok(())
}

#[test]
fn original_serialized_ingress_orders_all_bss_and_preserves_unknown_diagnostics()
-> Result<(), String> {
    let registry = Registry::new(EPOCH);
    let mut owner = Owner::new(EPOCH, CLOCK);
    let mut ingress = Sequencer::new(EPOCH, CLOCK);
    let first = check(ingress.stamp(RingKind::RxMcu, 10))?;
    assert_eq!(
        check(ingest(&mut owner, &registry, event(&ABSENT), first))?,
        Ingest::Unbound
    );
    let second = check(ingress.stamp(RingKind::RxData, 11))?;
    let mut unknown = ABSENT;
    unknown[0] = 255;
    unknown[8] = 99;
    assert_eq!(
        check(ingest(&mut owner, &registry, event(&unknown), second))?,
        Ingest::Unbound
    );
    let raw = owner.latest_raw(255).ok_or("missing unknown raw")?;
    assert_eq!(raw.report().absence(), Absence::Unknown(99));
    assert_eq!(raw.received(), second);
    assert_eq!(owner.latest_raw(254), None);
    assert_eq!(
        ingest(&mut owner, &registry, event(&PRESENT), first),
        Err(Error::Order)
    );
    assert_eq!(
        ingest(&mut owner, &registry, event(&PRESENT), second),
        Err(Error::Order)
    );
    let malformed = check(ingress.stamp(RingKind::RxData, 12))?;
    assert_eq!(
        ingest(&mut owner, &registry, event(&unknown[..11]), malformed),
        Err(Error::Wire(wireless_mt7925::tlv::Error::TruncatedRecord))
    );
    assert_eq!(owner.latest_raw(255), Some(raw));
    assert_eq!(
        owner
            .latest_raw(0)
            .ok_or("missing original raw")?
            .received(),
        first
    );
    let wrong = check(ingress.stamp(RingKind::RxData, 9))?;
    assert_eq!(
        ingest(&mut owner, &registry, event(&PRESENT), wrong),
        Err(Error::Order)
    );
    assert_eq!(
        owner
            .latest_raw(0)
            .ok_or("missing original raw")?
            .received(),
        first
    );
    Ok(())
}

#[test]
fn logical_link_close_does_not_depend_on_bss_station_closure() -> Result<(), String> {
    let mut registry = Registry::new(EPOCH);
    let station = activate(&mut registry, 0, 1)?;
    let mut owner = Owner::new(EPOCH, CLOCK);
    let mut ingress = Sequencer::new(EPOCH, CLOCK);
    let link = Link {
        id: Some(0),
        incarnation: number(1)?,
    };
    let original = check(owner.bind_after_fence(&registry, station, link, ingress.boundary()))?;
    let first = check(ingress.stamp(RingKind::RxMcu, 1))?;
    let Ingest::Observed(receipt) = check(ingest(&mut owner, &registry, event(&ABSENT), first))?
    else {
        return Err("missing original qualified receipt".into());
    };
    assert_eq!(owner.latest(&registry, original), Some(receipt));
    assert_eq!(receipt.received(), first);
    let pending = check(ingress.stamp(RingKind::RxMcu, 2))?;
    let captured = check(capture(&owner, &registry, event(&PRESENT), pending))?
        .ok_or("missing deferred receipt")?;
    check(owner.close(original))?;
    check(owner.close(original))?;
    assert_eq!(owner.latest(&registry, original), None);
    assert_eq!(owner.observe(&registry, captured), Err(Error::Target));
    assert_eq!(
        owner.bind_after_fence(&registry, station, link, ingress.boundary()),
        Err(Error::Target)
    );
    assert_eq!(
        check(ingest(&mut owner, &registry, event(&PRESENT), pending))?,
        Ingest::Unbound
    );
    let parent = retire_peer(&mut registry, station)?;
    let station = associate(&mut registry, parent, Some(0), 2, None)?;
    let replacement = bind(&mut owner, &registry, station, 0, 2, &ingress)?;
    assert_eq!(owner.close(original), Err(Error::Target));
    assert_eq!(owner.latest(&registry, replacement), None);
    let third = check(ingress.stamp(RingKind::RxData, 3))?;
    let Ingest::Observed(receipt) = check(ingest(&mut owner, &registry, event(&ABSENT), third))?
    else {
        return Err("missing original qualified receipt".into());
    };
    assert_eq!(owner.latest(&registry, replacement), Some(receipt));
    assert_eq!(receipt.received(), third);
    assert_eq!(
        owner
            .latest(&registry, replacement)
            .ok_or("missing new link")?
            .received(),
        third
    );
    Ok(())
}

fn ack_interface(
    registry: &mut Registry,
    config: wireless_mt7925::interface::Config,
    ticket: wireless_mt7925::station::Ticket,
) -> Result<(), String> {
    let records = check(config.records(registry, check(registry.target(ticket))?))?;
    let mut first = [0; 36];
    let mut second = [0; 36];
    let requests = [
        check(records.request(registry, 0, &mut first))?,
        check(records.request(registry, 1, &mut second))?,
    ];
    let plan = check(wireless_mt7925::control::Plan::new(
        registry, ticket, &requests,
    ))?;
    check(plan.complete(registry, Outcome::Accepted))
}

#[test]
fn native_install_and_removal_events_are_raw_without_a_qualified_link() -> Result<(), String> {
    let trace = include_str!("fixtures/cnm-native-retirement-20261210/cnm-events.tsv");
    let rows: Vec<_> = trace.lines().skip(1).collect();
    assert_eq!(rows.len(), 6);
    let (lifetimes, _) = rows.as_chunks::<3>();
    for lifetime in lifetimes {
        let fields: Vec<_> = lifetime[0].split('\t').collect();
        let epoch = Epoch {
            device: number(check(fields[0].parse())?)?,
            generation: number(check(fields[1].parse())?)?,
        };
        let clock = Clock {
            domain: number(check(fields[4].parse())?)?,
            hz: number(check(fields[5].parse())?)?,
        };
        let mut registry = Registry::new(epoch);
        let mut owner = Owner::new(epoch, clock);
        let mut ingress = Sequencer::new(epoch, clock);
        let station = check(registry.reserve_interface())?;
        let config = check(wireless_mt7925::interface::Config::new(
            &registry,
            station,
            [2, 1, 2, 3, 4, 5],
            wireless_mt7925::control::Connection::InfrastructureStation,
        ))?;
        let alias = check(registry.reserve_broadcast(station))?;
        let install = check(registry.begin_interface(station, Operation::Install, Some(alias)))?;
        let mut removal = None;
        for row in lifetime {
            let fields: Vec<_> = row.split('\t').collect();
            assert_eq!(fields.len(), 13);
            assert_eq!(fields[0], epoch.device.get().to_string());
            assert_eq!(fields[1], epoch.generation.get().to_string());
            assert_eq!(fields[2], "RxMcu");
            assert_eq!(fields[4], clock.domain.get().to_string());
            assert_eq!(fields[5], clock.hz.get().to_string());
            let serial: u64 = check(fields[3].parse())?;
            let ticks: u64 = check(fields[6].parse())?;
            // Unlogged receive records are represented only as serial gaps.
            // Their wire content and individual clock samples are unknown.
            while ingress.boundary().serial() + 1 < serial {
                check(ingress.stamp(RingKind::RxMcu, ticks))?;
            }
            if fields[7] == "remove" && removal.is_none() {
                ack_interface(&mut registry, config, install)?;
                check(registry.activate(station))?;
                check(registry.activate(alias))?;
                check(registry.close(alias))?;
                check(registry.close(station))?;
                removal = Some(check(registry.begin_interface(
                    station,
                    Operation::Remove,
                    Some(alias),
                ))?);
            }
            let payload: Vec<u8> = (0..fields[12].len())
                .step_by(2)
                .map(|i| check(u8::from_str_radix(&fields[12][i..i + 2], 16)))
                .collect::<Result<_, _>>()?;
            let event = Event {
                extended_id: check(fields[8].parse())?,
                sequence: check(fields[9].parse())?,
                options: check(fields[10].parse())?,
                source_destination: check(fields[11].parse())?,
                ..event(&payload)
            };
            let origin = check(ingress.stamp(RingKind::RxMcu, ticks))?;
            assert_eq!(origin.serial().get(), serial);
            assert_eq!(
                check(ingest(&mut owner, &registry, event, origin))?,
                Ingest::Unbound
            );
            let raw = owner.latest_raw(0).ok_or("missing native report")?;
            assert_eq!(raw.received(), origin);
            assert_eq!(raw.report().absence(), Absence::Present);
            assert_eq!(raw.report().quota, 0);
            assert_eq!(raw.header(), [0, 0, 6, 0]);
            assert_eq!(check(capture(&owner, &registry, event, origin))?, None);
        }
        let removal = removal.ok_or("missing removal")?;
        ack_interface(&mut registry, config, removal)?;
        let receipt = check(registry.removed(removal))?;
        check(registry.check_removed(receipt, station))?;
        check(registry.check_removed(receipt, alias))?;
        // A successful removal and raw present notification do not create
        // a fence or release either original member.
        assert_eq!(
            owner
                .latest_raw(0)
                .ok_or("missing final report")?
                .received()
                .serial()
                .get(),
            91
        );
        assert_eq!(
            check(registry.record(station))?.phase,
            wireless_mt7925::station::Phase::Retired
        );
        assert_eq!(
            check(registry.record(alias))?.phase,
            wireless_mt7925::station::Phase::Retired
        );
    }
    Ok(())
}

const fn test_channel(
    band: wireless_ieee80211::channel::Band,
) -> wireless_mt7925::control::ChannelContext {
    use wireless_ieee80211::channel::{Band, Channel};
    use wireless_mt7925::control::{Bandwidth, ChannelContext};
    let number = match band {
        Band::Ghz2 => 6,
        Band::Ghz5 => 36,
        Band::Ghz6 => 5,
        _ => 1,
    };
    let channel = Channel { band, number };
    ChannelContext {
        control: channel,
        center: channel,
        second: None,
        width: Bandwidth::Mhz20,
        streams: [2, 2],
    }
}

fn station_response(original: &[u8], wlan: Option<u16>) -> Result<Vec<u8>, String> {
    use wireless_mt7925::{hminfo, mcu::Sequence};
    let original = &original[4..];
    let mut packet = original.to_vec();
    if let Some(wlan) = wlan {
        let seq = Sequence::new(original[37]).ok_or("sequence")?;
        let record = check(hminfo::captured_response(original, seq))?;
        let text = check(record.text())?;
        let (_, tail) = text
            .split_once(", RfBand")
            .ok_or("original station label")?;
        let text = format!("WlanIdx = {wlan}, RfBand{tail}");
        let start = packet.len() - hminfo::DATA_CAPACITY;
        let length = check(u16::try_from(text.len()))?;
        packet[start - 4..start - 2].copy_from_slice(&length.to_le_bytes());
        packet[start..].fill(0);
        packet[start..start + text.len()].copy_from_slice(text.as_bytes());
    }
    // A fresh test session sends sequence 1; retain the captured body
    // and envelope, substitute only the synthetic request's sequence.
    packet[37] = 1;
    Ok(packet)
}

// A modeled admission supplied by the independent native association
// owner. Registry identity is real; the receive revision is a test input.
fn native_admission(
    registry: &Registry,
    station: Station,
) -> Result<wireless_mt7925::rx_admission::Link, String> {
    use wireless_mt7925::{rx_admission, rx_normalize::Context, station::Kind};
    let Kind::Peer {
        interface,
        peer,
        link,
        lifetime,
    } = check(registry.record(station))?.kind
    else {
        return Err("not an association peer".into());
    };
    Ok(rx_admission::Link {
        station,
        interface_wlan: interface.wlan,
        peer,
        id: link,
        lifetime,
        revision: number(1)?,
        addresses: Context {
            local: [2, 1, 2, 3, 4, 5],
            peer: [2, 3, 4, 5, 6, 7],
            bssid: [2, 3, 4, 5, 6, 7],
        },
    })
}

fn station_exchange<'a>(
    request: cnm_residency::StationRequest,
    boundary: wireless_mt7925::mcu_rx::Boundary,
    origin: Origin,
    (sequence, packet): (u8, Vec<u8>),
    capture: &'a mut wireless_mt7925::hminfo::Capture<'_>,
) -> Result<cnm_residency::StationReply<'a>, String> {
    use wireless_mt7925::transport::SessionTransport;
    let mut link = scripted::Mock {
        publication_boundary: Some(boundary),
        ..scripted::Mock::default()
    };
    link.queue.push_back(scripted::Frame {
        epoch: origin.epoch(),
        ring: origin.ring(),
        origin: Some(origin),
        data: packet,
        delay: 1,
    });
    let mut session = Session::new(origin.epoch());
    for _ in 1..sequence {
        let mut header = [0; 128];
        let ticket = check(session.prepare(
            wireless_mt7925::hminfo::PROBE_COMMAND,
            wireless_mt7925::session::Reply::Expected,
            wireless_mt7925::hminfo::REQUEST_LEN,
            &mut header,
        ))?;
        check(session.cancel_unpublished(ticket))?;
    }
    let mut scratch = [0; 512];
    let mut transport = SessionTransport::new(&mut session, &mut link, &mut scratch);
    let probe = request.probe();
    let reply = check(request.exchange(&mut transport, capture))?;
    assert!(transport.is_idle());
    assert_eq!(link.writes.len(), 1);
    assert_eq!(link.writes[0].2, probe.encode());
    Ok(reply)
}

#[test]
fn station_diagnostic_compares_only_the_label_on_its_original_association() -> Result<(), String> {
    use wireless_ieee80211::channel::Band;
    use wireless_mt7925::{
        cnm_residency::StationSelection,
        hminfo::{Capture, Probe, ProbeBand},
    };
    let mut registry = Registry::new(EPOCH);
    let bss = interface(&mut registry)?;
    let peer = associate_on(
        &mut registry,
        bss,
        None,
        1,
        None,
        Some(test_channel(Band::Ghz6)),
    )?;
    let owner = Owner::new(EPOCH, CLOCK);
    let mut ingress = Sequencer::new(EPOCH, CLOCK);
    let admission = native_admission(&registry, peer)?;
    let associated =
        include_bytes!("fixtures/hminfo-stock-associated-20261210/mlo-before/station-2.bin");
    let empty = include_bytes!("fixtures/hminfo-stock-idle-20261210/station-2.bin");
    let other = peer.wlan.checked_add(1).ok_or("peer overflow")?;
    for (original, wlan) in [
        (associated.as_slice(), Some(peer.wlan)),
        (associated.as_slice(), Some(other)),
        (empty.as_slice(), None),
    ] {
        let before = ingress.boundary();
        let request = check(owner.begin_station_probe(&registry, admission, before))?;
        assert_eq!(request.probe(), Probe::Station(ProbeBand::Two));
        let origin = check(ingress.stamp(RingKind::RxMcu, 1))?;
        let packet = station_response(original, wlan)?;
        let mut bytes = [0; 512];
        let mut capture = Capture::new(&mut bytes);
        let reply = station_exchange(request, before, origin, (1, packet.clone()), &mut capture)?;
        let observation = check(owner.finish_station_probe(&registry, Some(admission), reply))?;
        assert_eq!(observation.admission(), admission);
        assert_eq!(observation.interface(), bss);
        assert_eq!(observation.exchange().matched().origin(), origin);
        assert_eq!(observation.exchange().packet().as_slice(), packet);
        match (wlan, observation.selection()) {
            (Some(wlan), StationSelection::ExpectedLabel(label)) if wlan == peer.wlan => {
                assert_eq!(label.wlan, i32::from(peer.wlan));
                assert_eq!(label.rf_band, 5_950_000);
            }
            (Some(wlan), StationSelection::OtherLabel(label)) if wlan == other => {
                assert_eq!(label.wlan, i32::from(other));
            }
            (None, StationSelection::Empty) => (),
            _ => return Err("diagnostic claimed the wrong candidate".into()),
        }
    }
    Ok(())
}

#[test]
fn station_diagnostic_requires_acknowledged_channel_and_current_mailbox() -> Result<(), String> {
    use wireless_ieee80211::channel::Band;
    use wireless_mt7925::hminfo::{Probe, ProbeBand};
    for (channel, expected) in [
        (None, None),
        (Some(test_channel(Band::Ghz2)), Some(ProbeBand::Zero)),
        (Some(test_channel(Band::Ghz5)), Some(ProbeBand::One)),
        (Some(test_channel(Band::Ghz6)), Some(ProbeBand::Two)),
    ] {
        let mut registry = Registry::new(EPOCH);
        let bss = interface(&mut registry)?;
        let peer = associate_on(&mut registry, bss, None, 1, None, channel)?;
        let mut owner = Owner::new(EPOCH, CLOCK);
        let mut ingress = Sequencer::new(EPOCH, CLOCK);
        let older = ingress.boundary();
        check(ingress.stamp(RingKind::RxMcu, 1))?;
        let _binding = check(owner.bind_after_fence(
            &registry,
            peer,
            Link {
                id: None,
                incarnation: number(1)?,
            },
            ingress.boundary(),
        ))?;
        let admission = native_admission(&registry, peer)?;
        for wrong in [
            wireless_mt7925::rx_admission::Link {
                peer: number(99)?,
                ..admission
            },
            wireless_mt7925::rx_admission::Link { id: 1, ..admission },
            wireless_mt7925::rx_admission::Link {
                lifetime: number(99)?,
                ..admission
            },
        ] {
            assert!(matches!(
                owner.begin_station_probe(&registry, wrong, ingress.boundary()),
                Err(Error::Link)
            ));
        }
        let result = owner.begin_station_probe(&registry, admission, ingress.boundary());
        match expected {
            Some(band) => assert_eq!(check(result)?.probe(), Probe::Station(band)),
            None => assert!(matches!(result, Err(Error::Channel))),
        }
        assert!(matches!(
            owner.begin_station_probe(&registry, admission, older),
            Err(Error::Order)
        ));
        let wrong_clock = Sequencer::new(
            EPOCH,
            Clock {
                domain: number(2)?,
                ..CLOCK
            },
        );
        assert!(matches!(
            owner.begin_station_probe(&registry, admission, wrong_clock.boundary()),
            Err(Error::Clock)
        ));
        let wrong_epoch = Sequencer::new(
            Epoch {
                generation: number(2)?,
                ..EPOCH
            },
            CLOCK,
        );
        assert!(matches!(
            owner.begin_station_probe(&registry, admission, wrong_epoch.boundary()),
            Err(Error::Target)
        ));
    }
    Ok(())
}

#[test]
fn station_diagnostic_cannot_survive_logical_close_or_primary_revision() -> Result<(), String> {
    use wireless_ieee80211::channel::Band;
    use wireless_mt7925::hminfo::Capture;
    for close_logical_link in [false, true] {
        let mut registry = Registry::new(EPOCH);
        let primary = interface(&mut registry)?;
        let first = associate_on(
            &mut registry,
            primary,
            Some(3),
            100,
            None,
            Some(test_channel(Band::Ghz2)),
        )?;
        let secondary = interface(&mut registry)?;
        let second = associate_on(
            &mut registry,
            secondary,
            Some(11),
            101,
            Some((primary, first, number(100)?)),
            Some(test_channel(Band::Ghz6)),
        )?;
        let mut owner = Owner::new(EPOCH, CLOCK);
        let mut ingress = Sequencer::new(EPOCH, CLOCK);
        let binding = bind(&mut owner, &registry, second, 11, 101, &ingress)?;
        let admission = native_admission(&registry, second)?;
        let before = ingress.boundary();
        let request = check(owner.begin_station_probe(&registry, admission, before))?;
        let origin = check(ingress.stamp(RingKind::RxMcu, 1))?;
        let original =
            include_bytes!("fixtures/hminfo-stock-associated-20261210/mlo-before/station-2.bin");
        let packet = station_response(original, Some(second.wlan))?;
        let mut bytes = [0; 512];
        let mut capture = Capture::new(&mut bytes);
        let reply = station_exchange(request, before, origin, (1, packet), &mut capture)?;
        if close_logical_link {
            check(owner.close(binding))?;
        } else {
            check(registry.close(first))?;
            check(registry.cancel_close(first))?;
            check(registry.activate(first))?;
            let replacement = bind(&mut owner, &registry, second, 11, 101, &ingress)?;
            assert_ne!(replacement, binding);
        }
        assert_eq!(
            owner.finish_station_probe(&registry, Some(admission), reply),
            Err(Error::Target)
        );
        // Old replies cannot survive either close. A new diagnostic may
        // snapshot the newly acknowledged primary without making a CNM bind.
        let retry = owner.begin_station_probe(&registry, admission, ingress.boundary());
        if close_logical_link {
            assert!(matches!(retry, Err(Error::Target)));
        } else {
            check(retry)?;
        }
        assert!(capture.qualified().is_ok(), "retain original raw exchange");
    }
    Ok(())
}

#[test]
fn preflight_rejects_receipt_admitted_before_the_original_request() -> Result<(), String> {
    use wireless_ieee80211::channel::Band;
    use wireless_mt7925::hminfo::Capture;
    let mut registry = Registry::new(EPOCH);
    let bss = interface(&mut registry)?;
    let peer = associate_on(
        &mut registry,
        bss,
        None,
        1,
        None,
        Some(test_channel(Band::Ghz6)),
    )?;
    let owner = Owner::new(EPOCH, CLOCK);
    let mut ingress = Sequencer::new(EPOCH, CLOCK);
    let original = ingress.boundary();
    let admission = native_admission(&registry, peer)?;
    let origin = check(ingress.stamp(RingKind::RxMcu, 1))?;
    let request = check(owner.begin_station_probe(&registry, admission, ingress.boundary()))?;
    // Deliberately inconsistent scripted publication boundary; the
    // preflight admission still rejects the old receipt even if the
    // command session's own boundary was incorrectly supplied.
    let packet = station_response(
        include_bytes!("fixtures/hminfo-stock-associated-20261210/mlo-before/station-2.bin"),
        Some(peer.wlan),
    )?;
    let mut bytes = [0; 512];
    let mut capture = Capture::new(&mut bytes);
    let reply = station_exchange(request, original, origin, (1, packet), &mut capture)?;
    assert_eq!(
        owner.finish_station_probe(&registry, Some(admission), reply),
        Err(Error::Order)
    );
    Ok(())
}

#[test]
fn original_stale_metrics_can_be_queried_without_binding_unsolicited_events() -> Result<(), String>
{
    use wireless_ieee80211::channel::Band;
    use wireless_mt7925::{
        cnm_residency::StationSelection,
        hminfo::{Capture, Line, Probe, ProbeBand, Selector, Snapshot},
    };
    let mut registry = Registry::new(EPOCH);
    let bss = interface(&mut registry)?;
    let peer = associate_on(
        &mut registry,
        bss,
        None,
        1,
        None,
        Some(test_channel(Band::Ghz2)),
    )?;
    assert_eq!(peer.wlan, 1);
    let admission = native_admission(&registry, peer)?;
    let mut owner = Owner::new(EPOCH, CLOCK);
    let mut ingress = Sequencer::new(EPOCH, CLOCK);
    let origin = check(ingress.stamp(RingKind::RxMcu, 1))?;
    assert_eq!(
        check(ingest(&mut owner, &registry, event(&ABSENT), origin))?,
        Ingest::Unbound
    );
    let raw =
        include_bytes!("fixtures/hminfo-stock-reassociated-20261213/associated/station-0.bin");
    let sequence = check(
        include_str!("fixtures/hminfo-stock-reassociated-20261213/associated/station-0.seq")
            .trim()
            .parse::<u8>(),
    )?;
    for current in [
        Some(admission),
        None,
        Some(wireless_mt7925::rx_admission::Link {
            revision: number(2)?,
            ..admission
        }),
    ] {
        let before = ingress.boundary();
        let request = check(owner.begin_station_probe(&registry, admission, before))?;
        assert_eq!(request.probe(), Probe::Station(ProbeBand::Zero));
        let origin = check(ingress.stamp(RingKind::RxMcu, 2))?;
        let mut output = [0; 512];
        let mut capture = Capture::new(&mut output);
        let reply = station_exchange(
            request,
            before,
            origin,
            (sequence, raw[4..].to_vec()),
            &mut capture,
        )?;
        let result = owner.finish_station_probe(&registry, current, reply);
        if current == Some(admission) {
            let diagnostic = check(result)?;
            assert_eq!(diagnostic.admission(), admission);
            assert_eq!(diagnostic.exchange().packet().as_slice(), &raw[4..]);
            assert!(
                matches!(diagnostic.selection(), StationSelection::ExpectedLabel(label) if label.wlan == 1)
            );
            let record = check(diagnostic.exchange().record())?;
            let Snapshot::Complete(lines) = check(record.snapshot(Selector::Station))? else {
                return Err("missing original station label".into());
            };
            assert_eq!(
                check(lines.collect::<Result<Vec<_>, _>>())?,
                [
                    Line::Station([1, 2_407_000, 1]),
                    Line::StationMetrics([-38, -127, 2868, 2868, 344, -38, -127, -127])
                ]
            );
        } else {
            assert_eq!(result, Err(Error::Target));
            assert!(capture.qualified().is_ok());
        }
    }
    let origin = check(ingress.stamp(RingKind::RxMcu, 3))?;
    assert_eq!(
        check(ingest(&mut owner, &registry, event(&PRESENT), origin))?,
        Ingest::Unbound
    );
    Ok(())
}

#[test]
fn association_retirement_closes_exact_peers_without_affecting_unrelated_lifetimes()
-> Result<(), String> {
    let mut registry = Registry::new(EPOCH);
    let primary = interface(&mut registry)?;
    let first = associate(&mut registry, primary, Some(3), 100, None)?;
    let secondary = interface(&mut registry)?;
    let second = associate(
        &mut registry,
        secondary,
        Some(11),
        101,
        Some((primary, first, number(100)?)),
    )?;
    let unrelated = activate(&mut registry, 7, 102)?;
    let mut owner = Owner::new(EPOCH, CLOCK);
    let mut ingress = Sequencer::new(EPOCH, CLOCK);
    let first_binding = bind(&mut owner, &registry, first, 3, 100, &ingress)?;
    let second_binding = bind(&mut owner, &registry, second, 11, 101, &ingress)?;
    let unrelated_binding = bind(&mut owner, &registry, unrelated, 7, 102, &ingress)?;
    let mut receipts = Vec::new();
    for binding in [first_binding, second_binding, unrelated_binding] {
        let mut payload = ABSENT;
        payload[0] = binding.bss;
        let origin = check(ingress.stamp(RingKind::RxMcu, 1))?;
        let Ingest::Observed(receipt) =
            check(ingest(&mut owner, &registry, event(&payload), origin))?
        else {
            return Err("missing original receipt".into());
        };
        receipts.push(receipt);
    }
    // A previous WCID incarnation cannot close the current peer.
    owner.retire_peer(Station {
        incarnation: number(9999)?,
        ..first
    });
    assert_eq!(owner.latest(&registry, first_binding), Some(receipts[0]));
    // Permanent upper association retirement precedes hardware teardown.
    for peer in [first, second, first] {
        owner.retire_peer(peer);
    }
    for (binding, receipt) in [(first_binding, receipts[0]), (second_binding, receipts[1])] {
        assert_eq!(owner.latest(&registry, binding), None);
        assert_eq!(owner.observe(&registry, receipt), Err(Error::Target));
        assert_eq!(
            owner.bind_after_fence(&registry, binding.peer(), binding.link, ingress.boundary()),
            Err(Error::Target)
        );
        let mut payload = PRESENT;
        payload[0] = binding.bss;
        let origin = check(ingress.stamp(RingKind::RxMcu, 2))?;
        assert_eq!(
            check(ingest(&mut owner, &registry, event(&payload), origin))?,
            Ingest::Unbound
        );
        assert_eq!(
            owner
                .latest_raw(binding.bss)
                .ok_or("missing retained raw observation")?
                .received(),
            origin
        );
    }
    assert_eq!(
        owner.latest(&registry, unrelated_binding),
        Some(receipts[2])
    );
    Ok(())
}
