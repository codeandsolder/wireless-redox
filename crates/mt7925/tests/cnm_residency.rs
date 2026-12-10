// SPDX-License-Identifier: GPL-2.0-only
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

fn activate(registry: &mut Registry) -> Result<Station, String> {
    let station = check(registry.reserve_interface())?;
    let ticket = check(registry.begin(station, Operation::Install))?;
    check(registry.complete(ticket, Outcome::Accepted))?;
    check(registry.activate(station))?;
    Ok(station)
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
    let first = activate(&mut registry)?;
    let second = activate(&mut registry)?;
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
    let station = activate(&mut registry)?;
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
    check(registry.close(station))?;
    let remove = check(registry.begin(station, Operation::Remove))?;
    check(registry.complete(remove, Outcome::Accepted))?;
    check(registry.release_after_fence(station))?;
    let replacement = activate(&mut registry)?;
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
    let next_station = activate(&mut next)?;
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
    use wireless_mac80211::telemetry::{Activity, Event as Telemetry};
    let mut registry = Registry::new(EPOCH);
    let station = activate(&mut registry)?;
    let mut owner = Owner::new(EPOCH, CLOCK);
    let mut ingress = Sequencer::new(EPOCH, CLOCK);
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
        let receipt = check(capture(
            &owner,
            &registry,
            event(&bytes),
            check(ingress.stamp(RingKind::RxMcu, serial))?,
        ))?
        .ok_or("receipt")?;
        assert_eq!(owner.observe(&registry, receipt), Ok(Update::Observed));
        assert_eq!(
            receipt.telemetry_event(),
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
fn queued_raw_events_cannot_cross_binding_boundaries() -> Result<(), String> {
    let mut registry = Registry::new(EPOCH);
    let station = activate(&mut registry)?;
    let second = activate(&mut registry)?;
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
        another_pending,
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
    assert_eq!(
        owner.bind_after_fence(
            &registry,
            station,
            Link {
                id: Some(3),
                incarnation: number(23)?
            },
            old_boundary
        ),
        Err(Error::Order)
    );
    assert_eq!(owner.latest(&registry, reopened), Some(new));

    // Changing only the negotiated link must also invalidate queued records.
    let old_link = check(ingress.stamp(RingKind::RxMcu, 14))?;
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
    let station = activate(&mut registry)?;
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
    assert_eq!(
        check(ingest(&mut owner, &registry, event(&PRESENT), second))?,
        Ingest::Observed
    );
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
    let replacement = check(owner.bind_after_fence(
        &registry,
        station,
        Link {
            id: Some(0),
            incarnation: number(2)?,
        },
        ingress.boundary(),
    ))?;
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
    assert_eq!(
        check(ingest(&mut owner, &registry, event(&ABSENT), latest))?,
        Ingest::Observed
    );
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
    let station = activate(&mut registry)?;
    let mut owner = Owner::new(EPOCH, CLOCK);
    let mut ingress = Sequencer::new(EPOCH, CLOCK);
    let link = Link {
        id: Some(0),
        incarnation: number(1)?,
    };
    let original = check(owner.bind_after_fence(&registry, station, link, ingress.boundary()))?;
    let first = check(ingress.stamp(RingKind::RxMcu, 1))?;
    assert_eq!(
        check(ingest(&mut owner, &registry, event(&ABSENT), first))?,
        Ingest::Observed
    );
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
    let replacement = check(owner.bind_after_fence(
        &registry,
        station,
        Link {
            id: Some(0),
            incarnation: number(2)?,
        },
        ingress.boundary(),
    ))?;
    assert_eq!(owner.close(original), Err(Error::Target));
    assert_eq!(owner.latest(&registry, replacement), None);
    let third = check(ingress.stamp(RingKind::RxData, 3))?;
    assert_eq!(
        check(ingest(&mut owner, &registry, event(&ABSENT), third))?,
        Ingest::Observed
    );
    assert_eq!(
        owner
            .latest(&registry, replacement)
            .ok_or("missing new link")?
            .received(),
        third
    );
    Ok(())
}
