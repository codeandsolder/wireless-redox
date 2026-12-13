// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_mac80211::telemetry::{Clock, Stamp};
use wireless_mt7925::{
    cnm_residency::{self, Absence, Binding, Error, Link, Owner, Received, Report, Update},
    session::{Epoch, Event},
    station::{Operation, Outcome, Registry},
    status::Station,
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
) -> Result<Binding, String> {
    check(owner.bind_after_fence(
        registry,
        station,
        Link {
            id: Some(id),
            incarnation: number(incarnation)?,
        },
    ))
}

fn received(serial: u64, ticks: u64) -> Result<Received, String> {
    Ok(Received {
        serial: number(serial)?,
        stamp: Stamp {
            clock: CLOCK,
            ticks,
        },
    })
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
    let first = activate(&mut registry)?;
    let second = activate(&mut registry)?;
    let mut owner = Owner::new(EPOCH, CLOCK);
    let binding = bind(&mut owner, &registry, first, 9, 21)?;
    assert_eq!(binding.bss, 0);
    assert_eq!(binding.link.id, Some(9));
    assert_eq!(
        owner.bind_after_fence(&registry, second, binding.link),
        Err(Error::Link)
    );
    assert_eq!(
        owner.bind_after_fence(
            &registry,
            second,
            Link {
                id: Some(15),
                incarnation: number(22)?
            }
        ),
        Err(Error::Link)
    );
    let b2 = bind(&mut owner, &registry, second, 2, 22)?;
    assert_eq!(b2.bss, 1);
    let a = check(owner.capture(&registry, EPOCH, event(&ABSENT), received(1, u64::MAX - 2)?))?
        .ok_or("missing receipt")?;
    let b = check(owner.capture(&registry, EPOCH, event(&PRESENT), received(2, 1)?))?
        .ok_or("missing receipt")?;
    assert_eq!(owner.observe(&registry, a), Ok(Update::Observed));
    assert_eq!(owner.observe(&registry, a), Ok(Update::Duplicate));
    let conflict = check(owner.capture(&registry, EPOCH, event(&PRESENT), a.received()))?
        .ok_or("missing receipt")?;
    assert_eq!(owner.observe(&registry, conflict), Err(Error::Order));
    assert_eq!(owner.observe(&registry, b), Ok(Update::Observed));
    assert_eq!(owner.observe(&registry, a), Err(Error::Order));
    assert_eq!(owner.latest(&registry, binding), Some(b));
    let repeat = check(owner.capture(&registry, EPOCH, event(&PRESENT), received(3, 1)?))?
        .ok_or("missing receipt")?;
    assert_eq!(owner.observe(&registry, repeat), Ok(Update::Observed));
    let backwards = check(owner.capture(&registry, EPOCH, event(&ABSENT), received(4, 0)?))?
        .ok_or("missing receipt")?;
    assert_eq!(owner.observe(&registry, backwards), Err(Error::Order));
    assert_eq!(owner.latest(&registry, binding), Some(repeat));
    assert_eq!(owner.latest(&registry, b2), None);
    assert_eq!(
        check(owner.bind_after_fence(&registry, first, binding.link))?,
        binding
    );
    assert_eq!(owner.latest(&registry, binding), Some(repeat));
    let mut unknown = ABSENT;
    unknown[0] = 255;
    assert_eq!(
        owner.capture(&registry, EPOCH, event(&unknown), received(5, 2)?),
        Ok(None)
    );
    let mut other_clock = received(5, 2)?;
    other_clock.stamp.clock.domain = number(2)?;
    assert_eq!(
        owner.capture(&registry, EPOCH, event(&ABSENT), other_clock),
        Err(Error::Clock)
    );
    Ok(())
}

#[test]
fn close_reopen_reuse_and_reset_never_rebind_old_receipts() -> Result<(), String> {
    let mut registry = Registry::new(EPOCH);
    let station = activate(&mut registry)?;
    let mut owner = Owner::new(EPOCH, CLOCK);
    let initial = bind(&mut owner, &registry, station, 8, 10)?;
    let old = check(owner.capture(&registry, EPOCH, event(&ABSENT), received(1, 1)?))?
        .ok_or("receipt")?;
    check(owner.observe(&registry, old))?;
    check(registry.close(station))?;
    assert_eq!(owner.latest(&registry, initial), None);
    assert_eq!(
        owner.capture(&registry, EPOCH, event(&ABSENT), received(2, 2)?),
        Ok(None)
    );
    assert_eq!(owner.observe(&registry, old), Err(Error::Target));
    check(registry.cancel_close(station))?;
    check(registry.activate(station))?;
    let reopened = bind(&mut owner, &registry, station, 8, 10)?;
    assert_ne!(reopened, initial);
    assert_eq!(owner.latest(&registry, reopened), None);
    assert_eq!(owner.observe(&registry, old), Err(Error::Target));
    let queued = check(owner.capture(&registry, EPOCH, event(&PRESENT), received(3, 3)?))?
        .ok_or("receipt")?;
    check(registry.close(station))?;
    let remove = check(registry.begin(station, Operation::Remove))?;
    check(registry.complete(remove, Outcome::Accepted))?;
    check(registry.release_after_fence(station))?;
    let replacement = activate(&mut registry)?;
    let current = bind(&mut owner, &registry, replacement, 11, 12)?;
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
    let next_binding = bind(&mut next_owner, &next, next_station, 11, 13)?;
    assert_eq!(
        next_owner.capture(&next, EPOCH, event(&ABSENT), received(4, 4)?),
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
    let _binding = bind(&mut owner, &registry, station, 13, 30)?;
    for (serial, flag, quota, expected) in [
        (1, 0, 0, Some(1)),
        (2, 1, 2, Some(0)),
        (3, 1, 255, Some(0)),
        (4, 2, 0, None),
    ] {
        let mut bytes = PRESENT;
        bytes[8] = flag;
        bytes[9] = quota;
        let receipt =
            check(owner.capture(&registry, EPOCH, event(&bytes), received(serial, serial)?))?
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
        assert_eq!(receipt.received().stamp.ticks, serial);
    }
    Ok(())
}
