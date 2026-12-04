// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_mt7925::{
    cqm::{self, Direction, Error, Owner, Publication, Threshold},
    session::Epoch,
    station::{Operation, Outcome, Registry},
    status::Station,
};

const EPOCH: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const THRESHOLD: Threshold = Threshold {
    dbm: -70,
    hysteresis: 5,
};
const EVENT: [u8; 12] = [0, 0, 0, 0, 0, 0, 8, 0, 186, 255, 255, 255];

fn activate(registry: &mut Registry) -> Result<Station, wireless_mt7925::station::Error> {
    let station = registry.reserve_interface()?;
    let ticket = registry.begin(station, Operation::Install)?;
    registry.complete(ticket, Outcome::Accepted)?;
    registry.activate(station)?;
    Ok(station)
}

#[test]
fn signed_thresholds_exhaustive() {
    for center in i8::MIN..=i8::MAX {
        for hyst in u8::MIN..=u8::MAX {
            let threshold = Threshold {
                dbm: center,
                hysteresis: hyst,
            };
            let high = i8::try_from(i16::from(center) + i16::from(hyst));
            let low = i8::try_from(i16::from(center) - i16::from(hyst));
            match (high, low) {
                (Ok(high), Ok(low)) => {
                    for bss in 0..4 {
                        for enabled in [false, true] {
                            assert_eq!(
                                threshold.encode(bss, enabled),
                                Ok([
                                    bss,
                                    0,
                                    0,
                                    0,
                                    0,
                                    0,
                                    8,
                                    0,
                                    u8::from(enabled),
                                    high.to_le_bytes()[0],
                                    low.to_le_bytes()[0],
                                    0
                                ])
                            );
                        }
                    }
                }
                _ => assert_eq!(threshold.encode(0, true), Err(Error::Threshold)),
            }
        }
        let threshold = Threshold {
            dbm: center,
            hysteresis: 0,
        };
        assert_eq!(threshold.direction(i32::from(center)), Direction::Low);
        assert_eq!(threshold.direction(i32::from(center) + 1), Direction::High);
    }
    assert_eq!(THRESHOLD.encode(4, true), Err(Error::Target));
}

#[test]
fn event_stream_is_validated_before_attribution() {
    assert_eq!(cqm::observation(&EVENT), Ok(Some(-70)));
    assert_eq!(cqm::observation(&EVENT[..4]), Ok(None));
    for len in (0..EVENT.len()).filter(|len| *len != 4) {
        assert!(cqm::observation(&EVENT[..len]).is_err());
    }
    let mut bytes = [0; 20];
    bytes[..12].copy_from_slice(&EVENT);
    bytes[12..].copy_from_slice(&EVENT[4..]);
    assert_eq!(cqm::observation(&bytes), Err(Error::Geometry));
    bytes[12] = 9;
    assert_eq!(cqm::observation(&bytes), Ok(Some(-70)));
    bytes[14] = 9;
    assert!(cqm::observation(&bytes).is_err());
}

#[test]
fn untagged_event_owner_lifecycle() -> Result<(), String> {
    let mut registry = Registry::new(EPOCH);
    let first = activate(&mut registry).map_err(|e| format!("{e:?}"))?;
    let second = activate(&mut registry).map_err(|e| format!("{e:?}"))?;
    let mut owner = Owner::new(EPOCH);
    let check = |r: Result<_, Error>| r.map_err(|e| format!("{e:?}"));
    let start = check(owner.start(&registry, first, THRESHOLD))?;
    assert_eq!(start.bytes, [0, 0, 0, 0, 0, 0, 8, 0, 1, 191, 181, 0]);
    assert_eq!(owner.event(&registry, EPOCH, &EVENT), Ok(None));
    assert_eq!(owner.start(&registry, second, THRESHOLD), Err(Error::Busy));
    owner
        .published(start.ticket, Publication::Published)
        .map_err(|e| format!("{e:?}"))?;
    let notice = owner
        .event(&registry, EPOCH, &EVENT)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        notice.map(|n| (n.station, n.rssi, n.direction)),
        Some((first, -70, Direction::Low))
    );
    let stop = check(owner.stop(start.ticket))?;
    assert_eq!(stop.bytes[8], 0);
    assert_eq!(owner.event(&registry, EPOCH, &EVENT), Ok(None));
    owner
        .published(start.ticket, Publication::Unpublished)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(owner.event(&registry, EPOCH, &EVENT), Ok(None));
    assert_eq!(owner.release_after_fence(start.ticket), Err(Error::State));
    check(owner.stop(start.ticket))?;
    owner
        .published(start.ticket, Publication::Published)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(owner.start(&registry, second, THRESHOLD), Err(Error::Busy));
    assert!(owner.references(first));
    owner
        .release_after_fence(start.ticket)
        .map_err(|e| format!("{e:?}"))?;
    assert!(!owner.references(first));
    let next = check(owner.start(&registry, second, THRESHOLD))?;
    assert_ne!(start.ticket, next.ticket);
    assert_eq!(
        owner.published(start.ticket, Publication::Published),
        Err(Error::State)
    );
    owner
        .published(next.ticket, Publication::Ambiguous)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(owner.event(&registry, EPOCH, &EVENT), Ok(None));
    assert_eq!(owner.stop(next.ticket), Err(Error::State));
    assert!(owner.references(second));
    Ok(())
}

#[test]
#[ignore = "wire stream consumed by the pinned C reference comparison"]
fn reference_cqm() {
    for center in i8::MIN..=i8::MAX {
        for hysteresis in u8::MIN..=u8::MAX {
            let threshold = Threshold {
                dbm: center,
                hysteresis,
            };
            for bss in 0..4 {
                for enabled in [false, true] {
                    if let Ok(bytes) = threshold.encode(bss, enabled) {
                        print!("WIRE ");
                        for byte in bytes {
                            print!("{byte:02x}");
                        }
                        println!();
                    }
                }
            }
        }
    }
}

#[test]
fn station_closure_and_publication_failures() -> Result<(), String> {
    let mut registry = Registry::new(EPOCH);
    let station = activate(&mut registry).map_err(|e| format!("{e:?}"))?;
    let mut owner = Owner::new(EPOCH);
    let first = owner
        .start(&registry, station, THRESHOLD)
        .map_err(|e| format!("{e:?}"))?;
    owner
        .published(first.ticket, Publication::Unpublished)
        .map_err(|e| format!("{e:?}"))?;
    assert!(!owner.references(station));
    let second = owner
        .start(&registry, station, THRESHOLD)
        .map_err(|e| format!("{e:?}"))?;
    assert_ne!(first.ticket, second.ticket);
    owner
        .published(second.ticket, Publication::Published)
        .map_err(|e| format!("{e:?}"))?;
    let other_epoch = Epoch {
        generation: NonZeroU64::new(2).ok_or("epoch")?,
        ..EPOCH
    };
    assert_eq!(
        owner.event(&registry, other_epoch, &EVENT),
        Err(Error::Target)
    );
    assert!(
        owner
            .event(&registry, EPOCH, &EVENT)
            .map_err(|e| format!("{e:?}"))?
            .is_some()
    );
    registry.close(station).map_err(|e| format!("{e:?}"))?;
    assert_eq!(owner.event(&registry, EPOCH, &EVENT), Ok(None));
    owner.stop(second.ticket).map_err(|e| format!("{e:?}"))?;
    owner
        .published(second.ticket, Publication::Ambiguous)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(owner.release_after_fence(second.ticket), Err(Error::State));
    assert!(owner.references(station));
    let mut fresh = Owner::new(EPOCH);
    assert_eq!(
        fresh.start(&registry, station, THRESHOLD),
        Err(Error::Target)
    );
    Ok(())
}
