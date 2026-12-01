// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ieee80211::frame::Frame;
use wireless_mac80211::rx_fragments::{
    Domain, Error, FRAGMENTS, Fragment, Integrity, PacketNumber, Progress, Protection, Set, Stored,
};

const DOMAIN: Domain = Domain {
    peer: NonZeroU64::MIN,
    link: 2,
};
fn key(value: u64) -> Result<NonZeroU64, String> {
    NonZeroU64::new(value).ok_or_else(|| "zero key".to_owned())
}
fn pn(value: u64) -> Result<PacketNumber, String> {
    PacketNumber::new(value).ok_or_else(|| "invalid PN".to_owned())
}
fn check<T, E: core::fmt::Debug>(value: Result<T, E>) -> Result<T, String> {
    value.map_err(|error| format!("{error:?}"))
}
fn frame(number: u8, sequence: u16, more: bool, protected: bool) -> [u8; 32] {
    let mut bytes = [0; 32];
    let fc = 0x0088u16 | (u16::from(more) << 10) | (u16::from(protected) << 14);
    bytes[..2].copy_from_slice(&fc.to_le_bytes());
    bytes[4..10].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    bytes[10..16].copy_from_slice(&[2, 6, 7, 8, 9, 10]);
    bytes[16..22].copy_from_slice(&[2, 11, 12, 13, 14, 15]);
    bytes[22..24].copy_from_slice(&((sequence << 4) | u16::from(number)).to_le_bytes());
    bytes[24] = 7;
    bytes
}
fn item(
    number: u8,
    sequence: u16,
    more: bool,
    protection: Protection,
) -> Result<Stored<u8>, String> {
    let bytes = frame(
        number,
        sequence,
        more,
        !matches!(protection, Protection::Open),
    );
    let fragment = check(Fragment::parse(
        DOMAIN,
        check(Frame::parse(&bytes))?,
        protection,
    ))?;
    Ok(Stored {
        fragment,
        owner: number,
    })
}
fn slots<T>() -> [Option<Stored<T>>; FRAGMENTS] {
    core::array::from_fn(|_| None)
}

#[test]
fn all_four_fragment_permutations_preserve_original_order() -> Result<(), String> {
    for a in 0..4 {
        for b in 0..4 {
            for c in 0..4 {
                for d in 0..4 {
                    let order = [a, b, c, d];
                    if (0..4).any(|n| !order.contains(&n)) {
                        continue;
                    }
                    let mut storage = slots();
                    let mut set = check(Set::new(&mut storage, 24, key(10)?))?;
                    for (position, number) in (1u64..).zip(order) {
                        let protection = Protection::Consecutive {
                            key: key(2)?,
                            pn: pn(100 + u64::from(number))?,
                        };
                        let result = check(
                            set.push(position, item(number, 4095, number != 3, protection)?),
                        )?;
                        assert_eq!(
                            result,
                            if position == 4 {
                                Progress::Complete
                            } else {
                                Progress::Pending
                            }
                        );
                    }
                    assert!(set.complete());
                    let mut output = slots();
                    let report = check(set.drain(&mut output))?;
                    assert!(report.complete);
                    assert_eq!(report.payload_bytes, 24);
                    assert_eq!(report.integrity, Integrity::PerFragment);
                    assert_eq!(report.count, 4);
                    for (number, owner) in (0u8..).zip(output.into_iter().flatten()) {
                        assert_eq!(owner.owner, number);
                        assert_eq!(owner.fragment.number(), number);
                        assert_eq!(owner.fragment.sequence().get(), 4095);
                        assert_eq!(owner.fragment.header_bytes(), 26);
                    }
                    assert_eq!(set.deadline(), None);
                }
            }
        }
    }
    Ok(())
}

#[test]
fn maximum_fragment_count_and_deferred_mic_are_explicit() -> Result<(), String> {
    let mut storage = slots();
    let mut set = check(Set::new(&mut storage, 96, key(100)?))?;
    for (time, number) in (0u64..).zip((0..16).rev()) {
        let fragment = item(
            number,
            0,
            number != 15,
            Protection::DeferredMic { key: key(3)? },
        )?;
        assert_eq!(
            check(set.push(time, fragment))?,
            if number == 0 {
                Progress::Complete
            } else {
                Progress::Pending
            }
        );
    }
    let mut output = slots();
    assert_eq!(set.drain(&mut output[..15]), Err(Error::OutputTooSmall));
    assert!(set.complete());
    let report = check(set.drain(&mut output))?;
    assert_eq!(report.integrity, Integrity::WholeMsduMicRequired);
    assert_eq!(report.count, 16);
    assert_eq!(report.payload_bytes, 96);
    for (number, owner) in (0u8..).zip(output.into_iter().flatten()) {
        assert_eq!(owner.owner, number);
    }
    Ok(())
}

#[test]
fn duplicate_mixed_keys_addresses_and_pn_are_non_mutating() -> Result<(), String> {
    let mut storage = slots();
    let mut set = check(Set::new(&mut storage, 24, key(10)?))?;
    let secure = |number: u8, value: u64, generation: u64| -> Result<Stored<u8>, String> {
        item(
            number,
            42,
            true,
            Protection::Consecutive {
                key: key(generation)?,
                pn: pn(value)?,
            },
        )
    };
    assert_eq!(check(set.push(1, secure(0, 100, 2)?))?, Progress::Pending);
    let mut wrong_address = frame(1, 42, true, true);
    wrong_address[15] ^= 1;
    let wrong_address = Stored {
        fragment: check(Fragment::parse(
            DOMAIN,
            check(Frame::parse(&wrong_address))?,
            Protection::Consecutive {
                key: key(2)?,
                pn: pn(101)?,
            },
        ))?,
        owner: 1,
    };
    let other_domain = Stored {
        fragment: check(Fragment::parse(
            Domain {
                peer: key(3)?,
                link: 2,
            },
            check(Frame::parse(&frame(1, 42, true, true)))?,
            Protection::Consecutive {
                key: key(2)?,
                pn: pn(101)?,
            },
        ))?,
        owner: 1,
    };
    for (fragment, reason) in [
        (secure(0, 100, 2)?, Error::Duplicate),
        (secure(1, 102, 2)?, Error::ReplayMismatch),
        (secure(1, 101, 3)?, Error::KeyMismatch),
        (
            item(
                1,
                43,
                true,
                Protection::Consecutive {
                    key: key(2)?,
                    pn: pn(101)?,
                },
            )?,
            Error::DifferentSequence,
        ),
        (wrong_address, Error::HeaderMismatch),
        (other_domain, Error::WrongDomain),
    ] {
        let error = set
            .push(2, fragment)
            .err()
            .ok_or_else(|| "accepted invalid fragment".to_owned())?;
        assert_eq!(error.reason, reason);
        assert_eq!(set.deadline(), Some(11));
    }
    assert!(set.expired(11));
    let error = set
        .push(11, secure(1, 101, 2)?)
        .err()
        .ok_or_else(|| "accepted expired sequence".to_owned())?;
    assert_eq!(error.reason, Error::Expired);
    let mut output = slots();
    let report = check(set.drain(&mut output))?;
    assert!(!report.complete);
    assert_eq!(report.count, 1);
    assert_eq!(output[0].as_ref().map(|stored| stored.owner), Some(0));
    assert_eq!(check(set.push(12, error.fragment))?, Progress::Pending);
    Ok(())
}

#[test]
fn inconsistent_terminal_flags_and_payload_limits_preserve_owners() -> Result<(), String> {
    let mut storage = slots();
    let mut set = check(Set::new(&mut storage, 12, key(20)?))?;
    assert_eq!(
        check(set.push(1, item(3, 10, false, Protection::Open)?))?,
        Progress::Pending
    );
    for number in [2, 4] {
        let error = set
            .push(2, item(number, 10, false, Protection::Open)?)
            .err()
            .ok_or_else(|| "accepted inconsistent end".to_owned())?;
        assert_eq!(error.reason, Error::ConflictingLast);
    }
    assert_eq!(
        check(set.push(3, item(1, 10, true, Protection::Open)?))?,
        Progress::Pending
    );
    let error = set
        .push(4, item(0, 10, true, Protection::Open)?)
        .err()
        .ok_or_else(|| "exceeded payload bound".to_owned())?;
    assert_eq!(error.reason, Error::PayloadLimit);
    let mut output = slots();
    output[0] = Some(item(0, 11, true, Protection::Open)?);
    assert_eq!(set.drain(&mut output), Err(Error::OccupiedStorage));
    output[0] = None;
    let report = check(set.drain(&mut output))?;
    assert!(!report.complete);
    assert_eq!(report.count, 2);
    assert_eq!(output[0].as_ref().map(|stored| stored.owner), Some(1));
    assert_eq!(output[1].as_ref().map(|stored| stored.owner), Some(3));
    Ok(())
}

#[test]
fn reject_invalid_fragment_headers_and_packet_numbers() -> Result<(), String> {
    for (number, more) in [(0, false), (15, true)] {
        let bytes = frame(number, 1, more, false);
        assert_eq!(
            Fragment::parse(DOMAIN, check(Frame::parse(&bytes))?, Protection::Open),
            Err(Error::NotFragment)
        );
    }
    let mut bytes = frame(1, 1, false, true);
    assert_eq!(
        Fragment::parse(DOMAIN, check(Frame::parse(&bytes))?, Protection::Open),
        Err(Error::ProtectionMismatch)
    );
    assert_eq!(
        Fragment::parse(
            DOMAIN,
            check(Frame::parse(&bytes))?,
            Protection::Consecutive {
                key: key(1)?,
                pn: pn(0)?
            }
        ),
        Err(Error::InvalidPacketNumber)
    );
    bytes[24] |= 128;
    assert_eq!(
        Fragment::parse(
            DOMAIN,
            check(Frame::parse(&bytes))?,
            Protection::Authenticated { key: key(1)? }
        ),
        Err(Error::Aggregate)
    );
    bytes[4] |= 1;
    assert_eq!(
        Fragment::parse(
            DOMAIN,
            check(Frame::parse(&bytes))?,
            Protection::Authenticated { key: key(1)? }
        ),
        Err(Error::Multicast)
    );
    let iv = [0x12, 0x34, 0, 0x20, 0x56, 0x78, 0x9a, 0xbc];
    assert_eq!(
        check(PacketNumber::from_ext_iv(&iv))?.get(),
        0xbc9a_7856_3412
    );
    for length in 0..8 {
        assert_eq!(
            PacketNumber::from_ext_iv(&iv[..length]),
            Err(Error::Truncated)
        );
    }
    assert_eq!(
        PacketNumber::from_ext_iv(&[0; 8]),
        Err(Error::InvalidPacketNumber)
    );
    assert_eq!(PacketNumber::new(1u64 << 48), None);
    Ok(())
}
