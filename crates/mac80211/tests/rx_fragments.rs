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

fn secure_fragment(
    shape: u16,
    header_bytes: usize,
    number: u8,
    count: u8,
    packet_number: u64,
    owner: u8,
) -> Result<Stored<u8>, String> {
    let mut bytes = [0; 39];
    let fc = 0x4088 | shape | if number + 1 < count { 0x0400 } else { 0 };
    bytes[..2].copy_from_slice(&fc.to_le_bytes());
    bytes[22..24].copy_from_slice(&(0xfff0 | u16::from(number)).to_le_bytes());
    let fragment = check(Fragment::parse(
        DOMAIN,
        check(Frame::parse(&bytes[..header_bytes + 3]))?,
        Protection::Consecutive {
            key: key(2)?,
            pn: pn(packet_number)?,
        },
    ))?;
    assert_eq!(fragment.header_bytes(), header_bytes);
    Ok(Stored { fragment, owner })
}

#[test]
fn consecutive_packet_numbers_across_header_shapes_and_carry_boundaries() -> Result<(), String> {
    // QoS data has 26 octets, plus six for address four and four for HT
    // control. The expected shape and PN values come from the wire fields.
    for (shape, header_bytes) in [
        (0x0000, 26),
        (0x0100, 26),
        (0x0200, 26),
        (0x0300, 32),
        (0x8000, 30),
        (0x8100, 30),
        (0x8200, 30),
        (0x8300, 36),
    ] {
        for count in 2u8..=16 {
            for base in [
                1,
                0xff,
                0xffff,
                0xff_ffff,
                0xffff_ffff,
                0xff_ffff_ffff,
                (1u64 << 48) - u64::from(count),
            ] {
                for missing in 0..count {
                    let mut storage = slots();
                    let mut set = check(Set::new(&mut storage, 48, key(100)?))?;
                    let make = |number, value, owner| {
                        secure_fragment(shape, header_bytes, number, count, value, owner)
                    };
                    // Deliver every other fragment in reverse order. A lost
                    // ordinal must block completion even with the end present.
                    for number in (0..count).rev().filter(|n| *n != missing) {
                        assert_eq!(
                            check(set.push(1, make(number, base + u64::from(number), number)?))?,
                            Progress::Pending
                        );
                    }
                    assert!(!set.complete());
                    let expected = base + u64::from(missing);
                    // Use a different valid PN, including near exhaustion of
                    // the 48-bit space. The rejected owner stays with caller.
                    let wrong = if expected == (1u64 << 48) - 1 {
                        expected - 1
                    } else {
                        expected + 1
                    };
                    let rejection = set
                        .push(2, make(missing, wrong, 255)?)
                        .err()
                        .ok_or("accepted nonconsecutive packet number")?;
                    assert_eq!(rejection.reason, Error::ReplayMismatch);
                    assert_eq!(rejection.fragment.owner, 255);
                    assert_eq!(set.count(), usize::from(count - 1));
                    assert_eq!(set.deadline(), Some(101));
                    assert_eq!(
                        check(set.push(3, make(missing, expected, missing)?))?,
                        Progress::Complete
                    );
                    let mut output = slots();
                    let report = check(set.drain(&mut output))?;
                    assert!(report.complete);
                    assert_eq!(report.integrity, Integrity::PerFragment);
                    assert_eq!(report.payload_bytes, usize::from(count) * 3);
                    assert_eq!(report.count, usize::from(count));
                    assert!(
                        output
                            .into_iter()
                            .flatten()
                            .map(|stored| stored.owner)
                            .eq(0..count)
                    );
                    assert_eq!(set.count(), 0);
                    assert_eq!(set.deadline(), None);
                }
            }
        }
    }
    Ok(())
}

#[test]
fn extended_iv_bit_lanes_and_packet_number_exhaustion() -> Result<(), String> {
    for (octet, significance) in [(0, 0), (1, 8), (4, 16), (5, 24), (6, 32), (7, 40)] {
        for bit in 0..8 {
            let mut iv = [0, 0, 0, 0x20, 0, 0, 0, 0];
            iv[octet] = 1 << bit;
            assert_eq!(
                check(PacketNumber::from_ext_iv(&iv))?.get(),
                1u64 << (significance + bit)
            );
        }
    }
    let mut storage = slots();
    let mut set = check(Set::new(&mut storage, 48, key(100)?))?;
    assert_eq!(
        check(set.push(0, secure_fragment(0, 26, 0, 2, (1u64 << 48) - 1, 0)?))?,
        Progress::Pending
    );
    // The cipher PN space is not a modulo-4096 MPDU sequence space.
    assert!(secure_fragment(0, 26, 1, 2, 0, 1).is_err());
    let rejection = set
        .push(1, secure_fragment(0, 26, 1, 2, 1, 1)?)
        .err()
        .ok_or("accepted wrapped packet number")?;
    assert_eq!(rejection.reason, Error::ReplayMismatch);
    let mut output = slots();
    let report = check(set.drain(&mut output))?;
    assert!(!report.complete);
    assert_eq!(report.count, 1);
    assert_eq!(output[0].as_ref().map(|stored| stored.owner), Some(0));
    Ok(())
}
