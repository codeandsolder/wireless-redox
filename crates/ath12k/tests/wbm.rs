// SPDX-License-Identifier: GPL-2.0-only

use core::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::cell::Cell;
use std::fmt::Debug;
use wireless_ath12k::{
    cookie::{self, ConversionPage, Cookie, Directory, Reference},
    cookie_pool::{self, Layout, Pool, Slot},
    transport::BootIdentity,
    tx_owner,
    wbm::{self, AckRate, Completion, FirmwareStatus, Release, Terminal},
};
use wireless_ieee80211::phy::Guard;

fn check<T, E: Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}
fn nz16(value: u16) -> Result<NonZeroU16, String> {
    NonZeroU16::new(value).ok_or_else(|| "zero u16".to_owned())
}
fn nz32(value: u32) -> Result<NonZeroU32, String> {
    NonZeroU32::new(value).ok_or_else(|| "zero u32".to_owned())
}
fn nz64(value: u64) -> Result<NonZeroU64, String> {
    NonZeroU64::new(value).ok_or_else(|| "zero u64".to_owned())
}
fn boot(generation: u64) -> Result<BootIdentity, String> {
    Ok(BootIdentity {
        device: nz64(1)?,
        generation: nz64(generation)?,
    })
}
fn page(index: u16, address: u64, stride: u32) -> Result<ConversionPage, String> {
    check(ConversionPage::new(index, nz64(address)?, nz32(stride)?))
}
fn bytes(words: [u32; 8]) -> [u8; 32] {
    let mut result = [0; 32];
    for (out, word) in result.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *out = word.to_le_bytes();
    }
    result
}
fn completion(reference: Reference, source: u8, reason: u8) -> Result<Completion, String> {
    let (low, high, conversion) = match reference {
        Reference::Unconverted(cookie) => (0x1234_5678, cookie.raw() << 12, 0),
        Reference::Converted(address) => {
            let [low0, low1, low2, low3, high0, high1, high2, high3] = address.to_le_bytes();
            (
                u32::from_le_bytes([low0, low1, low2, low3]),
                u32::from_le_bytes([high0, high1, high2, high3]),
                1 << 30,
            )
        }
    };
    check(Completion::parse(&bytes([
        low,
        high,
        conversion | u32::from(source) | (u32::from(reason) << 13),
        0,
        0,
        0,
        0,
        0,
    ])))
}
fn terminal(
    directory: &Directory<&[ConversionPage]>,
    epoch: BootIdentity,
    reference: Reference,
) -> Result<Terminal, String> {
    check(directory.terminal(epoch, completion(reference, 0, 0)?))?
        .ok_or_else(|| "nonterminal".to_owned())
}

#[test]
fn station_he_report_uses_the_acknowledged_tqm_fields_without_a_bitrate() -> Result<(), String> {
    let mut raw = [0; 8];
    raw[3] = 1 << 31;
    for (sgi, gi) in [(0, Guard::Ns800), (2, Guard::Ns1600), (3, Guard::Ns3200)] {
        raw[5] = 1 | (4 << 4) | (sgi << 10) | (10 << 12);
        let report = check(Completion::parse(&bytes(raw)))?;
        assert_eq!(report.ack_rate(), Some(AckRate::He20 { mcs: 10, gi }));
        assert_eq!(report.legacy_ack_bitrate(), None);
    }

    for (word, bits) in [
        (2, 1 << 31), // internal error
        (2, 3),       // opaque firmware completion
        (2, 2 << 13), // missing ACK
        (3, 1 << 31), // invalid TQM details
        (5, 1),       // invalid rate stats
        (5, 1 << 1),  // 40 MHz
        (5, 2 << 4),  // EHT
        (5, 2 << 10), // 400 ns
        (5, 6 << 12), // HE MCS 12
        (5, 1 << 16), // OFDMA
    ] {
        let mut invalid = raw;
        invalid[word] ^= bits;
        assert_eq!(check(Completion::parse(&bytes(invalid)))?.ack_rate(), None);
    }
    Ok(())
}

#[test]
fn station_bitrate_requires_an_acknowledged_valid_legacy_completion() -> Result<(), String> {
    let mut raw = [0; 8];
    raw[3] = 1 << 31; // software release details valid
    raw[5] = 1 | (7 << 12); // valid, OFDM, code 7 = 9 Mbps
    let rate = |words| -> Result<Option<_>, String> {
        Ok(check(Completion::parse(&bytes(words)))?
            .legacy_ack_bitrate()
            .map(NonZeroU16::get))
    };
    assert_eq!(rate(raw)?, Some(90));
    for (word, bits) in [
        (2, 1 << 31), // internal error
        (2, 3),       // firmware completion
        (2, 2 << 13), // terminal without ACK
        (3, 1 << 31), // details invalid
        (5, 1),       // rate invalid
        (5, 1 << 1),  // legacy outside normal 20 MHz
        (5, 2 << 4),  // HT without an NSS value
        (5, 1 << 16), // OFDMA
    ] {
        let mut invalid = raw;
        invalid[word] ^= bits;
        assert_eq!(rate(invalid)?, None);
    }
    Ok(())
}

#[test]
fn all_release_reasons_and_source_dependent_details() -> Result<(), String> {
    let cookie = check(Cookie::new(77, 511))?;
    for source in 0..8 {
        for reason in 0..16 {
            let completion = completion(Reference::Unconverted(cookie), source, reason)?;
            let expected = source == 0 || (source == 3 && reason < 7 && reason != 5);
            assert_eq!(completion.release().is_some(), expected);
            if let Some(release) = completion.release() {
                assert_eq!(release.acknowledged(), reason == 0);
                assert_eq!(release.known_status(), !(source == 0 && reason == 15));
            }
            assert_eq!(completion.reference(), Reference::Unconverted(cookie));
        }
    }
    let raw = bytes([
        0x89ab_cdef,
        0xffff_1234,
        (1 << 31) | (1 << 30) | (0xabc << 18),
        0xff12_3456,
        0x1122_ffff,
        0x1fff_ffff,
        0xfeed_beef,
        0xfabf_cdef,
    ]);
    let completion = check(Completion::parse(&raw))?;
    assert_eq!(
        completion.reference(),
        Reference::Converted(0xffff_1234_89ab_cdef)
    );
    assert_eq!(completion.overlay_cookie().raw(), 0xababc);
    assert!(completion.internal_error());
    assert_eq!(completion.release(), Some(Release::Tqm { reason: 0 }));
    let status = completion.tqm().ok_or_else(|| "missing TQM".to_owned())?;
    assert_eq!(
        (
            status.ppdu,
            status.transmit_count,
            status.ack_rssi,
            status.peer,
            status.tid
        ),
        (0x0012_3456, 127, 255, 0xcdef, 15)
    );
    assert!(status.details_valid && status.first_msdu && status.last_msdu);
    assert_eq!(status.buffer_timestamp, 0x8917);
    let rate = status.rate.ok_or_else(|| "missing rate".to_owned())?;
    assert_eq!(
        (
            rate.bandwidth,
            rate.packet_type,
            rate.guard_interval,
            rate.mcs,
            rate.tones,
            rate.tsf
        ),
        (7, 15, 3, 15, 4095, 0xfeed_beef)
    );
    assert!(rate.stbc && rate.ldpc && rate.ofdma);
    let firmware = check(Completion::parse(&bytes([
        0,
        cookie.raw() << 12,
        3,
        0x1d,
        0xa500_00ff,
        1,
        0,
        0x1234,
    ])))?;
    assert_eq!(
        firmware.release(),
        Some(Release::Firmware(FirmwareStatus::Ok))
    );
    assert_eq!(firmware.tqm(), None);
    let details = firmware.firmware().ok_or_else(|| "missing FW".to_owned())?;
    assert_eq!(
        (details.reinject_reason, details.ack_rssi, details.peer),
        (13, 0xa5, 0x1234)
    );
    assert!(details.exception_frame);
    for length in 0..32 {
        assert_eq!(
            Completion::parse(&raw[..length]),
            Err(wbm::Error::Truncated)
        );
    }
    Ok(())
}

#[test]
fn exhaustive_wire_cookie_geometry_and_checked_conversion() -> Result<(), String> {
    for raw in 0..(1 << 20) {
        let cookie = check(Cookie::from_raw(raw))?;
        assert_eq!(check(Cookie::new(cookie.page(), cookie.entry()))?, cookie);
        assert_eq!(cookie.raw(), raw);
    }
    assert_eq!(Cookie::from_raw(1 << 20), Err(cookie::Error::InvalidCookie));
    assert_eq!(Cookie::new(2048, 0), Err(cookie::Error::InvalidCookie));
    assert_eq!(Cookie::new(0, 512), Err(cookie::Error::InvalidCookie));
    let epoch = boot(1)?;
    let pages = [page(42, 0x1000, 96)?, page(9, 0x10000, 128)?];
    let directory = check(Directory::new(epoch, pages.as_slice()))?;
    for (index, conversion) in [42, 9].into_iter().zip(pages) {
        for entry in 0..512 {
            let cookie = check(Cookie::new(index, entry))?;
            let address = check(conversion.address(cookie))?;
            assert_eq!(directory.resolve(Reference::Converted(address)), Ok(cookie));
            assert_eq!(
                directory.resolve(Reference::Unconverted(cookie)),
                Ok(cookie)
            );
            assert_eq!(
                directory.resolve(Reference::Converted(address + 1)),
                Err(cookie::Error::UnknownConversion)
            );
        }
    }
    assert_eq!(
        directory.resolve(Reference::Converted(0)),
        Err(cookie::Error::UnknownConversion)
    );
    assert_eq!(
        directory.resolve(Reference::Converted(0x10000 + 512 * 128)),
        Err(cookie::Error::UnknownConversion)
    );
    assert_eq!(
        directory.resolve(Reference::Unconverted(check(Cookie::new(41, 0))?)),
        Err(cookie::Error::UnknownCookie)
    );
    assert!(matches!(
        Directory::new(epoch, &[pages[1], pages[0]]),
        Err(cookie::Error::OverlappingPages)
    ));
    assert!(matches!(
        Directory::new(epoch, &[pages[0], page(42, 0x10000, 128)?]),
        Err(cookie::Error::DuplicatePage)
    ));
    assert!(matches!(
        ConversionPage::new(0, nz64(u64::MAX)?, nz32(1)?),
        Err(cookie::Error::InvalidPage)
    ));
    assert_eq!(
        directory.terminal(epoch, completion(Reference::Converted(0), 3, 5)?),
        Ok(None)
    );
    assert_eq!(
        directory.terminal(epoch, completion(Reference::Converted(0), 3, 15)?),
        Ok(None)
    );
    assert_eq!(
        directory.terminal(epoch, completion(Reference::Converted(0), 0, 0)?),
        Err(cookie::Error::UnknownConversion)
    );
    assert_eq!(
        directory.terminal(boot(2)?, completion(Reference::Converted(0), 0, 0)?),
        Err(cookie::Error::WrongBoot)
    );
    Ok(())
}

#[test]
fn fifo_reservation_publication_and_retirement() -> Result<(), String> {
    let epoch = boot(1)?;
    let layout = check(Layout::new(10, nz16(1)?, nz16(2)?))?;
    let pages = [page(10, 0x10000, 128)?, page(11, 0x20000, 128)?];
    let directory = check(Directory::new(epoch, pages.as_slice()))?;
    let mut storage = (0..512).map(|_| Slot::vacant()).collect::<Vec<_>>();
    let mut pool = check(Pool::new(
        epoch,
        layout,
        0,
        &mut Some(storage.as_mut_slice()),
    ))?;
    let first = check(pool.reserve(11u32))?;
    let identity = first.identity();
    assert!(matches!(
        pool.claim(
            terminal(&directory, epoch, Reference::Unconverted(identity.cookie))?,
            |_| true
        ),
        Err(cookie_pool::Error::NotPublished)
    ));
    assert_eq!(check(pool.publish(first))?, identity);
    assert!(matches!(
        pool.claim(
            terminal(&directory, epoch, Reference::Unconverted(identity.cookie))?,
            |_| false
        ),
        Err(cookie_pool::Error::OwnerUnavailable)
    ));
    let wrong = terminal(
        &directory,
        epoch,
        Reference::Unconverted(check(Cookie::new(11, 0))?),
    )?;
    assert!(matches!(
        pool.claim(wrong, |_| true),
        Err(cookie_pool::Error::WrongPool)
    ));
    let old_directory = check(Directory::new(boot(2)?, pages.as_slice()))?;
    let wrong_epoch = terminal(
        &old_directory,
        boot(2)?,
        Reference::Unconverted(identity.cookie),
    )?;
    assert!(matches!(
        pool.claim(wrong_epoch, |_| true),
        Err(cookie_pool::Error::WrongBoot)
    ));
    let converted = terminal(
        &directory,
        epoch,
        Reference::Converted(check(pages[0].address(identity.cookie))?),
    )?;
    let retired = check(pool.claim(converted, |owner| *owner == 11))?;
    assert_eq!((retired.owner, retired.identity), (11, identity));
    assert!(matches!(
        pool.claim(
            terminal(&directory, epoch, Reference::Unconverted(identity.cookie))?,
            |_| true
        ),
        Err(cookie_pool::Error::NotPublished)
    ));
    let cancelled = check(pool.reserve(22))?;
    assert_eq!(cancelled.identity().cookie.entry(), 1);
    assert_eq!(check(pool.cancel(cancelled))?, 22);
    assert_eq!(pool.free(), 512);
    for entry in (2..512).chain(0..2) {
        let next = check(pool.reserve(u32::from(entry)))?;
        assert_eq!(next.identity().cookie.entry(), entry);
        check(pool.publish(next))?;
    }
    assert_eq!(pool.free(), 0);
    let full = pool
        .reserve(77)
        .err()
        .ok_or_else(|| "unexpected free slot".to_owned())?;
    assert_eq!(
        (full.reason, full.owner),
        (cookie_pool::Error::Exhausted, 77)
    );
    let recovery = check(quiescence::fenced(epoch))?;
    let proof = recovery.quiesced().ok_or("missing fence")?;
    for entry in 0..512 {
        assert_eq!(
            check(pool.drain_quiesced(proof, check(Cookie::new(10, entry))?))?,
            Some(u32::from(entry))
        );
    }
    assert_eq!(pool.free(), 512);
    let rejected = pool.reserve(77).err().ok_or("retired pool reopened")?;
    assert_eq!(
        (rejected.reason, rejected.owner),
        (cookie_pool::Error::Inactive, 77)
    );
    Ok(())
}

#[test]
fn ordered_pool_runs_and_batch_claims() -> Result<(), String> {
    let epoch = boot(1)?;
    let layout = check(Layout::new(0, nz16(1)?, nz16(2)?))?;
    let pages = [page(0, 0x10000, 128)?, page(1, 0x20000, 128)?];
    let directory = check(Directory::new(epoch, pages.as_slice()))?;
    let mut a = (0..512).map(|_| Slot::vacant()).collect::<Vec<_>>();
    let mut b = (0..512).map(|_| Slot::vacant()).collect::<Vec<_>>();
    let mut pools = [
        check(Pool::new(epoch, layout, 0, &mut Some(a.as_mut_slice())))?,
        check(Pool::new(epoch, layout, 1, &mut Some(b.as_mut_slice())))?,
    ];
    let mut release = |pool: usize, owner: u8| -> Result<Option<Terminal>, String> {
        let reservation = check(pools[pool].reserve(owner))?;
        let identity = check(pools[pool].publish(reservation))?;
        Ok(Some(terminal(
            &directory,
            epoch,
            Reference::Unconverted(identity.cookie),
        )?))
    };
    let one = release(0, 10)?;
    let two = release(0, 20)?;
    let three = release(1, 30)?;
    let four = release(0, 40)?;
    let cookie_one = one
        .as_ref()
        .ok_or_else(|| "missing release".to_owned())?
        .cookie();
    let cookie_two = two
        .as_ref()
        .ok_or_else(|| "missing release".to_owned())?
        .cookie();
    let duplicate = Some(terminal(
        &directory,
        epoch,
        Reference::Unconverted(cookie_one),
    )?);
    let mut records = [None, one, None, two, three, None, four, duplicate, None];
    let mut cursor = 0;
    let mut runs = Vec::new();
    while let Some(run) = layout.next_run(&records, &mut cursor) {
        runs.push(run);
    }
    assert_eq!(
        runs,
        [
            tx_owner::Run {
                pool: 0,
                records: 1..4
            },
            tx_owner::Run {
                pool: 1,
                records: 4..6
            },
            tx_owner::Run {
                pool: 0,
                records: 6..9
            },
        ]
    );
    let mut output = (0..records.len()).map(|_| None).collect::<Vec<_>>();
    let mut count = 0;
    for run in runs {
        count += check(pools[usize::from(run.pool)].claim_batch(
            &mut records[run.records.clone()],
            &mut output[run.records],
            |owner| *owner != 20,
        ))?;
    }
    assert_eq!(count, 3);
    assert!(matches!(
        output[3],
        Some(Err(cookie_pool::Error::OwnerUnavailable))
    ));
    assert!(matches!(
        output[7],
        Some(Err(cookie_pool::Error::NotPublished))
    ));
    let owners = output
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|retirement| retirement.owner)
        .collect::<Vec<_>>();
    assert_eq!(owners, [10, 30, 40]);
    assert_eq!(pools[0].free(), 511);
    assert_eq!(pools[1].free(), 512);
    let remaining = terminal(&directory, epoch, Reference::Unconverted(cookie_two))?;
    assert_eq!(check(pools[0].claim(remaining, |_| true))?.owner, 20);
    Ok(())
}

#[derive(Debug)]
struct Tracked<'a>(&'a Cell<u32>);
impl Drop for Tracked<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

#[test]
fn occupied_pool_cannot_reinitialize_and_abandonment_does_not_unmap() -> Result<(), String> {
    let epoch = boot(1)?;
    let layout = check(Layout::new(0, nz16(1)?, nz16(1)?))?;
    let dropped = Cell::new(0);
    let mut slots = (0..512).map(|_| Slot::vacant()).collect::<Vec<_>>();
    {
        let mut pool = check(Pool::new(epoch, layout, 0, &mut Some(slots.as_mut_slice())))?;
        let pending = check(pool.reserve(Tracked(&dropped)))?;
        check(pool.publish(pending))?;
    }
    assert!(matches!(
        Pool::new(boot(2)?, layout, 0, &mut Some(slots.as_mut_slice())),
        Err(cookie_pool::Error::OccupiedStorage)
    ));
    drop(slots);
    assert_eq!(dropped.get(), 0);
    Ok(())
}

#[path = "support/quiescence.rs"]
mod quiescence;

#[test]
fn owned_slots_move_and_drain_the_complete_inventory() -> Result<(), String> {
    let epoch = boot(3)?;
    let layout = check(Layout::new(10, nz16(1)?, nz16(1)?))?;
    let mut invalid = Some(vec![Slot::<u32>::vacant()]);
    assert_eq!(
        Pool::new(epoch, layout, 0, &mut invalid).err(),
        Some(cookie_pool::Error::InvalidGeometry)
    );
    assert_eq!(invalid.as_ref().map(Vec::len), Some(1));

    let mut storage = Some((0..512).map(|_| Slot::vacant()).collect::<Vec<_>>());
    let mut pool = check(Pool::new(epoch, layout, 0, &mut storage))?;
    assert!(storage.is_none());
    let first = check(pool.reserve(11u32))?;
    check(pool.publish(first))?;
    let prepared = check(pool.reserve(22u32))?;
    let old = check(quiescence::fenced(boot(2)?))?;
    assert_eq!(
        pool.drain_all(old.quiesced().ok_or("missing fence")?, |_| Ok(())),
        Err(cookie_pool::Error::WrongBoot)
    );
    assert_eq!(pool.free(), 510);
    let worker = std::thread::spawn(move || -> Result<(), String> {
        let recovery = check(quiescence::fenced(epoch))?;
        let proof = recovery.quiesced().ok_or("missing fence")?;
        let mut retired = Vec::new();
        check(pool.drain_all(proof, |owner| {
            retired.push(owner);
            Ok(())
        }))?;
        assert_eq!(retired, [11, 22]);
        assert_eq!(pool.free(), 512);
        assert_eq!(
            pool.publish(prepared)
                .err()
                .ok_or("stale reservation")?
                .reason,
            cookie_pool::Error::Inactive
        );
        check(pool.drain_all(proof, |owner| {
            retired.push(owner);
            Ok(())
        }))?;
        assert_eq!(retired, [11, 22]);
        Ok(())
    });
    worker.join().map_err(|_| "worker panicked".to_owned())?
}

#[test]
fn rejected_fenced_handoff_retains_original_owners_until_accepted() -> Result<(), String> {
    let epoch = boot(3)?;
    let layout = check(Layout::new(10, nz16(1)?, nz16(1)?))?;
    let dropped = Cell::new(0);
    let mut storage = Some((0..512).map(|_| Slot::vacant()).collect::<Vec<_>>());
    let mut pool = check(Pool::new(epoch, layout, 0, &mut storage))?;
    let first = check(pool.reserve((11, Tracked(&dropped))))?;
    check(pool.publish(first))?;
    let second = check(pool.reserve((22, Tracked(&dropped))))?;
    check(pool.publish(second))?;
    let third = check(pool.reserve((33, Tracked(&dropped))))?;
    let recovery = check(quiescence::fenced(epoch))?;
    let proof = recovery.quiesced().ok_or("missing fence")?;
    let mut retired = Vec::new();
    assert_eq!(
        pool.drain_all(proof, |owner| {
            if owner.0 == 22 {
                return Err(owner);
            }
            retired.push(owner.0);
            drop(owner);
            Ok(())
        }),
        Err(cookie_pool::Error::RetirementRejected),
    );
    assert_eq!(retired, [11]);
    assert_eq!(dropped.get(), 1);
    assert_eq!(pool.free(), 510);
    assert_eq!(
        pool.publish(third).err().ok_or("retired pool")?.reason,
        cookie_pool::Error::Inactive
    );
    assert_eq!(
        pool.drain_all(proof, |owner| {
            if owner.0 == 33 {
                return Err(owner);
            }
            retired.push(owner.0);
            drop(owner);
            Ok(())
        }),
        Err(cookie_pool::Error::RetirementRejected),
    );
    assert_eq!(retired, [11, 22]);
    assert_eq!(dropped.get(), 2);
    assert_eq!(pool.free(), 511);
    check(pool.drain_all(proof, |owner| {
        retired.push(owner.0);
        drop(owner);
        Ok(())
    }))?;
    assert_eq!(retired, [11, 22, 33]);
    assert_eq!(dropped.get(), 3);
    assert_eq!(pool.free(), 512);
    check(pool.drain_all(proof, |owner| {
        retired.push(owner.0);
        drop(owner);
        Ok(())
    }))?;
    assert_eq!(retired, [11, 22, 33]);
    Ok(())
}

#[test]
fn rejected_terminal_handoff_preserves_exact_detached_receipt() -> Result<(), String> {
    use tx_owner::Handoff;
    let epoch = boot(3)?;
    let layout = check(Layout::new(0, nz16(1)?, nz16(1)?))?;
    let pages = [page(0, 0x10000, 128)?];
    let directory = check(Directory::new(epoch, pages.as_slice()))?;
    let dropped = Cell::new(0);
    let mut storage = Some((0..512).map(|_| Slot::vacant()).collect::<Vec<_>>());
    let mut pool = check(Pool::new(epoch, layout, 0, &mut storage))?;
    let first = check(pool.reserve((11, Tracked(&dropped))))?;
    let first = check(pool.publish(first))?;
    let second = check(pool.reserve((22, Tracked(&dropped))))?;
    let second = check(pool.publish(second))?;
    let make = |identity: cookie_pool::Identity| {
        terminal(&directory, epoch, Reference::Unconverted(identity.cookie))
    };
    let original = make(first)?;
    let mut records = [Some(make(first)?), Some(make(second)?), Some(make(first)?)];
    let mut output = [None, None, None];
    assert_eq!(
        check(pool.claim_batch(&mut records, &mut output, |_| true))?,
        2
    );
    assert_eq!(pool.free(), 512);
    assert_eq!(
        tx_owner::handoff(&mut output[0], |result| result.map_or_else(|_| Ok(()), Err)),
        Err(cookie_pool::Error::RetirementRejected),
    );
    assert_eq!(dropped.get(), 0);
    let retained = output[0]
        .as_ref()
        .and_then(|result| result.as_ref().ok())
        .ok_or("lost terminal owner")?;
    assert_eq!(retained.identity, first);
    assert_eq!(retained.terminal, original);
    assert_eq!(retained.owner.0, 11);
    assert!(matches!(&output[1], Some(Ok(owner)) if owner.identity == second));
    assert!(matches!(
        &output[2],
        Some(Err(cookie_pool::Error::NotPublished))
    ));
    let mut accepted = Vec::new();
    for slot in &mut output {
        let outcome = check(tx_owner::handoff(slot, |result| {
            if let Ok(owner) = result {
                accepted.push(owner.owner.0);
            }
            Ok(())
        }))?;
        assert_ne!(outcome, Handoff::Empty);
    }
    assert_eq!(accepted, [11, 22]);
    assert_eq!(dropped.get(), 2);
    let mut unexpected = 0;
    for slot in &mut output {
        assert_eq!(
            check(tx_owner::handoff(slot, |_| {
                unexpected += 1;
                Ok(())
            }))?,
            Handoff::Empty
        );
    }
    assert_eq!(unexpected, 0);
    Ok(())
}

#[path = "support/umac_recovery_runner.rs"]
mod recovery_fixture;

fn paired_boots() -> Result<[BootIdentity; 2], String> {
    let a = boot(3)?;
    Ok([
        a,
        BootIdentity {
            device: nz64(2)?,
            ..a
        },
    ])
}

#[test]
fn same_boot_tx_recovery_preserves_namespace_and_new_allocations() -> Result<(), String> {
    use std::rc::Rc;
    use wireless_ath12k::htt::umac_recovery::Stage;
    let [a, b] = paired_boots()?;
    let layout = check(Layout::new(10, nz16(1)?, nz16(1)?))?;
    let dropped = Cell::new(0);
    let mut storage = Some((0..512).map(|_| Slot::vacant()).collect::<Vec<_>>());
    let mut pool = check(Pool::new(a, layout, 0, &mut storage))?;
    let original = check(pool.reserve((11, Tracked(&dropped))))?;
    let original = check(pool.publish(original))?;
    let mut retired = Vec::new();
    let mut round = 0_u32;
    recovery_fixture::run_recoveries([a, b], &Rc::new(Cell::new(0)), 2, |permit| {
        if permit.setup().boot() != a {
            assert_eq!(
                pool.reconcile_tx(permit, 1, Err),
                Err(cookie_pool::Error::WrongBoot)
            );
            return Ok(true);
        }
        if permit.stage() != Stage::PostResetStart {
            assert_eq!(
                pool.reconcile_tx(permit, 1, Err),
                Err(cookie_pool::Error::StaleReservation)
            );
            return Ok(true);
        }
        assert!(!check(pool.reconcile_tx(permit, 1, |owner| {
            retired.push(owner.0);
            Ok(())
        }))?);
        assert_eq!(
            pool.reserve((99, Tracked(&dropped)))
                .err()
                .ok_or("pool active during scan")?
                .reason,
            cookie_pool::Error::Inactive
        );
        while !check(pool.reconcile_tx(permit, 32, |owner| {
            retired.push(owner.0);
            Ok(())
        }))? {}
        assert_eq!(pool.free(), 512);
        round += 1;
        let next = check(pool.reserve((11 + round, Tracked(&dropped))))?;
        let next = check(pool.publish(next))?;
        assert_eq!(next.boot, original.boot);
        assert_eq!(next.serial.get(), original.serial.get() + u64::from(round));
        assert!(check(pool.reconcile_tx(permit, 32, Err))?);
        assert_eq!(pool.free(), 511);
        Ok(true)
    })?;
    assert_eq!(retired, [11, 12]);
    let recovery = check(quiescence::fenced(a))?;
    check(
        pool.drain_all(recovery.quiesced().ok_or("fence")?, |owner| {
            retired.push(owner.0);
            Ok(())
        }),
    )?;
    assert_eq!(retired, [11, 12, 13]);
    // Two rejected reservations plus the three published original owners.
    assert_eq!(dropped.get(), 5);
    Ok(())
}

#[test]
fn rejected_tx_recovery_retains_original_suffix_and_disallows_replay() -> Result<(), String> {
    use std::rc::Rc;
    use wireless_ath12k::htt::umac_recovery::Stage;
    let [a, b] = paired_boots()?;
    let layout = check(Layout::new(10, nz16(1)?, nz16(1)?))?;
    let dropped = Cell::new(0);
    let mut storage = Some((0..512).map(|_| Slot::vacant()).collect::<Vec<_>>());
    let mut pool = check(Pool::new(a, layout, 0, &mut storage))?;
    for number in [11, 22, 33] {
        let reservation = check(pool.reserve((number, Tracked(&dropped))))?;
        check(pool.publish(reservation))?;
    }
    let mut accepted = Vec::new();
    recovery_fixture::run_recoveries([a, b], &Rc::new(Cell::new(0)), 2, |permit| {
        if permit.stage() == Stage::PostResetStart && permit.setup().boot() == a {
            if accepted.is_empty() {
                assert_eq!(
                    pool.reconcile_tx(permit, 3, |owner| {
                        if owner.0 == 22 {
                            return Err(owner);
                        }
                        accepted.push(owner.0);
                        Ok(())
                    }),
                    Err(cookie_pool::Error::RetirementRejected)
                );
            }
            assert_eq!(accepted, [11]);
            assert_eq!(pool.free(), 510);
            assert_eq!(dropped.get(), 1);
            assert_eq!(
                pool.reconcile_tx(permit, 512, |_| Ok(())),
                Err(cookie_pool::Error::Inactive)
            );
        }
        Ok(true)
    })?;
    let recovery = check(quiescence::fenced(a))?;
    check(
        pool.drain_all(recovery.quiesced().ok_or("fence")?, |owner| {
            accepted.push(owner.0);
            Ok(())
        }),
    )?;
    assert_eq!(accepted, [11, 22, 33]);
    assert_eq!(dropped.get(), 3);
    Ok(())
}

#[test]
fn prepared_tx_reservation_prevents_recovery_join() -> Result<(), String> {
    use std::rc::Rc;
    use wireless_ath12k::htt::umac_recovery::Stage;
    let [a, b] = paired_boots()?;
    let layout = check(Layout::new(10, nz16(1)?, nz16(1)?))?;
    let mut storage = Some((0..512).map(|_| Slot::vacant()).collect::<Vec<_>>());
    let mut pool = check(Pool::new(a, layout, 0, &mut storage))?;
    let reservation = check(pool.reserve(42))?;
    recovery_fixture::run_recoveries([a, b], &Rc::new(Cell::new(0)), 1, |permit| {
        if permit.stage() == Stage::PostResetStart && permit.setup().boot() == a {
            assert_eq!(
                pool.reconcile_tx(permit, 512, Err),
                Err(cookie_pool::Error::OccupiedStorage)
            );
            assert_eq!(pool.free(), 511);
        }
        Ok(true)
    })?;
    assert_eq!(
        pool.publish(reservation)
            .err()
            .ok_or("recovery admitted reservation")?
            .reason,
        cookie_pool::Error::Inactive
    );
    let recovery = check(quiescence::fenced(a))?;
    let mut retired = Vec::new();
    check(
        pool.drain_all(recovery.quiesced().ok_or("fence")?, |owner| {
            retired.push(owner);
            Ok(())
        }),
    )?;
    assert_eq!(retired, [42]);
    Ok(())
}
