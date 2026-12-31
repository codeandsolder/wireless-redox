// SPDX-License-Identifier: GPL-2.0-only
//! Independent hardware-boundary tests for ring and packet ownership.
//! Evidence: backports 7.2, ath12k HAL and Wave 7 patches 752/758/779.
//! The device harness exchanges actual descriptor values, not C traces.

use core::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use std::{cell::RefCell, collections::VecDeque, rc::Rc};
use wireless_ath12k::{
    ce_wire::{self, Window},
    cookie::{ConversionPage, Cookie, Directory},
    cookie_pool::{self, Layout, Pool, Slot as OwnerSlot},
    reo::{CommandHeader, Operation, Replay},
    reo_wire,
    srng::{Destination, DestinationIo, Geometry, RemoteIo, Slot, Source, SourceIo},
    tcl::{
        Checksums, Classification, Command, Encapsulation, Encryption, ExtensionMode, Mapping,
        Search,
    },
    transport::BootIdentity,
    tx_owner::Submission,
    tx_packet::{Admission, Policy},
    wbm::{Completion, FirmwareStatus, Release, Statistics},
};

type TestResult = Result<(), String>;

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}

#[test]
fn ce_maximum_mapped_extent_and_status_metadata_are_independent() -> TestResult {
    let len = NonZeroU16::MAX;
    let window = check(Window::new(0xff_ffff_0001, len))?;
    assert_eq!(
        window.source(0xffff, false),
        [1, 0, 0xff, 0xff, 0xff, 0, 0xff, 0xff, 0xff, 0xff, 0, 0]
    );
    assert_eq!(
        window.source(0, true),
        [1, 0, 0xff, 0xff, 0xff, 2, 0xff, 0xff, 0, 0, 0, 0]
    );
    assert_eq!(window.destination(), [1, 0, 0xff, 0xff, 0xff, 0, 0, 0]);
    assert_eq!(
        Window::new(0xff_ffff_0002, len),
        Err(ce_wire::Error::InvalidExtent)
    );
    for (length, flags) in [
        ([0, 0], [0xff, 0xff]),
        ([0xff, 0xff], [0x00, 0x0f]),
        ([0, 1], [0x55, 0xaa]),
    ] {
        let bytes = [
            flags[0], flags[1], length[0], length[1], 0x89, 0x67, 0x45, 0x23, 0x01, 0xef, 0xcd,
            0xab, 0x5a, 0x39, 0xf0, 0xc7,
        ];
        let status = ce_wire::Status::decode(bytes);
        assert_eq!(status.length(), u16::from_le_bytes(length));
        assert_eq!(status.cleared_flags(), [flags[0], flags[1], 0, 0]);
        assert_eq!(status.hash, [0x2345_6789, 0xabcd_ef01]);
        assert_eq!(status.metadata, 0xc7f0_395a);
    }
    Ok(())
}

#[derive(Debug)]
struct Device {
    words: u32,
    stride: u32,
    remote: u32,
    host: u32,
    acquire: u32,
    slots: Vec<Option<u32>>,
}

#[derive(Clone, Debug)]
struct Io(Rc<RefCell<Device>>);

impl Io {
    fn new(count: u32, stride: u32) -> Self {
        Self(Rc::new(RefCell::new(Device {
            words: count * stride,
            stride,
            remote: 0,
            host: 0,
            acquire: 0,
            slots: vec![None; count as usize],
        })))
    }
    fn write(&self, slot: Slot, value: u32) {
        let mut dev = self.0.borrow_mut();
        assert_eq!(slot.offset_words(), slot.index() * dev.stride);
        assert_eq!(dev.slots[slot.index() as usize].replace(value), None);
    }
    fn read(&self, slot: Slot) -> Result<u32, String> {
        self.0.borrow().slots[slot.index() as usize].ok_or_else(|| "empty device slot".into())
    }
    fn reclaim(&self, slot: Slot) -> Result<u32, String> {
        self.0.borrow_mut().slots[slot.index() as usize]
            .take()
            .ok_or_else(|| "missing retired slot".into())
    }
}

impl RemoteIo for Io {
    fn read_remote(&mut self) -> u32 {
        self.0.borrow().remote
    }
    fn acquire_remote(&mut self) {
        self.0.borrow_mut().acquire += 1;
    }
}
impl SourceIo for Io {
    fn publish_head(&mut self, words: u32) {
        self.0.borrow_mut().host = words;
    }
}
impl DestinationIo for Io {
    fn publish_tail(&mut self, words: u32) {
        let mut dev = self.0.borrow_mut();
        // Device may reuse a slot only after observing the returned tail.
        while dev.host != words {
            let slot = (dev.host / dev.stride) as usize;
            assert!(dev.slots[slot].take().is_some());
            dev.host = (dev.host + dev.stride) % dev.words;
        }
    }
}

fn source_device_read(io: &Io, budget: usize) -> Vec<u32> {
    let mut dev = io.0.borrow_mut();
    let mut read = Vec::new();
    while dev.remote != dev.host && read.len() < budget {
        let slot = (dev.remote / dev.stride) as usize;
        if let Some(value) = dev.slots[slot] {
            read.push(value);
        }
        dev.remote = (dev.remote + dev.stride) % dev.words;
    }
    read
}

fn destination_device_write(io: &Io, first: u32, budget: u32) -> u32 {
    let mut dev = io.0.borrow_mut();
    let mut written = 0;
    while written < budget {
        let next = (dev.remote + dev.stride) % dev.words;
        if next == dev.host {
            break;
        }
        let slot = (dev.remote / dev.stride) as usize;
        assert_eq!(dev.slots[slot].replace(first + written), None);
        dev.remote = next;
        written += 1;
    }
    written
}

fn source_stream(count: u32, stride: u32) -> TestResult {
    let io = Io::new(count, stride);
    let mut ring = Source::new(check(Geometry::new(count, stride * 4))?, io.clone());
    let mut staged = VecDeque::new();
    let mut visible = VecDeque::new();
    let mut completed = VecDeque::new();
    let mut next = 1;
    let mut retired = Vec::new();
    // Different producer, device, and reclaim rates, with independently
    // delayed publication. Exercise partial progress instead of draining
    // the whole ring after every operation.
    for step in 0..300_u32 {
        for _ in 0..(step % 5) {
            if ring.stage(|backend, slot| {
                backend.write(slot, next);
                Ok::<_, String>(())
            })? {
                staged.push_back(next);
                next += 1;
            }
        }
        if step % 3 != 1 {
            assert_eq!(ring.publish() as usize, staged.len());
            visible.append(&mut staged);
        }
        for value in source_device_read(&io, (step % 4) as usize) {
            assert_eq!(Some(value), visible.pop_front());
            completed.push_back(value);
        }
        if step % 4 != 0 {
            check(ring.refresh())?;
            for _ in 0..(step % 3) {
                if ring.reclaim(|backend, slot| {
                    let actual = backend.reclaim(slot)?;
                    assert_eq!(Some(actual), completed.pop_front());
                    retired.push(actual);
                    Ok::<_, String>(())
                })? {
                    continue;
                }
                break;
            }
        }
        let owned = staged.len() + visible.len() + completed.len();
        assert_eq!(ring.free() as usize + owned, count as usize - 1);
    }
    assert_eq!(ring.publish() as usize, staged.len());
    visible.append(&mut staged);
    for value in source_device_read(&io, usize::MAX) {
        assert_eq!(Some(value), visible.pop_front());
        completed.push_back(value);
    }
    check(ring.refresh())?;
    while ring.reclaim(|backend, slot| {
        let actual = backend.reclaim(slot)?;
        assert_eq!(Some(actual), completed.pop_front());
        retired.push(actual);
        Ok::<_, String>(())
    })? {}
    assert!(staged.is_empty() && visible.is_empty() && completed.is_empty());
    assert_eq!(retired, (1..next).collect::<Vec<_>>());
    assert_eq!(ring.free(), count - 1);
    assert!(io.0.borrow().slots.iter().all(Option::is_none));
    Ok(())
}

fn destination_stream(count: u32, stride: u32) -> TestResult {
    let io = Io::new(count, stride);
    let mut ring = Destination::new(check(Geometry::new(count, stride * 4))?, io.clone());
    let mut next = 1;
    let mut received = Vec::new();
    for step in 0..300_u32 {
        next += destination_device_write(&io, next, step % 5);
        if step % 3 != 0 {
            check(ring.refresh())?;
        }
        for _ in 0..(step % 4) {
            if !ring.consume(|backend, slot| {
                received.push(backend.read(slot)?);
                Ok::<_, String>(())
            })? {
                break;
            }
        }
        if step % 5 == 0 {
            ring.release();
        }
        // While a processed slot is not released, the fake device must
        // still see that slot as occupied; overwritten packets fail order.
        assert_eq!(
            received,
            (1..=u32::try_from(received.len()).map_err(|_| "length")?).collect::<Vec<_>>()
        );
    }
    check(ring.refresh())?;
    while ring.consume(|backend, slot| {
        received.push(backend.read(slot)?);
        Ok::<_, String>(())
    })? {}
    ring.release();
    assert_eq!(received, (1..next).collect::<Vec<_>>());
    assert!(io.0.borrow().slots.iter().all(Option::is_none));
    assert_eq!((ring.available(), ring.processed()), (0, 0));
    Ok(())
}

#[test]
fn independent_device_and_host_streams_preserve_fifo_across_partial_wraps() -> TestResult {
    for count in [2, 3, 5, 7, 63, 64, 127, 256] {
        for stride in [1, 3, 4, 8, 12, 28] {
            source_stream(count, stride)?;
            destination_stream(count, stride)?;
        }
    }
    Ok(())
}

#[test]
fn replay_key_changes_reset_pn_and_sequence_validity_without_updating_unrelated_fields()
-> TestResult {
    let number = NonZeroU16::MAX;
    for (replay, pn_check, pn_size) in [
        (Replay::Enable48, 0x0800_0000, 0x401),
        (Replay::Disable, 0, 1),
    ] {
        let command = reo_wire::Command::Queue(Operation::ConfigureReplay {
            address: 0xff_ffff_ff80,
            replay,
        });
        let bytes = check(command.encode(CommandHeader {
            number,
            status_required: true,
        }))?;
        let words = [
            0x0000_a2a6, // update RX queue TLV, 40-byte body including TLV64 padding
            0,
            0x0001_ffff,
            0xffff_ff80,
            0x6288_00ff, // update PN/check/size/valid and sequence valid only
            pn_check,
            pn_size,
            0,
            0,
            0,
            0,
            0,
        ];
        for (actual, expected) in bytes.as_chunks::<4>().0.iter().zip(words) {
            assert_eq!(u32::from_le_bytes(*actual), expected);
        }
        assert_eq!(
            command.encode(CommandHeader {
                number,
                status_required: false
            }),
            Err(reo_wire::Error::StatusRequired)
        );
    }
    Ok(())
}

fn completion(words: [u32; 8]) -> Result<Completion, String> {
    let mut bytes = [0; 32];
    for (out, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *out = word.to_le_bytes();
    }
    check(Completion::parse(&bytes))
}

#[test]
fn wbm_diagnostics_count_mixed_events_independently_of_terminal_ownership() -> TestResult {
    let mut stats = Statistics::default();
    for (word, copies) in [
        (0, 3),
        (0x2000, 2),
        (0x8001_e000, 1),
        (3, 4),
        (0x4003, 2),
        (0xa003, 5),
        (0xc003, 1),
        (0x1e003, 2),
        (1, 1),
        (2, 2),
        (4, 3),
        (5, 1),
        (6, 2),
        (0x8000_0007, 1),
    ] {
        let event = completion([0, 0, word, 0, 0, 0, 0, 0])?;
        for _ in 0..copies {
            stats.observe(event);
        }
    }
    assert_eq!(stats.sources, [6, 1, 2, 14, 3]);
    assert_eq!(
        stats.tqm_reasons,
        [3, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(stats.firmware_statuses, [4, 0, 2, 0, 0, 5, 1]);
    assert_eq!(stats.invalid_sources, 4);
    assert_eq!(stats.invalid_tqm_reasons, 1);
    assert_eq!(stats.unexpected_sources, 6);
    assert_eq!(stats.unknown_firmware_statuses, 2);
    assert_eq!(stats.internal_errors, 2);
    assert_eq!(stats.terminal, 13);
    Ok(())
}

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const POLICY: Policy = Policy {
    bank: 4,
    metadata: 0x1234,
    checksums: Checksums::IPV4,
    to_firmware: false,
    classification: Classification {
        tid: 5,
        overwrite_tid: true,
        flow: None,
        pmac: 0,
        color: 0,
        vdev: 7,
    },
    search: Search {
        index: 0,
        hash: 0,
        override_lookup: false,
    },
};

fn mapping(address: u64, length: u32) -> Result<Mapping, String> {
    check(Mapping::new(
        address,
        NonZeroU32::new(length).ok_or("zero mapping")?,
    ))
}

#[derive(Debug, Eq, PartialEq)]
struct Packet {
    id: u32,
    mappings: Vec<Mapping>,
    extension: Option<Mapping>,
    bytes: u32,
}

fn packet_command(id: u32, scatter: bool) -> Result<(Packet, Command), String> {
    let first = 0x12_0000_0000 + u64::from(id) * 0x10000;
    let lengths: &[u32] = if scatter { &[500, 300, 700] } else { &[1500] };
    let admission = check(Admission::new(lengths[0], &lengths[1..], 1500))?;
    let mappings = lengths
        .iter()
        .enumerate()
        .map(|(i, &length)| mapping(first + (i as u64) * 0x1000, length))
        .collect::<Result<Vec<_>, _>>()?;
    let mode = if scatter {
        ExtensionMode::Override {
            encapsulation: Encapsulation::Ethernet,
            encryption: Encryption::Open,
        }
    } else {
        ExtensionMode::InheritBank
    };
    let payload = check(admission.mapped(&mappings, mode))?;
    let extension = if scatter {
        Some(mapping(first + 0x8000, 72)?)
    } else {
        None
    };
    let command = check(POLICY.command(0, check(payload.buffer(extension))?))?;
    Ok((
        Packet {
            id,
            mappings,
            extension,
            bytes: 1500,
        },
        command,
    ))
}

fn tx_event(cookie: Cookie, info: u32) -> Result<Completion, String> {
    completion([0, cookie.raw() << 12, info, 0, 0, 0, 0, 0])
}

#[test]
fn ordinary_and_scattered_packets_remain_owned_after_tcl_consumption() -> TestResult {
    let layout = check(Layout::new(7, NonZeroU16::MIN, NonZeroU16::MIN))?;
    let page = check(ConversionPage::new(
        7,
        NonZeroU64::new(0x10000).ok_or("page")?,
        NonZeroU32::MIN.saturating_add(63),
    ))?;
    let pages = [page];
    let directory = check(Directory::new(BOOT, &pages))?;
    let mut storage = (0..512).map(|_| OwnerSlot::vacant()).collect::<Vec<_>>();
    let mut pool = check(Pool::new(
        BOOT,
        layout,
        0,
        &mut Some(storage.as_mut_slice()),
    ))?;
    let io = Io::new(3, 8);
    let mut ring = Source::new(check(Geometry::new(3, 32))?, io.clone());
    let (a, cmd_a) = packet_command(1, false)?;
    let (b, cmd_b) = packet_command(2, true)?;
    let mut batch = [Submission::new(a, cmd_a), Submission::new(b, cmd_b)];
    let mut charge = 0;
    assert_eq!(
        check(pool.submit_batch(
            &mut ring,
            &mut batch,
            |backend, slot, desc| {
                let raw = u32::from_le_bytes([desc[4], desc[5], desc[6], desc[7]]);
                backend.write(slot, raw >> 12);
                Ok::<_, String>(())
            },
            |entries| charge += entries.len()
        ))?,
        2
    );
    assert_eq!(charge, 2);
    let a = batch[0].identity().ok_or("a")?;
    let b = batch[1].identity().ok_or("b")?;
    assert_eq!(source_device_read(&io, 2), [a.cookie.raw(), b.cookie.raw()]);
    assert_eq!(check(ring.refresh())?, 2);
    assert_eq!(ring.reclaim_consumed(), 2);
    assert_eq!(ring.free(), 2);
    assert_eq!(
        pool.free(),
        510,
        "descriptor reuse must not unmap either packet"
    );
    // A multicast notification for the scattered packet is not a release.
    assert_eq!(
        check(directory.terminal(BOOT, tx_event(b.cookie, 0xa003)?))?,
        None
    );
    let done =
        check(directory.terminal(BOOT, tx_event(b.cookie, 0x4003)?))?.ok_or("missing TTL")?;
    let retired = check(pool.claim(done, |_| true))?;
    assert_eq!(retired.identity, b);
    assert_eq!(
        retired.terminal.release(),
        Release::Firmware(FirmwareStatus::Ttl)
    );
    assert_eq!(retired.owner, packet_command(2, true)?.0);
    assert_eq!(pool.free(), 511);
    let duplicate =
        check(directory.terminal(BOOT, tx_event(b.cookie, 0)?))?.ok_or("missing duplicate")?;
    assert!(matches!(
        pool.claim(duplicate, |_| true),
        Err(cookie_pool::Error::NotPublished)
    ));
    let done = check(directory.terminal(BOOT, tx_event(a.cookie, 0)?))?.ok_or("missing ACK")?;
    let retired = check(pool.claim(done, |_| true))?;
    assert_eq!(retired.owner, packet_command(1, false)?.0);
    assert!(retired.terminal.release().acknowledged());
    assert_eq!(pool.free(), 512);
    Ok(())
}
