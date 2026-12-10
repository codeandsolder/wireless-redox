// SPDX-License-Identifier: GPL-2.0-only
//! Independent device-visible field, packet and ownership contracts.

use core::{cell::Cell, fmt::Debug, num::NonZeroU64};
use wireless_ieee80211::scatter::Span;
use wireless_mt7925::{
    descriptor::{Buffer, RawDescriptor},
    mac_rx,
    mac_tx::{self, Descriptor, Flags, Format, Link, Protection, Queue, Request, Timing},
    pci::{RingKind, RingMemory},
    ring::{Io, Ring, Slot},
    rx_normalize::{Context, Plan},
    session::Epoch,
    token::{self, FirmwareProgress, Pool, Ticket},
    tx::{self, Reap},
    txfree::{Notification, Release},
};

const LINK: Link = Link {
    own_mac: 0,
    wmm: 0,
    band: Some(0),
    mld: true,
    basic_rate: 14,
    multicast_rate: None,
    beacon_rate: None,
};

const REQUEST: Request = Request {
    wlan: 0,
    link: Some(LINK),
    queue: Queue::Access(3),
    format: Format::Native,
    tid: 0,
    pid: 0,
    report_format: wireless_mt7925::mac_txs::ReportFormat::Packet,
    protection: Protection::None,
    flags: Flags::NONE,
    timing: Timing::Normal,
};

fn check<T, E: Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

#[test]
fn txd_station_tid_link_and_queue_fields_do_not_alias() -> Result<(), mac_tx::Error> {
    // Unicast QoS data, ordinary rate control. Device fields are specified
    // by MT_TXD0_Q_IDX, MT_TXD1_*, MT_TXD3_* and MT_TXD5_* in pinned
    // mt76_connac3_mac.h; no comparison against a driver-generated TXD.
    let mut packet = [0; 40];
    packet[0] = 0x88;
    let span = Span::linear(&packet);
    let baseline = [72, 0x000d_8000, 0x28, 0x7800, 0, 0, 0x14, 0];
    assert_eq!(Descriptor::encode(span, REQUEST)?.0, baseline);
    for wlan in 0..=4095 {
        let mut expected = baseline;
        expected[1] |= u32::from(wlan);
        assert_eq!(
            Descriptor::encode(span, Request { wlan, ..REQUEST })?.0,
            expected
        );
    }
    for tid in 0..=15 {
        let mut expected = baseline;
        expected[1] |= u32::from(tid) << 21;
        assert_eq!(
            Descriptor::encode(span, Request { tid, ..REQUEST })?.0,
            expected
        );
    }
    for own_mac in 0..=63 {
        for band in [Some(0), Some(1), Some(2), None] {
            let mut expected = baseline;
            expected[1] |= u32::from(own_mac) << 25 | u32::from(band.unwrap_or(0)) << 12;
            let link = Some(Link {
                own_mac,
                band,
                ..LINK
            });
            assert_eq!(
                Descriptor::encode(span, Request { link, ..REQUEST })?.0,
                expected
            );
        }
    }
    // Access categories are Linux VO, VI, BE, BK; the device's four
    // WMM queue sets each number them in the opposite order.
    for (wmm, queues) in [[3, 2, 1, 0], [7, 6, 5, 4], [11, 10, 9, 8], [15, 14, 13, 12]]
        .into_iter()
        .enumerate()
    {
        let link = Some(Link {
            wmm: wmm.to_le_bytes()[0],
            ..LINK
        });
        for (ac, index) in (0u8..4).zip(queues) {
            let mut expected = baseline;
            expected[0] |= index << 25;
            assert_eq!(
                Descriptor::encode(
                    span,
                    Request {
                        link,
                        queue: Queue::Access(ac),
                        ..REQUEST
                    }
                )?
                .0,
                expected
            );
        }
    }
    Ok(())
}

#[test]
fn txd_status_policy_and_ethernet_type_length_are_independent() -> Result<(), mac_tx::Error> {
    let mut packet = [0; 40];
    packet[0] = 0x88;
    let span = Span::linear(&packet);
    let baseline = [72, 0x000d_8000, 0x28, 0x7800, 0, 0, 0x14, 0];
    for pid in 0..=255 {
        for (flags, low_bits) in [
            (Flags::NONE, 0),
            (Flags::NO_ACK, 1),
            (Flags::AMSDU, 0x20),
            (Flags::NO_ACK.with(Flags::AMSDU), 0x21),
        ] {
            let mut expected = baseline;
            expected[3] |= low_bits;
            expected[5] = u32::from(pid);
            if pid >= 3 {
                // A tracked packet requires separate host status and must
                // not disappear inside a hardware-generated aggregate.
                expected[3] = (expected[3] & !0x20) | 0x1000_0000;
                expected[5] |= 0x400;
            }
            assert_eq!(
                Descriptor::encode(
                    span,
                    Request {
                        pid,
                        flags,
                        ..REQUEST
                    }
                )?
                .0,
                expected
            );
        }
    }
    for pid in 0..=255 {
        use wireless_mt7925::mac_txs::ReportFormat;
        let aggregate = Descriptor::encode(
            span,
            Request {
                pid,
                report_format: ReportFormat::FormatOne,
                ..REQUEST
            },
        );
        if pid < 3 {
            assert_eq!(aggregate, Err(mac_tx::Error::Field));
        } else {
            let packet = Descriptor::encode(span, Request { pid, ..REQUEST })?.0;
            let mut expected = packet;
            expected[5] |= 0x100;
            assert_eq!(aggregate?.0, expected);
        }
    }
    let mut ethernet = [0; 40];
    for (protocol, type_flag) in [(0x05ff_u16, 0), (0x0600, 0x10_0000), (0x0800, 0x10_0000)] {
        ethernet[12..14].copy_from_slice(&protocol.to_be_bytes());
        for (qos, subtype) in [(false, 0x20), (true, 0x28)] {
            let request = Request {
                format: Format::Ethernet { qos },
                ..REQUEST
            };
            assert_eq!(
                Descriptor::encode(Span::linear(&ethernet), request)?.0,
                [72, type_flag, subtype, 0x7800, 0, 0, 0x14, 0]
            );
        }
    }
    let max = vec![0; 65_503];
    assert_eq!(
        Descriptor::encode(Span::linear(&max), REQUEST)?.0[0] & 0xffff,
        65_535
    );
    let over = vec![0; 65_504];
    assert_eq!(
        Descriptor::encode(Span::linear(&over), REQUEST),
        Err(mac_tx::Error::Length)
    );
    Ok(())
}

#[derive(Debug)]
struct Device {
    descriptors: Vec<RawDescriptor>,
    producer: Cell<usize>,
    consumer: Cell<u32>,
}

impl Io for Device {
    type Error = &'static str;

    fn write_descriptor(
        &mut self,
        index: usize,
        descriptor: RawDescriptor,
    ) -> Result<(), Self::Error> {
        *self
            .descriptors
            .get_mut(index)
            .ok_or("descriptor outside ring")? = descriptor;
        Ok(())
    }

    fn publish_barrier(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn write_producer(&mut self, index: usize) -> Result<(), Self::Error> {
        self.producer.set(index);
        Ok(())
    }

    fn read_consumer(&mut self) -> Result<u32, Self::Error> {
        Ok(self.consumer.get())
    }

    fn consume_barrier(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn read_rx_descriptor(&mut self, _: usize) -> Result<RawDescriptor, Self::Error> {
        Err("TX-only device")
    }
}

fn notification(count: u16, words: &[u32]) -> Vec<u8> {
    // Connac3 packet type 6, ten-bit MSDU count, version 4, LE words.
    let length = ((words.len() + 2) * 4).to_le_bytes();
    let header = [
        length[0],
        length[1],
        count.to_le_bytes()[0],
        0x30 | count.to_le_bytes()[1],
        0,
        0,
        4,
        0,
    ];
    header
        .into_iter()
        .chain(words.iter().flat_map(|word| word.to_le_bytes()))
        .collect()
}

const EPOCH: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const OLD: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN.saturating_add(1),
};

#[derive(Debug, Eq, PartialEq)]
struct Owner {
    id: u32,
    metadata: [u8; 64],
}

type TestQueue<'a> = tx::Queue<Device, &'a mut [Slot<Ticket>], &'a mut [token::Slot<Owner>]>;

fn stage_batch(
    queue: &mut TestQueue<'_>,
    batch: u32,
    cursor: usize,
) -> Result<[Ticket; 3], String> {
    let count = queue.backend().descriptors.len();
    let mut packet = [0; 40];
    packet[0] = 0x88;
    let segments = [
        check(Buffer::new(0x1122_3344, 13))?,
        check(Buffer::new(0x5566_7788, 27))?,
    ];
    let span = Span::linear(&packet);
    let mut tickets = Vec::new();
    for offset in 0..3 {
        let owner_id = batch * 3 + offset;
        let address = 0x20000 + u64::from(owner_id) * 64;
        let ticket = check(queue.stage(|id| {
            let request = Request {
                wlan: if offset == 1 { 17 } else { 33 },
                ..REQUEST
            };
            let metadata = check(mac_tx::metadata(span, request, id, &segments))?;
            Ok::<_, String>((
                Owner {
                    id: owner_id,
                    metadata,
                },
                check(Buffer::new(address, 64))?,
            ))
        }))?;
        assert_eq!(
            queue.backend().descriptors[(cursor + offset as usize) % count].0,
            [
                u32::try_from(address).map_err(|e| e.to_string())?,
                0x4040_0000,
                0,
                0
            ]
        );
        tickets.push(ticket);
    }
    tickets.try_into().map_err(|_| "missing tickets".into())
}

fn wire_releases(queue: &TestQueue<'_>, [a, b, c]: [Ticket; 3]) -> Result<[Release; 3], String> {
    let id = |ticket: Ticket| u32::from(ticket.id());
    let words = [
        0x8001_1000, // pair WLAN 17
        0x4500_0000, // statistics, not a token
        id(b) | (0x7fff << 15),
        0x8002_1000, // pair WLAN 33
        id(c) | (id(a) << 15),
    ];
    let bytes = notification(3, &words);
    let malformed = notification(4, &words);
    assert!(Notification::parse(malformed.chunks(3)).is_err());
    assert_eq!(queue.occupied(), 3);
    let note = check(Notification::parse(bytes.chunks(3)))?;
    let releases: Vec<_> = note.releases().collect();
    assert_eq!(
        releases,
        [
            Release {
                id: b.id(),
                wlan: Some(17)
            },
            Release {
                id: c.id(),
                wlan: Some(33)
            },
            Release {
                id: a.id(),
                wlan: Some(33)
            },
        ]
    );
    releases
        .try_into()
        .map_err(|_| "wrong release count".into())
}

fn verify(completion: &token::Completion<Owner>, ticket: Ticket, owner_id: u32, release: Release) {
    assert_eq!(completion.ticket, ticket);
    assert_eq!(completion.firmware, release);
    assert_eq!(completion.owner.id, owner_id);
    assert_eq!(
        Some(
            u16::from_le_bytes([completion.owner.metadata[4], completion.owner.metadata[5]])
                & 0x0fff
        ),
        release.wlan
    );
    assert_eq!(
        &completion.owner.metadata[32..34],
        &(ticket.id() | 0x8000).to_le_bytes()
    );
    assert_eq!(
        &completion.owner.metadata[40..52],
        &[
            0x44, 0x33, 0x22, 0x11, 13, 0, 27, 0x80, 0x88, 0x77, 0x66, 0x55
        ]
    );
}

fn retire_batch(
    queue: &mut TestQueue<'_>,
    [a, b, c]: [Ticket; 3],
    batch: u32,
    cursor: usize,
) -> Result<usize, String> {
    let count = queue.backend().descriptors.len();
    let releases = wire_releases(queue, [a, b, c])?;
    assert_eq!(
        queue.firmware_free(OLD, releases[0]),
        Err(tx::Error::Token(token::Error::WrongEpoch))
    );
    queue
        .backend()
        .consumer
        .set(u32::try_from((cursor + 2) % count).map_err(|e| e.to_string())?);
    assert_eq!(check(queue.reap())?, Reap::Pending);
    assert_eq!(check(queue.reap())?, Reap::Pending);
    assert_eq!(check(queue.reap())?, Reap::Idle);
    assert_eq!(queue.occupied(), 3);
    assert_eq!(check(queue.available())?, 0);
    let FirmwareProgress::Complete(first) = check(queue.firmware_free(EPOCH, releases[0]))? else {
        return Err("DMA-complete token did not retire".into());
    };
    verify(&first, b, batch * 3 + 1, releases[0]);
    assert_eq!(check(queue.available())?, 1);
    assert_eq!(
        check(queue.firmware_free(EPOCH, releases[0]))?,
        FirmwareProgress::Unknown
    );
    assert_eq!(
        check(queue.firmware_free(EPOCH, releases[1]))?,
        FirmwareProgress::Pending
    );
    assert_eq!(
        check(queue.firmware_free(EPOCH, releases[1]))?,
        FirmwareProgress::Duplicate
    );
    assert_eq!(check(queue.available())?, 1);
    let FirmwareProgress::Complete(last) = check(queue.firmware_free(EPOCH, releases[2]))? else {
        return Err("DMA-complete token did not retire".into());
    };
    verify(&last, a, batch * 3, releases[2]);
    assert_eq!(queue.occupied(), 1);
    let cursor = (cursor + 3) % count;
    queue
        .backend()
        .consumer
        .set(u32::try_from(cursor).map_err(|e| e.to_string())?);
    let Reap::Complete(remaining) = check(queue.reap())? else {
        return Err("last token not retired".into());
    };
    verify(&remaining, c, batch * 3 + 2, releases[1]);
    assert_eq!(check(queue.reap())?, Reap::Idle);
    assert_eq!(queue.occupied(), 0);
    assert_eq!(check(queue.available())?, 3);
    Ok(cursor)
}

#[test]
fn wire_completions_retire_original_tx_metadata_across_ring_wrap() -> Result<(), String> {
    let kind = RingKind::TxData;
    let count = kind.spec().count;
    let mut ring_slots: Vec<Slot<Ticket>> = (0..count).map(|_| Slot::empty()).collect();
    let mut token_slots: [token::Slot<Owner>; 3] = core::array::from_fn(|_| token::Slot::vacant());
    let device = Device {
        descriptors: vec![RawDescriptor::FREE; count],
        producer: Cell::new(count - 1),
        consumer: Cell::new(u32::try_from(count - 1).map_err(|e| e.to_string())?),
    };
    let ring = check(Ring::new_after_reset(
        check(RingMemory::new(kind, 0x10000, count * 16))?,
        ring_slots.as_mut_slice(),
        count - 1,
        device,
    ))?;
    let pool = check(Pool::new(EPOCH, token_slots.as_mut_slice()))?;
    let mut queue = check(tx::Queue::new(ring, pool))?;
    let mut cursor = count - 1;
    // 2400 actual descriptor publications and retirements, exceeding the
    // data-ring extent with repeated token reuse. Firmware order is chosen
    // independently of the DMA consumer order.
    for batch in 0..800u32 {
        let tickets = stage_batch(&mut queue, batch, cursor)?;
        assert_eq!(check(queue.available())?, 0);
        assert_eq!(check(queue.publish(&mut ()))?, 3);
        assert_eq!(queue.backend().producer.get(), (cursor + 3) % count);
        cursor = retire_batch(&mut queue, tickets, batch, cursor)?;
    }
    check(queue.begin_drain_after_fence(EPOCH))?;
    assert_eq!(check(queue.drain_next())?, None);
    Ok(())
}

#[test]
fn descriptor_credit_returns_before_firmware_terminal() -> Result<(), String> {
    let kind = RingKind::TxData;
    let count = kind.spec().count;
    let capacity = kind.capacity();
    let mut ring_slots: Vec<Slot<Ticket>> = (0..count).map(|_| Slot::empty()).collect();
    let mut token_slots: Vec<token::Slot<Owner>> =
        (0..=count).map(|_| token::Slot::vacant()).collect();
    let device = Device {
        descriptors: vec![RawDescriptor::FREE; count],
        producer: Cell::new(0),
        consumer: Cell::new(0),
    };
    let ring = check(Ring::new_after_reset(
        check(RingMemory::new(kind, 0x10000, count * 16))?,
        ring_slots.as_mut_slice(),
        0,
        device,
    ))?;
    let pool = check(Pool::new(EPOCH, token_slots.as_mut_slice()))?;
    let mut queue = check(tx::Queue::new(ring, pool))?;
    let buffer = check(Buffer::new(0x20000, 64))?;
    let mut tickets = Vec::new();
    for id in 0..capacity {
        let id = u32::try_from(id).map_err(|e| e.to_string())?;
        tickets.push(check(queue.stage(|_| {
            Ok::<_, String>((
                Owner {
                    id,
                    metadata: [0; 64],
                },
                buffer,
            ))
        }))?);
    }
    assert_eq!(check(queue.publish(&mut ()))?, capacity);
    assert_eq!(check(queue.available())?, 0);

    // The WFDMA consumer returns a descriptor while firmware still owns
    // the packet. Another submission must not wait for that packet's TXS.
    queue.backend().consumer.set(1);
    assert_eq!(check(queue.reap())?, Reap::Pending);
    assert_eq!(queue.occupied(), capacity);
    assert_eq!(check(queue.available())?, 1);
    let next = check(queue.stage(|_| {
        Ok::<_, String>((
            Owner {
                id: u32::MAX,
                metadata: [0; 64],
            },
            buffer,
        ))
    }))?;
    assert_eq!(check(queue.publish(&mut ()))?, 1);
    assert_ne!(next, tickets[0]);
    assert_eq!(check(queue.available())?, 0);

    let release = Release {
        id: tickets[0].id(),
        wlan: None,
    };
    let FirmwareProgress::Complete(terminal) = check(queue.firmware_free(EPOCH, release))? else {
        return Err("descriptor-complete owner did not retire".into());
    };
    assert_eq!(terminal.ticket, tickets[0]);
    assert_eq!(terminal.owner.id, 0);
    assert_eq!(
        check(queue.firmware_free(EPOCH, release))?,
        FirmwareProgress::Unknown
    );
    // Token return is distinct from descriptor return: the ring is full.
    assert_eq!(queue.occupied(), capacity);
    assert_eq!(check(queue.available())?, 0);
    queue.backend().consumer.set(2);
    assert_eq!(check(queue.reap())?, Reap::Pending);
    assert_eq!(check(queue.available())?, 1);

    check(queue.begin_drain_after_fence(EPOCH))?;
    let mut drained = 0;
    while check(queue.drain_next())?.is_some() {
        drained += 1;
    }
    assert_eq!(drained, capacity);
    Ok(())
}

#[test]
fn translated_fragment_restores_exact_four_address_header_iv_and_payload() -> Result<(), String> {
    const CONTEXT: Context = Context {
        local: [2, 1, 2, 3, 4, 5],
        peer: [4, 6, 7, 8, 9, 10],
        bssid: [6, 11, 12, 13, 14, 15],
    };
    // Literal normalized 802.11 four-address QoS+HT fragment zero.
    const HEADER: [u8; 36] = [
        0x88, 0xc7, 0, 0, 2, 1, 2, 3, 4, 5, 4, 6, 7, 8, 9, 10, 8, 21, 22, 23, 24, 25, 0xb0, 0x9a,
        10, 31, 32, 33, 34, 35, 0x45, 0, 0x78, 0x56, 0x34, 0x12,
    ];
    for (key, iv_control) in [(0u32, 0x20), (1, 0x60), (2, 0xa0), (3, 0xe0)] {
        for pad in 0..=3u32 {
            for (protocol, encapsulation) in [
                ([0x05, 0xff], &[][..]),
                ([0x06, 0x00], &[0xaa, 0xaa, 3, 0, 0, 0, 0x06, 0x00][..]),
                ([0x80, 0xf3], &[0xaa, 0xaa, 3, 0, 0, 0xf8, 0x80, 0xf3][..]),
                ([0x81, 0x37], &[0xaa, 0xaa, 3, 0, 0, 0xf8, 0x81, 0x37][..]),
                ([0x88, 0xa8], &[0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0xa8][..]),
            ] {
                let mut wire: Vec<_> = [
                    0x1000_0000u32,
                    0x0009_0007 | (key << 21),
                    0x0804_0080 | (pad << 13),
                    0x0001_2400,
                    0,
                    0,
                    0,
                    0,
                    0x0000_c788,
                    0,
                    0x0045_9ab0,
                    0x1234_5678,
                    0xddcc_bbaa,
                    0x0000_ffee,
                    0,
                    0,
                ]
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .collect();
                wire.extend(core::iter::repeat_n(0xee, (2 * pad) as usize));
                wire.extend([8, 21, 22, 23, 24, 25, 10, 31, 32, 33, 34, 35]);
                wire.extend(protocol);
                wire.extend([0x12, 0x34, 0x56, 0x78, 0x90]);
                let mut expected = HEADER.to_vec();
                expected.extend([0xaa, 0xbb, 0, iv_control, 0xcc, 0xdd, 0xee, 0xff]);
                expected.extend(encapsulation);
                expected.extend([0x12, 0x34, 0x56, 0x78, 0x90]);
                for chunk in 1..=17 {
                    let metadata = check(mac_rx::parse(wire.chunks(chunk)))?;
                    let plan = check(Plan::build(&metadata, wire.chunks(chunk), Some(CONTEXT)))?;
                    let actual: Vec<_> = check(plan.chunks(wire.chunks(chunk)))?
                        .flatten()
                        .copied()
                        .collect();
                    assert_eq!(actual, expected);
                }
            }
        }
    }
    Ok(())
}
