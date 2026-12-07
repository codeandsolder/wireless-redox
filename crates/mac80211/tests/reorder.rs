// SPDX-License-Identifier: GPL-2.0-only
//! Ownership, modulo-window and timer behavior of the native RX MAC.

use wireless_ieee80211::sequence::Sequence;
use wireless_mac80211::reorder::{
    ConfigurationError, Delivery, Discard, Event, PacketChain, Received, ReorderBuffer, Slot, Start,
};

#[derive(Debug, Eq, PartialEq)]
struct Packet(Vec<u32>);

impl PacketChain for Packet {
    fn append(&mut self, mut tail: Self) {
        self.0.append(&mut tail.0);
    }
}

type Window = ReorderBuffer<Packet, Vec<Slot<Packet>>>;

const fn seq(raw: u16) -> Sequence {
    Sequence::new(raw)
}

fn window(width: u16, start: Start) -> Result<Window, ConfigurationError> {
    ReorderBuffer::new((0..width).map(|_| Slot::empty()).collect(), start, 100)
}

fn input(window: &mut Window, sequence: u16, id: u32, more: bool, now: u64) -> Vec<Event<Packet>> {
    let mut events = Vec::new();
    window.receive(
        Received {
            sequence: seq(sequence),
            packet: Packet(vec![id]),
            more,
        },
        now,
        |event| events.push(event),
    );
    events
}

fn delivered(sequence: u16, ids: &[u32], path: Delivery) -> Event<Packet> {
    Event::Deliver {
        sequence: seq(sequence),
        packet: Packet(ids.to_vec()),
        path,
    }
}

fn discarded(sequence: u16, ids: &[u32], reason: Discard) -> Event<Packet> {
    Event::Discard {
        sequence: seq(sequence),
        packet: Packet(ids.to_vec()),
        reason,
    }
}

#[test]
fn start_and_wrap() -> Result<(), ConfigurationError> {
    let mut rx = window(8, Start::Negotiated(seq(4094)))?;
    assert_eq!(
        input(&mut rx, 4093, 0, false, 0),
        [delivered(4093, &[0], Delivery::Immediate)]
    );
    assert_eq!(rx.head(), Some(seq(4094)));
    for (number, id) in [(4094, 1), (4095, 2), (0, 3)] {
        assert_eq!(
            input(&mut rx, number, id, false, 0),
            [delivered(number, &[id], Delivery::Immediate)]
        );
    }
    assert_eq!(rx.head(), Some(seq(1)));
    assert_eq!(
        input(&mut rx, 4095, 4, false, 0),
        [discarded(4095, &[4], Discard::OldSequence)]
    );
    assert_eq!(
        input(&mut rx, 2049, 5, false, 0),
        [discarded(2049, &[5], Discard::AmbiguousSequence)]
    );
    assert_eq!(rx.deadline(), None);
    let mut learned = window(32, Start::FirstFrame)?;
    assert_eq!(learned.head(), None);
    assert_eq!(
        input(&mut learned, 3000, 6, false, 0),
        [delivered(3000, &[6], Delivery::Immediate)]
    );
    assert_eq!(learned.head(), Some(seq(3001)));
    Ok(())
}

#[test]
fn every_negotiated_width_across_wrap() -> Result<(), ConfigurationError> {
    // Includes non-powers of two and all HT/HE/EHT window widths. Absolute
    // sequence modulo width aliases e.g. 4095 and 0 in a width-three window.
    for width in 1..=1024 {
        let start = seq(4095 - width / 2);
        let mut rx = window(width, Start::Negotiated(start))?;
        for distance in (1..width).rev() {
            assert_eq!(
                input(
                    &mut rx,
                    start.advance(distance).get(),
                    u32::from(distance),
                    false,
                    u64::from(width - distance)
                ),
                []
            );
            assert_eq!(rx.deadline(), Some(u64::from(width - distance) + 101));
        }
        assert_eq!(rx.buffered(), usize::from(width - 1));
        let released = input(&mut rx, start.get(), 0, false, u64::from(width));
        let path = if width == 1 {
            Delivery::Immediate
        } else {
            Delivery::Deferred
        };
        assert_eq!(released.len(), usize::from(width));
        for (distance, event) in (0..width).zip(released) {
            assert_eq!(
                event,
                delivered(start.advance(distance).get(), &[u32::from(distance)], path)
            );
        }
        assert_eq!(rx.head(), Some(start.advance(width)));
        assert_eq!(rx.buffered(), 0);
        assert_eq!(rx.deadline(), None);
    }
    Ok(())
}

#[test]
fn split_packets_and_duplicates() -> Result<(), ConfigurationError> {
    let mut rx = window(8, Start::Negotiated(seq(100)))?;
    assert_eq!(input(&mut rx, 102, 1, true, 1), []);
    assert_eq!(rx.buffered(), 0);
    assert_eq!(rx.deadline(), None);
    assert_eq!(input(&mut rx, 102, 2, false, 2), []);
    assert_eq!(rx.buffered(), 1);
    assert_eq!(rx.deadline(), Some(103));
    assert_eq!(
        input(&mut rx, 102, 3, true, 3),
        [discarded(102, &[3], Discard::Duplicate)]
    );
    assert_eq!(
        input(&mut rx, 100, 4, false, 4),
        [delivered(100, &[4], Delivery::Deferred)]
    );
    assert_eq!(
        input(&mut rx, 101, 5, false, 5),
        [
            delivered(101, &[5], Delivery::Deferred),
            delivered(102, &[1, 2], Delivery::Deferred)
        ]
    );
    assert_eq!(rx.head(), Some(seq(103)));
    // A BAR can move the head to an incomplete retained chain even though
    // the complete count is zero. Its last part must not bypass that chain.
    assert_eq!(input(&mut rx, 105, 6, true, 6), []);
    let mut events = Vec::new();
    rx.bar(seq(105), |event| events.push(event));
    assert_eq!(events, []);
    assert_eq!(
        input(&mut rx, 105, 7, false, 7),
        [delivered(105, &[6, 7], Delivery::Deferred)]
    );
    assert_eq!(rx.head(), Some(seq(106)));
    // Ordered split parts take the zero-buffer fast path.
    assert_eq!(
        input(&mut rx, 106, 8, true, 8),
        [delivered(106, &[8], Delivery::Immediate)]
    );
    assert_eq!(rx.head(), Some(seq(106)));
    assert_eq!(
        input(&mut rx, 106, 9, false, 9),
        [delivered(106, &[9], Delivery::Immediate)]
    );
    assert_eq!(rx.head(), Some(seq(107)));
    Ok(())
}

#[test]
fn timeout_skips_holes_and_purges_incomplete() -> Result<(), ConfigurationError> {
    let mut rx = window(8, Start::Negotiated(seq(100)))?;
    assert_eq!(input(&mut rx, 102, 0, true, 9), []);
    assert_eq!(input(&mut rx, 103, 1, false, 10), []);
    assert_eq!(input(&mut rx, 104, 2, false, 15), []);
    assert_eq!(input(&mut rx, 106, 3, false, 20), []);
    assert_eq!(rx.deadline(), Some(111));
    let mut events = Vec::new();
    rx.release(110, |e| events.push(e));
    assert_eq!(events, []);
    rx.release(111, |e| events.push(e));
    assert_eq!(
        events,
        [
            discarded(102, &[0], Discard::Incomplete),
            delivered(103, &[1], Delivery::Deferred),
            delivered(104, &[2], Delivery::Deferred)
        ]
    );
    events.clear();
    assert_eq!(rx.head(), Some(seq(105)));
    assert_eq!(rx.deadline(), Some(121));
    rx.release(121, |e| events.push(e));
    assert_eq!(events, [delivered(106, &[3], Delivery::Deferred)]);
    assert_eq!(rx.head(), Some(seq(107)));
    assert_eq!(rx.deadline(), None);
    Ok(())
}

#[test]
fn tick_wrap_and_bar() -> Result<(), ConfigurationError> {
    let mut rx = window(8, Start::Negotiated(seq(4093)))?;
    assert_eq!(input(&mut rx, 4095, 1, false, u64::MAX - 49), []);
    assert_eq!(input(&mut rx, 0, 2, false, u64::MAX - 48), []);
    assert_eq!(rx.deadline(), Some(51));
    let mut events = Vec::new();
    rx.release(50, |e| events.push(e));
    assert_eq!(events, []);
    rx.bar(seq(4095), |e| events.push(e));
    assert_eq!(events, []);
    assert_eq!(rx.head(), Some(seq(4095)));
    rx.bar(seq(4094), |e| events.push(e));
    rx.bar(seq(2047), |e| events.push(e));
    assert_eq!(rx.head(), Some(seq(4095)));
    rx.release(51, |e| events.push(e));
    assert_eq!(
        events,
        [
            delivered(4095, &[1], Delivery::Deferred),
            delivered(0, &[2], Delivery::Deferred)
        ]
    );
    assert_eq!(rx.head(), Some(seq(1)));
    Ok(())
}

#[test]
fn slide_and_teardown() -> Result<(), ConfigurationError> {
    let mut rx = window(5, Start::Negotiated(seq(100)))?;
    assert_eq!(input(&mut rx, 101, 1, true, 0), []);
    assert_eq!(input(&mut rx, 102, 2, false, 1), []);
    assert_eq!(input(&mut rx, 104, 3, false, 2), []);
    assert_eq!(
        input(&mut rx, 110, 4, false, 3),
        [
            discarded(101, &[1], Discard::Incomplete),
            delivered(102, &[2], Delivery::Deferred),
            delivered(104, &[3], Delivery::Deferred)
        ]
    );
    assert_eq!(rx.head(), Some(seq(106)));
    assert_eq!(rx.buffered(), 1);
    assert_eq!(input(&mut rx, 108, 5, true, 4), []);
    let mut events = Vec::new();
    let storage = rx.teardown(|e| events.push(e));
    assert_eq!(
        events,
        [
            discarded(108, &[5], Discard::Teardown),
            discarded(110, &[4], Discard::Teardown)
        ]
    );
    let fresh = ReorderBuffer::new(storage, Start::FirstFrame, 100)?;
    assert_eq!(fresh.head(), None);
    assert_eq!(fresh.buffered(), 0);
    Ok(())
}

#[test]
fn hardware_filter_reports() -> Result<(), ConfigurationError> {
    let mut rx = window(130, Start::Negotiated(seq(4094)))?;
    assert_eq!(input(&mut rx, 4095, 1, false, 1), []);
    assert_eq!(input(&mut rx, 0, 2, true, 2), []);
    assert_eq!(input(&mut rx, 1, 3, false, 3), []);
    let mut events = Vec::new();
    // Mark head and partial chain filtered, and a later filtered sequence
    // beyond the 64-bit hardware-report limit of the C interface.
    rx.mark_filtered(seq(4094), 4, &[0b0101, 1], 4, |e| events.push(e));
    assert_eq!(
        events,
        [
            discarded(0, &[2], Discard::Incomplete),
            delivered(4095, &[1], Delivery::Deferred),
            delivered(1, &[3], Delivery::Deferred)
        ]
    );
    assert_eq!(rx.head(), Some(seq(2)));
    assert_eq!(rx.buffered(), 0);
    assert_eq!(rx.deadline(), None);
    assert_eq!(
        input(&mut rx, 62, 4, false, 5),
        [discarded(62, &[4], Discard::FilteredSequence)]
    );
    // A later report behind the current head replaces stale markers.
    events.clear();
    rx.mark_filtered(seq(1), 5, &[0], 6, |e| events.push(e));
    assert_eq!(events, []);
    assert_eq!(input(&mut rx, 62, 5, false, 7), []);
    assert_eq!(rx.buffered(), 1);
    // Explicit resynchronization over half the sequence domain retires the
    // old window before adopting the new head.
    rx.mark_filtered(seq(3000), 2048, &[1], 8, |e| events.push(e));
    assert_eq!(events, [delivered(62, &[5], Delivery::Deferred)]);
    assert_eq!(rx.head(), Some(seq(3001)));
    assert_eq!(rx.buffered(), 0);
    Ok(())
}

#[test]
fn invalid_window_geometry() {
    assert_eq!(
        window(0, Start::FirstFrame).err(),
        Some(ConfigurationError::InvalidWidth)
    );
    assert_eq!(
        window(Sequence::HALF_RANGE, Start::FirstFrame).err(),
        Some(ConfigurationError::InvalidWidth)
    );
    let storage = vec![Slot::<Packet>::empty()];
    assert_eq!(
        ReorderBuffer::new(storage, Start::FirstFrame, 1_u64 << 63).err(),
        Some(ConfigurationError::InvalidTimeout)
    );
}

#[test]
fn complete_receive_needs_no_split_owner_and_replaces_stale_partial()
-> Result<(), ConfigurationError> {
    let mut rx = ReorderBuffer::new(
        (0..8).map(|_| Slot::<u32>::empty()).collect::<Vec<_>>(),
        Start::Negotiated(seq(100)),
        100,
    )?;
    let mut events = Vec::new();
    rx.receive_complete(seq(101), 7, 0, |event| events.push(event));
    assert_eq!(events, []);
    rx.receive_complete(seq(100), 6, 1, |event| events.push(event));
    assert_eq!(
        events,
        [
            Event::Deliver {
                sequence: seq(100),
                packet: 6,
                path: Delivery::Deferred
            },
            Event::Deliver {
                sequence: seq(101),
                packet: 7,
                path: Delivery::Deferred
            }
        ]
    );
    let mut split = window(8, Start::Negotiated(seq(100)))?;
    assert_eq!(input(&mut split, 102, 1, true, 0), []);
    let mut events = Vec::new();
    split.receive_complete(seq(102), Packet(vec![2]), 1, |event| events.push(event));
    assert_eq!(events, [discarded(102, &[1], Discard::Incomplete)]);
    assert_eq!(split.buffered(), 1);
    split.bar(seq(103), |event| events.push(event));
    assert_eq!(events[1], delivered(102, &[2], Delivery::Deferred));
    Ok(())
}

#[test]
fn repeated_serial_wrap_with_lost_heads_preserves_delivery_and_ownership()
-> Result<(), ConfigurationError> {
    // Sender sequence numbers and payload IDs are derived from a fixed
    // transmission schedule, never from the receive window under test.
    for width in [3u16, 5, 17, 64, 257, 1024] {
        let mut rx = window(width, Start::Negotiated(seq(4090)))?;
        let mut random = 0x7e35_4a21u32;
        let width32 = u32::from(width);
        let wire = |absolute: u32| (absolute & 4095).to_le_bytes();
        let number = |absolute| {
            let bytes = wire(absolute);
            u16::from_le_bytes([bytes[0], bytes[1]])
        };
        for block in 0..=12_288 / width32 {
            let base = 4090 + block * width32;
            let now = u64::from(block) * 200;
            let mut offsets: Vec<u32> = (1..width32).collect();
            for index in (1..offsets.len()).rev() {
                random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let other = random as usize % (index + 1);
                offsets.swap(index, other);
            }
            for offset in offsets {
                let absolute = base + offset;
                assert_eq!(input(&mut rx, number(absolute), absolute, false, now), []);
                let duplicate = absolute | 0x8000_0000;
                assert_eq!(
                    input(&mut rx, number(absolute), duplicate, false, now),
                    [discarded(
                        number(absolute),
                        &[duplicate],
                        Discard::Duplicate
                    )]
                );
            }
            let mut events = Vec::new();
            let first = match block % 3 {
                0 => {
                    events = input(&mut rx, number(base), base, false, now);
                    base
                }
                1 => {
                    rx.release(now + 100, |event| events.push(event));
                    assert_eq!(events, []);
                    rx.release(now + 101, |event| events.push(event));
                    base + 1
                }
                _ => {
                    rx.bar(seq(number(base + width32)), |event| events.push(event));
                    base + 1
                }
            };
            assert_eq!(events.len(), (base + width32 - first) as usize);
            for (absolute, event) in (first..base + width32).zip(events) {
                assert!(matches!(event, Event::Deliver { sequence, packet, .. }
                    if sequence.get() == number(absolute) && packet.0 == [absolute]));
            }
            let late = base | 0x4000_0000;
            assert_eq!(
                input(&mut rx, number(base), late, false, now + 102),
                [discarded(number(base), &[late], Discard::OldSequence)]
            );
            assert_eq!(rx.head(), Some(seq(number(base + width32))));
            assert_eq!(rx.buffered(), 0);
            assert_eq!(rx.deadline(), None);
        }
        let mut retired = Vec::new();
        drop(rx.teardown(|event| retired.push(event)));
        assert_eq!(retired, []);
    }
    Ok(())
}
