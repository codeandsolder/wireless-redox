// SPDX-License-Identifier: GPL-2.0-only
// Derived from Linux net/mac80211/rx.c and agg-rx.c; see docs/reference.md.
// Copyright 2002-2005, Instant802 Networks, Inc.
// Copyright 2005-2006, Devicescape Software, Inc.
// Copyright 2006-2007 Jiri Benc
// Copyright 2007-2010 Johannes Berg
// Copyright 2013-2014 Intel Mobile Communications GmbH
// Copyright 2015-2017 Intel Deutschland GmbH
// Copyright 2018-2026 Intel Corporation
//! A receive Block Ack session's sequence window.
//!
//! One instance belongs to one negotiated receive sequence domain. The driver
//! or MAC owns the session and serializes access. This module owns buffered
//! packets exclusively; neither DMA nor the network stack sees a retained
//! reference after the owner has been transferred here.
//!
//! This is the software reorder path. It does not negotiate a BA session,
//! schedule kernel timers, decide the per-peer/TID eligibility of a frame, or
//! control hardware reordering. Output events should be appended to a
//! caller-owned queue under the session lock, then processed outside it.

use core::{marker::PhantomData, mem, ops::DerefMut};
use wireless_ieee80211::sequence::Sequence;

/// A packet owner that can combine hardware-split A-MSDU parts.
///
/// Implementations should join existing owners (e.g. intrusive packet chains)
/// without copying their payloads. The appended owner must be consumed once.
pub trait PacketChain {
    /// Consume and append a hardware-split part to this packet owner.
    fn append(&mut self, tail: Self);
}

/// A negotiated starting sequence, or one learned from the first MPDU
/// received after firmware starts an offloaded BA session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Start {
    /// Begin at the sequence from the negotiated Block Ack agreement.
    Negotiated(Sequence),
    /// Learn the initial sequence from the first received MPDU.
    FirstFrame,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Learn,
    BeforeStart,
    Active,
}

/// A received hardware MPDU or one part of a hardware-split A-MSDU.
#[derive(Debug)]
pub struct Received<P> {
    /// MPDU sequence number in its twelve-bit serial domain.
    pub sequence: Sequence,
    /// Exclusive packet or partial A-MSDU owner.
    pub packet: P,
    /// Another part with the same sequence number is expected.
    pub more: bool,
}

/// Release path: immediate, or through the software reorder window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Delivery {
    /// Packet was delivered directly without a buffered gap.
    Immediate,
    /// Packet was released from the reorder window.
    Deferred,
}

/// Why the MAC retired a packet without delivering it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Discard {
    /// Sequence precedes the current receive head.
    OldSequence,
    /// Sequence lies exactly half the serial range from the head.
    AmbiguousSequence,
    /// Another complete MPDU already occupies this sequence.
    Duplicate,
    /// Sequence was explicitly filtered by the receive owner.
    FilteredSequence,
    /// An incomplete hardware-split MPDU was retired.
    Incomplete,
    /// Session ended before the packet could be delivered.
    Teardown,
}

/// Ownership transfer out of a receive reorder window.
#[derive(Debug, Eq, PartialEq)]
pub enum Event<P> {
    /// Transfer a completed packet to the delivery path.
    Deliver {
        /// Sequence of the released MPDU.
        sequence: Sequence,
        /// Exclusive packet owner transferred to the caller.
        packet: P,
        /// Whether the packet bypassed or exited the reorder window.
        path: Delivery,
    },
    /// Transfer a discarded owner for reclamation.
    Discard {
        /// Sequence of the discarded MPDU.
        sequence: Sequence,
        /// Exclusive packet owner to reclaim rather than deliver.
        packet: P,
        /// Reason this packet cannot enter the delivery path.
        reason: Discard,
    },
}

#[derive(Debug)]
enum State<P> {
    Empty,
    Filtered,
    Partial(P),
    Complete { packet: P, arrival: u64 },
}

/// One slot of caller-allocated reorder storage.
///
/// The storage is exclusively owned by the window while the session is alive.
#[derive(Debug)]
pub struct Slot<P>(State<P>);

impl<P> Slot<P> {
    /// Construct an unoccupied caller-provided receive slot.
    #[must_use = "use the empty slot to construct reorder storage"]
    pub const fn empty() -> Self {
        Self(State::Empty)
    }

    const fn ready(&self) -> bool {
        matches!(self.0, State::Complete { .. } | State::Filtered)
    }
}

impl<P> Default for Slot<P> {
    fn default() -> Self {
        Self::empty()
    }
}

/// Invalid reorder-window construction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigurationError {
    /// Window width is zero or serially ambiguous.
    InvalidWidth,
    /// Timeout cannot fit in the unambiguous wrapping clock interval.
    InvalidTimeout,
    /// Caller supplied storage containing retained owners.
    NonemptyStorage,
}

/// An allocation-free sequence window over caller-owned contiguous storage.
///
/// Storage can be a borrowed slice, boxed slice, or a kernel vector. A moving
/// ring cursor (rather than absolute sequence modulo storage width) keeps
/// arbitrary negotiated window sizes correct across 4095 -> 0.
#[derive(Debug)]
pub struct ReorderBuffer<P, S> {
    storage: S,
    head: Sequence,
    cursor: usize,
    width: u16,
    complete: usize,
    nearest: Option<(u16, u64)>,
    phase: Phase,
    timeout: u64,
    packet: PhantomData<P>,
}

impl<P, S: DerefMut<Target = [Slot<P>]>> ReorderBuffer<P, S> {
    /// Start a receive window with already allocated empty slots.
    ///
    /// Time values are caller-provided wrapping monotonic ticks; elapsed
    /// intervals must remain below half their range. A packet expires strictly
    /// after its completion time plus the configured timeout (Linux jiffies
    /// convention). Negotiate the actual protocol/hardware maximum separately.
    ///
    /// # Errors
    /// Rejects empty or serially ambiguous windows, nonempty storage, and
    /// timeouts that cannot be represented within the half-range.
    pub fn new(storage: S, start: Start, timeout: u64) -> Result<Self, ConfigurationError> {
        let width = u16::try_from(storage.len()).map_err(|_| ConfigurationError::InvalidWidth)?;
        if width == 0 || width >= Sequence::HALF_RANGE {
            return Err(ConfigurationError::InvalidWidth);
        }
        if timeout >= (1_u64 << 63) - 1 {
            return Err(ConfigurationError::InvalidTimeout);
        }
        if storage.iter().any(|slot| !matches!(slot.0, State::Empty)) {
            return Err(ConfigurationError::NonemptyStorage);
        }
        let (head, phase) = match start {
            Start::Negotiated(sequence) => (sequence, Phase::BeforeStart),
            Start::FirstFrame => (Sequence::new(0), Phase::Learn),
        };
        Ok(Self {
            storage,
            head,
            cursor: 0,
            width,
            complete: 0,
            nearest: None,
            phase,
            timeout,
            packet: PhantomData,
        })
    }

    /// Current sequence head, or none before the first frame is learned.
    #[must_use = "the current receive head determines sequence-window membership"]
    pub const fn head(&self) -> Option<Sequence> {
        if matches!(self.phase, Phase::Learn) {
            None
        } else {
            Some(self.head)
        }
    }

    /// Negotiated number of sequence slots in the window.
    #[must_use = "the negotiated storage width bounds the reorder window"]
    pub const fn width(&self) -> u16 {
        self.width
    }

    /// Number of complete buffered MPDUs, not hardware-split parts.
    #[must_use = "the count describes buffered complete MPDUs"]
    pub const fn buffered(&self) -> usize {
        self.complete
    }

    // distance is at most the window width; ordinary packet lookup needs no
    // integer division, including for non-power-of-two negotiated windows.
    fn index(&self, distance: u16) -> usize {
        let index = self.cursor + usize::from(distance);
        let width = usize::from(self.width);
        if index >= width { index - width } else { index }
    }

    fn move_cursor(&mut self, distance: u16) {
        let offset = if distance > self.width {
            distance % self.width
        } else {
            distance
        };
        self.cursor = self.index(offset);
        self.head = self.head.advance(distance);
        if let Some((nearest, arrival)) = self.nearest {
            self.nearest = if nearest >= distance {
                Some((nearest - distance, arrival))
            } else if self.complete == 0 {
                None
            } else {
                (0..self.width).find_map(|d| {
                    if let State::Complete { arrival, .. } = self.storage[self.index(d)].0 {
                        Some((d, arrival))
                    } else {
                        None
                    }
                })
            };
        }
    }

    /// Move past a slot, releasing complete owners and purging partial ones.
    fn pop_head(&mut self, emit: &mut impl FnMut(Event<P>)) {
        let state = mem::replace(&mut self.storage[self.cursor].0, State::Empty);
        let sequence = self.head;
        if matches!(state, State::Complete { .. }) {
            self.complete -= 1;
        }
        self.move_cursor(1);
        match state {
            State::Empty | State::Filtered => {}
            State::Partial(packet) => emit(Event::Discard {
                sequence,
                packet,
                reason: Discard::Incomplete,
            }),
            State::Complete { packet, .. } => {
                emit(Event::Deliver {
                    sequence,
                    packet,
                    path: Delivery::Deferred,
                });
            }
        }
    }

    fn advance(&mut self, distance: u16, emit: &mut impl FnMut(Event<P>)) {
        let visited = distance.min(self.width);
        for _ in 0..visited {
            self.pop_head(emit);
        }
        // Every slot has already been retired; further positions are empty.
        self.move_cursor(distance - visited);
    }

    fn drain_contiguous(&mut self, emit: &mut impl FnMut(Event<P>)) {
        while self.storage[self.cursor].ready() {
            self.pop_head(emit);
        }
    }

    const fn expired(&self, now: u64, arrival: u64) -> bool {
        let age = now.wrapping_sub(arrival);
        age > self.timeout && age < 1_u64 << 63
    }

    /// First tick at which a gap timeout can release the earliest complete
    /// buffered MPDU. No timer is required if only incomplete parts remain.
    #[must_use = "schedule or cancel the caller's reorder timer using this deadline"]
    pub fn deadline(&self) -> Option<u64> {
        self.nearest
            .map(|(_, arrival)| arrival.wrapping_add(self.timeout).wrapping_add(1))
    }

    /// Apply Linux reorder release semantics: release the contiguous ready
    /// prefix immediately, otherwise skip gaps only when the next complete
    /// MPDU has expired. After skipping a gap, also release following
    /// contiguous frames even if they have not expired.
    pub fn release(&mut self, now: u64, mut emit: impl FnMut(Event<P>)) {
        if self.storage[self.cursor].ready() {
            self.drain_contiguous(&mut emit);
            return;
        }
        while let Some((distance, arrival)) = self.nearest {
            if !self.expired(now, arrival) {
                break;
            }
            self.advance(distance, &mut emit);
            self.drain_contiguous(&mut emit);
        }
    }

    /// Consume an MPDU or split A-MSDU part, transferring ownership exactly once.
    ///
    /// Pre-session old frames bypass reordering; old frames after the first
    /// valid frame are retired. At the exactly opposite serial number no
    /// direction can be established, so the frame is discarded rather than
    /// arbitrarily moving the window.
    pub fn receive(&mut self, received: Received<P>, now: u64, emit: impl FnMut(Event<P>))
    where
        P: PacketChain,
    {
        self.receive_with(received, now, emit, |mut head, tail| {
            head.append(tail);
            (head, None)
        });
    }

    /// Receive an already complete MPDU, without requiring a split-packet
    /// append operation on its owner. A stale partial from a split receive
    /// is discarded, never spliced into the complete MPDU.
    pub fn receive_complete(
        &mut self,
        sequence: Sequence,
        packet: P,
        now: u64,
        emit: impl FnMut(Event<P>),
    ) {
        self.receive_with(
            Received {
                sequence,
                packet,
                more: false,
            },
            now,
            emit,
            |head, tail| (tail, Some(head)),
        );
    }

    fn receive_with(
        &mut self,
        received: Received<P>,
        now: u64,
        mut emit: impl FnMut(Event<P>),
        join: impl FnOnce(P, P) -> (P, Option<P>),
    ) {
        let Received {
            sequence,
            packet,
            more,
        } = received;
        if self.phase == Phase::Learn {
            self.head = sequence;
            self.phase = Phase::BeforeStart;
        }
        let distance = self.head.distance_to(sequence);
        if distance == Sequence::HALF_RANGE {
            emit(Event::Discard {
                sequence,
                packet,
                reason: Discard::AmbiguousSequence,
            });
            return;
        }
        if distance > Sequence::HALF_RANGE {
            if self.phase == Phase::BeforeStart {
                emit(Event::Deliver {
                    sequence,
                    packet,
                    path: Delivery::Immediate,
                });
            } else {
                emit(Event::Discard {
                    sequence,
                    packet,
                    reason: Discard::OldSequence,
                });
            }
            return;
        }
        self.phase = Phase::Active;
        let distance = if distance >= self.width {
            self.advance(distance - self.width + 1, &mut emit);
            self.width - 1
        } else {
            distance
        };
        let index = self.index(distance);
        if distance == 0 && self.complete == 0 && matches!(self.storage[index].0, State::Empty) {
            // Ordered split parts may flow directly to the stack; advance only
            // after the last part. A previously retained partial must instead
            // be joined, even if it is the only buffered owner.
            if !more {
                self.move_cursor(1);
            }
            emit(Event::Deliver {
                sequence,
                packet,
                path: Delivery::Immediate,
            });
            if !more {
                self.drain_contiguous(&mut emit);
            }
            return;
        }
        let Some(packet) = self.claim_slot(index, sequence, packet, join, &mut emit) else {
            return;
        };
        if more {
            self.storage[index].0 = State::Partial(packet);
        } else {
            self.storage[index].0 = State::Complete {
                packet,
                arrival: now,
            };
            self.complete += 1;
            if self.nearest.is_none_or(|(nearest, _)| distance < nearest) {
                self.nearest = Some((distance, now));
            }
            self.release(now, emit);
        }
    }

    fn claim_slot(
        &mut self,
        index: usize,
        sequence: Sequence,
        packet: P,
        join: impl FnOnce(P, P) -> (P, Option<P>),
        emit: &mut impl FnMut(Event<P>),
    ) -> Option<P> {
        let packet = match mem::replace(&mut self.storage[index].0, State::Empty) {
            State::Partial(head) => {
                let (packet, discarded) = join(head, packet);
                if let Some(packet) = discarded {
                    emit(Event::Discard {
                        sequence,
                        packet,
                        reason: Discard::Incomplete,
                    });
                }
                packet
            }
            State::Empty => packet,
            State::Filtered => {
                self.storage[index].0 = State::Filtered;
                emit(Event::Discard {
                    sequence,
                    packet,
                    reason: Discard::FilteredSequence,
                });
                return None;
            }
            State::Complete {
                packet: existing,
                arrival,
            } => {
                self.storage[index].0 = State::Complete {
                    packet: existing,
                    arrival,
                };
                emit(Event::Discard {
                    sequence,
                    packet,
                    reason: Discard::Duplicate,
                });
                return None;
            }
        };
        Some(packet)
    }

    /// Apply a received Block Ack Request's starting sequence. As in Linux,
    /// this releases up to, but not including, the requested sequence. A BAR
    /// behind the window (or at the ambiguous half-range) cannot move it.
    pub fn bar(&mut self, sequence: Sequence, mut emit: impl FnMut(Event<P>)) {
        if self.phase != Phase::Learn && self.head.precedes(sequence) {
            self.advance(self.head.distance_to(sequence), &mut emit);
        }
    }

    /// Update the window from a firmware report of intentionally filtered
    /// sequence positions. Bitmap bit zero refers to `start`; subsequent bits
    /// are in sequence order. A report supersedes earlier filter markers.
    ///
    /// Reports spanning at least half the serial space resynchronize the
    /// window explicitly. Filtered holes do not count as complete MPDUs or
    /// independently trigger a timeout across an unfiltered hole. If firmware
    /// marks an incomplete A-MSDU as filtered, discard its partial chain;
    /// never deliver a packet as complete based only on the filter marker.
    pub fn mark_filtered(
        &mut self,
        start: Sequence,
        received_mpdus: u32,
        bitmap: &[u64],
        now: u64,
        mut emit: impl FnMut(Event<P>),
    ) {
        if self.phase == Phase::Learn {
            self.head = start;
            self.phase = Phase::BeforeStart;
        }
        if received_mpdus >= u32::from(Sequence::HALF_RANGE) {
            self.advance(self.width, &mut emit);
            self.head = start;
        } else if self.head.precedes(start) {
            self.advance(self.head.distance_to(start), &mut emit);
        }

        let diff = start.distance_to(self.head);
        for distance in 0..self.width {
            let bit = usize::from(diff) + usize::from(distance);
            let filtered = diff < self.width
                && bitmap
                    .get(bit / 64)
                    .is_some_and(|word| word & (1_u64 << (bit % 64)) != 0);
            let index = self.index(distance);
            let state = mem::replace(&mut self.storage[index].0, State::Empty);
            self.storage[index].0 = match state {
                State::Empty | State::Filtered => {
                    if filtered {
                        State::Filtered
                    } else {
                        State::Empty
                    }
                }
                State::Partial(packet) if filtered => {
                    emit(Event::Discard {
                        sequence: self.head.advance(distance),
                        packet,
                        reason: Discard::Incomplete,
                    });
                    State::Filtered
                }
                state => state,
            };
        }
        self.release(now, emit);
    }

    /// Retire every retained packet and return empty storage. The integration
    /// layer must first stop admission and synchronize outstanding callbacks.
    #[must_use = "return the now-empty storage to the session owner"]
    pub fn teardown(mut self, mut emit: impl FnMut(Event<P>)) -> S {
        for distance in 0..self.width {
            let index = self.index(distance);
            let state = mem::replace(&mut self.storage[index].0, State::Empty);
            if let State::Partial(packet) | State::Complete { packet, .. } = state {
                emit(Event::Discard {
                    sequence: self.head.advance(distance),
                    packet,
                    reason: Discard::Teardown,
                });
            }
        }
        self.storage
    }
}
