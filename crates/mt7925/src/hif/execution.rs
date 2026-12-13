// SPDX-License-Identifier: GPL-2.0-only
//! Original WIFI-task command and enclosing-dispatch trace observations.
//!
//! This observer does not authorize retirement. A return observation is
//! not a fence against later producers or a join of downstream delivery.

use super::{GateObservation, Owner, PcieGateLayout, classify_identity};
use crate::{
    firmware,
    mcu::Sequence,
    session::Ticket,
    transport::{Link, MCU_TIMEOUT_MS, SessionTransport},
};

// The exact downloaded Wyse firmware and ROM have distinct counters
// and trace writers. Never compare their numerical timestamps directly.
// ROM execution facts are scoped to this qualified firmware and board;
// the ROM jump-table CPU address is not readable through PCI remap.
const INNER_CLOCK: u32 = 0x8106_0068;
const OUTER_CLOCK: u32 = 0x8106_0034;
const WIFI_CONTEXT: u32 = 0x8674;
const HALF: u32 = 1 << 31;
// Allow the command timeout and bounded subsequent observation; even
// the undivided 40 MHz clock cannot make a half-range traversal here.
const MAX_MS: u64 = MCU_TIMEOUT_MS + 100;
const MAX_TICKS_PER_MS: u64 = 40_000;

const IDENTITY: [(u32, u32); 18] = [
    (0x0220_06b4, 0x0082_0eb2), // command trace writer
    (0x0220_9ed0, 0x0082_19d0), // original WIFI task descriptor
    (0x0220_9ee0, 0x0220_22d0), // original TCB
    (0x0220_2304, 0x4946_4957), // WIFI task name
    (0x0220_2320, 0x0220_2370), // TCB + 0x50
    (0x0220_2370, 0x0082_19d0), // TLS name -> context 0x8674
    (0x8106_0030, 7),
    (0x8106_0060, 0x4f),
    (0x0220_a094, 40_000_000),
    (0x0220_8994, 0x0220_ca88),
    (0x0220_8998, 200),
    (0x0220_89c0, 1),
    (0x0221_1334, 0x0221_bcd8),
    (0x0221_bcd8, 0x1818_cdef),
    (0x0221_bcdc, 0),
    (0x0221_bce4, 0x0223_0458),
    (0x0221_bce8, 0x0223_0944),
    (0x0221_bcec, 1),
];

/// A failure to qualify the original execution observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TraceFailure {
    /// No matching original host transaction or accepted result.
    Admission,
    /// Host or firmware clock interval cannot qualify the retained trace.
    Expired,
    /// The original firmware identity, recovery or availability check failed.
    Gate(GateObservation),
}

/// Progress of the diagnostic execution-return observer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TraceProgress {
    /// No coherent fresh return witness has been observed yet.
    Pending,
    /// Original command return precedes a later WIFI dispatch return.
    ///
    /// This is a diagnostic observation, not an execution exclusion,
    /// DMA, or receive retirement fence.
    ReturnObserved(ExecutionReturn),
}

/// Retained diagnostic ordering evidence from the original transaction.
/// The two firmware clock domains must never be subtracted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecutionReturn {
    ticket: Ticket,
    command_return: u32,
    outer_floor: u32,
    dispatcher_return: u32,
    message: [u32; 3],
}

impl ExecutionReturn {
    /// Exact host command transaction.
    #[must_use = "retain the original HIF transaction identity"]
    pub const fn ticket(self) -> Ticket {
        self.ticket
    }

    /// Command handler return tick in the inner trace clock.
    #[must_use = "inspect the original command completion"]
    pub const fn command_return(self) -> u32 {
        self.command_return
    }

    /// Physically sampled outer clock after the inner return.
    #[must_use = "retain the causal observation floor"]
    pub const fn outer_floor(self) -> u32 {
        self.outer_floor
    }

    /// Later enclosing dispatcher return tick in the outer clock.
    #[must_use = "inspect the original dispatcher result"]
    pub const fn dispatcher_return(self) -> u32 {
        self.dispatcher_return
    }

    /// Original outer message identity, argument, and enqueue tick.
    #[must_use = "retain the original firmware message identity"]
    pub const fn message(self) -> [u32; 3] {
        self.message
    }
}

#[derive(Clone, Copy, Debug)]
struct CausalFloor {
    command_return: u32,
    outer: u32,
}

type Observation<T, E> = Result<Result<T, TraceFailure>, E>;

fn read_identity<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    reverse: bool,
) -> Observation<(), E> {
    let mut recovery = [0; 6];
    let addresses = [
        0x0221_bf74,
        0x0221_bf78,
        firmware::RECOVERY_REGISTERS[0],
        firmware::RECOVERY_REGISTERS[1],
        firmware::RECOVERY_REGISTERS[2],
        firmware::RECOVERY_REGISTERS[3],
    ];
    // Recovery identity is the outer bracket in both directions.
    let entries = addresses.into_iter().zip(recovery.iter_mut());
    if !reverse {
        for (address, slot) in entries {
            *slot = read(address)?;
        }
        if let Some(fault) = classify_identity(recovery) {
            return Ok(Err(TraceFailure::Gate(fault)));
        }
    }
    for i in 0..IDENTITY.len() {
        let (address, expected) = IDENTITY[if reverse { IDENTITY.len() - 1 - i } else { i }];
        let actual = read(address)?;
        if actual != expected {
            return Ok(Err(TraceFailure::Gate(if actual == u32::MAX {
                GateObservation::Unavailable
            } else {
                GateObservation::LayoutMismatch
            })));
        }
    }
    if reverse {
        for (address, slot) in addresses.into_iter().zip(recovery.iter_mut()).rev() {
            *slot = read(address)?;
        }
        if let Some(fault) = classify_identity(recovery) {
            return Ok(Err(TraceFailure::Gate(fault)));
        }
    }
    Ok(Ok(()))
}

#[derive(Clone, Copy, Debug)]
struct Clocks {
    inner: u32,
    outer: u32,
}

impl Clocks {
    // This order is the causal cross-domain edge, not a conversion.
    fn read<E>(read: &mut impl FnMut(u32) -> Result<u32, E>) -> Result<Self, E> {
        Ok(Self {
            inner: read(INNER_CLOCK)?,
            outer: read(OUTER_CLOCK)?,
        })
    }

    const fn available(self) -> bool {
        self.inner != u32::MAX && self.outer != u32::MAX
    }

    fn follows(self, before: Self, elapsed_ms: u64) -> bool {
        let max = elapsed_ms
            .saturating_add(1)
            .saturating_mul(MAX_TICKS_PER_MS);
        [
            self.inner.wrapping_sub(before.inner),
            self.outer.wrapping_sub(before.outer),
        ]
        .into_iter()
        .all(|delta| delta < HALF && u64::from(delta) <= max)
    }
}

const fn strictly_between(value: u32, start: u32, end: u32) -> bool {
    let span = end.wrapping_sub(start);
    let offset = value.wrapping_sub(start);
    offset != 0 && offset < span && span < HALF
}

#[derive(Clone, Copy)]
struct Ring<const N: usize> {
    base: u32,
    cursor: u32,
    capacity: u32,
    stride: u32,
    // Outer writer advances before stores, unlike the inner writer.
    reserved: u32,
    clock: u32,
}

const INNER: Ring<3> = Ring {
    base: 0x0220_ca88,
    cursor: 0x0220_89a8,
    capacity: 200,
    stride: 12,
    reserved: 0,
    clock: INNER_CLOCK,
};
const OUTER: Ring<5> = Ring {
    base: 0x0223_0458,
    cursor: 0x0221_bce0,
    capacity: 64,
    stride: 20,
    reserved: 1,
    clock: OUTER_CLOCK,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Record<const N: usize>([u32; N]);

impl<const N: usize> Record<N> {
    const fn tick(self) -> u32 {
        self.0[1]
    }
}

impl<const N: usize> Ring<N> {
    fn record<E>(
        self,
        slot: u32,
        read: &mut impl FnMut(u32) -> Result<u32, E>,
        reverse: bool,
    ) -> Result<Record<N>, E> {
        let mut words = [0; N];
        let stride = self.stride;
        let base = self.base + slot * stride;
        let addresses = (0..stride).step_by(4).map(|offset| base + offset);
        let entries = words.iter_mut().zip(addresses);
        if reverse {
            for (word, address) in entries.rev() {
                *word = read(address)?;
            }
        } else {
            for (word, address) in entries {
                *word = read(address)?;
            }
        }
        Ok(Record(words))
    }

    // Visit the current committed suffix in reverse. Each record is
    // reread in reverse word order. A pre-scan committed anchor that
    // is not the next-to-be-written slot detects a full serialized
    // cursor wrap with an unchanged cursor, provided the clock epoch
    // persists. This does not establish serialization of the shared
    // outer writer across all firmware execution contexts.
    // The reserved outer slot is deliberately never consumed.
    #[inline(never)]
    fn scan<T, E>(
        self,
        read: &mut impl FnMut(u32) -> Result<u32, E>,
        mut visit: impl FnMut(Record<N>) -> Option<T>,
    ) -> Observation<Option<T>, E> {
        let start = read(self.clock)?;
        let cursor = read(self.cursor)?;
        if start == u32::MAX || cursor == u32::MAX {
            return Ok(Err(TraceFailure::Gate(GateObservation::Unavailable)));
        }
        if cursor >= self.capacity {
            return Ok(Err(TraceFailure::Gate(GateObservation::LayoutMismatch)));
        }
        // Three slots behind cursor is committed on both rings, and
        // cannot be the first record overwritten by a wrap.
        let anchor_slot = (cursor + self.capacity - 3) % self.capacity;
        let anchor = self.record::<E>(anchor_slot, read, false)?;
        let age = start.wrapping_sub(anchor.tick());
        if anchor.0.contains(&u32::MAX) {
            return Ok(Err(TraceFailure::Gate(GateObservation::Unavailable)));
        }
        if age == 0 || age >= HALF {
            return Ok(Ok(None));
        }
        let mut value = None;
        let mut newer = start;
        for offset in 1 + self.reserved..self.capacity {
            let slot = (cursor + self.capacity - offset) % self.capacity;
            let record = self.record::<E>(slot, read, false)?;
            let repeated = self.record::<E>(slot, read, true)?;
            if record.0.contains(&u32::MAX) || repeated.0.contains(&u32::MAX) {
                return Ok(Err(TraceFailure::Gate(GateObservation::Unavailable)));
            }
            if repeated != record || newer.wrapping_sub(record.tick()) >= HALF {
                return Ok(Ok(None));
            }
            newer = record.tick();
            if let Some(found) = visit(record) {
                value = Some(found);
                break;
            }
        }
        let repeated = self.record::<E>(anchor_slot, read, true)?;
        if repeated.0.contains(&u32::MAX) {
            return Ok(Err(TraceFailure::Gate(GateObservation::Unavailable)));
        }
        if repeated != anchor {
            return Ok(Ok(None));
        }
        let end_cursor = read(self.cursor)?;
        let end = read(self.clock)?;
        if end_cursor == u32::MAX || end == u32::MAX {
            return Ok(Err(TraceFailure::Gate(GateObservation::Unavailable)));
        }
        // The enclosing host clock bracket further limits elapsed time.
        if end_cursor != cursor || end.wrapping_sub(start) >= HALF {
            return Ok(Ok(None));
        }
        Ok(Ok(value))
    }
}

#[inline(never)]
fn command_return<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    sequence: Sequence,
    baseline: u32,
    floor: u32,
) -> Observation<Option<u32>, E> {
    let mut candidate = None;
    let mut ambiguous = false;
    INNER
        .scan(read, |record: Record<3>| {
            let [kind, tick, argument] = record.0;
            // The entire retained suffix is considered, even records
            // after the causal floor. An unmatched newer attempt must
            // not let us select a favorable older return.
            if tick == baseline || baseline.wrapping_sub(tick) < HALF {
                return Some(None);
            }
            if kind & 0xffff != WIFI_CONTEXT {
                return None;
            }
            match kind >> 16 {
                0x5003 => {
                    if candidate.is_some() {
                        ambiguous = true;
                    }
                    candidate = Some((tick, argument));
                }
                0x5002 => {
                    let pending = candidate.take();
                    let unique = !ambiguous;
                    ambiguous = false;
                    if argument == (7 << 16) | u32::from(sequence.get()) {
                        return Some(pending.and_then(|(returned, len)| {
                            (unique
                                && len == 0x0007_0020
                                && strictly_between(tick, baseline, returned)
                                && strictly_between(returned, baseline, floor))
                            .then_some(returned)
                        }));
                    }
                }
                _ => {}
            }
            None
        })
        .map(|result| result.map(Option::flatten))
}

#[inline(never)]
fn dispatcher_return<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    floor: u32,
    now: u32,
) -> Observation<Option<(u32, [u32; 3])>, E> {
    let mut returned = None;
    OUTER
        .scan(read, |record: Record<5>| {
            let [kind, tick, id, argument, enqueued] = record.0;
            if returned.is_none() && floor.wrapping_sub(tick) < HALF {
                return Some(None);
            }
            // A later matching return is enough; its own entry may have
            // preceded the cross-domain floor.
            match kind & 0xffff {
                0x0e03 => {
                    returned = strictly_between(tick, floor, now)
                        .then_some((tick, id, argument, enqueued));
                    if returned.is_none() && floor.wrapping_sub(tick) < HALF {
                        return Some(None);
                    }
                }
                0x0e02 => {
                    if let Some((end, rid, rarg, rtick)) = returned.take()
                        && [id, argument, enqueued] == [rid, rarg, rtick]
                        && end.wrapping_sub(tick) < HALF
                    {
                        return Some(Some((end, [rid, rarg, rtick])));
                    }
                }
                _ => {}
            }
            None
        })
        .map(|result| result.map(Option::flatten))
}

/// Epoch-bound baseline and diagnostic execution return observation.
///
/// Construct immediately before the exact typed HIF publication under
/// the original exclusive command owner. The next accepted transaction
/// must have the same unique host ticket.
#[derive(Debug)]
pub struct ExecutionTrace {
    ticket: Ticket,
    started_ms: u64,
    baseline: Clocks,
    last: Clocks,
    outer_floor: Option<CausalFloor>,
    invalidated: bool,
}

impl PcieGateLayout {
    /// Capture the exact next host ticket and the original trace clocks.
    /// No command is published. Retry a failed capture before publishing.
    ///
    /// # Errors
    /// Checked MMIO error, invalid original owner, trace identity or
    /// recovery state, or an unqualified clock interval.
    pub fn begin_execution<L: Link, E>(
        self,
        transport: &SessionTransport<'_, L>,
        mut read: impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<Result<ExecutionTrace, TraceFailure>, E> {
        let Some(ticket) = transport.next_ticket() else {
            return Ok(Err(TraceFailure::Admission));
        };
        let started_ms = transport.now_ms();
        if let Err(fault) = read_identity(&mut read, false)? {
            return Ok(Err(fault));
        }
        let baseline = Clocks::read(&mut read)?;
        if let Err(fault) = read_identity(&mut read, true)? {
            return Ok(Err(fault));
        }
        let last = Clocks::read(&mut read)?;
        let Some(elapsed) = transport.now_ms().checked_sub(started_ms) else {
            return Ok(Err(TraceFailure::Expired));
        };
        if !baseline.available() || !last.available() {
            return Ok(Err(TraceFailure::Gate(GateObservation::Unavailable)));
        }
        if elapsed > MAX_MS || !last.follows(baseline, elapsed) {
            return Ok(Err(TraceFailure::Expired));
        }
        // The final sample is still strictly before publication.
        Ok(Ok(ExecutionTrace {
            ticket,
            started_ms,
            baseline: last,
            last,
            outer_floor: None,
            invalidated: false,
        }))
    }
}

impl ExecutionTrace {
    /// Observe the original accepted HIF command return followed by a
    /// later committed WIFI dispatcher return. The inner-to-outer clock
    /// read order supplies the causal edge without a frequency ratio.
    ///
    /// The caller retains the original exclusive HIF and recovery
    /// authority, including the latched recovery check around each read
    /// transaction. Discard this observer on any enclosing control
    /// transaction failure. Shared outer-writer serialization is not
    /// established, and the observation does not exclude other producers.
    /// A resume may issue a serialized read-only marker after its HIF
    /// result; do not issue ordinary commands while suspended.
    ///
    /// # Errors
    /// Checked MMIO error or invalid transaction, clock, identity or
    /// recovery evidence. Discard the baseline after any such failure.
    #[inline(never)]
    pub fn observe<L: Link, E>(
        &mut self,
        transport: &SessionTransport<'_, L>,
        owner: &Owner,
        mut read: impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<Result<TraceProgress, TraceFailure>, E> {
        if self.invalidated {
            return Ok(Err(TraceFailure::Admission));
        }
        let result = self.observe_inner(transport, owner, &mut read);
        if !matches!(&result, Ok(Ok(_))) {
            // Once recovery, read failure or invalid identity is seen,
            // no subsequent healthy sample can rehabilitate this epoch
            // baseline.
            self.invalidated = true;
        }
        result
    }

    #[inline(never)]
    fn observe_inner<L: Link, E>(
        &mut self,
        transport: &SessionTransport<'_, L>,
        owner: &Owner,
        read: &mut impl FnMut(u32) -> Result<u32, E>,
    ) -> Observation<TraceProgress, E> {
        let Some(completion) = owner.completion() else {
            return Ok(Err(TraceFailure::Admission));
        };
        if completion.ticket() != self.ticket
            || owner.epoch() != transport.epoch()
            || !transport.is_idle()
        {
            return Ok(Err(TraceFailure::Admission));
        }
        let Some(elapsed) = transport.now_ms().checked_sub(self.started_ms) else {
            return Ok(Err(TraceFailure::Expired));
        };
        if elapsed > MAX_MS {
            return Ok(Err(TraceFailure::Expired));
        }
        if let Err(fault) = read_identity(read, false)? {
            return Ok(Err(fault));
        }
        let floor = Clocks::read(read)?;
        if !floor.available() {
            return Ok(Err(TraceFailure::Gate(GateObservation::Unavailable)));
        }
        if !floor.follows(self.last, elapsed) || !floor.follows(self.baseline, elapsed) {
            return Ok(Err(TraceFailure::Expired));
        }
        let mut candidate_floor = self.outer_floor;
        if candidate_floor.is_none() {
            match command_return(
                read,
                self.ticket.sequence(),
                self.baseline.inner,
                floor.inner,
            )? {
                Ok(Some(command_return)) => {
                    candidate_floor = Some(CausalFloor {
                        command_return,
                        outer: floor.outer,
                    });
                }
                Ok(None) => {}
                Err(fault) => return Ok(Err(fault)),
            }
        }
        let result = if let Some(outer_floor) = candidate_floor {
            let now = read(OUTER_CLOCK)?;
            if now == u32::MAX {
                return Ok(Err(TraceFailure::Gate(GateObservation::Unavailable)));
            }
            match dispatcher_return(read, outer_floor.outer, now)? {
                Ok(Some((dispatcher_return, message))) => {
                    TraceProgress::ReturnObserved(ExecutionReturn {
                        ticket: self.ticket,
                        command_return: outer_floor.command_return,
                        outer_floor: outer_floor.outer,
                        dispatcher_return,
                        message,
                    })
                }
                Ok(None) => TraceProgress::Pending,
                Err(fault) => return Ok(Err(fault)),
            }
        } else {
            TraceProgress::Pending
        };
        if let Err(fault) = read_identity(read, true)? {
            return Ok(Err(fault));
        }
        let last = Clocks::read(read)?;
        let Some(elapsed) = transport.now_ms().checked_sub(self.started_ms) else {
            return Ok(Err(TraceFailure::Expired));
        };
        if !last.available() {
            return Ok(Err(TraceFailure::Gate(GateObservation::Unavailable)));
        }
        if elapsed > MAX_MS
            || !last.follows(floor, elapsed)
            || !last.follows(self.baseline, elapsed)
        {
            return Ok(Err(TraceFailure::Expired));
        }
        self.last = last;
        self.outer_floor = candidate_floor;
        Ok(Ok(result))
    }
}
