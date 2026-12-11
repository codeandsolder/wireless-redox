// SPDX-License-Identifier: GPL-2.0-only
//! Recovered scheduler contexts and per-radio timer heaps.
//!
//! The timer callback queues a pointer to the embedded row event before
//! popping the heap. Heap absence is not an event-producer fence.

use super::{
    Layout, Observation, Publication, TABLE_BASE, TABLE_STRIDE, TableComparison, TableEntry,
    TableSample, guard, table_entry,
};
use crate::twt_dialog::{TABLE_COUNT, TsfBinding};

const CONTEXT_BASE: u32 = TABLE_BASE + 0x320;
const CONTEXT_STRIDE: u32 = 0x80;
const HEAP_BASE: u32 = TABLE_BASE + 0x720;
const HEAP_STRIDE: u32 = 0x208;
const HEAP_COUNT: u32 = 0x200;
const HEAP_CAPACITY: u32 = 32;
const TIMER_OFFSET: u32 = 0x38;

/// Selected original scheduler context words, including opaque state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Context {
    index: u8,
    allocation: [u8; 4],
    selectors: [u8; 4],
    row: u32,
    peer_word: u32,
    identity_word: [u8; 4],
    flow_word: [u8; 4],
}

impl Context {
    /// Actual allocated context identity and reference count.
    #[must_use = "compare the original context allocation and reference identity"]
    pub const fn allocated(self) -> (u8, u8, u8) {
        (self.index, self.allocation[0], self.selectors[2])
    }

    /// Raw row back-pointer; never dereferenced using device-provided data.
    #[must_use = "compare the raw back-pointer without dereferencing device data"]
    pub const fn row_pointer(self) -> u32 {
        self.row
    }

    /// Match the exact active row's context, not merely a valid index.
    #[must_use = "check exact context ownership of the active row"]
    pub fn matches(self, row: TableEntry, index: u8) -> bool {
        let config = row.configuration();
        index < TABLE_COUNT
            && row.index() == index
            && row.valid() == 1
            && self.index == row.bytes()[0x29]
            && self.identity_word[3] == self.index
            && self.allocation[0] == 1
            && self.selectors[2] != 0
            && self.selectors[0] == config.role
            && self.selectors[1] == config.own_mac
            && self.selectors[3] == config.bss
            && self.peer_word.to_le_bytes()[..2] == config.peer.to_le_bytes()
            && self.flow_word[0] == config.flow
            && self.row == TABLE_BASE + u32::from(index) * TABLE_STRIDE
    }
}

/// One matched heap pointer and its original deadline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeapMatch {
    /// Physical radio heap index.
    pub radio: u8,
    /// Position in that binary heap, not a timer lifetime.
    pub position: u8,
    /// Copied deadline; the embedded event has a separately read deadline.
    pub deadline: u64,
}

/// Bounded scan of one radio's heap. Counts and matches are observations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeapScan {
    /// Count before the pointer scan.
    pub before: u32,
    /// Count after the pointer scan.
    pub after: u32,
    /// Positions that pointed at this row's embedded timer.
    pub matches: u32,
    /// First observed matching pointer/deadline, if any.
    pub first: Option<HeapMatch>,
    /// Whether a matching pointer changed when reread after its deadline.
    pub pointer_changed: bool,
    /// A count or pointer returned the unavailable register value.
    pub unavailable: bool,
}

impl HeapScan {
    const fn consistent(self) -> bool {
        self.before <= HEAP_CAPACITY && self.before == self.after && !self.pointer_changed
    }
}

/// The observed timer membership, not timer or RF completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimerPresence {
    /// Neither heap contained the pointer during this bounded scan.
    Absent,
    /// Exactly one pointer was found, with its copied deadline.
    Present(HeapMatch),
    /// Multiple references to the original row timer were observed.
    Multiple,
    /// A count or matching pointer changed during scanning.
    Changing,
    /// A count or pointer returned the unavailable register value.
    Unavailable,
    /// The heap count exceeded its recovered capacity.
    Unsupported,
}

/// One original agreement row, context, and both radio heap scans.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    index: u8,
    radio: Option<u8>,
    row: TableEntry,
    context: Option<Context>,
    heaps: [HeapScan; 2],
}

impl Snapshot {
    /// Complete original row, including its embedded timer.
    #[must_use = "retain the complete original row and timer bytes"]
    pub const fn row(&self) -> &TableEntry {
        &self.row
    }

    /// Selected context, including a stale selector in a vacant row.
    #[must_use = "distinguish absent or stale context selectors from allocated contexts"]
    pub const fn context(&self) -> Option<Context> {
        self.context
    }

    /// Both original radio heaps, even when no pointer matched.
    #[must_use = "inspect both original physical timer heaps"]
    pub const fn heaps(&self) -> &[HeapScan; 2] {
        &self.heaps
    }

    /// Inspect pointer membership without claiming an atomic snapshot.
    #[must_use = "distinguish absent and ambiguous original timer membership"]
    pub fn timer(&self) -> TimerPresence {
        if self.heaps.iter().any(|heap| heap.unavailable) {
            return TimerPresence::Unavailable;
        }
        if self
            .heaps
            .iter()
            .any(|heap| heap.before > HEAP_CAPACITY || heap.after > HEAP_CAPACITY)
        {
            return TimerPresence::Unsupported;
        }
        if self.heaps.iter().any(|heap| !heap.consistent()) {
            return TimerPresence::Changing;
        }
        match self
            .heaps
            .iter()
            .map(|heap| heap.matches.count_ones())
            .sum::<u32>()
        {
            0 => TimerPresence::Absent,
            1 => self
                .heaps
                .iter()
                .find_map(|heap| heap.first)
                .map_or(TimerPresence::Changing, TimerPresence::Present),
            _ => TimerPresence::Multiple,
        }
    }

    /// Whether the original active row and selected allocated context match.
    #[must_use = "verify that an active row matches its allocated context"]
    pub fn context_matches(&self) -> bool {
        self.context
            .is_some_and(|context| context.matches(self.row, self.index))
    }

    /// Raw embedded deadline, kind, and owner back-pointer.
    #[must_use = "retain original timer fields without assuming calibrated clock semantics"]
    pub fn embedded_timer(&self) -> (u64, u32, u32) {
        let (words, _) = self.row.bytes().as_chunks::<4>();
        (
            u64::from(u32::from_le_bytes(words[14]))
                | (u64::from(u32::from_le_bytes(words[15])) << 32),
            u32::from_le_bytes(words[16]),
            u32::from_le_bytes(words[17]),
        )
    }

    /// The heap's copied deadline and embedded timer agree, with the
    /// original active context, row owner pointer and observed event kind.
    ///
    /// The observed heap must agree with the acknowledged BSS radio.
    /// An unresolved radio still exposes raw membership through `timer()`.
    /// Neither this nor repeated agreement establishes actual wakefulness.
    #[must_use = "correlate timer membership to its acknowledged BSS radio"]
    pub fn linked_timer(&self) -> Option<HeapMatch> {
        let TimerPresence::Present(found) = self.timer() else {
            return None;
        };
        let (deadline, kind, owner) = self.embedded_timer();
        (self.context_matches()
            && self.radio == Some(found.radio)
            && found.deadline == deadline
            && matches!(kind, 0 | 1 | 6)
            && owner == TABLE_BASE + u32::from(self.index) * TABLE_STRIDE)
            .then_some(found)
    }
}

/// Caller-owned storage for two complete firmware snapshots.
///
/// Allocate this outside the kernel stack before entering a sleepable
/// Port transaction. A returned sample borrows the storage, preventing
/// another read from replacing its evidence while it is still in use.
#[derive(Debug)]
pub struct Scratch {
    snapshots: [Snapshot; 2],
}

impl Scratch {
    /// Empty storage, not a qualified observation.
    #[must_use = "provide independently owned scratch for the paired observations"]
    pub const fn new() -> Self {
        const EMPTY_HEAP: HeapScan = HeapScan {
            before: 0,
            after: 0,
            matches: 0,
            first: None,
            pointer_changed: false,
            unavailable: false,
        };
        Self {
            snapshots: [Snapshot {
                index: 0,
                radio: None,
                row: TableEntry([0; 80]),
                context: None,
                heaps: [EMPTY_HEAP; 2],
            }; 2],
        }
    }
}

impl Default for Scratch {
    fn default() -> Self {
        Self::new()
    }
}

/// Two bounded scheduler observations of an original global row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sample<'a> {
    binding: TsfBinding,
    index: u8,
    snapshots: &'a [Snapshot; 2],
}

impl Sample<'_> {
    /// Original acknowledged BSS incarnation.
    #[must_use = "retain the BSS identity for both paired scheduler samples"]
    pub const fn binding(&self) -> TsfBinding {
        self.binding
    }

    /// Global row index selected before either read.
    #[must_use = "compare the original global table index"]
    pub const fn index(&self) -> u8 {
        self.index
    }

    /// Both complete observations. No autonomous firmware lock is held.
    #[must_use = "inspect both samples without inferring firmware atomicity"]
    pub const fn snapshots(&self) -> &[Snapshot; 2] {
        self.snapshots
    }

    /// Compare just the copied configuration, using the same table reader.
    #[must_use = "compare the copied table configuration separately from timer membership"]
    pub const fn table(&self) -> TableSample {
        TableSample {
            binding: self.binding,
            index: self.index,
            before: self.snapshots[0].row,
            after: self.snapshots[1].row,
        }
    }
}

/// A scheduler observation requested for an original joined publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublishedSample<'a> {
    publication: Publication,
    sample: Sample<'a>,
}

impl PublishedSample<'_> {
    /// Original joined command; rejoin it at the owner after physical reads.
    #[must_use = "rejoin the original command receipt after reading physical state"]
    pub const fn publication(&self) -> &Publication {
        &self.publication
    }

    /// Raw paired scheduler observations.
    #[must_use = "retain the paired original context and heap observations"]
    pub const fn sample(&self) -> &Sample<'_> {
        &self.sample
    }

    /// Configuration comparison independent of the context/timer state.
    #[must_use = "compare configuration without asserting a timer or producer fence"]
    pub fn compare_table(&self) -> TableComparison {
        self.sample.table().compare(self.publication.record())
    }
}

fn context<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    index: u8,
) -> Result<Option<Context>, E> {
    if index >= TABLE_COUNT {
        return Ok(None);
    }
    let base = CONTEXT_BASE + u32::from(index) * CONTEXT_STRIDE;
    Ok(Some(Context {
        index,
        allocation: read(base + 0x10)?.to_le_bytes(),
        selectors: read(base + 0x14)?.to_le_bytes(),
        row: read(base + 0x68)?,
        peer_word: read(base + 0x74)?,
        identity_word: read(base + 0x78)?.to_le_bytes(),
        flow_word: read(base + 0x7c)?.to_le_bytes(),
    }))
}

fn heap<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    radio: u8,
    pointer: u32,
) -> Result<HeapScan, E> {
    let base = HEAP_BASE + u32::from(radio) * HEAP_STRIDE;
    let before = read(base + HEAP_COUNT)?;
    let mut scan = HeapScan {
        before,
        after: before,
        matches: 0,
        first: None,
        pointer_changed: false,
        unavailable: before == u32::MAX,
    };
    if before > HEAP_CAPACITY {
        return Ok(scan);
    }
    // Read only pointer words for unrelated events. Never dereference a
    // device-supplied pointer; the exact original row address is computed.
    for position in (0..32_u8).take_while(|position| u32::from(*position) < before) {
        let entry = base + u32::from(position) * 16;
        let observed = read(entry + 8)?;
        scan.unavailable |= observed == u32::MAX;
        if observed != pointer {
            continue;
        }
        scan.matches |= 1 << position;
        if scan.first.is_none() {
            let lo = u64::from(read(entry)?);
            let hi = u64::from(read(entry + 4)?);
            scan.first = Some(HeapMatch {
                radio,
                position,
                deadline: lo | (hi << 32),
            });
        }
        let observed = read(entry + 8)?;
        scan.unavailable |= observed == u32::MAX;
        scan.pointer_changed |= observed != pointer;
    }
    scan.after = read(base + HEAP_COUNT)?;
    scan.unavailable |= scan.after == u32::MAX;
    Ok(scan)
}

#[inline(never)]
fn snapshot<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    index: u8,
    radio: Option<u8>,
) -> Result<Snapshot, E> {
    let row = table_entry(read, index)?;
    let context = context(read, row.bytes()[0x29])?;
    let pointer = TABLE_BASE + u32::from(index) * TABLE_STRIDE + TIMER_OFFSET;
    Ok(Snapshot {
        index,
        radio,
        row,
        context,
        heaps: [heap(read, 0, pointer)?, heap(read, 1, pointer)?],
    })
}

impl Layout {
    /// Observe the original row, selected context and both timer heaps.
    ///
    /// The caller serializes the original station and each MMIO access;
    /// each heap scan reads at most its 32 qualified pointer positions.
    /// No autonomous firmware lock or callback fence is acquired.
    /// # Errors
    /// A physical register read failed.
    pub fn observe_scheduler<E>(
        self,
        binding: TsfBinding,
        index: u8,
        scratch: &mut Scratch,
        mut read: impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<Observation<Sample<'_>>, E> {
        if binding.interface.epoch != self.0 {
            return Ok(Observation::ForeignEpoch);
        }
        if index >= TABLE_COUNT {
            return Ok(Observation::InvalidIndex);
        }
        if let Some(failure) = guard(&mut read)? {
            return Ok(failure);
        }
        for entry in &mut scratch.snapshots {
            *entry = snapshot(&mut read, index, binding.radio)?;
        }
        let snapshots = &scratch.snapshots;
        if let Some(failure) = guard(&mut read)? {
            return Ok(failure);
        }
        if snapshots
            .iter()
            .any(|snapshot| snapshot.row.bytes() == &[u8::MAX; 80])
        {
            return Ok(Observation::Unavailable);
        }
        Ok(Observation::Sample(Sample {
            binding,
            index,
            snapshots,
        }))
    }

    /// Observe scheduler state for the original joined publication.
    /// # Errors
    /// A physical register read failed.
    pub fn observe_published_scheduler<'a, E>(
        self,
        publication: &Publication,
        scratch: &'a mut Scratch,
        read: impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<Observation<PublishedSample<'a>>, E> {
        self.observe_scheduler(
            publication.binding(),
            publication.record().bytes()[8],
            scratch,
            read,
        )
        .map(|result| {
            result.map(|sample| PublishedSample {
                publication: *publication,
                sample,
            })
        })
    }
}
