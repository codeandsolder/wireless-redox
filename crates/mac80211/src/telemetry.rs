// SPDX-License-Identifier: GPL-2.0-only
//! Bounded per-producer flight recorder. Records describe observations, never
//! authorize DMA, release a packet owner, or substitute for actual TX status.
//!
//! Allocate one arena per serialized producer (e.g. NAPI instance or TX
//! queue). Export under that producer's existing serialization, in bounded
//! chunks. No shared counter, allocator, clock read or lock is on this path.
//! Use unique stream and device epochs across restart; hardware indices alone
//! are not identities. Clock ticks are extended by their original producer.

mod wire;

use crate::{tx_scheduler::Ac, wide_math};
use core::{
    mem::size_of,
    num::{NonZeroU16, NonZeroU64, NonZeroU128},
    ops::DerefMut,
};

/// Number of 64-bit words in the explicit little-endian export format.
pub const WORDS: usize = 16;

/// Fixed size of one canonical little-endian export frame.
pub const ENCODED_LEN: usize = WORDS * size_of::<u64>();

/// Original device and radio lifetimes, plus optional interface/link/peer.
/// All supplied identifiers denote incarnations, not recycled numeric slots.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Scope {
    /// Device incarnation, including reset epoch.
    pub device: NonZeroU64,
    /// Physical radio incarnation within the device.
    pub radio: NonZeroU64,
    /// Wireless interface incarnation, if known.
    pub interface: Option<NonZeroU64>,
    /// Actual selected link incarnation (including legacy link), if known.
    pub link: Option<NonZeroU64>,
    /// Original peer incarnation, if applicable.
    pub peer: Option<NonZeroU64>,
}

impl Scope {
    /// Remove peer identity for aggregate per-link statistics.
    #[must_use = "use the peer-independent link identity"]
    pub const fn per_link(self) -> Self {
        Self { peer: None, ..self }
    }
}

/// A clock identity and tick rate. Distinct clocks are never directly
/// subtracted, even when both nominally run at the same frequency.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Clock {
    /// Unique clock incarnation, including firmware reset/wrap-extension epoch.
    pub domain: NonZeroU64,
    /// Ticks per second.
    pub hz: NonZeroU64,
}

/// Original sampled timestamp in its own clock domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stamp {
    /// Clock used by the original observation.
    pub clock: Clock,
    /// Extended monotonic ticks; unsigned wrap is supported for local deltas.
    pub ticks: u64,
}

impl Stamp {
    /// Nanoseconds elapsed since an earlier sample in the exact same clock.
    /// Ambiguous half-range intervals and overflowing results are rejected.
    #[must_use = "use the qualified elapsed time, not raw ticks"]
    pub fn elapsed_ns(self, earlier: Self) -> Option<u64> {
        if self.clock != earlier.clock {
            return None;
        }
        let ticks = self.ticks.wrapping_sub(earlier.ticks);
        if ticks >= 1_u64 << 63 {
            return None;
        }
        u64::try_from(wide_math::div(
            u128::from(ticks) * 1_000_000_000,
            NonZeroU128::from(self.clock.hz),
        ))
        .ok()
    }
}

/// Original ownership unit. Aggregate observations are never counted as
/// additional packet goodput when member packet observations also exist.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Unit {
    /// One original payload owner, not a segment or descriptor.
    Packet,
    /// Aggregate with independent lifecycle evidence.
    Aggregate,
}

/// A unique ownership identity within a device/radio epoch.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Owner {
    /// Original submission incarnation, never a descriptor or token number.
    pub id: NonZeroU64,
    /// Ownership granularity.
    pub unit: Unit,
}

/// Terminal status is independent of both descriptor and token release.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Actual acknowledged transmission.
    Acked,
    /// Actual non-acknowledged terminal result.
    Failed,
    /// Terminal ownership returned without qualified ACK evidence.
    Unknown,
    /// Ownership reclaimed after a real producer fence.
    Fenced,
}

/// Distinct completion evidence, including anonymous reports with no
/// qualified original packet identity.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Stage {
    /// Descriptor consumption.
    Dma,
    /// Firmware token release.
    Token,
    /// Terminal owner retirement (not a token or descriptor release).
    Terminal,
}

/// Independent occupancy domain; counts in different domains are not additive.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Queue {
    /// Software TXQ packets.
    Txq,
    /// DMA descriptors.
    Dma,
    /// Firmware-owned tokens.
    Token,
    /// Posted RX buffers.
    RxPosted,
    /// Pending RX completions.
    RxPending,
}

/// Source of an activity or power-state observation.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Activity {
    /// Scan request (state 1) or actual completion (state 0).
    /// Completion detail 0 means success, nonzero means abort/failure.
    Scan,
    /// Runtime PM awake/asleep.
    RuntimePm,
    /// Firmware awake/deep sleep.
    FirmwarePm,
    /// Link residency/absence (not inferred RF traffic).
    Residency,
    /// `PCIe` power-state observation.
    Pcie,
    /// IEEE peer power save.
    PeerPs,
    /// Explicit goodput measurement window: state 1 opens, state 0 closes.
    /// Use a fresh nonzero window ID and the same scope/clock at both edges.
    /// A radio-wide window omits interface/link/peer; narrower windows may
    /// qualify interface and link but must omit peer.
    Measurement,
}

/// Bounded original dictionary record, not a measured service metric.
/// Catalog numbers identify exact independently qualified firmware schemas.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FirmwareDiagnostic {
    catalog: NonZeroU16,
    identifier: u16,
    metadata: u16,
    timestamp_bits: u8,
    count: u8,
    raw_timestamp: u64,
    arguments: [u32; 6],
}

impl FirmwareDiagnostic {
    /// Preserve the source-defined metadata and raw timestamp without
    /// asserting clock units. At most six original 32-bit argument words.
    ///
    /// # Errors
    /// Invalid timestamp width, timestamp exceeding that width or too many arguments.
    pub fn new(
        catalog: NonZeroU16,
        identifier: u16,
        metadata: u16,
        timestamp_bits: u8,
        raw_timestamp: u64,
        arguments: &[u32],
    ) -> Result<Self, Error> {
        if timestamp_bits == 0
            || timestamp_bits > 64
            || raw_timestamp
                .checked_shr(u32::from(timestamp_bits))
                .is_some_and(|high| high != 0)
        {
            return Err(Error::Encoding);
        }
        let mut words = [0; 6];
        words
            .get_mut(..arguments.len())
            .ok_or(Error::Encoding)?
            .copy_from_slice(arguments);
        Ok(Self {
            catalog,
            identifier,
            metadata,
            timestamp_bits,
            count: u8::try_from(arguments.len()).map_err(|_| Error::Encoding)?,
            raw_timestamp,
            arguments: words,
        })
    }

    /// Exact schema, identifier and source-defined metadata.
    #[must_use = "select the exact diagnostic schema"]
    pub const fn identity(self) -> (NonZeroU16, u16, u16) {
        (self.catalog, self.identifier, self.metadata)
    }

    /// Original timestamp width and raw value, not a host clock.
    #[must_use = "retain the original timestamp domain"]
    pub const fn timestamp(self) -> (u8, u64) {
        (self.timestamp_bits, self.raw_timestamp)
    }

    /// Exact declared argument words; padding is not an argument.
    #[must_use = "decode only original arguments"]
    pub fn arguments(&self) -> &[u32] {
        &self.arguments[..usize::from(self.count)]
    }
}

/// A diagnostic capture discontinuity, distinct from an asserted count of
/// dropped firmware or host records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiagnosticGap {
    /// Original diagnostic framing could not be decoded.
    Framing,
    /// Firmware dictionary version was missing or contradictory.
    Version,
    /// A recognized message failed its exact argument or identity contract.
    Observation,
}

/// One typed original observation. The producer supplies actual evidence;
/// there is deliberately no function that infers terminal status from DMA.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    /// Original qualified firmware dictionary record, never measured airtime.
    FirmwareDiagnostic(FirmwareDiagnostic),
    /// Original firmware drop-count word, even if a batch has no selected messages.
    FirmwareDiagnosticBatch {
        /// Exact independently qualified diagnostic catalog.
        catalog: NonZeroU16,
        /// Original firmware report, independent of host recorder loss.
        dropped: u32,
    },
    /// Rejected diagnostic evidence in this exact producer stream.
    FirmwareDiagnosticGap {
        /// Independently qualified image catalog.
        catalog: NonZeroU16,
        /// Why the original observation could not be admitted.
        reason: DiagnosticGap,
    },
    /// Accepted submission of an original owner.
    Submit {
        /// Exact owner.
        owner: Owner,
        /// Original payload bytes, excluding descriptor/header overhead.
        bytes: u32,
        /// Number of submitted descriptors, when known.
        descriptors: Option<u32>,
    },
    /// Descriptor consumption; may occur more than once for an owner.
    DmaComplete {
        /// Exact owner.
        owner: Owner,
        /// Number of descriptors actually consumed.
        count: u32,
    },
    /// Firmware token release; independent of descriptor and terminal status.
    TokenFree {
        /// Exact owner.
        owner: Owner,
        /// Number of tokens actually released.
        count: u32,
    },
    /// Original owner retired, with independent optional air evidence.
    Terminal {
        /// Exact original owner.
        owner: Owner,
        /// Qualified terminal outcome.
        outcome: Outcome,
        /// Actual acknowledged payload bytes; None is unknown, not zero.
        acked_bytes: Option<u32>,
        /// Actual reported airtime including retries, if known.
        airtime_us: Option<u32>,
    },
    /// A reported completion batch without exact original owner identities.
    /// Useful for cadence and counts, never for per-packet correlation or
    /// goodput. Keep separate from owner-qualified stage measurements.
    CompletionBatch {
        /// Observed completion stage.
        stage: Stage,
        /// Original producer identifier, possibly a raw hardware index.
        id: u64,
        /// Reported number of units.
        count: u32,
        /// Original status/detail word.
        detail: u32,
    },
    /// Unique delivered RX payload (after reorder/duplicate suppression).
    RxDelivered {
        /// Delivered payload bytes.
        bytes: u32,
    },
    /// IRQ occurrence from the actual interrupt producer.
    Irq {
        /// Original vector/queue identity within the radio.
        vector: u32,
        /// Observed interrupt cause bitmap.
        cause: u64,
    },
    /// Completed NAPI poll.
    Poll {
        /// Original poll instance.
        queue: u32,
        /// Actual completed work.
        work: u32,
        /// Poll budget.
        budget: u32,
        /// Actual elapsed poll duration, when sampled by its producer.
        duration_ns: Option<u64>,
    },
    /// Actual occupancy snapshot, not an inferred packet count.
    Occupancy {
        /// Independent resource domain.
        queue: Queue,
        /// Queue/ring identity.
        id: u32,
        /// Occupied units.
        used: u32,
        /// Allocated capacity, if known.
        capacity: Option<u32>,
    },
    /// AQL and measured airtime snapshot for the original scope/AC.
    Airtime {
        /// Original scheduler access category.
        ac: Ac,
        /// Estimated pending airtime in microseconds.
        pending_us: u64,
        /// Cumulative measured TX airtime.
        tx_us: u64,
        /// Cumulative measured RX airtime.
        rx_us: u64,
    },
    /// State transition; original numeric state/reason is not interpreted as
    /// active traffic. For residency, state 0=absent, 1=present.
    State {
        /// Observed activity domain.
        activity: Activity,
        /// Original operation/producer identity (scan cookie, BSS ID, etc.).
        id: u64,
        /// Observed state.
        state: u32,
        /// Original reason/detail, not a synthetic interpretation.
        detail: u32,
    },
    /// A clock correlation sample. The record's timestamp and this other
    /// timestamp are an explicitly sampled pair, with measurement uncertainty.
    Correlation {
        /// Other clock sample.
        other: Stamp,
        /// Bound on pair-sampling uncertainty in nanoseconds.
        uncertainty_ns: u64,
    },
}

/// Input observation, before assigning a per-producer sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sample {
    /// Original clock sample.
    pub at: Stamp,
    /// Original ownership scope.
    pub scope: Scope,
    /// Actual observed event.
    pub event: Event,
}

/// One record with a never-reused per-producer sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record {
    /// Unique producer incarnation.
    pub stream: NonZeroU64,
    /// Sequence starts at one, never wraps.
    pub sequence: NonZeroU64,
    /// Original sample.
    pub sample: Sample,
}

/// Recorder construction or recording failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Empty or nonempty supplied arena.
    Storage,
    /// Sequence space exhausted; allocate a new stream incarnation.
    Exhausted,
    /// Invalid or noncanonical export record.
    Encoding,
}

/// Loss and retention snapshot. The export should retain this alongside
/// drained records to identify loss even if no subsequent record survives.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stats {
    /// Total successfully recorded events.
    pub recorded: u64,
    /// Oldest events overwritten before export.
    pub overwritten: u64,
    /// Events removed by the export consumer.
    pub drained: u64,
    /// Events still retained.
    pub retained: usize,
}

impl Stats {
    /// Whether the original recorder accounting balances.
    #[must_use = "reject impossible recorder accounting"]
    pub fn consistent(self) -> bool {
        u64::try_from(self.retained).is_ok_and(|retained| {
            self.overwritten
                .checked_add(self.drained)
                .and_then(|n| n.checked_add(retained))
                == Some(self.recorded)
        })
    }
}

/// One explicit export frame, including a loss snapshot even when no
/// observations survive. A zero sequence word is reserved for snapshots.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Export {
    /// Original retained observation.
    Record(Record),
    /// Original per-stream recorder accounting.
    Snapshot {
        /// Unique stream incarnation.
        stream: NonZeroU64,
        /// Recorder loss and retention counts.
        stats: Stats,
    },
}

/// O(1) bounded overwrite-oldest recorder owning the caller's arena.
/// Each producer owns a separate instance; export uses existing serialization.
#[derive(Debug)]
pub struct Recorder<S> {
    stream: NonZeroU64,
    slots: S,
    head: usize,
    len: usize,
    recorded: u64,
    overwritten: u64,
    drained: u64,
}

impl<S: DerefMut<Target = [Option<Record>]>> Recorder<S> {
    /// Own empty storage. Returns the original arena on rejection.
    ///
    /// # Errors
    /// Empty arena or existing records.
    pub fn new(stream: NonZeroU64, slots: S) -> Result<Self, (Error, S)> {
        if slots.is_empty() || slots.iter().any(Option::is_some) {
            return Err((Error::Storage, slots));
        }
        Ok(Self {
            stream,
            slots,
            head: 0,
            len: 0,
            recorded: 0,
            overwritten: 0,
            drained: 0,
        })
    }

    /// Append without allocation, clock reads, global locks or payload copies.
    /// Overwrite exactly one oldest retained record if full.
    ///
    /// # Errors
    /// Sequence exhaustion.
    pub fn record(&mut self, sample: Sample) -> Result<NonZeroU64, Error> {
        let sequence = self
            .recorded
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        let slots = &mut *self.slots;
        let capacity = slots.len();
        let index = if self.len == capacity {
            let index = self.head;
            self.head = if index + 1 == capacity { 0 } else { index + 1 };
            self.overwritten += 1;
            index
        } else {
            let remaining = capacity - self.head;
            let index = if self.len >= remaining {
                self.len - remaining
            } else {
                self.head + self.len
            };
            self.len += 1;
            index
        };
        slots[index] = Some(Record {
            stream: self.stream,
            sequence,
            sample,
        });
        self.recorded = sequence.get();
        Ok(sequence)
    }

    /// Remove the oldest surviving record for export.
    #[must_use = "export the removed observation or account for its loss"]
    pub fn pop(&mut self) -> Option<Record> {
        if self.len == 0 {
            return None;
        }
        let slots = &mut *self.slots;
        let index = self.head;
        self.head = if index + 1 == slots.len() {
            0
        } else {
            index + 1
        };
        self.len -= 1;
        self.drained += 1;
        slots[index].take()
    }

    /// Original per-producer loss and retention accounting.
    #[must_use = "export recorder loss and retention accounting"]
    pub const fn stats(&self) -> Stats {
        Stats {
            recorded: self.recorded,
            overwritten: self.overwritten,
            drained: self.drained,
            retained: self.len,
        }
    }

    /// Prepare a loss snapshot for the same export stream.
    #[must_use = "export the snapshot alongside drained observations"]
    pub const fn snapshot(&self) -> Export {
        Export::Snapshot {
            stream: self.stream,
            stats: self.stats(),
        }
    }

    /// Recover original arena only after draining all retained observations.
    ///
    /// # Errors
    /// Returns the original recorder if still retaining observations.
    pub fn into_empty(self) -> Result<S, Self> {
        if self.len == 0 {
            Ok(self.slots)
        } else {
            Err(self)
        }
    }
}
