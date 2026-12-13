// SPDX-License-Identifier: GPL-2.0-only
//! REO command/status correlation and queue retirement ownership.
//!
//! The command number is fixed to the ring slot plus one. Descriptor
//! consumption alone does not release that number for a new command.
//! Queue retirement is by allocation identity, not peer/TID or DMA address.
//! Semantics follow Wave 7 patches 744, 745, 746, 748 and 765.

use core::num::{NonZeroU16, NonZeroU64};
use core::{marker::PhantomData, mem::ManuallyDrop};

use wireless_mac80211::rx_ba::Agreement;

use crate::srng::{self, Slot, Source, SourceIo};
use crate::transport::BootIdentity;

mod recovery;
mod retirement;
pub use recovery::RecoveryAbort;
pub use retirement::{
    CacheAdvanceError, CacheAttempt, CacheFlush, CacheProbe, CacheProgress, CacheRestore,
    MemberResult, ProbeFailure, ProbeProgress, RestoreProgress,
};

/// Command family used to correlate the expected status descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// Query queue statistics.
    QueueStats,
    /// Flush a cached queue descriptor.
    FlushCache,
    /// Update a queue descriptor.
    UpdateQueue,
    /// Unblock the entire cache (not an individual block resource).
    UnblockEntireCache,
}

impl Kind {
    /// Wi-Fi 7 HAL status TLV tags.
    #[must_use = "match the status tag before transferring its owner"]
    pub const fn status_tag(self) -> u16 {
        match self {
            Self::QueueStats => 285,
            Self::FlushCache => 287,
            Self::UpdateQueue => 172,
            Self::UnblockEntireCache => 288,
        }
    }

    const fn from_tag(tag: u16) -> Option<Self> {
        match tag {
            285 => Some(Self::QueueStats),
            287 => Some(Self::FlushCache),
            172 => Some(Self::UpdateQueue),
            288 => Some(Self::UnblockEntireCache),
            _ => None,
        }
    }
}

/// REO command, queue ownership or status validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid pending command table geometry.
    InvalidTable,
    /// No free command ring slot.
    RingFull,
    /// Pending command still owns the selected slot.
    SlotBusy,
    /// Unrecognized status TLV tag.
    InvalidStatusTag(u16),
    /// Incomplete status descriptor.
    TruncatedStatus,
    /// Invalid command number in the status.
    InvalidCommandNumber,
    /// Status belongs to a different device boot.
    WrongBoot,
    /// No corresponding pending command.
    UnmatchedStatus,
    /// Status refers to a command not yet published.
    UnpublishedStatus,
    /// Invalid queue allocation geometry.
    InvalidAllocation,
    /// Operation is not permitted in the current queue state.
    WrongState,
    /// Completion ticket does not match the outstanding attempt.
    WrongTicket,
    /// Queue operation attempt identity exhausted.
    AttemptExhausted,
    /// Original cache retirement deadline elapsed.
    RetirementTimeout,
    /// Entire-cache command returned an unsuccessful terminal status.
    CacheFlushFailed,
    /// Whole-cache unblock returned an unsuccessful terminal status.
    CacheUnblockFailed,
    /// Original physical cache block or address-resource state changed.
    CacheBlockChanged,
    /// Source ring cursor or geometry failure.
    Ring(srng::Error),
}

impl From<srng::Error> for Error {
    fn from(error: srng::Error) -> Self {
        Self::Ring(error)
    }
}

/// The uniform command header is encoded separately from the command body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommandHeader {
    /// Nonzero command number echoed by hardware.
    pub number: NonZeroU16,
    /// Whether a status descriptor is requested.
    pub status_required: bool,
}

impl CommandHeader {
    /// Encode the command number and status request into the wire header.
    #[must_use = "write the command number and status request into the descriptor"]
    pub const fn encode(self) -> [u8; 4] {
        ((self.number.get() as u32) | ((self.status_required as u32) << 16)).to_le_bytes()
    }
}

/// Hardware result of a command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Command completed successfully.
    Success,
    /// Command was blocked.
    Blocked,
    /// Command failed.
    Failed,
    /// Hardware resource blockage prevented execution.
    ResourceBlocked,
    /// Host canceled the original ticket after same-boot UMAC reconstruction.
    /// Never decoded from a hardware status descriptor.
    Drained,
}

/// Read-only activity counters from the Wi-Fi 7 queue statistics status.
///
/// Times are raw device clock ticks; no host clock conversion is implied.
/// The BAR counter is eight bits and must not be used as an unbounded total.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Statistics {
    /// Last MPDU arrival timestamp.
    pub last_enqueue: u32,
    /// Last MPDU forwarding timestamp (not evidence of a new reception).
    pub last_dequeue: u32,
    /// Number of processed MPDUs.
    pub mpdus: u32,
    /// Number of processed MSDUs.
    pub msdus: u32,
    /// Number of received BAR frames, modulo the hardware field width.
    pub bars: u8,
    /// Number of detected duplicates.
    pub duplicates: u16,
    /// Number of MPDUs currently held in the queue.
    pub buffered_mpdus: u8,
    /// Number of MPDUs arriving after the window already advanced.
    pub late_mpdus: u16,
}

impl Statistics {
    fn parse(payload: &[u8]) -> Result<Self, Error> {
        let read = |offset: usize| {
            let word = payload
                .get(offset..offset + 4)
                .and_then(|bytes| bytes.first_chunk::<4>())
                .ok_or(Error::TruncatedStatus)?;
            Ok::<_, Error>(u32::from_le_bytes(*word))
        };
        // Full packed wifi7/hal_desc.h hal_reo_get_queue_stats_status.
        if payload.len() < 104 {
            return Err(Error::TruncatedStatus);
        }
        let info1 = read(72)?.to_le_bytes();
        let info2 = read(76)?.to_le_bytes();
        let info3 = read(80)?.to_le_bytes();
        let info4 = read(96)?.to_le_bytes();
        Ok(Self {
            last_enqueue: read(28)?,
            last_dequeue: read(32)?,
            mpdus: read(84)?,
            msdus: read(88)?,
            bars: info3[3],
            duplicates: u16::from_le_bytes([info2[2], info2[3]]),
            buffered_mpdus: info1[0] & 0x7f,
            late_mpdus: u16::from_le_bytes([info4[0], info4[1]]) & 0x0fff,
        })
    }
}

/// Original cache-command status detail, distinct from the normalized
/// outcome. The common execution result can report success even when
/// the blocking resource or cache controller reports an error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CacheStatusDetail {
    /// Original uniform execution result.
    pub execution: Outcome,
    /// Unmodified command-specific status word at payload offset 8.
    pub word: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StatusDetail {
    None,
    Statistics(Statistics),
    Cache(CacheStatusDetail),
}

/// Read-only activity counters from the Wi-Fi 7 queue statistics status.
///
/// Times are raw device clock ticks; no host clock conversion is implied.
/// The BAR counter is eight bits and must not be used as an unbounded total.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Statistics {
    /// Last MPDU arrival timestamp.
    pub last_enqueue: u32,
    /// Last MPDU forwarding timestamp (not evidence of a new reception).
    pub last_dequeue: u32,
    /// Number of processed MPDUs.
    pub mpdus: u32,
    /// Number of processed MSDUs.
    pub msdus: u32,
    /// Number of received BAR frames, modulo the hardware field width.
    pub bars: u8,
    /// Number of detected duplicates.
    pub duplicates: u16,
    /// Number of MPDUs currently held in the queue.
    pub buffered_mpdus: u8,
    /// Number of MPDUs arriving after the window already advanced.
    pub late_mpdus: u16,
}

impl Statistics {
    fn parse(payload: &[u8]) -> Result<Self, Error> {
        let read = |offset: usize| {
            let word = payload
                .get(offset..offset + 4)
                .and_then(|bytes| bytes.first_chunk::<4>())
                .ok_or(Error::TruncatedStatus)?;
            Ok::<_, Error>(u32::from_le_bytes(*word))
        };
        // Full packed wifi7/hal_desc.h hal_reo_get_queue_stats_status.
        if payload.len() < 104 {
            return Err(Error::TruncatedStatus);
        }
        let info1 = read(72)?.to_le_bytes();
        let info2 = read(76)?.to_le_bytes();
        let info3 = read(80)?.to_le_bytes();
        let info4 = read(96)?.to_le_bytes();
        Ok(Self {
            last_enqueue: read(28)?,
            last_dequeue: read(32)?,
            mpdus: read(84)?,
            msdus: read(88)?,
            bars: info3[3],
            duplicates: u16::from_le_bytes([info2[2], info2[3]]),
            buffered_mpdus: info1[0] & 0x7f,
            late_mpdus: u16::from_le_bytes([info4[0], info4[1]]) & 0x0fff,
        })
    }
}

/// A status decoded from the payload of a Wi-Fi 7 HAL status TLV.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Status {
    number: NonZeroU16,
    kind: Kind,
    outcome: Outcome,
    execution_us: u16,
    timestamp: u32,
    detail: StatusDetail,
}

impl Status {
    /// Parse the uniform header and any status-specific failure indicators.
    ///
    /// # Errors
    /// Rejects unknown tags, zero command numbers and truncated payloads.
    /// The HAL TLV decoder must separately validate the descriptor extent.
    pub fn parse(tag: u16, payload: &[u8]) -> Result<Self, Error> {
        let kind = Kind::from_tag(tag).ok_or(Error::InvalidStatusTag(tag))?;
        let (header, rest) = payload
            .split_first_chunk::<8>()
            .ok_or(Error::TruncatedStatus)?;
        let [n0, n1, t0, t1, s0, s1, s2, s3] = *header;
        let number =
            NonZeroU16::new(u16::from_le_bytes([n0, n1])).ok_or(Error::InvalidCommandNumber)?;
        let info = u16::from_le_bytes([t0, t1]);
        let execution_us = info & 0x03ff;
        let execution = match (info >> 10) & 3 {
            0 => Outcome::Success,
            1 => Outcome::Blocked,
            2 => Outcome::Failed,
            _ => Outcome::ResourceBlocked,
        };
        let mut outcome = execution;
        let detail = match kind {
            Kind::FlushCache | Kind::UnblockEntireCache => {
                let word =
                    u32::from_le_bytes(*rest.first_chunk::<4>().ok_or(Error::TruncatedStatus)?);
                // Both exact generated layouts have a uniform result
                // plus a separate resource/controller error. Whole-cache
                // unblock must also echo subtype 1.
                let failed = if kind == Kind::FlushCache {
                    word & 0x0003_0001 != 0
                } else {
                    word & 3 != 2
                };
                if outcome == Outcome::Success && failed {
                    outcome = Outcome::Failed;
                }
                StatusDetail::Cache(CacheStatusDetail { execution, word })
            }
            Kind::QueueStats => {
                let stats = Statistics::parse(payload)?;
                if outcome == Outcome::Success {
                    StatusDetail::Statistics(stats)
                } else {
                    StatusDetail::None
                }
            }
            Kind::UpdateQueue => StatusDetail::None,
        };
        Ok(Self {
            number,
            kind,
            outcome,
            execution_us,
            timestamp: u32::from_le_bytes([s0, s1, s2, s3]),
            detail,
        })
    }

    /// Command number echoed by hardware.
    #[must_use = "the number identifies the outstanding command slot"]
    pub const fn number(self) -> NonZeroU16 {
        self.number
    }

    /// Command family identified by the status tag.
    #[must_use = "correlate the status with its expected command kind"]
    pub const fn kind(self) -> Kind {
        self.kind
    }

    /// Decoded hardware outcome.
    #[must_use = "queue ownership advances only on a successful outcome"]
    pub const fn outcome(self) -> Outcome {
        self.outcome
    }

    /// Reported execution time in microseconds.
    #[must_use = "the execution time excludes command queueing delay"]
    pub const fn execution_us(self) -> u16 {
        self.execution_us
    }

    /// A successful queue statistics response, never a failed command.
    #[must_use = "consume the original REO statistics"]
    pub const fn statistics(self) -> Option<Statistics> {
        match self.detail {
            StatusDetail::Statistics(stats) => Some(stats),
            _ => None,
        }
    }

    /// Original cache detail even for a failed command. No fields are
    /// manufactured from the normalized outcome.
    #[must_use = "distinguish the raw uniform and cache-specific results"]
    pub const fn cache_detail(self) -> Option<CacheStatusDetail> {
        match self.detail {
            StatusDetail::Cache(detail) => Some(detail),
            _ => None,
        }
    }

    /// Raw hardware completion timestamp.
    #[must_use = "the timestamp is in the device clock domain"]
    pub const fn timestamp(self) -> u32 {
        self.timestamp
    }
}

#[derive(Debug)]
enum StatusOwner<T> {
    Prepared(T),
    Published(ManuallyDrop<T>),
}

impl<T> StatusOwner<T> {
    const fn published(&self) -> bool {
        matches!(self, Self::Published(_))
    }

    fn publish(self) -> Self {
        match self {
            Self::Prepared(owner) => Self::Published(ManuallyDrop::new(owner)),
            Self::Published(_) => self,
        }
    }

    fn into_owner(self) -> T {
        match self {
            Self::Prepared(owner) => owner,
            Self::Published(owner) => ManuallyDrop::into_inner(owner),
        }
    }
}

/// Pending storage is supplied by the owning device, not allocated per command.
/// Published status owners cannot drop implicitly before terminal status or
/// a complete group quiescence proof.
#[derive(Debug)]
pub struct Pending<T> {
    kind: Kind,
    owner: StatusOwner<T>,
    submitted_ns: u64,
    retirement_observed: bool,
}

/// Failure while preparing a command.
#[derive(Debug)]
pub enum StageFailure<E> {
    /// Invalid command ownership or ring state.
    State(Error),
    /// Descriptor encoding failed.
    Encode(E),
}

/// Unsuccessful staging returns the original status owner.
#[derive(Debug)]
pub struct StageError<E, T> {
    /// Reason the command could not be staged.
    pub reason: StageFailure<E>,
    /// Original owner when it can be returned.
    pub owner: Option<T>,
}

/// Completion transfers the owner for processing outside the ring lock.
#[derive(Debug)]
pub struct Completion<T> {
    /// Original owner associated with the completed command.
    pub owner: T,
    /// Decoded hardware status.
    pub status: Status,
    /// Host submission timestamp in nanoseconds.
    pub submitted_ns: u64,
}

/// A command retired without a correlated successful terminal status.
#[derive(Debug)]
pub struct Aborted<T> {
    /// Original command family.
    pub kind: Kind,
    /// Host submission timestamp in nanoseconds.
    pub submitted_ns: u64,
    /// Whether the command was made visible to hardware.
    pub published: bool,
    /// Original command owner recovered after quiescence.
    pub owner: T,
}

/// Source command ring and fixed, per-slot status owners.
///
/// The caller serializes submission and status consumption on the same
/// lock. Publication marks every pending entry before ringing the doorbell.
#[derive(Debug)]
pub struct CommandRing<B, T, S> {
    boot: BootIdentity,
    source: Source<B>,
    pending: S,
    retirement: retirement::State,
    recovery: recovery::State,
    owner: PhantomData<T>,
}

/// Stable exclusive command-status storage, borrowed or owned.
pub trait PendingStorage<T>: AsRef<[Option<Pending<T>>]> + AsMut<[Option<Pending<T>>]> {}

impl<T, S: AsRef<[Option<Pending<T>>]> + AsMut<[Option<Pending<T>>]>> PendingStorage<T> for S {}

impl<B: SourceIo, T, S: PendingStorage<T>> CommandRing<B, T, S> {
    /// Bind an empty pending table to a freshly initialized source ring.
    ///
    /// # Errors
    /// Every descriptor needs exactly one table entry and a nonzero u16
    /// command number; all entries must initially be vacant. Failure leaves
    /// the original source ring and storage in the input slot.
    pub fn new(boot: BootIdentity, input: &mut Option<(Source<B>, S)>) -> Result<Self, Error> {
        let (source, storage) = input.as_ref().ok_or(Error::InvalidTable)?;
        let pending = storage.as_ref();
        if u32::try_from(pending.len()).ok() != Some(source.geometry().entries())
            || pending.len() > usize::from(u16::MAX)
            || source.free() != source.geometry().capacity()
            || source.staged() != 0
            || pending.iter().any(Option::is_some)
        {
            return Err(Error::InvalidTable);
        }
        let (source, pending) = input.take().ok_or(Error::InvalidTable)?;
        Ok(Self {
            boot,
            source,
            pending,
            retirement: retirement::State::default(),
            recovery: recovery::State::Live(None),
            owner: PhantomData,
        })
    }

    /// Reclaim descriptor space, not status owners.
    ///
    /// # Errors
    /// Rejects a corrupt or impossible hardware pointer.
    pub fn refresh(&mut self) -> Result<u32, Error> {
        if !self.recovery.live() {
            return Err(Error::WrongState);
        }
        self.source.refresh()?;
        Ok(self.source.reclaim_consumed())
    }

    /// Stage a command. An owner requests a status; use an owner of unit
    /// type if the command requires status correlation but no callback.
    /// A slot with an outstanding status cannot be reused even for a
    /// statusless command. Encoding must not publish the ring.
    ///
    /// # Errors
    /// Returns the owner on full ring, pending status, or encode failure.
    pub fn stage<E>(
        &mut self,
        kind: Kind,
        owner: Option<T>,
        submitted_ns: u64,
        encode: impl FnOnce(&mut B, Slot, CommandHeader) -> Result<(), E>,
    ) -> Result<NonZeroU16, StageError<E, T>> {
        if !self.recovery.live() || !self.retirement.live() {
            return Err(StageError {
                reason: StageFailure::State(Error::WrongState),
                owner,
            });
        }
        let Some(slot) = self.source.next_slot() else {
            return Err(StageError {
                reason: StageFailure::State(Error::RingFull),
                owner,
            });
        };
        let Some(index) = usize::try_from(slot.index()).ok() else {
            return Err(StageError {
                reason: StageFailure::State(Error::InvalidTable),
                owner,
            });
        };
        let Some(pending) = self.pending.as_mut().get_mut(index) else {
            return Err(StageError {
                reason: StageFailure::State(Error::InvalidTable),
                owner,
            });
        };
        if pending.is_some() {
            return Err(StageError {
                reason: StageFailure::State(Error::SlotBusy),
                owner,
            });
        }
        let Some(number) = u16::try_from(slot.index() + 1)
            .ok()
            .and_then(NonZeroU16::new)
        else {
            return Err(StageError {
                reason: StageFailure::State(Error::InvalidTable),
                owner,
            });
        };
        let header = CommandHeader {
            number,
            status_required: owner.is_some(),
        };
        match self.source.stage(|io, slot| encode(io, slot, header)) {
            Ok(true) => {
                *pending = owner.map(|owner| Pending {
                    kind,
                    owner: StatusOwner::Prepared(owner),
                    submitted_ns,
                    retirement_observed: false,
                });
                Ok(number)
            }
            Ok(false) => Err(StageError {
                reason: StageFailure::State(Error::RingFull),
                owner,
            }),
            Err(error) => Err(StageError {
                reason: StageFailure::Encode(error),
                owner,
            }),
        }
    }

    /// Make all pending status owners visible before publishing descriptors.
    pub fn publish(&mut self) -> u32 {
        if !self.recovery.live() || !self.retirement.live() {
            return 0;
        }
        let pending = self.pending.as_mut();
        self.source.publish_with(|slot| {
            if let Some(entry) = usize::try_from(slot.index())
                .ok()
                .and_then(|index| pending.get_mut(index))
                && let Some(old) = entry.take()
            {
                *entry = Some(Pending {
                    owner: old.owner.publish(),
                    ..old
                });
            }
        })
    }

    /// Match the exact boot, nonzero slot number and expected status tag.
    /// A mismatched or premature completion never removes a pending owner.
    ///
    /// # Errors
    /// Rejects stale boot identities and unknown, wrong-kind or unpublished
    /// statuses. The hardware must deliver at most one status per command;
    /// after number reuse a duplicate of the same kind cannot be distinguished
    /// by the wire format. A reset must drain/quiesce the old status ring.
    pub fn complete(&mut self, boot: BootIdentity, status: Status) -> Result<Completion<T>, Error> {
        if boot != self.boot {
            return Err(Error::WrongBoot);
        }
        if !self.recovery.live() || !self.retirement.live() {
            return Err(Error::WrongState);
        }
        let slot = self
            .pending
            .as_mut()
            .get_mut(usize::from(status.number.get() - 1))
            .ok_or(Error::UnmatchedStatus)?;
        let pending = slot.as_ref().ok_or(Error::UnmatchedStatus)?;
        if pending.kind != status.kind {
            return Err(Error::UnmatchedStatus);
        }
        if !pending.owner.published() {
            return Err(Error::UnpublishedStatus);
        }
        let pending = slot.take().ok_or(Error::UnmatchedStatus)?;
        Ok(Completion {
            owner: pending.owner.into_owner(),
            status,
            submitted_ns: pending.submitted_ns,
        })
    }

    /// Whether the original published owner still awaits a hardware status.
    /// A status already transferred to its process owner is not a timeout.
    #[must_use = "check the exact original ticket under ring serialization"]
    pub fn published_owner(&self, expected: &T) -> bool
    where
        T: PartialEq,
    {
        self.pending.as_ref().iter().flatten().any(
            |entry| matches!(&entry.owner, StatusOwner::Published(owner) if &**owner == expected),
        )
    }

    /// Consume the old command namespace after every hardware and software
    /// status producer is quiesced. This does not claim successful command
    /// completion; the owning operation must recover as unknown.
    ///
    /// # Errors
    /// A foreign fence leaves the original owner in its slot. Success
    /// returns the actual DMA backend for resource release.
    pub fn drain_quiesced(
        input: &mut Option<Self>,
        proof: &crate::platform_lifecycle::Quiesced,
        mut retire: impl FnMut(Aborted<T>),
    ) -> Result<B, Error> {
        let ring = input.as_mut().ok_or(Error::WrongState)?;
        if !proof.contains(ring.boot) {
            return Err(Error::WrongBoot);
        }
        for entry in ring.pending.as_mut().iter_mut().filter_map(Option::take) {
            let published = entry.owner.published();
            retire(Aborted {
                kind: entry.kind,
                submitted_ns: entry.submitted_ns,
                published,
                owner: entry.owner.into_owner(),
            });
        }
        Ok(input.take().ok_or(Error::WrongState)?.source.into_io())
    }

    /// Inspect pending ages without disturbing ownership. The caller
    /// supplies monotonic time and may use this to trigger device recovery.
    pub fn oldest_pending_ns(&self, now: u64) -> Option<u64> {
        self.pending
            .as_ref()
            .iter()
            .flatten()
            .filter(|entry| entry.owner.published())
            .map(|entry| now.saturating_sub(entry.submitted_ns))
            .max()
    }
}

/// A distinct allocation serial within the device boot, never a peer number.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct AllocationId {
    /// Original device boot epoch.
    pub boot: BootIdentity,
    /// Unique nonzero allocation serial within that boot.
    pub serial: NonZeroU64,
}

/// Hardware peer namespace for queue lookup.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Peer {
    /// Individual link peer identifier.
    Link(u16),
    /// Multi-link device peer identifier.
    Mld(u16),
}

/// REO traffic identifier including the non-`QoS` queue.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Tid(u8);

impl Tid {
    /// Traffic identifier reserved for non-`QoS` traffic.
    pub const NON_QOS: Self = Self(16);

    /// Validate a numerical traffic identifier.
    #[must_use = "reject invalid REO queue TIDs"]
    pub const fn new(value: u8) -> Option<Self> {
        if value <= 16 { Some(Self(value)) } else { None }
    }

    /// Return the queue traffic identifier.
    #[must_use = "select the queue reference for this TID"]
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// Wi-Fi 7 REO cache and descriptor alignment.
pub const CACHE_LINE_BYTES: u32 = 128;
/// Retry interval for unsuccessful retirement operations in milliseconds.
pub const RETRY_MS: u64 = 100;
/// Minimum settling delay after deleting a queue in milliseconds.
pub const DELETE_SETTLE_MS: u64 = 1000;
const ADDRESS_LIMIT: u64 = 1 << 40;

/// Validated mapped allocation, including every individually cached line.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Allocation {
    id: AllocationId,
    address: u64,
    bytes: u32,
    peer: Peer,
    tid: Tid,
}

impl Allocation {
    /// Validate the complete DMA extent and the 40-bit queue address field.
    ///
    /// # Errors
    /// Rejects zero or unaligned addresses, empty allocations and extents
    /// which exceed the hardware address space.
    pub fn new(
        id: AllocationId,
        address: u64,
        bytes: u32,
        peer: Peer,
        tid: Tid,
    ) -> Result<Self, Error> {
        if address == 0
            || !address.is_multiple_of(u64::from(CACHE_LINE_BYTES))
            || bytes == 0
            || address
                .checked_add(u64::from(bytes))
                .is_none_or(|end| end > ADDRESS_LIMIT)
        {
            return Err(Error::InvalidAllocation);
        }
        Ok(Self {
            id,
            address,
            bytes,
            peer,
            tid,
        })
    }

    /// Unique allocation identity.
    #[must_use = "identify this allocation independently of the peer"]
    pub const fn id(self) -> AllocationId {
        self.id
    }

    /// Checked DMA base address.
    #[must_use = "compare against the currently installed queue reference"]
    pub const fn address(self) -> u64 {
        self.address
    }

    /// Complete mapped byte extent.
    #[must_use = "invalidate the entire allocation rather than just the base"]
    pub const fn bytes(self) -> u32 {
        self.bytes
    }

    /// Peer namespace and identifier for this queue.
    #[must_use = "identify the lookup slot"]
    pub const fn peer(self) -> Peer {
        self.peer
    }

    /// Traffic identifier for this queue.
    #[must_use = "identify the lookup slot"]
    pub const fn tid(self) -> Tid {
        self.tid
    }

    const fn highest_line(self) -> u32 {
        (self.bytes - 1) / CACHE_LINE_BYTES * CACHE_LINE_BYTES
    }
}

/// The lookup table must clear the reference only if its current allocation
/// matches this exact identity, not just the peer or a recycled address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reference {
    /// Allocation identity required for a conditional lookup clear.
    pub id: AllocationId,
    /// DMA address of that allocation.
    pub address: u64,
}

impl Reference {
    /// Construct the exact reference to the original allocation.
    #[must_use = "compare the reference before clearing the hardware lookup"]
    pub const fn from_allocation(allocation: Allocation) -> Self {
        Self {
            id: allocation.id,
            address: allocation.address,
        }
    }
}

/// Replay configuration for the 48-bit data-cipher PN domain.
///
/// Both variants reset hardware PN/sequence validity as part of a quiesced
/// key transition. The host key's authenticated floor is retained separately.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Replay {
    /// Enable 48-bit packet-number replay checking.
    Enable48,
    /// Disable hardware replay checking.
    Disable,
}

/// An allocation-bound queue operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    /// Configure hardware replay state during a quiesced key transition.
    ConfigureReplay {
        /// DMA base address of the live queue.
        address: u64,
        /// Requested replay configuration.
        replay: Replay,
    },
    /// Update the original queue's receive aggregation window.
    ConfigureBlockAck {
        /// DMA base address of the live queue.
        address: u64,
        /// Negotiated agreement, or reset to the non-BA `QoS` window.
        agreement: Option<Agreement>,
    },
    /// Read the original active agreement's hardware counters without
    /// resetting them or pausing receive admission.
    ObserveBlockAck {
        /// Exact live queue address.
        address: u64,
    },
    /// Delete the queue descriptor.
    Delete {
        /// DMA base address of the queue to delete.
        address: u64,
    },
    /// Flush an individual cache line of the retired queue.
    Flush {
        /// DMA address of the cache line.
        address: u64,
        /// Offset of this cache line in the original allocation.
        offset: u32,
        /// Request forwarding of buffered traffic.
        forward_all: bool,
        /// Select the extended bitmap flush format.
        bitmap_1k: bool,
    },
}

impl Operation {
    /// Command family corresponding to this queue operation.
    #[must_use = "select the matching REO command and status"]
    pub const fn kind(self) -> Kind {
        match self {
            Self::Delete { .. } | Self::ConfigureReplay { .. } | Self::ConfigureBlockAck { .. } => {
                Kind::UpdateQueue
            }
            Self::Flush { .. } => Kind::FlushCache,
            Self::ObserveBlockAck { .. } => Kind::QueueStats,
        }
    }
}

/// Host-only identity for one attempted command, carried by its pending
/// slot owner. Retries and replacement peer queues never share tickets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    id: AllocationId,
    attempt: NonZeroU64,
    operation: Operation,
}

impl Ticket {
    /// Allocation owning this command attempt.
    #[must_use = "dispatch completion to the allocation rather than peer/TID"]
    pub const fn allocation(self) -> AllocationId {
        self.id
    }

    /// Exact operation associated with this attempt.
    #[must_use = "encode the exact requested retirement operation"]
    pub const fn operation(self) -> Operation {
        self.operation
    }
}

/// Queue lifetime and retirement state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// Queue is installed and available for operation.
    Live,
    /// Replay programming failed and the queue must not be used.
    ReplayFaulted,
    /// BA configuration failed; retire the original queue.
    BlockAckFaulted,
    /// Queue detached and waiting for deletion.
    DeletePending {
        /// Earliest deletion attempt in host milliseconds.
        not_before_ms: u64,
    },
    /// Queue deleted and waiting for a cache-line flush.
    FlushPending {
        /// Next cache-line offset to flush.
        offset: u32,
        /// Earliest flush attempt in host milliseconds.
        not_before_ms: u64,
    },
    /// One command attempt is awaiting its matching status.
    InFlight {
        /// Outstanding unique command attempt.
        ticket: Ticket,
        /// Host time when the attempt was submitted.
        since_ms: u64,
    },
    /// All required retirement operations completed.
    Reclaimable,
}

/// Identity of one acknowledged receive BA configuration. Even identical
/// parameters reinstalled after teardown have a different epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AgreementEpoch {
    allocation: AllocationId,
    attempt: NonZeroU64,
}

/// A statistics response tied to the exact acknowledged agreement and
/// original hardware command. Host and device times remain distinct.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    epoch: AgreementEpoch,
    sample: NonZeroU64,
    submitted_ns: u64,
    completed_ms: u64,
    device_timestamp: u32,
    statistics: Statistics,
}

/// Changes in original REO receive evidence between two ordered samples.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Activity {
    /// At least one arrival-related timestamp/counter changed.
    Changed,
    /// No arrival-related change was observed. This is not proof of
    /// inactivity: finite hardware counters can wrap or saturate.
    Unchanged,
}

impl Observation {
    /// Original agreement epoch.
    #[must_use = "match the acknowledged agreement incarnation"]
    pub const fn epoch(self) -> AgreementEpoch {
        self.epoch
    }

    /// Host submission timestamp (nanoseconds).
    #[must_use = "correlate the original statistics sampling interval"]
    pub const fn submitted_ns(self) -> u64 {
        self.submitted_ns
    }

    /// Host completion dispatch timestamp (milliseconds).
    #[must_use = "correlate the original statistics completion"]
    pub const fn completed_ms(self) -> u64 {
        self.completed_ms
    }

    /// Raw REO completion timestamp.
    #[must_use = "correlate the device observation time"]
    pub const fn device_timestamp(self) -> u32 {
        self.device_timestamp
    }

    /// Original hardware counters, without host clock conversion.
    #[must_use = "consume the original REO statistics"]
    pub const fn statistics(self) -> Statistics {
        self.statistics
    }

    /// Compare receive observations without conflating delayed forwarding
    /// with new reception. A hardware-consumed BAR counts even if no MPDU
    /// reaches the host.
    ///
    /// # Errors
    /// Foreign agreement epoch or out-of-order/identical command attempt.
    pub fn activity_since(&self, previous: &Self) -> Result<Activity, Error> {
        if self.epoch != previous.epoch
            || self.sample <= previous.sample
            || self.submitted_ns < previous.submitted_ns
            || self.completed_ms < previous.completed_ms
        {
            return Err(Error::WrongTicket);
        }
        let current = self.statistics;
        let old = previous.statistics;
        Ok(
            if current.last_enqueue != old.last_enqueue
                || current.bars != old.bars
                || current.duplicates != old.duplicates
                || current.late_mpdus != old.late_mpdus
            {
                Activity::Changed
            } else {
                Activity::Unchanged
            },
        )
    }
}

#[derive(Clone, Copy, Debug)]
enum Sampling {
    Pending {
        ticket: Ticket,
        since_ms: u64,
        epoch: AgreementEpoch,
    },
    Complete {
        ticket: Ticket,
        result: Result<Observation, Outcome>,
    },
}

/// One mapping owner.
///
/// The resource is deliberately not dropped if this
/// object is abandoned while hardware might still own it. Explicit reclaim
/// is mandatory. The owning device must retain all live/retiring queues.
#[derive(Debug)]
#[must_use = "retain the queue until confirmed retirement or device quiescence"]
pub struct Queue<T> {
    allocation: Allocation,
    owner: ManuallyDrop<T>,
    state: State,
    agreement: Option<(Agreement, NonZeroU64)>,
    sampling: Option<Sampling>,
    attempt: u64,
}

/// Failure while submitting a queue operation.
#[derive(Debug)]
pub enum QueueStageError<E> {
    /// Operation cannot be submitted in the current state.
    State(Error),
    /// Backend command submission failed.
    Submit(E),
}

impl<T> Queue<T> {
    /// Bind the original mapping owner to its validated allocation.
    pub const fn new(allocation: Allocation, owner: T) -> Self {
        Self {
            allocation,
            owner: ManuallyDrop::new(owner),
            state: State::Live,
            agreement: None,
            sampling: None,
            attempt: 0,
        }
    }

    /// Original queue allocation.
    #[must_use = "identify the current queue allocation"]
    pub const fn allocation(&self) -> Allocation {
        self.allocation
    }

    /// Current state without transferring mapping ownership.
    #[must_use = "observe the retirement state without releasing the resource"]
    pub const fn state(&self) -> State {
        self.state
    }

    /// Outstanding exact command and host submission time, including
    /// a non-mutating statistics read on an otherwise live queue.
    #[must_use = "join the original pending REO transaction"]
    pub const fn pending(&self) -> Option<(Ticket, u64)> {
        if let State::InFlight { ticket, since_ms } = self.state {
            return Some((ticket, since_ms));
        }
        match self.sampling {
            Some(Sampling::Pending {
                ticket, since_ms, ..
            }) => Some((ticket, since_ms)),
            _ => None,
        }
    }

    /// The original queue may be detached only after the statistics reader
    /// and any other command owner have joined.
    #[must_use = "retain the original queue until it can detach"]
    pub const fn can_detach(&self) -> bool {
        self.sampling.is_none()
            && matches!(
                self.state,
                State::Live | State::ReplayFaulted | State::BlockAckFaulted
            )
    }

    /// Detach the live lookup reference, then retain the owner for deletion.
    /// The callback must compare the allocation identity, clear only the
    /// matching reference, and order the DMA update/cache clear. A replaced
    /// reference is left untouched. The callback must also prevent new users
    /// of this allocation before returning.
    ///
    /// # Errors
    /// Rejects repeated detach or a failed lookup update.
    pub fn detach<E>(
        &mut self,
        now_ms: u64,
        unlink: impl FnOnce(Allocation) -> Result<(), E>,
    ) -> Result<(), QueueStageError<E>> {
        if !self.can_detach() {
            return Err(QueueStageError::State(Error::WrongState));
        }
        unlink(self.allocation).map_err(QueueStageError::Submit)?;
        self.state = State::DeletePending {
            not_before_ms: now_ms,
        };
        Ok(())
    }

    /// Stage the next eligible command and install its unique in-flight
    /// ticket before the caller publishes the command ring. The closure
    /// stages only; it must not ring the doorbell.
    ///
    /// # Errors
    /// Submission failure retains the mapping and retries after the
    /// reference backoff. Exhausted ticket identity requires recovery.
    pub fn stage<E>(
        &mut self,
        now_ms: u64,
        submit: impl FnOnce(Ticket) -> Result<(), E>,
    ) -> Result<bool, QueueStageError<E>> {
        let operation = match self.state {
            State::DeletePending { not_before_ms } if now_ms >= not_before_ms => {
                Operation::Delete {
                    address: self.allocation.address,
                }
            }
            State::FlushPending {
                offset,
                not_before_ms,
            } if now_ms >= not_before_ms => Operation::Flush {
                address: self.allocation.address + u64::from(offset),
                offset,
                forward_all: offset == 0,
                bitmap_1k: offset == 0 && self.allocation.tid != Tid::NON_QOS,
            },
            _ => return Ok(false),
        };
        let _ticket = self.stage_operation(operation, now_ms, submit)?;
        Ok(true)
    }

    /// Stage a key-transition PN reset, keeping the allocation inaccessible
    /// until the exact update status arrives. The adapter must already have
    /// stopped traffic and synchronized the old key and reorder domain.
    /// # Errors
    /// Rejects non-live queues, exhausted attempt IDs or failed submission.
    pub fn stage_replay<E>(
        &mut self,
        replay: Replay,
        now_ms: u64,
        submit: impl FnOnce(Ticket) -> Result<(), E>,
    ) -> Result<Ticket, QueueStageError<E>> {
        if self.state != State::Live || self.sampling.is_some() {
            return Err(QueueStageError::State(Error::WrongState));
        }
        self.stage_operation(
            Operation::ConfigureReplay {
                address: self.allocation.address,
                replay,
            },
            now_ms,
            submit,
        )
    }

    /// The initialized small-bitmap layout supports up to 256 sequence
    /// slots. Reserved 1K capacity does not initialize the large layout.
    #[must_use = "bound the agreement to the descriptor geometry"]
    pub const fn max_ba_window(&self) -> Option<NonZeroU16> {
        if self.allocation.tid.get() < 8 && self.allocation.bytes >= 4 * CACHE_LINE_BYTES {
            NonZeroU16::new(256)
        } else {
            None
        }
    }

    /// The currently acknowledged agreement, usable only while live.
    #[must_use = "qualify the original receive agreement"]
    pub fn agreement(&self) -> Option<Agreement> {
        self.acknowledged_agreement()
            .map(|(agreement, _)| agreement)
    }

    /// The actual acknowledged agreement and its original REO update epoch.
    #[must_use = "match the actual acknowledged agreement epoch"]
    pub fn acknowledged_agreement(&self) -> Option<(Agreement, AgreementEpoch)> {
        if self.state != State::Live {
            return None;
        }
        let (agreement, attempt) = self.agreement?;
        Some((
            agreement,
            AgreementEpoch {
                allocation: self.allocation.id,
                attempt,
            },
        ))
    }

    /// Stage a negotiated agreement or teardown; the old agreement remains
    /// inaccessible until the exact status arrives. Never rewrite live DMA.
    ///
    /// # Errors
    /// Invalid TID/window or non-live queue, or failed command submission.
    pub fn stage_block_ack<E>(
        &mut self,
        agreement: Option<Agreement>,
        now_ms: u64,
        submit: impl FnOnce(Ticket) -> Result<(), E>,
    ) -> Result<Ticket, QueueStageError<E>> {
        let max = self
            .max_ba_window()
            .ok_or(QueueStageError::State(Error::InvalidAllocation))?;
        if self.state != State::Live || self.sampling.is_some() {
            return Err(QueueStageError::State(Error::WrongState));
        }
        if agreement.is_some_and(|a| a.tid().get() != self.allocation.tid.get() || a.window() > max)
        {
            return Err(QueueStageError::State(Error::InvalidAllocation));
        }
        self.stage_operation(
            Operation::ConfigureBlockAck {
                address: self.allocation.address,
                agreement,
            },
            now_ms,
            submit,
        )
    }

    /// Stage a read-only sample while the acknowledged BA remains usable.
    /// No statistics reset, second command namespace or fake receive event.
    ///
    /// # Errors
    /// No active agreement, busy observation or failed command submission.
    pub fn stage_statistics<E>(
        &mut self,
        now_ms: u64,
        submit: impl FnOnce(Ticket) -> Result<(), E>,
    ) -> Result<Ticket, QueueStageError<E>> {
        let (_, epoch) = self
            .acknowledged_agreement()
            .ok_or(QueueStageError::State(Error::WrongState))?;
        if self.sampling.is_some() {
            return Err(QueueStageError::State(Error::WrongState));
        }
        let ticket = self
            .next_ticket(Operation::ObserveBlockAck {
                address: self.allocation.address,
            })
            .map_err(QueueStageError::State)?;
        submit(ticket).map_err(QueueStageError::Submit)?;
        self.sampling = Some(Sampling::Pending {
            ticket,
            since_ms: now_ms,
            epoch,
        });
        Ok(ticket)
    }

    /// Transfer the exact terminal observation (or explicit failure).
    /// None means the original hardware command is still outstanding.
    ///
    /// # Errors
    /// A different or retired ticket cannot consume this sample.
    pub fn finish_statistics(
        &mut self,
        ticket: Ticket,
    ) -> Result<Option<Result<Observation, Outcome>>, Error> {
        match self.sampling {
            Some(Sampling::Pending {
                ticket: current, ..
            }) if current == ticket => Ok(None),
            Some(Sampling::Complete {
                ticket: current,
                result,
            }) if current == ticket => {
                self.sampling = None;
                Ok(Some(result))
            }
            _ => Err(Error::WrongTicket),
        }
    }

    fn next_ticket(&mut self, operation: Operation) -> Result<Ticket, Error> {
        let attempt = self
            .attempt
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::AttemptExhausted)?;
        self.attempt = attempt.get();
        Ok(Ticket {
            id: self.allocation.id,
            attempt,
            operation,
        })
    }

    fn stage_operation<E>(
        &mut self,
        operation: Operation,
        now_ms: u64,
        submit: impl FnOnce(Ticket) -> Result<(), E>,
    ) -> Result<Ticket, QueueStageError<E>> {
        let ticket = self
            .next_ticket(operation)
            .map_err(QueueStageError::State)?;
        if let Err(error) = submit(ticket) {
            if !matches!(
                operation,
                Operation::ConfigureReplay { .. } | Operation::ConfigureBlockAck { .. }
            ) {
                self.retry(operation, now_ms);
            }
            return Err(QueueStageError::Submit(error));
        }
        self.state = State::InFlight {
            ticket,
            since_ms: now_ms,
        };
        Ok(ticket)
    }

    const fn retry(&mut self, operation: Operation, now_ms: u64) {
        let not_before_ms = now_ms.saturating_add(RETRY_MS);
        self.state = match operation {
            Operation::ObserveBlockAck { .. } => self.state,
            Operation::ConfigureReplay { .. } => State::ReplayFaulted,
            Operation::ConfigureBlockAck { .. } => State::BlockAckFaulted,
            Operation::Delete { .. } => State::DeletePending { not_before_ms },
            Operation::Flush { offset, .. } => State::FlushPending {
                offset,
                not_before_ms,
            },
        };
    }

    /// Apply a correlated command completion. Successful PN configuration
    /// reopens the queue; a failed configuration faults it for retirement.
    /// Only successful deletion
    /// followed by successful invalidation of every line (base last)
    /// makes the owner reclaimable. A timeout alone does not call this.
    ///
    /// # Errors
    /// Rejects completions for other allocations, prior attempts or wrong
    /// states without changing the owner or its retirement progress.
    pub fn complete(&mut self, ticket: Ticket, outcome: Outcome, now_ms: u64) -> Result<(), Error> {
        let State::InFlight {
            ticket: expected, ..
        } = self.state
        else {
            return Err(Error::WrongState);
        };
        if expected != ticket {
            return Err(Error::WrongTicket);
        }
        if outcome != Outcome::Success {
            self.retry(ticket.operation, now_ms);
            return Ok(());
        }
        self.state = match ticket.operation {
            Operation::ObserveBlockAck { .. } => return Err(Error::WrongTicket),
            Operation::ConfigureReplay { .. } => State::Live,
            Operation::ConfigureBlockAck { agreement, .. } => {
                self.agreement = agreement.map(|agreement| (agreement, ticket.attempt));
                State::Live
            }
            Operation::Delete { .. } => State::FlushPending {
                offset: self.allocation.highest_line(),
                not_before_ms: now_ms.saturating_add(DELETE_SETTLE_MS),
            },
            Operation::Flush { offset: 0, .. } => State::Reclaimable,
            Operation::Flush { offset, .. } => State::FlushPending {
                offset: offset - CACHE_LINE_BYTES,
                not_before_ms: now_ms,
            },
        };
        Ok(())
    }

    /// Transfer the mapped allocation to software only after retirement.
    /// On failure the original queue remains in its slot.
    #[must_use = "retire the returned original resource"]
    pub fn reclaim(slot: &mut Option<Self>) -> Option<T> {
        if slot.as_ref()?.state != State::Reclaimable {
            return None;
        }
        slot.take()
            .map(|queue| ManuallyDrop::into_inner(queue.owner))
    }

    /// Reclaim after actual device quiescence, including a stopped DMA
    /// engine and drained/discarded old status ring. A timeout or changed
    /// generation alone is not proof. A foreign fence leaves the slot intact.
    #[must_use = "retire the returned original fenced resource"]
    pub fn reclaim_quiesced(
        slot: &mut Option<Self>,
        proof: &crate::platform_lifecycle::Quiesced,
    ) -> Option<T> {
        if !proof.contains(slot.as_ref()?.allocation.id.boot) {
            return None;
        }
        slot.take()
            .map(|queue| ManuallyDrop::into_inner(queue.owner))
    }
}

/// Failures while encoding or writing an actual REO command descriptor.
#[derive(Debug)]
pub enum DescriptorError<E> {
    /// Command wire encoding failed.
    Wire(crate::reo_wire::Error),
    /// Backend descriptor write failed.
    Write(E),
}

/// Staging failures for a retirement command with its status ticket.
pub type QueueSubmitError<E> = QueueStageError<StageError<DescriptorError<E>, Ticket>>;

#[derive(Clone, Copy)]
enum Configuration {
    Replay(Replay),
    BlockAck(Option<Agreement>),
    Statistics,
}

impl<B: SourceIo, S: PendingStorage<Ticket>> CommandRing<B, Ticket, S> {
    /// Stage the next queue retirement operation, if eligible, on this
    /// command ring. Neither the queue nor its status slot is published
    /// until the caller explicitly publishes the ring after staging.
    ///
    /// # Errors
    /// A mismatched boot, unavailable slot or failed descriptor write
    /// retains the queue owner and cannot advance retirement.
    pub fn stage_queue<T, E>(
        &mut self,
        queue: &mut Queue<T>,
        now_ns: u64,
        write: impl FnOnce(&mut B, Slot, &[u8; crate::reo_wire::COMMAND_BYTES]) -> Result<(), E>,
    ) -> Result<bool, QueueSubmitError<E>> {
        if self.source.geometry().stride_words() != 12 {
            return Err(QueueStageError::State(Error::InvalidTable));
        }
        if queue.allocation.id.boot != self.boot {
            return Err(QueueStageError::State(Error::WrongBoot));
        }
        queue.stage(now_ns / 1_000_000, |ticket| {
            let command = crate::reo_wire::Command::Queue(ticket.operation);
            self.stage(command.kind(), Some(ticket), now_ns, |io, slot, header| {
                let entry = command.encode(header).map_err(DescriptorError::Wire)?;
                write(io, slot, &entry).map_err(DescriptorError::Write)
            })
            .map(|_| ())
        })
    }

    /// Stage an acknowledged PN configuration for the same live allocation.
    /// # Errors
    /// Rejects wrong boot, busy queue, unavailable command slot or failed write.
    pub fn stage_replay<T, E>(
        &mut self,
        queue: &mut Queue<T>,
        replay: Replay,
        now_ns: u64,
        write: impl FnOnce(&mut B, Slot, &[u8; crate::reo_wire::COMMAND_BYTES]) -> Result<(), E>,
    ) -> Result<Ticket, QueueSubmitError<E>> {
        self.stage_configuration(queue, Configuration::Replay(replay), now_ns, write)
    }

    /// Stage a negotiated receive BA update on the same live allocation.
    /// # Errors
    /// Rejects invalid geometry, busy queue, wrong boot or failed write.
    pub fn stage_block_ack<T, E>(
        &mut self,
        queue: &mut Queue<T>,
        agreement: Option<Agreement>,
        now_ns: u64,
        write: impl FnOnce(&mut B, Slot, &[u8; crate::reo_wire::COMMAND_BYTES]) -> Result<(), E>,
    ) -> Result<Ticket, QueueSubmitError<E>> {
        self.stage_configuration(queue, Configuration::BlockAck(agreement), now_ns, write)
    }

    /// Read the exact live BA queue's counters through the same status
    /// correlation ring. This does not reset statistics or alter REO state.
    ///
    /// # Errors
    /// Wrong boot, inactive queue, unavailable command slot or failed write.
    pub fn stage_statistics<T, E>(
        &mut self,
        queue: &mut Queue<T>,
        now_ns: u64,
        write: impl FnOnce(&mut B, Slot, &[u8; crate::reo_wire::COMMAND_BYTES]) -> Result<(), E>,
    ) -> Result<Ticket, QueueSubmitError<E>> {
        self.stage_configuration(queue, Configuration::Statistics, now_ns, write)
    }

    fn stage_configuration<T, E>(
        &mut self,
        queue: &mut Queue<T>,
        configuration: Configuration,
        now_ns: u64,
        write: impl FnOnce(&mut B, Slot, &[u8; crate::reo_wire::COMMAND_BYTES]) -> Result<(), E>,
    ) -> Result<Ticket, QueueSubmitError<E>> {
        if self.source.geometry().stride_words() != 12 {
            return Err(QueueStageError::State(Error::InvalidTable));
        }
        if queue.allocation.id.boot != self.boot {
            return Err(QueueStageError::State(Error::WrongBoot));
        }
        let submit = |ticket: Ticket| {
            let command = crate::reo_wire::Command::Queue(ticket.operation);
            self.stage(command.kind(), Some(ticket), now_ns, |io, slot, header| {
                let entry = command.encode(header).map_err(DescriptorError::Wire)?;
                write(io, slot, &entry).map_err(DescriptorError::Write)
            })
            .map(|_| ())
        };
        match configuration {
            Configuration::Statistics => queue.stage_statistics(now_ns / 1_000_000, submit),
            Configuration::Replay(replay) => queue.stage_replay(replay, now_ns / 1_000_000, submit),
            Configuration::BlockAck(agreement) => {
                queue.stage_block_ack(agreement, now_ns / 1_000_000, submit)
            }
        }
    }
}

impl<T> Queue<T> {
    /// Apply a completion returned by the command ring, including any
    /// cache-controller error decoded from the status descriptor.
    ///
    /// # Errors
    /// Rejects an unrelated command kind, allocation or attempt.
    pub fn apply_completion(
        &mut self,
        completion: &Completion<Ticket>,
        now_ms: u64,
    ) -> Result<(), Error> {
        if completion.status.kind() != completion.owner.operation.kind() {
            return Err(Error::WrongTicket);
        }
        if matches!(
            completion.owner.operation,
            Operation::ObserveBlockAck { .. }
        ) {
            let Some(Sampling::Pending { ticket, epoch, .. }) = self.sampling else {
                return Err(Error::WrongTicket);
            };
            if ticket != completion.owner
                || self.acknowledged_agreement().map(|(_, current)| current) != Some(epoch)
            {
                return Err(Error::WrongTicket);
            }
            let result = if completion.status.outcome() == Outcome::Success {
                Ok(Observation {
                    epoch,
                    sample: ticket.attempt,
                    submitted_ns: completion.submitted_ns,
                    completed_ms: now_ms,
                    device_timestamp: completion.status.timestamp(),
                    statistics: completion
                        .status
                        .statistics()
                        .ok_or(Error::TruncatedStatus)?,
                })
            } else {
                Err(completion.status.outcome())
            };
            self.sampling = Some(Sampling::Complete { ticket, result });
            return Ok(());
        }
        self.complete(completion.owner, completion.status.outcome(), now_ms)
    }
}
