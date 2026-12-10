// SPDX-License-Identifier: GPL-2.0-only
//! Bounded ownership of complete WFDMA receive chains.
//!
//! Only CPU-synchronized fragments enter this assembler. A corrupt fragment
//! discards the entire chain through its terminal descriptor, including
//! across poll boundaries. Packet storage stays owned by the platform and
//! is not copied by the assembler.

use core::num::NonZeroUsize;

use crate::{
    descriptor::{Buffer, RxCompletion},
    ring::{self, Ring},
};

/// Drain a finite prefix of an ordered producer after its publication fence.
///
/// Capture the exact completed descriptor prefix after the producer has
/// guaranteed that all old output is visible and no more can arrive.
/// New complete frames cannot extend this bound; an incomplete chain
/// must still reach its terminal boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DrainPrefix {
    remaining: usize,
    done: bool,
}

impl DrainPrefix {
    /// Capture the completed prefix, not a hardware fence itself.
    #[must_use = "retain the finite original producer prefix"]
    pub const fn new(completed: usize, boundary: bool) -> Self {
        Self {
            remaining: completed,
            done: completed == 0 && boundary,
        }
    }

    /// Retire one original or subsequent ordered descriptor.
    pub const fn retired(&mut self, boundary: bool) {
        self.remaining = self.remaining.saturating_sub(1);
        self.done |= self.remaining == 0 && boundary;
    }

    /// Completion is sticky despite subsequent unrelated traffic.
    #[must_use = "do not retire before the original prefix completes"]
    pub const fn done(&self) -> bool {
        self.done
    }
}

/// Failure to retain or join a particular ordered prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DrainError {
    /// All preallocated retirement slots are occupied.
    Busy,
    /// The original drain identity is not retained.
    Stale,
    /// Its finite original prefix has not yet retired.
    Pending,
}

/// Concurrent, independently bounded receive-prefix joins. A scan and
/// a station retirement can share a physical receive stream without
/// replacing or extending either original snapshot.
#[derive(Debug)]
pub struct DrainSet<T, const N: usize> {
    slots: [Option<(T, DrainPrefix)>; N],
}

impl<T: Copy + Eq, const N: usize> DrainSet<T, N> {
    /// Empty preallocated set of original prefix owners.
    #[must_use = "retain the newly initialized receive owner"]
    pub const fn new() -> Self {
        Self { slots: [None; N] }
    }

    /// Whether this exact original identity already has a snapshot.
    #[must_use = "check the existing receive owner"]
    pub fn contains(&self, owner: T) -> bool {
        self.slots
            .iter()
            .flatten()
            .any(|(current, _)| *current == owner)
    }

    /// Retain the original snapshot, never replace it on retry.
    ///
    /// # Errors
    /// All slots are occupied by other identities.
    pub fn begin(&mut self, owner: T, prefix: DrainPrefix) -> Result<(), DrainError> {
        if self.contains(owner) {
            return Ok(());
        }
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(DrainError::Busy)?;
        *slot = Some((owner, prefix));
        Ok(())
    }

    /// Retire one actual ordered descriptor or mailbox record against
    /// every retained snapshot. Later unrelated traffic cannot reopen
    /// a completed prefix.
    pub fn retired(&mut self, boundary: bool) {
        for (_, prefix) in self.slots.iter_mut().flatten() {
            prefix.retired(boundary);
        }
    }

    /// Whether this exact owner's original prefix is complete.
    ///
    /// # Errors
    /// No snapshot for this identity.
    pub fn done(&self, owner: T) -> Result<bool, DrainError> {
        self.slots
            .iter()
            .flatten()
            .find(|(current, _)| *current == owner)
            .map(|(_, prefix)| prefix.done())
            .ok_or(DrainError::Stale)
    }

    /// Join exactly one completed prefix.
    ///
    /// # Errors
    /// Unknown identity or its original prefix remains outstanding.
    pub fn finish(&mut self, owner: T) -> Result<(), DrainError> {
        if !self.done(owner)? {
            return Err(DrainError::Pending);
        }
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| slot.as_ref().is_some_and(|(current, _)| *current == owner))
            .ok_or(DrainError::Stale)?;
        *slot = None;
        Ok(())
    }
}

impl<T: Copy + Eq, const N: usize> Default for DrainSet<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

/// One CPU-owned receive fragment and its validated descriptor metadata.
#[derive(Debug)]
pub struct Fragment<T> {
    /// Platform packet owner; its bytes are CPU-accessible.
    pub owner: T,
    /// Length, terminal indication, drop indication and descriptor metadata.
    pub completion: RxCompletion,
}

/// Original CPU fragment with a checked surviving suffix of its data.
///
/// The consumer owns the original backing allocation; descriptor metadata
/// remains unchanged, even if the front of the buffer is no longer needed.
#[derive(Debug)]
pub struct FragmentRange<T> {
    /// Original fragment and completion.
    pub fragment: Fragment<T>,
    /// First surviving byte within that fragment.
    offset: usize,
}

impl<T> FragmentRange<T> {
    /// Offset and length of the surviving original range.
    #[must_use = "retain only the normalized byte range"]
    pub fn range(&self) -> core::ops::Range<usize> {
        self.offset..usize::from(self.fragment.completion.len)
    }
    /// Borrow the surviving initialized range from the original allocation.
    ///
    /// # Errors
    /// Owner extent has changed since receive completion.
    pub fn bytes(&self) -> Result<&[u8], RangeError>
    where
        T: AsRef<[u8]>,
    {
        self.fragment
            .owner
            .as_ref()
            .get(self.range())
            .ok_or(RangeError)
    }
}

/// A suffix cannot be transferred from a partially consumed or short frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RangeError;

/// Result of admitting one synchronized descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// The frame is incomplete, possibly being discarded.
    Pending,
    /// A complete frame can now be taken.
    Complete,
    /// The terminal descriptor of an invalid chain has been consumed.
    Discarded,
}

/// Failure to construct an empty assembler.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InitError {
    /// Storage has no fragment slots or already contains an owner.
    Storage,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Collecting,
    Discarding,
    Ready,
    Leased,
}

/// Exclusive storage for receive fragments, stable while borrowed.
pub trait Storage {
    /// CPU-only packet owner type.
    type Owner;

    /// Inspect the fixed sequence of fragment slots.
    fn slots(&self) -> &[Option<Fragment<Self::Owner>>];

    /// Mutate the same fixed sequence of fragment slots.
    fn slots_mut(&mut self) -> &mut [Option<Fragment<Self::Owner>>];
}

impl<T> Storage for &mut [Option<Fragment<T>>] {
    type Owner = T;

    fn slots(&self) -> &[Option<Fragment<T>>] {
        self
    }

    fn slots_mut(&mut self) -> &mut [Option<Fragment<T>>] {
        self
    }
}

impl<T, const N: usize> Storage for [Option<Fragment<T>>; N] {
    type Owner = T;

    fn slots(&self) -> &[Option<Fragment<T>>] {
        self
    }

    fn slots_mut(&mut self) -> &mut [Option<Fragment<T>>] {
        self
    }
}

/// A complete received frame with its original, independently owned fragments.
///
/// Dropping the frame releases any remaining CPU-only owners. Consumers may
/// take them individually for zero-copy packet delivery or inspect them in
/// order for a contiguous MCU response copy.
#[derive(Debug)]
pub struct Frame<'a, T> {
    slots: &'a mut [Option<Fragment<T>>],
    state: &'a mut State,
    count: &'a mut usize,
    length: &'a mut usize,
    first_info: u32,
    last_info: u32,
}

impl<T> Frame<'_, T> {
    /// Total received length, excluding any allocator padding.
    #[must_use = "bound downstream parsing to the validated received extent"]
    pub const fn length(&self) -> usize {
        *self.length
    }

    /// Raw information word from the first DMA descriptor.
    #[must_use = "retain the original packet head metadata"]
    pub const fn first_info(&self) -> u32 {
        self.first_info
    }

    /// Raw information word from the terminal DMA descriptor.
    #[must_use = "retain terminal descriptor metadata"]
    pub const fn last_info(&self) -> u32 {
        self.last_info
    }

    /// Borrow each still-owned fragment in wire order.
    pub fn fragments(&self) -> impl Iterator<Item = &Fragment<T>> + Clone {
        self.slots.iter().filter_map(Option::as_ref)
    }

    /// Take each still-owned fragment in wire order.
    pub fn take_fragments(&mut self) -> impl Iterator<Item = Fragment<T>> + '_ {
        self.slots.iter_mut().filter_map(Option::take)
    }
    /// Transfer the original owners intersecting a checked suffix, dropping
    /// prefix-only fragments. A partially transferred frame cannot be reused.
    ///
    /// # Errors
    /// Offset exceeds the original length or some owners were already taken.
    pub fn take_suffix(
        &mut self,
        offset: usize,
    ) -> Result<impl Iterator<Item = FragmentRange<T>> + '_, RangeError> {
        let remaining = self.fragments().try_fold(0usize, |length, fragment| {
            length.checked_add(usize::from(fragment.completion.len))
        });
        if remaining != Some(*self.length) || offset > *self.length {
            return Err(RangeError);
        }
        let mut skip = offset;
        Ok(self.take_fragments().filter_map(move |fragment| {
            let length = usize::from(fragment.completion.len);
            if skip >= length {
                skip -= length;
                None
            } else {
                let offset = core::mem::take(&mut skip);
                Some(FragmentRange { fragment, offset })
            }
        }))
    }
}

impl<T> Drop for Frame<'_, T> {
    fn drop(&mut self) {
        for slot in &mut *self.slots {
            *slot = None;
        }
        *self.count = 0;
        *self.length = 0;
        *self.state = State::Collecting;
    }
}

/// Receive chain assembler with caller-owned fixed-capacity metadata storage.
#[derive(Debug)]
pub struct Assembler<S> {
    storage: S,
    limit: NonZeroUsize,
    count: usize,
    length: usize,
    first_info: u32,
    last_info: u32,
    state: State,
}

impl<S: Storage> Assembler<S> {
    /// Create an empty assembler with explicit frame-length and fragment limits.
    ///
    /// # Errors
    /// The storage is empty or contains an existing fragment owner. On
    /// failure the original storage is returned.
    pub fn new(storage: S, limit: NonZeroUsize) -> Result<Self, (InitError, S)> {
        if storage.slots().is_empty() || storage.slots().iter().any(Option::is_some) {
            return Err((InitError::Storage, storage));
        }
        Ok(Self {
            storage,
            limit,
            count: 0,
            length: 0,
            first_info: 0,
            last_info: 0,
            state: State::Collecting,
        })
    }

    fn clear(&mut self) {
        for slot in &mut self.storage.slots_mut()[..self.count] {
            *slot = None;
        }
        self.count = 0;
        self.length = 0;
    }

    /// Admit a synchronized descriptor, preserving partial frames over polls.
    ///
    /// A hardware drop, empty segment, total length overflow or exhausted
    /// fragment storage invalidates the entire chain. Its tail is discarded
    /// until a terminal descriptor establishes the next frame boundary.
    ///
    /// # Errors
    /// A completed frame has not yet been taken; the new fragment is returned
    /// without changing the existing frame.
    pub fn push(&mut self, fragment: Fragment<S::Owner>) -> Result<Progress, Fragment<S::Owner>> {
        if matches!(self.state, State::Ready | State::Leased) {
            return Err(fragment);
        }
        let completion = fragment.completion;
        let length = self.length.checked_add(usize::from(completion.len));
        if self.state == State::Discarding
            || completion.drop
            || completion.len == 0
            || length.is_none_or(|length| length > self.limit.get())
            || self.count == self.storage.slots().len()
        {
            self.clear();
            self.state = if completion.last {
                State::Collecting
            } else {
                State::Discarding
            };
            return Ok(if completion.last {
                Progress::Discarded
            } else {
                Progress::Pending
            });
        }
        if self.count == 0 {
            self.first_info = completion.info;
        }
        self.last_info = completion.info;
        self.storage.slots_mut()[self.count] = Some(fragment);
        self.count += 1;
        self.length += usize::from(completion.len);
        if completion.last {
            self.state = State::Ready;
            Ok(Progress::Complete)
        } else {
            Ok(Progress::Pending)
        }
    }

    /// Borrow a complete frame and transfer its CPU-only fragment owners.
    ///
    /// The mutable borrow prevents reuse of the storage until the frame is
    /// dropped, which releases any unclaimed fragments.
    pub fn take_ready(&mut self) -> Option<Frame<'_, S::Owner>> {
        if self.state != State::Ready {
            return None;
        }
        self.state = State::Leased;
        Some(Frame {
            slots: &mut self.storage.slots_mut()[..self.count],
            state: &mut self.state,
            count: &mut self.count,
            length: &mut self.length,
            first_info: self.first_info,
            last_info: self.last_info,
        })
    }

    /// Whether no partial, discarded-tail, ready or leased frame remains.
    /// An empty descriptor queue alone is not a complete receive boundary.
    #[must_use = "do not reuse an event route across a partial frame"]
    pub const fn at_frame_boundary(&self) -> bool {
        matches!(self.state, State::Collecting) && self.count == 0
    }

    /// Discard CPU-owned partial or ready frames after an external epoch fence.
    pub fn reset_after_fence(&mut self) {
        self.clear();
        self.state = State::Collecting;
    }
}

/// Normalized Connac3 receive packet type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketKind {
    /// Data/management frame for MAC receive processing.
    Normal,
    /// Normal MAC frame originating from the MCU path.
    NormalMcu,
    /// MCU command response or unsolicited event.
    McuEvent,
    /// TX token-free notification, independent of WFDMA completion.
    TxFree,
    /// TX status records.
    TxStatus,
    /// Raw hardware timing measurement report (`RX_TMR`).
    TimingReport,
    /// Unhandled raw five-bit hardware packet type.
    Other(u8),
}

impl PacketKind {
    /// Both ordinary and MCU-forwarded MAC frames use the Connac3 MAC
    /// descriptor layout. MCU command events are not MAC frames.
    #[must_use = "route both MAC receive formats"]
    pub const fn is_mac_frame(self) -> bool {
        matches!(self, Self::Normal | Self::NormalMcu)
    }
}

/// Classify the first receive descriptor word, preserving the Connac3
/// software-frame override and the event-to-normal-MCU flag conversion.
///
/// This only classifies the packet; the appropriate protocol parser must
/// validate the rest of the complete frame before dispatch.
#[must_use = "route each RX frame to its correct native consumer"]
pub const fn classify(word: u32) -> PacketKind {
    let kind = word.to_le_bytes()[3] >> 3;
    let flags = (word >> 16) & 0xf;
    if kind == 2 || (word >> 16) & 0x380f == 0x3801 {
        PacketKind::Normal
    } else {
        match kind {
            0 => PacketKind::TxStatus,
            4 => PacketKind::TimingReport,
            6 => PacketKind::TxFree,
            7 if flags == 1 => PacketKind::NormalMcu,
            7 => PacketKind::McuEvent,
            8 => PacketKind::NormalMcu,
            _ => PacketKind::Other(kind),
        }
    }
}

/// Read the first word from a sequence of synchronized fragments, even when
/// the word straddles the first two or more buffers.
///
/// Returns no classification if the entire prefix does not fit.
#[must_use = "reject incomplete packet type headers"]
pub fn classify_fragments<'a>(fragments: impl Iterator<Item = &'a [u8]>) -> Option<PacketKind> {
    wireless_ieee80211::scatter::Cursor::new(fragments)
        .word()
        .ok()
        .map(classify)
}

/// Result of a bounded refill pass, including the actual remaining deficit.
#[derive(Debug, Eq, PartialEq)]
pub struct Refill<E> {
    /// Newly published receive descriptors.
    pub posted: usize,
    /// Unoccupied receive slots below the hardware ring capacity.
    pub debt: usize,
    /// The allocation/mapping failure that stopped this pass, if any.
    pub shortage: Option<E>,
}

/// Refill failure that requires the caller to handle ring ownership.
#[derive(Debug, Eq, PartialEq)]
pub enum RefillError<E> {
    /// Receive refill must not be used on a TX ring.
    WrongDirection,
    /// Earlier unpublished owners require explicit resolution first.
    Staged,
    /// Ring access or publication failed. Any still-staged mappings remain
    /// owned by the ring and must be resolved or drained after a fence.
    Ring(ring::Error<E>),
}

/// Replenish a receive ring with one producer update for the entire batch.
///
/// Allocation pressure publishes the successfully staged prefix and returns
/// the real remaining deficit. A ring failure is not an allocation shortage:
/// the caller must close admission and recover any retained owners. Mappings
/// returned by a failed stage were never published and may be dropped.
///
/// # Errors
/// Wrong ring direction, preexisting staged entries, or ring access failure.
pub fn refill<B: ring::Io, S: ring::Storage, E>(
    ring: &mut Ring<B, S>,
    budget: usize,
    mut allocate: impl FnMut() -> Result<(Buffer, S::Owner), E>,
) -> Result<Refill<E>, RefillError<B::Error>> {
    if ring.kind().is_tx() {
        return Err(RefillError::WrongDirection);
    }
    if ring.queued() != ring.published() {
        return Err(RefillError::Staged);
    }
    let available = ring.available().map_err(RefillError::Ring)?;
    let mut shortage = None;
    for _ in 0..available.min(budget) {
        let (buffer, owner) = match allocate() {
            Ok(mapped) => mapped,
            Err(error) => {
                shortage = Some(error);
                break;
            }
        };
        if let Err(failure) = ring.stage_rx(buffer, owner) {
            drop(failure.owner);
            return Err(RefillError::Ring(failure.error));
        }
    }
    let posted = ring.publish().map_err(RefillError::Ring)?;
    Ok(Refill {
        posted,
        debt: available - posted,
        shortage,
    })
}
