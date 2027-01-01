// SPDX-License-Identifier: GPL-2.0-only
//! Assemble RXDMA continuation buffers without copying their payloads.
//!
//! The ring flag delimits a logical MSDU; its final `MSDU_END` TLV supplies
//! completion and geometry, with chip-specific metadata decoded separately.
//! Keep the first and final descriptor metadata and every original page
//! owner, rather than copying the last TLV over the first buffer.

use crate::{
    rx_owner::{CpuBuffer, Mapping},
    rx_route::{Event, Group, Origin},
    rx_wire::{PushReason, RX_DMA_BYTES},
};

/// Continuation assembly, geometry or ownership validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Caller-provided continuation storage has invalid geometry.
    InvalidStorage,
    /// Required continuation storage already contains an owner.
    OccupiedStorage,
    /// Complete chain is not available for the requested transition.
    NotReady,
    /// Terminal event does not permit receive delivery.
    RejectedEvent,
    /// Ring continuation state is incompatible with the current chain.
    InvalidContinuation,
    /// Buffers do not belong to the same physical receive origin.
    OriginMismatch,
    /// Chain combines incompatible ring event kinds.
    MixedRingTypes,
    /// Chain combines incompatible exception classifications.
    MixedException,
    /// Continuation chain exceeds its bounded storage.
    StorageFull,
    /// Completed terminal MSDU metadata is absent.
    MissingEnd,
    /// Payload length is inconsistent with the available buffer extents.
    InvalidLength,
    /// RX descriptor prefix geometry is invalid.
    InvalidDescriptor,
    /// Captured hardware link disagrees with the resolved origin.
    InvalidLink,
    /// Terminal hardware completion is not established.
    Incomplete,
}

/// Chip-specific RX descriptor prefix length programmed into RXDMA.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Layout {
    descriptor_bytes: u16,
}

impl Layout {
    /// # Errors
    /// Requires a positive prefix smaller than the full DMA data window.
    pub const fn new(descriptor_bytes: u16) -> Result<Self, Error> {
        if descriptor_bytes == 0 || descriptor_bytes >= RX_DMA_BYTES {
            return Err(Error::InvalidDescriptor);
        }
        Ok(Self { descriptor_bytes })
    }
}

/// Decode these fields from the actual first/final synchronized RX TLVs,
/// not an arbitrary intermediate buffer's incomplete `MSDU_END` data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct End {
    /// Completed logical MSDU payload length in bytes.
    pub length: u16,
    /// Padding before the L3 header within the first buffer.
    pub l3_padding: u8,
    /// Terminal hardware MSDU completion indication.
    pub done: bool,
    /// Optional validated terminal hardware source-link selector.
    pub hardware_link: Option<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Idle,
    Collecting,
    Discarding,
    Ready,
}

/// Outcome of adding a synchronized buffer to the assembler.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// Await further continuation buffers.
    Pending,
    /// Complete chain available for final geometry validation.
    Ready,
    /// Chain rejected for the given reason; discard its owners.
    Dropped(Error),
}

/// Rejected push retaining its incoming synchronized buffer.
#[derive(Debug)]
pub struct PushError<T> {
    /// Buffer that could not be consumed by the assembler.
    pub owner: CpuBuffer<T>,
}

/// Exclusive storage for the bounded continuation chain.
pub trait Storage<T>: AsRef<[Option<CpuBuffer<T>>]> + AsMut<[Option<CpuBuffer<T>>]> {}

impl<T, S: AsRef<[Option<CpuBuffer<T>>]> + AsMut<[Option<CpuBuffer<T>>]>> Storage<T> for S {}

/// One assembler per hardware destination ring. Storage is provided by
/// the adapter; an incomplete or corrupted chain cannot grow without bound.
#[derive(Debug)]
pub struct Assembler<T, S: Storage<T>> {
    slots: S,
    owner: core::marker::PhantomData<T>,
    count: usize,
    state: State,
    destination: Option<u8>,
    position: u64,
}

fn acceptable(event: Event) -> bool {
    if event.msdu().drop_requested() {
        return false;
    }
    match event {
        Event::Reo(entry) => entry.reason() == PushReason::Routing,
        Event::Link { .. } => false, // exception fragments follow their own reassembly path
        Event::Wbm(entry) => {
            matches!(entry.reason(),PushReason::Error(code) if entry.source().known_code(code))
                && !entry.internal_error()
        }
    }
}

fn compatible<T>(first: &CpuBuffer<T>, next: &CpuBuffer<T>) -> Result<(), Error> {
    if !matches!(
        (first.mapping(), next.mapping()),
        (Mapping::Refill(_), Mapping::Refill(_))
    ) {
        return Err(Error::InvalidContinuation);
    }
    if first.origin() != next.origin() {
        return Err(Error::OriginMismatch);
    }
    if !matches!(
        (first.event(), next.event()),
        (Event::Reo(_), Event::Reo(_)) | (Event::Wbm(_), Event::Wbm(_))
    ) {
        return Err(Error::MixedRingTypes);
    }
    if let (Event::Wbm(a), Event::Wbm(b)) = (first.event(), next.event())
        && (a.source() != b.source() || a.reason() != b.reason())
    {
        return Err(Error::MixedException);
    }
    Ok(())
}

impl<T, S: Storage<T>> Assembler<T, S> {
    /// # Errors
    /// Requires nonempty, vacant caller-owned scratch.
    pub fn new(slots: S) -> Result<Self, Error> {
        if slots.as_ref().is_empty() {
            return Err(Error::InvalidStorage);
        }
        if slots.as_ref().iter().any(Option::is_some) {
            return Err(Error::OccupiedStorage);
        }
        Ok(Self {
            slots,
            owner: core::marker::PhantomData,
            count: 0,
            state: State::Idle,
            destination: None,
            position: 0,
        })
    }

    /// Assign the physical REO destination, independent of any ring ID
    /// reported in a completion. Retain one assembler for that ring's life.
    ///
    /// # Errors
    /// Requires the same empty, nonzero storage as [`Self::new`].
    pub fn new_reo(slots: S, destination: u8) -> Result<Self, Error> {
        let mut assembler = Self::new(slots)?;
        assembler.destination = Some(destination);
        Ok(assembler)
    }

    fn clear(&mut self) {
        for slot in &mut self.slots.as_mut()[..self.count] {
            *slot = None;
        }
        self.count = 0;
    }

    fn reject(&mut self, reason: Error, continuation: bool) -> Progress {
        self.clear();
        self.state = if continuation {
            State::Discarding
        } else {
            State::Idle
        };
        Progress::Dropped(reason)
    }

    /// The caller lost or rejected a ring entry before it could acquire
    /// the CPU buffer. Never splice the subsequent tail into a new MSDU.
    /// A known terminal boundary resynchronizes the stream; otherwise
    /// discard through the next known terminal record.
    pub fn invalidate(&mut self, continuation: Option<bool>) {
        self.position = self.position.saturating_add(1);
        self.clear();
        self.state = if continuation == Some(false) {
            State::Idle
        } else {
            State::Discarding
        };
    }

    /// At a confirmed empty ring after any bounded refresh, purge an
    /// incomplete chain as in Wave 7 patch 742. At a poll work limit,
    /// retain a valid partial chain for the next poll instead.
    ///
    /// A later orphan tail is discarded until a terminal boundary.
    #[must_use = "record whether an incomplete chain was disposed"]
    pub fn purge_incomplete(&mut self) -> bool {
        if self.state != State::Collecting {
            return false;
        }
        self.reject(Error::Incomplete, true);
        true
    }

    /// Append one synchronized page. Complete chains must be consumed
    /// before the next page is accepted. A rejected page and any partial
    /// chain are recycled, independently of refill-slot ownership.
    ///
    /// # Errors
    /// Returns the owner intact if an earlier complete chain is awaiting
    /// validation and transfer.
    pub fn push(&mut self, buffer: CpuBuffer<T>) -> Result<Progress, PushError<T>> {
        if self.state == State::Ready {
            return Err(PushError { owner: buffer });
        }
        // Count every consumed descriptor, including discarded buffers.
        // A failed sync or claim takes the invalidate path instead.
        self.position = self.position.saturating_add(1);
        let event = buffer.event();
        let continuation = event.msdu().continuation();
        if self.state == State::Discarding {
            return Ok(self.reject(Error::Incomplete, continuation));
        }
        if !acceptable(event) {
            return Ok(self.reject(Error::RejectedEvent, continuation));
        }
        if continuation
            && (event.msdu().last() || matches!(buffer.mapping(), Mapping::Reinjected(_)))
        {
            return Ok(self.reject(Error::InvalidContinuation, true));
        }
        if let Some(first) = self.slots.as_ref()[0].as_ref()
            && let Err(reason) = compatible(first, &buffer)
        {
            return Ok(self.reject(reason, continuation));
        }
        let Some(slot) = self.slots.as_mut().get_mut(self.count) else {
            return Ok(self.reject(Error::StorageFull, continuation));
        };
        *slot = Some(buffer);
        self.count += 1;
        if continuation {
            self.state = State::Collecting;
            Ok(Progress::Pending)
        } else {
            self.state = State::Ready;
            Ok(Progress::Ready)
        }
    }

    /// Borrow first and final buffers of the assembled chain, if present.
    #[must_use = "decode first and final TLVs only after the terminal buffer arrives"]
    pub fn ends(&self) -> Option<(&CpuBuffer<T>, &CpuBuffer<T>)> {
        if self.state != State::Ready {
            return None;
        }
        Some((
            self.slots.as_ref().first()?.as_ref()?,
            self.slots
                .as_ref()
                .get(self.count.checked_sub(1)?)?
                .as_ref()?,
        ))
    }

    fn geometry(
        &self,
        layout: Layout,
        end: End,
        group: &Group<impl crate::cookie::DirectoryHandle>,
    ) -> Result<Geometry, Error> {
        let (first, last) = self.ends().ok_or(Error::NotReady)?;
        if !end.done {
            return Err(Error::MissingEnd);
        }
        if end.length == 0 || end.length > 0x3fff || end.l3_padding > 3 {
            return Err(Error::InvalidLength);
        }
        let (first_offset, first_capacity) = match first.mapping() {
            Mapping::Reinjected(window) => {
                if self.count != 1
                    || layout.descriptor_bytes != crate::rx_compact::DESCRIPTOR_BYTES_U16
                    || end.length != window.frame_bytes()
                {
                    return Err(Error::InvalidLength);
                }
                (layout.descriptor_bytes, window.frame_bytes())
            }
            Mapping::Refill(_) => {
                let first_offset = layout
                    .descriptor_bytes
                    .checked_add(u16::from(end.l3_padding))
                    .filter(|offset| *offset < RX_DMA_BYTES)
                    .ok_or(Error::InvalidDescriptor)?;
                let first_capacity = RX_DMA_BYTES - first_offset;
                let next_capacity = RX_DMA_BYTES - layout.descriptor_bytes;
                let expected = 1 + usize::from(
                    end.length
                        .saturating_sub(first_capacity)
                        .div_ceil(next_capacity),
                );
                if expected != self.count {
                    return Err(Error::InvalidLength);
                }
                (first_offset, first_capacity)
            }
        };
        let mut origin = first.origin();
        if let Some(link) = end.hardware_link {
            origin = group
                .late_link(origin, link)
                .map_err(|_| Error::InvalidLink)?;
        } else if origin.link.is_none() {
            return Err(Error::InvalidLink);
        }
        Ok(Geometry {
            origin,
            destination: self.destination,
            position: self.position,
            first: first.event(),
            last: last.event(),
            first_offset,
            first_capacity,
            next_offset: layout.descriptor_bytes,
            length: end.length,
        })
    }

    /// Decode the real compact first/final descriptor prefixes from the
    /// synchronized owners, then validate the entire payload geometry.
    /// Normal REO uses its ring link; WBM resolves the final TLV link.
    ///
    /// # Errors
    /// Rejects incomplete or truncated descriptors and recycles the chain,
    /// or rejects invalid geometry or routing. An incomplete chain is
    /// retained until it has a terminal buffer.
    pub fn finish_compact(
        &mut self,
        group: &Group<impl crate::cookie::DirectoryHandle>,
        bytes: impl for<'b> Fn(&'b T) -> &'b [u8],
    ) -> Result<(Packet<'_, T>, crate::rx_compact::Metadata), Error> {
        let (first, last) = self.ends().ok_or(Error::NotReady)?;
        let late_link = matches!(last.event(), Event::Wbm(_));
        let metadata =
            match crate::rx_compact::Metadata::decode(bytes(first.owner()), bytes(last.owner())) {
                Ok(metadata) => metadata,
                Err(error) => {
                    self.reject(Error::InvalidDescriptor, false);
                    return Err(match error {
                        crate::rx_compact::Error::Incomplete => Error::MissingEnd,
                        crate::rx_compact::Error::Truncated => Error::InvalidDescriptor,
                        crate::rx_compact::Error::InvalidLength => Error::InvalidLength,
                    });
                }
            };
        let layout = Layout {
            descriptor_bytes: crate::rx_compact::DESCRIPTOR_BYTES_U16,
        };
        let packet = self.finish(layout, metadata.msdu.end(late_link), group)?;
        Ok((packet, metadata))
    }

    /// Validate the complete chain and return an allocation-free iterator
    /// that transfers each page with its exact payload offset and length.
    /// No payload is exposed until the complete chain's geometry is valid.
    ///
    /// # Errors
    /// An invalid complete chain is recycled. A non-ready assembler
    /// retains its partial chain, if any.
    pub fn finish(
        &mut self,
        layout: Layout,
        end: End,
        group: &Group<impl crate::cookie::DirectoryHandle>,
    ) -> Result<Packet<'_, T>, Error> {
        if self.state != State::Ready {
            return Err(Error::NotReady);
        }
        let geometry = match self.geometry(layout, end, group) {
            Ok(geometry) => geometry,
            Err(error) => {
                self.reject(error, false);
                return Err(error);
            }
        };
        let count = self.count;
        self.count = 0;
        self.state = State::Idle;
        Ok(Packet {
            slots: &mut self.slots.as_mut()[..count],
            owner: core::marker::PhantomData,
            index: 0,
            remaining: geometry.length,
            geometry,
        })
    }
}

impl<T, S: Storage<T>> Drop for Assembler<T, S> {
    fn drop(&mut self) {
        self.clear();
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Geometry {
    origin: Origin,
    destination: Option<u8>,
    position: u64,
    first: Event,
    last: Event,
    first_offset: u16,
    first_capacity: u16,
    next_offset: u16,
    length: u16,
}

/// A CPU-owned page and the validated payload span within its DMA window.
#[derive(Debug)]
pub struct Fragment<T> {
    /// Original synchronized buffer owner.
    pub buffer: CpuBuffer<T>,
    /// Payload byte offset inside the original DMA window.
    pub offset: u16,
    /// Validated payload byte length in this buffer.
    pub length: u16,
}

/// A borrowed subrange of an original synchronized receive buffer.
#[derive(Debug)]
pub struct FragmentRef<'a, T> {
    /// Borrowed synchronized packet or page owner.
    pub owner: &'a T,
    /// Payload byte offset inside the original DMA window.
    pub offset: u16,
    /// Validated payload byte length in this buffer.
    pub length: u16,
}

/// Owns the complete chain until all pages have been transferred or
/// discarded. Dropping early recycles any unconsumed page owners.
#[derive(Debug)]
pub struct Chain<T, S: Storage<T>> {
    slots: S,
    owner: core::marker::PhantomData<T>,
    index: usize,
    remaining: u16,
    geometry: Geometry,
}

/// Complete packet still borrowing its ring assembler's scratch slots.
pub type Packet<'a, T> = Chain<T, &'a mut [Option<CpuBuffer<T>>]>;

impl<T, S: Storage<T>> Chain<T, S> {
    /// Number of synchronized receive buffers in this complete chain.
    #[must_use = "the buffer count describes the complete received packet"]
    pub fn buffer_count(&self) -> usize {
        self.slots.as_ref().len()
    }

    /// Inspect a single unconsumed CPU-owned compact descriptor. The
    /// caller establishes which pool and refill initialized this window.
    #[must_use = "the descriptor bytes must be validated before decoding"]
    pub fn single_descriptor(
        &self,
        bytes: impl for<'b> Fn(&'b T) -> Option<&'b [u8]>,
    ) -> Option<&[u8]> {
        if self.index != 0 || self.slots.as_ref().len() != 1 {
            return None;
        }
        let first = self.slots.as_ref().first()?.as_ref()?;
        bytes(first.owner())?.get(..crate::rx_compact::DESCRIPTOR_BYTES)
    }

    /// Transfer the whole validated packet into independent owner storage.
    ///
    /// # Errors
    /// Requires an unconsumed packet and exactly sized, empty destination
    /// slots. Rejected transfers recycle the input owners normally.
    pub fn detach<D: Storage<T>>(mut self, mut storage: D) -> Result<Chain<T, D>, Error> {
        if self.index != 0 {
            return Err(Error::NotReady);
        }
        if storage.as_ref().len() != self.slots.as_ref().len()
            || self.slots.as_ref().iter().any(Option::is_none)
        {
            return Err(Error::InvalidStorage);
        }
        if storage.as_ref().iter().any(Option::is_some) {
            return Err(Error::OccupiedStorage);
        }
        for (destination, source) in storage.as_mut().iter_mut().zip(self.slots.as_mut()) {
            *destination = source.take();
        }
        Ok(Chain {
            slots: storage,
            owner: core::marker::PhantomData,
            index: 0,
            remaining: self.remaining,
            geometry: self.geometry,
        })
    }

    /// Reinjected packets require their original fragment replay ticket.
    #[must_use = "select the full fragment replay admission path"]
    pub fn reinjected(&self) -> bool {
        self.slots
            .as_ref()
            .iter()
            .flatten()
            .any(|buffer| matches!(buffer.mapping(), Mapping::Reinjected(_)))
    }

    /// Physical receive origin of the complete chain.
    #[must_use = "route the complete packet to its originating pdev"]
    pub const fn origin(&self) -> Origin {
        self.geometry.origin
    }

    /// Total validated logical payload length in bytes.
    #[must_use = "preserve the total validated payload size"]
    pub const fn length(&self) -> u16 {
        self.geometry.length
    }

    /// Original ring event from the first buffer.
    #[must_use = "preserve first descriptor metadata"]
    pub const fn first_event(&self) -> Event {
        self.geometry.first
    }

    /// Original ring event from the terminal buffer.
    #[must_use = "preserve final descriptor metadata"]
    pub const fn last_event(&self) -> Event {
        self.geometry.last
    }

    /// Prove adjacency of two complete, unconsumed chains in one live REO
    /// ring. The caller also owns the boot and receive generation. This
    /// check does not by itself establish common MPDU or key identity.
    #[must_use = "discard split frames crossing a ring, gap or invalid descriptor"]
    pub fn follows_reo(&self, previous: &Self) -> bool {
        let here = &self.geometry;
        let prior = &previous.geometry;
        self.index == 0
            && previous.index == 0
            && here.origin == prior.origin
            && here.destination.is_some()
            && here.destination == prior.destination
            && matches!((prior.last, here.first), (Event::Reo(_), Event::Reo(_)))
            && here.position != u64::MAX
            && u64::try_from(self.slots.as_ref().len())
                .is_ok_and(|count| here.position.checked_sub(prior.position) == Some(count))
    }
}

impl<T, S: Storage<T>> Chain<T, S> {
    /// Identify the original backing owner of a decoded payload chunk.
    ///
    /// # Errors
    /// Rejects empty chunks, consumed packets, metadata/headroom, unrelated
    /// storage, overlapping backing ranges, and invalid synchronized extents.
    pub fn locate<'b>(
        &'b self,
        chunk: &[u8],
        bytes: impl for<'c> Fn(&'c T) -> &'c [u8],
    ) -> Result<FragmentRef<'b, T>, Error> {
        if self.index != 0 {
            return Err(Error::NotReady);
        }
        if chunk.is_empty() {
            return Err(Error::InvalidLength);
        }
        let mut remaining = self.geometry.length;
        let mut found = None;
        for (index, slot) in self.slots.as_ref().iter().enumerate() {
            let owner = slot.as_ref().ok_or(Error::InvalidStorage)?.owner();
            let (offset, capacity) = self.geometry.span(index);
            let length = remaining.min(capacity);
            let start = usize::from(offset);
            let span = bytes(owner)
                .get(start..start + usize::from(length))
                .ok_or(Error::InvalidLength)?;
            remaining -= length;
            let Some(delta) = chunk.as_ptr().addr().checked_sub(span.as_ptr().addr()) else {
                continue;
            };
            if delta > span.len() || chunk.len() > span.len() - delta {
                continue;
            }
            if found.is_some() {
                return Err(Error::InvalidStorage);
            }
            let offset = offset
                .checked_add(u16::try_from(delta).map_err(|_| Error::InvalidLength)?)
                .ok_or(Error::InvalidLength)?;
            found = Some(FragmentRef {
                owner,
                offset,
                length: u16::try_from(chunk.len()).map_err(|_| Error::InvalidLength)?,
            });
        }
        if remaining != 0 {
            return Err(Error::InvalidLength);
        }
        found.ok_or(Error::InvalidLength)
    }

    /// Borrow the remaining complete packet's exact synchronized spans.
    /// The caller supplies small slice storage (at most nine RXDMA
    /// windows for a 14-bit MSDU on the compact Wave 7 profile).
    /// The packet retains all owners until the borrow ends.
    ///
    /// # Errors
    /// Requires an unconsumed packet, enough slice slots and complete
    /// synchronized data for every validated span.
    pub fn borrow<'data: 'scratch, 'scratch>(
        &'data self,
        bytes: impl for<'c> Fn(&'c T) -> &'c [u8],
        slices: &'scratch mut [&'data [u8]],
    ) -> Result<wireless_ieee80211::scatter::Span<'scratch>, Error> {
        if self.index != 0 {
            return Err(Error::NotReady);
        }
        let slices = slices
            .get_mut(..self.slots.as_ref().len())
            .ok_or(Error::InvalidStorage)?;
        let mut remaining = self.geometry.length;
        for (index, (destination, slot)) in slices
            .iter_mut()
            .zip(self.slots.as_ref().iter())
            .enumerate()
        {
            let buffer = slot.as_ref().ok_or(Error::InvalidStorage)?;
            let (offset, capacity) = self.geometry.span(index);
            let length = remaining.min(capacity);
            let start = usize::from(offset);
            *destination = bytes(buffer.owner())
                .get(start..start + usize::from(length))
                .ok_or(Error::InvalidLength)?;
            remaining -= length;
        }
        if remaining != 0 {
            return Err(Error::InvalidLength);
        }
        wireless_ieee80211::scatter::Span::new(slices).map_err(|_| Error::InvalidLength)
    }
}

impl Geometry {
    const fn span(self, index: usize) -> (u16, u16) {
        if index == 0 {
            (self.first_offset, self.first_capacity)
        } else {
            (self.next_offset, RX_DMA_BYTES - self.next_offset)
        }
    }
}

impl<T, S: Storage<T>> Iterator for Chain<T, S> {
    type Item = Fragment<T>;

    fn next(&mut self) -> Option<Self::Item> {
        let buffer = self.slots.as_mut().get_mut(self.index)?.take()?;
        let (offset, capacity) = self.geometry.span(self.index);
        let length = self.remaining.min(capacity);
        self.remaining -= length;
        self.index += 1;
        Some(Fragment {
            buffer,
            offset,
            length,
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let count = self.slots.as_ref().len() - self.index;
        (count, Some(count))
    }
}
impl<T, S: Storage<T>> ExactSizeIterator for Chain<T, S> {}
impl<T, S: Storage<T>> Drop for Chain<T, S> {
    fn drop(&mut self) {
        for slot in &mut self.slots.as_mut()[self.index..] {
            *slot = None;
        }
    }
}
