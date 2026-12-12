// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (C) 2023 MediaTek Inc.
// Reference: mt7925_reverse_frag0_hdr_trans and mt7925_mac_fill_rx;
// mt76_insert_ccmp_hdr, mac80211.c.
//! Normalize hardware RX framing without copying the original packet body.

use crate::{
    mac_rx::{self, Error, Metadata, Payload},
    rx::{self, FragmentRange},
};
use wireless_ieee80211::{
    frame::{DataHeader, FrameControl, FrameType, MAX_DATA_HEADER_BYTES},
    msdu::encapsulation_prefix,
    qos::QosControl,
    scatter::{Cursor, Span},
    security::ExtendedIv,
    sequence::SequenceControl,
};

/// Maximum rewritten prefix: native data header, extended IV and LLC/SNAP.
pub const MAX_PREFIX_BYTES: usize = MAX_DATA_HEADER_BYTES + 8 + 6;

/// Current station and BSS addresses for recovering a translated fragment.
///
/// The platform must resolve this from the same device epoch and WCID
/// incarnation as the receive frame, not from an arbitrary address cache.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Context {
    /// Receiving interface/link address.
    pub local: [u8; 6],
    /// Immediate transmitting station/link address.
    pub peer: [u8; 6],
    /// Current BSS identifier.
    pub bssid: [u8; 6],
}

/// Payload representation after all device-specific framing edits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    /// Native 802.11 frame.
    Native {
        /// An extended IV was restored; it is no longer stripped.
        restored_iv: bool,
    },
    /// Hardware-translated Ethernet frame.
    Ethernet,
}

/// A normalized packet is a small owned prefix followed by an original suffix.
///
/// The source extent includes the descriptor and padding. No packet body is
/// copied and no output is exposed before complete geometry validation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Plan {
    prefix: [u8; MAX_PREFIX_BYTES],
    prefix_len: usize,
    tail_offset: usize,
    raw_len: usize,
    format: Format,
}

impl Plan {
    /// Validate and recover the original MAC payload across any DMA partition.
    ///
    /// # Errors
    /// Inconsistent descriptor extent, truncated header/padding, missing
    /// station context, impossible fragment layout or missing IV evidence.
    pub fn build<'a, I: Iterator<Item = &'a [u8]> + Clone>(
        metadata: &Metadata,
        fragments: I,
        context: Option<Context>,
    ) -> Result<Self, Error> {
        let mut cursor = Cursor::new(fragments);
        cursor.skip(metadata.offset)?;
        if cursor.clone().remaining()? != metadata.length {
            return Err(Error::Truncated);
        }
        let raw_len = metadata
            .offset
            .checked_add(metadata.length)
            .ok_or(Error::Truncated)?;
        let mut plan = Self {
            prefix: [0; MAX_PREFIX_BYTES],
            prefix_len: 0,
            tail_offset: metadata.offset,
            raw_len,
            format: Format::Ethernet,
        };
        match metadata.payload {
            Payload::Native { pad, ccmp_iv } => plan.native(metadata, cursor, pad, ccmp_iv)?,
            Payload::Ethernet { pad } => {
                if metadata.length < 14 {
                    return Err(Error::Truncated);
                }
                if let Some(offset) = pad {
                    if offset != 16 || metadata.length < 20 {
                        return Err(Error::Hardware);
                    }
                    cursor.read_into(&mut plan.prefix[..offset])?;
                    if plan.prefix[12..14] != 0x8100_u16.to_be_bytes() {
                        return Err(Error::Hardware);
                    }
                    cursor.skip(2)?;
                    plan.prefix_len = offset;
                    plan.tail_offset = cursor.offset();
                }
            }
            Payload::ReverseTranslation { ccmp_iv } => {
                plan.reverse(metadata, cursor, context.ok_or(Error::Context)?, ccmp_iv)?;
            }
        }
        // Check the final output length as well as all source ranges.
        plan.prefix_len
            .checked_add(
                raw_len
                    .checked_sub(plan.tail_offset)
                    .ok_or(Error::Truncated)?,
            )
            .ok_or(Error::Truncated)?;
        Ok(plan)
    }

    fn append(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let destination = self
            .prefix
            .get_mut(self.prefix_len..)
            .and_then(|tail| tail.get_mut(..bytes.len()))
            .ok_or(Error::Truncated)?;
        destination.copy_from_slice(bytes);
        self.prefix_len += bytes.len();
        Ok(())
    }

    fn restore_iv(&mut self, metadata: &Metadata) -> Result<(), Error> {
        let mut pn = metadata.security.pn.ok_or(Error::Security)?;
        if !metadata.security.decrypted || !matches!(metadata.security.cipher, 4 | 9 | 10) {
            return Err(Error::Security);
        }
        // RX status stores PN5..PN0; the shared IV encoder uses PN0..PN5.
        pn.reverse();
        let iv = ExtendedIv::new(pn, metadata.security.key).map_err(|_| Error::Security)?;
        self.append(&iv.to_wire())
    }

    fn native<'a>(
        &mut self,
        metadata: &Metadata,
        mut cursor: Cursor<'a, impl Iterator<Item = &'a [u8]>>,
        pad: Option<usize>,
        ccmp_iv: bool,
    ) -> Result<(), Error> {
        let bytes = cursor.read::<2>()?;
        let control = FrameControl::from_wire(bytes);
        let length = control.fixed_header_len();
        if control.version() != 0
            || metadata.length < length
            || pad.is_some_and(|offset| offset != length)
        {
            return Err(Error::Hardware);
        }
        self.format = Format::Native {
            restored_iv: ccmp_iv,
        };
        if pad.is_none() && !ccmp_iv {
            return Ok(());
        }
        // Copy only the fixed header when rewriting its immediate successor.
        self.prefix[..2].copy_from_slice(&bytes);
        cursor.read_into(&mut self.prefix[2..length])?;
        self.prefix_len = length;
        if pad.is_some() {
            cursor.skip(2)?;
        }
        if ccmp_iv {
            self.restore_iv(metadata)?;
        }
        self.tail_offset = cursor.offset();
        Ok(())
    }

    fn reverse<'a>(
        &mut self,
        metadata: &Metadata,
        mut cursor: Cursor<'a, impl Iterator<Item = &'a [u8]> + Clone>,
        context: Context,
        ccmp_iv: bool,
    ) -> Result<(), Error> {
        let header = metadata.header.ok_or(Error::Context)?;
        let control = header.control;
        let sequence = SequenceControl::from_wire(header.sequence.to_le_bytes());
        // Only the first fragment contains an Ethernet type/length field.
        if !metadata.unicast()
            || control.frame_type() != FrameType::Data
            || control.subtype() & 4 != 0
            || !control.more_fragments()
            || sequence.fragment() != 0
        {
            return Err(Error::Hardware);
        }
        let destination = cursor.read::<6>()?;
        let source = cursor.read::<6>()?;
        // Keep the original EtherType bytes in the surviving DMA suffix.
        let protocol = u16::from_be_bytes(cursor.clone().read()?);
        let third = match (control.is_to_ds(), control.is_from_ds()) {
            (false, false) => context.bssid,
            (false, true) => source,
            (true, _) => destination,
        };
        self.prefix_len = DataHeader {
            control,
            duration: 0,
            receiver: context.local,
            transmitter: context.peer,
            third,
            fourth: control.four_address().then_some(source),
            sequence,
            qos: control
                .qos_data()
                .then_some(QosControl::from_wire(header.qos.to_le_bytes())),
            ht: (control.qos_data() && control.order()).then_some(header.ht),
        }
        .encode(&mut self.prefix)
        .map_err(|_| Error::Hardware)?;
        if ccmp_iv {
            self.restore_iv(metadata)?;
        }
        if let Some(snap) = encapsulation_prefix(protocol) {
            self.append(&snap)?;
        } else {
            cursor.skip(2)?;
        }
        self.tail_offset = cursor.offset();
        self.format = Format::Native {
            restored_iv: ccmp_iv,
        };
        Ok(())
    }

    /// Normalized output format, distinct from the original RXD plan.
    #[must_use = "select native or translated MAC admission"]
    pub const fn format(&self) -> Format {
        self.format
    }

    /// Exact normalized output length.
    #[must_use = "bound downstream packet access to the normalized extent"]
    pub const fn len(&self) -> usize {
        self.prefix_len + (self.raw_len - self.tail_offset)
    }

    /// Whether the normalized output is empty.
    #[must_use = "reject empty packets before delivery"]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Rewritten prefix, empty in the ordinary no-edit case.
    #[must_use = "prepend only the bounded replacement prefix"]
    pub fn prefix(&self) -> &[u8] {
        &self.prefix[..self.prefix_len]
    }

    /// Start of the unchanged suffix in the original DMA byte sequence.
    #[must_use = "transfer original packet owners from this byte offset"]
    pub const fn tail_offset(&self) -> usize {
        self.tail_offset
    }

    /// Borrow the complete normalized byte sequence without copying.
    ///
    /// # Errors
    /// Source extent differs from the original checked packet.
    pub fn chunks<'a, I: Iterator<Item = &'a [u8]> + Clone>(
        &'a self,
        fragments: I,
    ) -> Result<impl Iterator<Item = &'a [u8]>, Error> {
        let mut cursor = Cursor::new(fragments);
        cursor.skip(self.tail_offset)?;
        if cursor.clone().remaining()? != self.raw_len - self.tail_offset {
            return Err(Error::Truncated);
        }
        Ok(core::iter::once(self.prefix())
            .filter(|bytes| !bytes.is_empty())
            .chain(cursor.into_chunks()))
    }
}

/// A normalized receive frame retaining the original CPU-only DMA owners.
///
/// The MAC consumer can inspect the complete normalized logical packet or
/// consume it into its bounded prefix and original fragment ranges. It
/// cannot accidentally deliver the raw descriptor or an unremoved pad.
#[derive(Debug)]
pub struct Frame<'f, 'a, T> {
    metadata: Metadata,
    plan: Plan,
    original: &'f mut rx::Frame<'a, T>,
}

impl<'f, 'a, T: AsRef<[u8]>> Frame<'f, 'a, T> {
    /// Parse and normalize one complete owned RX chain. Resolve station
    /// context only for translated first fragments that need it.
    ///
    /// # Errors
    /// Malformed receive metadata, owner extent mismatch or invalid recovery.
    pub fn parse(
        original: &'f mut rx::Frame<'a, T>,
        context: impl FnOnce(&Metadata) -> Option<Context>,
    ) -> Result<Self, Error> {
        let mut length = 0usize;
        for fragment in original.fragments() {
            let extent = fragment.owner.as_ref().len();
            if extent != usize::from(fragment.completion.len) {
                return Err(Error::Truncated);
            }
            length = length.checked_add(extent).ok_or(Error::Truncated)?;
        }
        if length != original.length() {
            return Err(Error::Truncated);
        }
        let fragments = original.fragments().map(|fragment| fragment.owner.as_ref());
        let metadata = mac_rx::parse(fragments.clone())?;
        let context = if matches!(metadata.payload, Payload::ReverseTranslation { .. }) {
            context(&metadata)
        } else {
            None
        };
        let plan = Plan::build(&metadata, fragments, context)?;
        Ok(Self {
            metadata,
            plan,
            original,
        })
    }

    /// Original validated descriptor and radio/security metadata.
    #[must_use = "retain original hardware receive evidence"]
    pub const fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    /// The normalized packet representation and exact output length.
    #[must_use = "use the normalized rather than original payload geometry"]
    pub const fn plan(&self) -> &Plan {
        &self.plan
    }

    /// Raw first-descriptor WFDMA information for checksum interpretation.
    #[must_use = "preserve hardware completion evidence"]
    pub const fn first_info(&self) -> u32 {
        self.original.first_info()
    }

    /// Borrow every normalized byte in order.
    ///
    /// # Errors
    /// The original backing extent no longer matches the checked plan.
    pub fn chunks(&self) -> Result<impl Iterator<Item = &[u8]>, Error> {
        self.plan.chunks(
            self.original
                .fragments()
                .map(|fragment| fragment.owner.as_ref()),
        )
    }

    /// Count the original owners intersecting the surviving suffix.
    #[must_use = "allocate only the required original-fragment metadata"]
    pub fn owner_count(&self) -> usize {
        let mut skip = self.plan.tail_offset;
        self.original
            .fragments()
            .filter(|fragment| {
                let length = usize::from(fragment.completion.len);
                if skip >= length {
                    skip -= length;
                    false
                } else {
                    skip = 0;
                    true
                }
            })
            .count()
    }

    /// Borrow the normalized frame as a checked shared scatter span.
    ///
    /// # Errors
    /// The original backing or scratch table is inconsistent.
    pub fn span<'data: 'view, 'view>(
        &'data self,
        scratch: &'view mut [&'data [u8]],
    ) -> Result<Span<'view>, Error> {
        Ok(Span::from_chunks(self.chunks()?, scratch)?)
    }

    /// Detach the normalized frame into caller-owned metadata storage.
    ///
    /// Ring scratch slots may be reused immediately. No data bytes are copied.
    ///
    /// # Errors
    /// Occupied or undersized storage, or inconsistent original frame.
    pub fn detach<S: AsMut<[Option<FragmentRange<T>>]> + AsRef<[Option<FragmentRange<T>>]>>(
        self,
        mut storage: S,
    ) -> Result<Owned<T, S>, Error> {
        let count = self.owner_count();
        if storage.as_ref().len() < count || storage.as_ref().iter().any(Option::is_some) {
            return Err(Error::Truncated);
        }
        let metadata = self.metadata;
        let first_info = self.first_info();
        let (plan, ranges) = self.into_parts()?;
        for (slot, range) in storage.as_mut().iter_mut().zip(ranges) {
            *slot = Some(range);
        }
        Ok(Owned {
            metadata,
            plan,
            first_info,
            storage,
            owner: core::marker::PhantomData,
        })
    }

    /// Transfer the bounded rewritten prefix and surviving original owners.
    ///
    /// # Errors
    /// An original fragment was already removed or its extent is inconsistent.
    pub fn into_parts(self) -> Result<(Plan, impl Iterator<Item = FragmentRange<T>> + 'f), Error> {
        let suffix = self
            .original
            .take_suffix(self.plan.tail_offset())
            .map_err(|_| Error::Truncated)?;
        Ok((self.plan, suffix))
    }
}

/// Detached normalized CPU packet with exclusive original fragment storage.
#[derive(Debug)]
pub struct Owned<T, S> {
    metadata: Metadata,
    plan: Plan,
    first_info: u32,
    storage: S,
    owner: core::marker::PhantomData<T>,
}

impl<T: AsRef<[u8]>, S: AsRef<[Option<FragmentRange<T>>]>> Owned<T, S> {
    /// Original hardware metadata.
    #[must_use = "retain original receive evidence through deferral"]
    pub const fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    /// Normalized packet plan.
    #[must_use = "use the checked normalized byte extent"]
    pub const fn plan(&self) -> &Plan {
        &self.plan
    }

    /// Original first descriptor information word.
    #[must_use = "retain checksum evidence"]
    pub const fn first_info(&self) -> u32 {
        self.first_info
    }

    /// Original retained packet fragments, in receive order.
    ///
    /// The replacement prefix is separate from the original allocations.
    pub fn fragments(&self) -> impl Iterator<Item = &FragmentRange<T>> + Clone {
        self.storage.as_ref().iter().flatten()
    }

    /// Number of slice-table entries needed for a normalized span.
    #[must_use = "size caller-owned scratch metadata"]
    pub fn chunk_count(&self) -> usize {
        usize::from(!self.plan.prefix().is_empty()) + self.storage.as_ref().iter().flatten().count()
    }

    fn chunks(&self) -> impl Iterator<Item = Result<&[u8], Error>> {
        core::iter::once(self.plan.prefix())
            .filter(|prefix| !prefix.is_empty())
            .map(Ok)
            .chain(
                self.fragments()
                    .map(|fragment| fragment.bytes().map_err(|_| Error::Truncated)),
            )
    }

    /// Borrow the original bytes directly if no linearization is required.
    ///
    /// # Errors
    /// The detached backing extent does not match the normalized plan.
    pub fn contiguous(&self) -> Result<Option<&[u8]>, Error> {
        let mut chunks = self.chunks();
        let first = chunks.next().transpose()?.unwrap_or_default();
        if chunks.next().transpose()?.is_some() {
            return Ok(None);
        }
        if first.len() != self.plan.len() {
            return Err(Error::Truncated);
        }
        Ok(Some(first))
    }

    /// Linearize the normalized frame into caller-owned storage of its
    /// exact checked size. No slice table or temporary payload is needed.
    ///
    /// # Errors
    /// The destination or original backing extent is inconsistent. A
    /// failed copy must not be used by the caller.
    pub fn copy_into(&self, mut output: &mut [u8]) -> Result<(), Error> {
        if output.len() != self.plan.len() {
            return Err(Error::Truncated);
        }
        for chunk in self.chunks() {
            let chunk = chunk?;
            let (destination, rest) = output
                .split_at_mut_checked(chunk.len())
                .ok_or(Error::Truncated)?;
            destination.copy_from_slice(chunk);
            output = rest;
        }
        if !output.is_empty() {
            return Err(Error::Truncated);
        }
        Ok(())
    }

    /// Borrow the exact normalized original bytes after leaving the ring.
    ///
    /// # Errors
    /// Owner extent or scratch geometry is inconsistent.
    pub fn span<'data: 'view, 'view>(
        &'data self,
        scratch: &'view mut [&'data [u8]],
    ) -> Result<Span<'view>, Error> {
        let mut count = 0;
        for chunk in self.chunks() {
            *scratch.get_mut(count).ok_or(Error::Truncated)? = chunk?;
            count += 1;
        }
        let span = Span::new(&scratch[..count])?;
        if span.len() != self.plan.len() {
            return Err(Error::Truncated);
        }
        Ok(span)
    }

    /// Return the original packet metadata and storage for exclusive delivery.
    #[must_use = "consume original owners exactly once"]
    pub fn into_parts(self) -> (Plan, S) {
        (self.plan, self.storage)
    }
}
