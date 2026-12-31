// SPDX-License-Identifier: GPL-2.0-only
// Policy derived from backports 7.2 net/mac80211/{tx,sta_info,cfg}.c.
// Copyright 2002-2005, Instant802 Networks, Inc.
// Copyright 2005-2006, Devicescape Software, Inc.
// Copyright 2006-2007 Jiri Benc
// Copyright 2006-2010 Johannes Berg
// Copyright 2013-2015 Intel Mobile Communications GmbH
// Copyright 2015-2017 Intel Deutschland GmbH
// Copyright 2018-2026 Intel Corporation
//! Shared AP beacon and power-save policy, independent of firmware transport.
//!
//! The caller serializes the AP owner with station and channel-context changes.
//! The radio adapter must correlate completion receipts to the exact published
//! beacon or lifecycle operation; a timer alone is not transmission evidence.

pub mod buffer;
pub mod lifecycle;
pub mod port;
pub mod power_save;
use core::num::{NonZeroU8, NonZeroU16};
use wireless_ieee80211::element::{ElementId, Elements};

/// Maximum non-S1G association ID.
pub const MAX_AID: u16 = 2007;
const BITMAP_LEN: usize = 251;

/// Failure of an AP operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Association ID is outside the normal TIM domain.
    Aid,
    /// Invalid U-APSD access-category mask.
    AccessCategories,
    /// Malformed or ambiguous beacon template.
    Template,
    /// Caller-provided destination is too short.
    Buffer,
    /// Invalid lifecycle transition.
    State,
    /// An outstanding operation is already reserved.
    Busy,
    /// Receipt belongs to another operation or incarnation.
    Stale,
    /// Monotonic identity space is exhausted.
    Exhausted,
    /// Invalid or unsupported link number.
    Link,
    /// Offload responsibility does not permit this operation.
    Offload,
}

/// An association identifier, excluding reserved AID zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Aid(NonZeroU16);

impl Aid {
    /// Validate an ordinary association identifier.
    ///
    /// # Errors
    /// Returns an error outside 1 through 2007.
    pub fn new(value: u16) -> Result<Self, Error> {
        NonZeroU16::new(value)
            .filter(|value| value.get() <= MAX_AID)
            .map(Self)
            .ok_or(Error::Aid)
    }

    /// Numeric association identifier.
    #[must_use = "the returned identifier is not otherwise used"]
    pub const fn get(self) -> u16 {
        self.0.get()
    }
}

/// Access-category bit mask in WMM order: VO, VI, BE, BK (bits 0..3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccessCategories(u8);

impl AccessCategories {
    /// Validate a mask.
    ///
    /// # Errors
    /// Returns an error for reserved bits.
    pub const fn new(mask: u8) -> Result<Self, Error> {
        if mask & !15 == 0 {
            Ok(Self(mask))
        } else {
            Err(Error::AccessCategories)
        }
    }

    /// Convert a 16-bit driver/TXQ TID mask into access categories.
    /// TIDs 8..15 are not WMM data TIDs.
    #[must_use = "the returned mask is not otherwise used"]
    pub const fn from_tids(tids: u16) -> Self {
        Self(
            ((tids & 0xc0 != 0) as u8)
                | (((tids & 0x30 != 0) as u8) << 1)
                | (((tids & 0x09 != 0) as u8) << 2)
                | (((tids & 0x06 != 0) as u8) << 3),
        )
    }

    /// Union of two queue-presence masks.
    #[must_use = "the returned mask is not otherwise used"]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether there is pending traffic that should set TIM.
    /// When every AC is U-APSD enabled, all ACs indicate TIM.
    #[must_use = "the returned policy decision is not otherwise used"]
    pub const fn indicates(self, delivery_enabled: Self) -> bool {
        let ignored = if delivery_enabled.0 == 15 {
            0
        } else {
            delivery_enabled.0
        };
        self.0 & !ignored != 0
    }
}

/// Ordinary TIM partial virtual bitmap, including the reserved AID-zero bit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tim {
    bitmap: [u8; BITMAP_LEN],
}

impl Tim {
    /// Empty bitmap.
    #[must_use = "the returned bitmap is not otherwise used"]
    pub const fn new() -> Self {
        Self {
            bitmap: [0; BITMAP_LEN],
        }
    }

    /// Change one association's indication; returns whether it changed.
    pub fn set(&mut self, aid: Aid, pending: bool) -> bool {
        let index = usize::from(aid.get());
        let byte = &mut self.bitmap[index / 8];
        let bit = 1 << (index % 8);
        let previous = *byte & bit != 0;
        if pending {
            *byte |= bit;
        } else {
            *byte &= !bit;
        }
        previous != pending
    }

    /// Encode the complete TIM information element without changing state.
    ///
    /// # Errors
    /// Returns an error for an invalid DTIM count or insufficient destination.
    pub fn write<'a>(
        &self,
        period: NonZeroU8,
        count: u8,
        multicast: bool,
        output: &'a mut [u8],
    ) -> Result<&'a mut [u8], Error> {
        if count >= period.get() {
            return Err(Error::State);
        }
        let first = self.bitmap.iter().position(|byte| *byte != 0).unwrap_or(0) & !1;
        let last = self.bitmap.iter().rposition(|byte| *byte != 0).unwrap_or(0);
        let pvb = &self.bitmap[first..=last];
        let length = u8::try_from(pvb.len() + 3).map_err(|_| Error::Buffer)?;
        let offset = u8::try_from(first).map_err(|_| Error::Buffer)?;
        let bytes = output.get_mut(..pvb.len() + 5).ok_or(Error::Buffer)?;
        bytes[..5].copy_from_slice(&[
            5,
            length,
            count,
            period.get(),
            offset | u8::from(count == 0 && multicast),
        ]);
        bytes[5..].copy_from_slice(pvb);
        Ok(bytes)
    }
}

impl Default for Tim {
    fn default() -> Self {
        Self::new()
    }
}

/// Borrowed split beacon template supplied by the control plane. The owner
/// retains both regions until the corresponding firmware DMA use is retired.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BeaconTemplate<'a> {
    head: &'a [u8],
    tail: &'a [u8],
}

impl<'a> BeaconTemplate<'a> {
    /// Check a normal beacon head and tail, with a single dynamic TIM gap.
    ///
    /// # Errors
    /// Returns an error for a malformed beacon or an embedded TIM.
    pub fn new(head: &'a [u8], tail: &'a [u8]) -> Result<Self, Error> {
        // Management header (24), timestamp (8), interval (2), capability (2).
        let ies = head.get(36..).ok_or(Error::Template)?;
        if head[0] != 0x80 || head[1] & 0xc7 != 0 || head[22] & 15 != 0 || head[32..34] == [0, 0] {
            return Err(Error::Template);
        }
        for element in Elements::new(ies).chain(Elements::new(tail)) {
            if element.map_err(|_| Error::Template)?.id == ElementId::Standard(5) {
                return Err(Error::Template);
            }
        }
        Ok(Self { head, tail })
    }

    /// WMM admission policy from the actual advertised beacon parameters.
    /// No TSPECs are admitted by this initial native AP policy.
    ///
    /// # Errors
    /// Malformed or duplicate WMM parameter element, or duplicate AC.
    pub fn wmm(self) -> Result<crate::tx_scheduler::Wmm, Error> {
        let mut policy = crate::tx_scheduler::Wmm::default();
        let mut found = false;
        for element in Elements::new(&self.head[36..]).chain(Elements::new(self.tail)) {
            let element = element.map_err(|_| Error::Template)?;
            if element.id != ElementId::Standard(221)
                || !element.payload.starts_with(&[0x00, 0x50, 0xf2, 2])
            {
                continue;
            }
            // WMM Parameter Element: OUI/type, subtype, version, QoS
            // Info/reserved, and exactly four four-byte AC records.
            let payload = element.payload;
            if found || payload.len() != 24 || payload[4..6] != [1, 1] {
                return Err(Error::Template);
            }
            found = true;
            let mut seen = 0u8;
            for record in payload[8..].as_chunks::<4>().0 {
                let aci = (record[0] >> 5) & 3;
                let bit = 1 << aci;
                if seen & bit != 0 {
                    return Err(Error::Template);
                }
                seen |= bit;
                if record[0] & 0x10 != 0 {
                    // Wire ACI order: BE, BK, VI, VO; ordinary UPs 0..7.
                    policy.admission_required |= [0x09, 0x06, 0x30, 0xc0][usize::from(aci)];
                }
            }
        }
        Ok(policy)
    }

    /// Borrow the immutable region before TIM.
    #[must_use = "the returned region is not otherwise used"]
    pub const fn head(self) -> &'a [u8] {
        self.head
    }

    /// Borrow the immutable region after TIM.
    #[must_use = "the returned region is not otherwise used"]
    pub const fn tail(self) -> &'a [u8] {
        self.tail
    }
}

/// Explicit responsibility for beacon countdown and delivery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BeaconOwner {
    /// Host constructs each TIM and receives a transmission receipt.
    Host,
    /// Firmware owns generation; adapter must report actual DTIM transmission.
    Firmware,
}

/// Unique identity of one beacon reservation within one link incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BeaconTicket {
    incarnation: BeaconIdentity,
    serial: u64,
    count: u8,
    multicast: bool,
}

impl BeaconTicket {
    /// DTIM count advertised by the reserved beacon.
    #[must_use = "the returned count is not otherwise used"]
    pub const fn count(self) -> u8 {
        self.count
    }

    /// Whether this beacon advertises group-addressed traffic.
    #[must_use = "the returned flag is not otherwise used"]
    pub const fn multicast(self) -> bool {
        self.multicast
    }
}

/// Per-link beacon clock with one outstanding host publication.
/// The initial count follows mac80211's zero-initialized DTIM state.
#[derive(Debug)]
pub struct BeaconClock {
    incarnation: BeaconIdentity,
    serial: u64,
    period: NonZeroU8,
    count: u8,
    owner: BeaconOwner,
    group_owner: GroupOwner,
    accepting: bool,
    last_transmitted: Option<BeaconTicket>,
    reserved: Option<BeaconTicket>,
    published: bool,
    delivery: Option<BeaconTicket>,
}

impl BeaconClock {
    /// Create a clock for a fresh, externally unique link incarnation.
    #[must_use = "the returned beacon clock is not otherwise used"]
    pub(crate) const fn new(
        incarnation: BeaconIdentity,
        period: NonZeroU8,
        owner: BeaconOwner,
        group_owner: GroupOwner,
    ) -> Self {
        Self {
            incarnation,
            serial: 0,
            period,
            count: 0,
            owner,
            group_owner,
            accepting: true,
            last_transmitted: None,
            reserved: None,
            published: false,
            delivery: None,
        }
    }

    /// Snapshot of the current countdown, without consuming a beacon interval.
    #[must_use = "the returned count is not otherwise used"]
    pub const fn count(&self) -> u8 {
        self.count
    }

    fn next_ticket(&mut self, count: u8, pending_group: bool) -> Result<BeaconTicket, Error> {
        let serial = self.serial.checked_add(1).ok_or(Error::Exhausted)?;
        self.serial = serial;
        Ok(BeaconTicket {
            incarnation: self.incarnation,
            serial,
            count,
            multicast: count == 0 && pending_group,
        })
    }

    /// Reserve the next host-generated beacon; no state advances until
    /// transmission is confirmed. Repeated template retrieval is independent.
    ///
    /// # Errors
    /// Returns an error for firmware-owned generation or an outstanding beacon.
    pub fn reserve(&mut self, pending_group: bool) -> Result<BeaconTicket, Error> {
        if self.owner != BeaconOwner::Host {
            return Err(Error::Offload);
        }
        if !self.accepting {
            return Err(Error::State);
        }
        if self.reserved.is_some() {
            return Err(Error::Busy);
        }
        let count = if self.count == 0 {
            self.period.get() - 1
        } else {
            self.count - 1
        };
        let ticket = self.next_ticket(count, pending_group)?;
        self.reserved = Some(ticket);
        Ok(ticket)
    }

    /// Encode the TIM belonging to the exact reserved host beacon.
    ///
    /// # Errors
    /// Returns an error for a stale ticket or insufficient output.
    pub fn write_tim<'a>(
        &self,
        ticket: BeaconTicket,
        tim: &Tim,
        output: &'a mut [u8],
    ) -> Result<&'a mut [u8], Error> {
        if self.reserved != Some(ticket) || self.published {
            return Err(Error::Stale);
        }
        tim.write(self.period, ticket.count, ticket.multicast, output)
    }

    /// Mark descriptor/firmware acceptance, closing prepublication cancellation.
    ///
    /// # Errors
    /// Returns an error for a stale or already published reservation.
    pub fn publish(&mut self, ticket: BeaconTicket) -> Result<(), Error> {
        if self.reserved != Some(ticket) || self.published {
            return Err(Error::Stale);
        }
        if !self.accepting {
            return Err(Error::State);
        }
        self.published = true;
        Ok(())
    }

    /// Cancel an unpublished host beacon, preserving the countdown.
    ///
    /// # Errors
    /// Returns an error for a stale ticket or published owner.
    pub fn cancel(&mut self, ticket: BeaconTicket) -> Result<(), Error> {
        if self.reserved != Some(ticket) || self.published {
            return Err(Error::Stale);
        }
        self.reserved = None;
        Ok(())
    }

    /// Retire the exact published beacon; only confirmed transmission opens
    /// the advertised group-delivery window.
    ///
    /// # Errors
    /// Returns an error for stale or unpublished evidence.
    pub fn complete(&mut self, ticket: BeaconTicket, transmitted: bool) -> Result<(), Error> {
        if self.reserved != Some(ticket) || !self.published {
            return Err(Error::Stale);
        }
        self.reserved = None;
        self.published = false;
        if transmitted {
            self.count = ticket.count;
            self.last_transmitted = Some(ticket);
            self.delivery =
                (self.accepting && self.group_owner == GroupOwner::Host && ticket.multicast)
                    .then_some(ticket);
        }
        Ok(())
    }

    /// Accept an ordered firmware transmission receipt. The adapter must
    /// supply actual transmitted count/bitmap-control, not template content.
    ///
    /// # Errors
    /// Returns an error for host ownership or invalid DTIM fields.
    pub fn firmware_transmitted(
        &mut self,
        incarnation: BeaconIdentity,
        sequence: u64,
        count: u8,
        multicast: bool,
    ) -> Result<BeaconTicket, Error> {
        if self.owner != BeaconOwner::Firmware {
            return Err(Error::Offload);
        }
        if incarnation != self.incarnation || sequence <= self.serial {
            return Err(Error::Stale);
        }
        if count >= self.period.get() || (count != 0 && multicast) {
            return Err(Error::State);
        }
        let ticket = BeaconTicket {
            incarnation,
            serial: sequence,
            count,
            multicast,
        };
        self.serial = sequence;
        self.count = count;
        self.last_transmitted = Some(ticket);
        self.delivery =
            (self.accepting && self.group_owner == GroupOwner::Host && multicast).then_some(ticket);
        Ok(ticket)
    }

    /// Test whether the exact transmitted DTIM permits host group delivery.
    #[must_use = "the returned permission is not otherwise used"]
    pub fn group_allowed(&self, ticket: BeaconTicket) -> bool {
        self.accepting && self.group_owner == GroupOwner::Host && self.delivery == Some(ticket)
    }

    /// Close group admission when the advertised queue has been drained.
    ///
    /// # Errors
    /// Returns an error for a stale or unadvertised DTIM.
    pub fn finish_group(&mut self, ticket: BeaconTicket) -> Result<(), Error> {
        if !self.group_allowed(ticket) {
            return Err(Error::Stale);
        }
        self.delivery = None;
        Ok(())
    }
}

/// Identity of a beacon-producing AP incarnation. Both the registered link
/// and the successful start operation must match.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BeaconIdentity {
    link: lifecycle::LinkIdentity,
    start_serial: u64,
}

impl BeaconIdentity {
    /// Registered AP link.
    #[must_use = "the returned identity is not otherwise used"]
    pub const fn link(self) -> lifecycle::LinkIdentity {
        self.link
    }
}

/// Independent ownership of group-addressed power-save buffering.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GroupOwner {
    /// The host owns the queued packet until an advertised DTIM.
    Host,
    /// Firmware/hardware owns group buffering and delivery.
    Firmware,
}

/// Validated nl80211 CSA countdown offsets into a beacon tail or probe
/// response. Linux supports at most two counters per region.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CsaOffsets<'a> {
    region: &'a [u8],
    offsets: &'a [u16],
}

impl<'a> CsaOffsets<'a> {
    /// Validate the original byte values and offsets before publication.
    ///
    /// # Errors
    /// Returns an error for too many counters, a duplicate, a zero offset
    /// (the reference's absent-counter sentinel), or an inconsistent byte.
    pub fn new(region: &'a [u8], offsets: &'a [u16], count: u8) -> Result<Self, Error> {
        if offsets.len() > 2 || (offsets.len() == 2 && offsets[0] == offsets[1]) {
            return Err(Error::Template);
        }
        for &offset in offsets {
            if offset == 0 || region.get(usize::from(offset)) != Some(&count) {
                return Err(Error::Template);
            }
        }
        Ok(Self { region, offsets })
    }

    /// Borrow the unmodified region. An adapter may map it directly if the
    /// firmware handles counter changes itself.
    #[must_use = "the returned region is not otherwise used"]
    pub const fn region(self) -> &'a [u8] {
        self.region
    }

    /// Borrow checked offsets relative to the original region, not to the
    /// assembled beacon whose TIM length can vary.
    #[must_use = "the returned offsets are not otherwise used"]
    pub const fn offsets(self) -> &'a [u16] {
        self.offsets
    }

    /// Write a mutable copy of just this region into caller-owned storage.
    /// The immutable original remains valid for concurrent template users.
    ///
    /// # Errors
    /// Returns an error for an insufficient destination or zero countdown.
    pub fn write(self, count: u8, output: &mut [u8]) -> Result<&mut [u8], Error> {
        if count == 0 {
            return Err(Error::State);
        }
        let dest = output.get_mut(..self.region.len()).ok_or(Error::Buffer)?;
        dest.copy_from_slice(self.region);
        for &offset in self.offsets {
            dest[usize::from(offset)] = count;
        }
        Ok(dest)
    }
}

impl BeaconClock {
    /// Identity of the active beacon producer.
    #[must_use = "the returned identity is not otherwise used"]
    pub const fn identity(&self) -> BeaconIdentity {
        self.incarnation
    }

    /// Ownership of group-addressed buffered packets.
    #[must_use = "the returned ownership policy is not otherwise used"]
    pub const fn group_owner(&self) -> GroupOwner {
        self.group_owner
    }

    /// Retrieve a TIM snapshot without consuming a TBTT.
    ///
    /// # Errors
    /// Returns an error if the output is too short.
    pub fn preview_tim<'a>(
        &self,
        tim: &Tim,
        pending_group: bool,
        output: &'a mut [u8],
    ) -> Result<&'a mut [u8], Error> {
        tim.write(self.period, self.count, pending_group, output)
    }

    const fn pause(&mut self) {
        self.accepting = false;
        self.delivery = None;
        if !self.published {
            self.reserved = None;
        }
    }

    const fn resume(&mut self) {
        self.accepting = true;
    }
}
