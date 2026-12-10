// SPDX-License-Identifier: GPL-2.0-only
//! Nontransmitted Multiple-BSSID profiles derived from a retained advertisement.
//!
//! The profile is not a received frame. The caller retains the original
//! transmitting BSS and owns the reconstructed IE allocation independently.
//! Reference: pinned backports 7.2 net/wireless/scan.c.

mod inherit;
mod wire;

use super::{Observation, Ssid};
use crate::element::{ElementError, ElementId, Elements};
use crate::element::{RawTlv, RawTlvs};

/// Maximum nontransmitted index admitted by the reference implementation.
pub const MAX_INDEX: u8 = 46;
/// Maximum reconstructed IE bytes accepted by the reference scan path.
pub const MAX_IE_BYTES: usize = 2304;

/// Qualified frontend support for nontransmitted BSS discovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Support {
    /// No qualified Multiple-BSSID support.
    Disabled,
    /// Only advertisements carrying HE Capability are eligible.
    HeOnly,
    /// Accept supported Multiple-BSSID advertisements.
    Enabled,
}

/// Invalid profile or inadequate caller-owned scratch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Malformed TLV geometry in the original or merged element stream.
    Element(ElementError),
    /// Continuation changes the maximum BSSID indicator.
    Indicator,
    /// Missing, duplicate or out-of-range Multiple-BSSID index.
    Index,
    /// Malformed non-inheritance list; never infer security from it.
    NonInheritance,
    /// Missing/ambiguous/oversized reconstructed SSID.
    Ssid,
    /// The caller's scratch or the maximum output extent is insufficient.
    Capacity,
    /// A profile locator does not identify a valid start in the supplied stream.
    Locator,
}

impl From<ElementError> for Error {
    fn from(error: ElementError) -> Self {
        Self::Element(error)
    }
}

/// Exact source and index information for the reconstructed advertisement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity {
    /// Transmitted BSSID whose original observation must stay retained.
    pub transmitted: [u8; 6],
    /// Calculated nontransmitted BSSID.
    pub bssid: [u8; 6],
    /// Advertised maximum BSSID indicator (1..=8).
    pub indicator: u8,
    /// Exact profile index (nonzero and smaller than the address mask).
    pub index: u8,
    /// Byte offset of the initial profile subelement in the source IE stream.
    pub offset: usize,
}

/// A reconstructed nontransmitted BSS, explicitly separate from the
/// actual observed frame and borrowing its original source.
#[derive(Clone, Copy, Debug)]
pub struct Derived<'source, 'output> {
    /// Original actually received beacon/probe, including all metadata.
    pub source: Observation<'source>,
    /// Exact derived identity and provenance.
    pub identity: Identity,
    /// Nontransmitted BSSID Capability value, not the parent's capability.
    pub capability: u16,
    /// SSID decoded from the complete reconstructed IE stream.
    pub ssid: Ssid<'output>,
    /// Reconstructed IE bytes in the caller's independent output allocation.
    pub ies: &'output [u8],
}

/// A candidate profile borrowing the original frame, including any
/// continuation still residing in later Multiple-BSSID elements.
#[derive(Clone, Copy, Debug)]
pub struct Profile<'a> {
    source: Observation<'a>,
    indicator: u8,
    offset: usize,
    outer_offset: usize,
    first: &'a [u8],
    outer_after: &'a [u8],
    last: bool,
}

/// Iterator over profile starts in the original advertisement.
///
/// Unknown
/// subelement types and invalid start markers are ignored, as in cfg80211.
/// Malformed geometry is returned and never fabricated into a profile.
#[derive(Debug)]
pub struct Profiles<'a> {
    source: Observation<'a>,
    outer: RawTlvs<'a>,
    sub: RawTlvs<'a>,
    indicator: u8,
    sub_offset: usize,
    outer_offset: usize,
}

impl<'a> Profiles<'a> {
    /// Discover eligible profiles using the qualified frontend policy.
    #[must_use = "retain each source observation while deriving its profiles"]
    pub fn new(source: Observation<'a>, support: Support) -> Self {
        let admitted = match support {
            Support::Disabled => false,
            Support::Enabled => true,
            Support::HeOnly => {
                Elements::new(source.ies).any(|e| e.is_ok_and(|e| e.id == ElementId::Extension(35)))
            }
        };
        Self {
            source,
            outer: RawTlvs::new(if admitted { source.ies } else { &[] }),
            sub: RawTlvs::new(&[]),
            indicator: 0,
            sub_offset: 0,
            outer_offset: 0,
        }
    }
}

fn next_multiple<'a>(outer: &mut RawTlvs<'a>) -> Result<Option<RawTlv<'a>>, ElementError> {
    while let Some(element) = outer.take()? {
        if element.tag == 71 {
            return Ok(Some(element));
        }
    }
    Ok(None)
}

impl<'a> Iterator for Profiles<'a> {
    type Item = Result<Profile<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.sub.take() {
                Ok(Some(sub)) => {
                    let offset = self.sub_offset;
                    self.sub_offset += sub.bytes.len();
                    if sub.tag == 0 && sub.payload.starts_with(&[83, 2]) && sub.payload.len() >= 4 {
                        return Some(Ok(Profile {
                            source: self.source,
                            indicator: self.indicator,
                            offset,
                            outer_offset: self.outer_offset,
                            first: sub.payload,
                            outer_after: self.outer.rest,
                            last: self.sub.rest.is_empty(),
                        }));
                    }
                }
                Err(error) => {
                    self.sub.rest = &[];
                    return Some(Err(error.into()));
                }
                Ok(None) => match next_multiple(&mut self.outer) {
                    Ok(Some(element)) => {
                        let Some((&indicator, sub)) = element.payload.split_first() else {
                            continue;
                        };
                        if !(1..=8).contains(&indicator) || sub.len() < 3 {
                            continue;
                        }
                        self.indicator = indicator;
                        self.outer_offset =
                            self.source.ies.len() - self.outer.rest.len() - element.bytes.len();
                        self.sub_offset = self.outer_offset + 3;
                        self.sub = RawTlvs::new(sub);
                    }
                    Ok(None) => return None,
                    Err(error) => {
                        self.outer.rest = &[];
                        return Some(Err(error.into()));
                    }
                },
            }
        }
    }
}

impl core::iter::FusedIterator for Profiles<'_> {}

/// Opaque position of a profile start in its original IE stream.
///
/// A caller retaining a locator must also retain the exact observation
/// identity/revision. Offsets alone do not authenticate the source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Locator {
    outer: usize,
    sub: usize,
}

impl Locator {
    /// Resolve within the same original source observation, inspecting at
    /// most one bounded Multiple-BSSID element before the continuation.
    ///
    /// # Errors
    /// The position is no longer a valid profile start.
    pub fn resolve(self, source: Observation<'_>) -> Result<Profile<'_>, Error> {
        let mut outer = RawTlvs::new(source.ies.get(self.outer..).ok_or(Error::Locator)?);
        let element = outer.take()?.ok_or(Error::Locator)?;
        if element.tag != 71 {
            return Err(Error::Locator);
        }
        let (&indicator, sub) = element.payload.split_first().ok_or(Error::Locator)?;
        if !(1..=8).contains(&indicator) {
            return Err(Error::Locator);
        }
        let mut sub = RawTlvs::new(sub);
        let mut offset = self.outer + 3;
        while let Some(element) = sub.take()? {
            if offset == self.sub {
                if element.tag != 0
                    || !element.payload.starts_with(&[83, 2])
                    || element.payload.len() < 4
                {
                    return Err(Error::Locator);
                }
                return Ok(Profile {
                    source,
                    indicator,
                    offset,
                    outer_offset: self.outer,
                    first: element.payload,
                    outer_after: outer.rest,
                    last: sub.rest.is_empty(),
                });
            }
            offset += element.bytes.len();
        }
        Err(Error::Locator)
    }
}

impl<'a> Profile<'a> {
    /// Position to retain alongside the exact source observation revision.
    #[must_use = "retain the original profile position"]
    pub const fn locator(self) -> Locator {
        Locator {
            outer: self.outer_offset,
            sub: self.offset,
        }
    }

    fn chunks(self, mut consume: impl FnMut(&[u8]) -> Result<(), Error>) -> Result<(), Error> {
        consume(self.first)?;
        let mut last = self.last;
        let mut outer = RawTlvs::new(self.outer_after);
        while last {
            let Some(element) = next_multiple(&mut outer)? else {
                break;
            };
            let Some((&indicator, sub)) = element.payload.split_first() else {
                break;
            };
            let mut sub = RawTlvs::new(sub);
            let Ok(Some(next)) = sub.take() else {
                break;
            };
            if next.tag != 0 || next.payload.len() < 2 || next.payload[0] == 83 {
                break;
            }
            if indicator != self.indicator {
                return Err(Error::Indicator);
            }
            consume(next.payload)?;
            last = sub.rest.is_empty();
        }
        Ok(())
    }

    /// Reconstruct the complete profile into caller-owned scratch. Separate
    /// output storage receives the inherited IEs; no synthetic frame is
    /// allocated and the received source is never modified.
    ///
    /// # Errors
    /// Invalid continuation, profile index, SSID, non-inheritance list or
    /// insufficient capacity. Scratch may be modified; no derived record
    /// is returned on failure.
    pub fn materialize<'output>(
        self,
        profile_scratch: &mut [u8],
        output: &'output mut [u8],
    ) -> Result<Derived<'a, 'output>, Error> {
        let mut merged_len = 0usize;
        self.chunks(|chunk| {
            let end = merged_len.checked_add(chunk.len()).ok_or(Error::Capacity)?;
            profile_scratch
                .get_mut(merged_len..end)
                .ok_or(Error::Capacity)?
                .copy_from_slice(chunk);
            merged_len = end;
            Ok(())
        })?;
        let merged = &profile_scratch[..merged_len];
        wire::validate(self.source.ies)?;
        wire::validate(merged)?;
        let capability = u16::from_le_bytes(
            *merged
                .get(2..4)
                .and_then(|b| b.first_chunk::<2>())
                .ok_or(Error::Capacity)?,
        );
        let mut index = None;
        for element in Elements::new(merged) {
            let element = element?;
            if element.id == inherit::INDEX {
                let value = *element.payload.first().ok_or(Error::Index)?;
                if value == 0
                    || value > MAX_INDEX
                    || u16::from(value) >= (1u16 << self.indicator)
                    || index.replace(value).is_some()
                {
                    return Err(Error::Index);
                }
            }
        }
        let index = index.ok_or(Error::Index)?;
        let mut length = 0usize;
        inherit::emit(self.source.ies, merged, index, |bytes| {
            length = length.checked_add(bytes.len()).ok_or(Error::Capacity)?;
            Ok(())
        })?;
        if length == 0 || length > MAX_IE_BYTES || length > output.len() {
            return Err(Error::Capacity);
        }
        let mut written = 0;
        inherit::emit(self.source.ies, merged, index, |bytes| {
            let end = written + bytes.len();
            output[written..end].copy_from_slice(bytes);
            written = end;
            Ok(())
        })?;
        let ies = &output[..written];
        let ssid = super::parse_ssid(ies).map_err(|_| Error::Ssid)?;
        // A nontransmitted profile must actually identify its SSID;
        // hidden zero-length/zero-filled SSID remains distinct from missing.
        if ssid == Ssid::Missing {
            return Err(Error::Ssid);
        }
        let mut bssid = self.source.bssid;
        let mask = ((1u16 << self.indicator) - 1).to_le_bytes()[0];
        bssid[5] = (bssid[5] & !mask) | (bssid[5].wrapping_add(index) & mask);
        Ok(Derived {
            source: self.source,
            identity: Identity {
                transmitted: self.source.bssid,
                bssid,
                indicator: self.indicator,
                index,
                offset: self.offset,
            },
            capability,
            ssid,
            ies,
        })
    }
}
