// SPDX-License-Identifier: GPL-2.0-only
//! Standalone Qualcomm sounding and raw compressed-feedback metadata.
//!
//! The direct-buffer owner retires DMA. Shared beamforming owns qualified
//! IEEE reports. These codecs do not promote vendor samples to standard CSI,
//! infer a successful upload from command status, or authorize RF activity.
use crate::{
    direct_buffer::{self, wire},
    transport::VifTarget,
    wmi::{Message, Services, Tag, Tlv},
    wmi_peer,
};
use core::num::NonZeroU64;
use wireless_mac80211::{beamforming, telemetry::Stamp};

/// Standalone sounding service in the recovered Wave 7 host mapping.
pub const SERVICE: u16 = 369;
/// Maximum repeat results represented by the completion ABI.
pub const REPEATS: u32 = 5;
/// Maximum peer count represented in the qualified stock host command buffer.
pub const MAX_PEERS: usize = 3;

/// Wire, binding, or transaction validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Malformed or unqualified wire format.
    Wire,
    /// Invalid or conflicting peer or capture incarnation.
    Identity,
    /// Missing negotiated capability or incompatible ring.
    Unsupported,
    /// Invalid size, field, or DMA payload extent.
    Geometry,
    /// Duplicate or contradictory observation.
    Duplicate,
    /// Observation occurred after the logical deadline.
    Expired,
    /// Incomparable clock or reversed time.
    Clock,
}

/// Original firmware peer and shared beamforming identity. The adapter
/// obtains both from the actual live association before admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Peer {
    /// Exact link address and VIF.
    pub target: wmi_peer::Target,
    /// Shared beamforming peer/channel/capability incarnation.
    pub identity: beamforming::Identity,
}

/// Raw command bitfields (not inferred IEEE selectors).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Parameters {
    /// Feedback type, two bits.
    pub feedback: u8,
    /// Grouping selector, two bits.
    pub grouping: u8,
    /// Codebook selector.
    pub codebook: bool,
    /// Bandwidth selector, three bits.
    pub bandwidth: u8,
    /// Request triggered channel-quality feedback.
    pub triggered_cqi: bool,
    /// Requested number of repetitions.
    pub repeats: u32,
}

impl Parameters {
    fn packed(self) -> Result<u32, Error> {
        if self.feedback >= 4
            || self.grouping >= 4
            || self.bandwidth >= 8
            || self.repeats == 0
            || self.repeats > REPEATS
        {
            return Err(Error::Geometry);
        }
        Ok(u32::from(self.feedback)
            | (u32::from(self.grouping) << 2)
            | (u32::from(self.codebook) << 4)
            | (u32::from(self.bandwidth) << 5)
            | (u32::from(self.triggered_cqi) << 8))
    }
}

/// One VDEV command, scoped to the original live peer set. No allocations.
/// The actual capability and permissible sounding format must be negotiated
/// independently of the raw wire bitfields.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// Exact VIF and physical radio.
    pub vif: VifTarget,
    /// Original nonreused command incarnation, assigned by ingress owner.
    pub generation: NonZeroU64,
    /// All original peers with qualified shared identities.
    pub peers: &'a [Peer],
    /// Requested raw firmware parameters.
    pub parameters: Parameters,
    /// Original submission time.
    pub started: Stamp,
    /// Maximum logical observation age in nanoseconds.
    pub timeout_ns: NonZeroU64,
}

fn unicast(addr: [u8; 6]) -> bool {
    addr != [0; 6] && addr[0] & 1 == 0
}

impl Request<'_> {
    fn validate(self) -> Result<(), Error> {
        let first = self.peers.first().ok_or(Error::Geometry)?;
        if self.peers.len() > MAX_PEERS {
            return Err(Error::Geometry);
        }
        self.parameters.packed()?;
        for (i, p) in self.peers.iter().enumerate() {
            if p.target.vif != self.vif
                || !unicast(p.target.address)
                || p.identity.scope.interface.is_none()
                || p.identity.scope.link.is_none()
                || p.identity.scope.peer.is_none()
                || p.identity.scope.per_link() != first.identity.scope.per_link()
                || p.identity.channel != first.identity.channel
                || self.peers[..i].iter().any(|old| {
                    old.target.address == p.target.address
                        || old.identity.scope.peer == p.identity.scope.peer
                })
            {
                return Err(Error::Identity);
            }
        }
        Ok(())
    }

    /// Encode exact command and peer MAC array. Output is unchanged on error.
    /// The caller still owns RF legality, negotiated format and publication.
    ///
    /// # Errors
    /// Missing service or matching ring, invalid peer set, fields or output.
    pub fn encode(
        self,
        services: &Services,
        cap: wire::Capability,
        dst: &mut [u8],
    ) -> Result<usize, Error> {
        self.validate()?;
        if !services.contains(SERVICE)
            || cap.pdev != self.vif.radio.firmware_pdev
            || cap.module != direct_buffer::Module::Sounding
            || cap.entries < 2
            || cap.bytes == 0
            || !cap.alignment.is_power_of_two()
        {
            return Err(Error::Unsupported);
        }
        let packed = self.parameters.packed()?;
        let size = 24 + 8 * self.peers.len();
        let array_size = u32::try_from(size - 24).map_err(|_| Error::Geometry)?;
        let out = dst.get_mut(..size).ok_or(Error::Geometry)?;
        out.fill(0);
        for (i, w) in [
            0x1d023,
            0x0491_000c,
            self.vif.vdev,
            packed,
            self.parameters.repeats,
            0x0013_0000 | array_size,
        ]
        .into_iter()
        .enumerate()
        {
            out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
        }
        for (record, peer) in out[24..].as_chunks_mut::<8>().0.iter_mut().zip(self.peers) {
            record[..6].copy_from_slice(&peer.target.address);
        }
        Ok(size)
    }
}

/// Firmware status event. Neither raw status nor uploaded field alone is
/// a physical producer fence. Repeat words retain original raw values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Completion<'a> {
    /// Firmware VDEV.
    pub vdev: u32,
    /// Original firmware status code.
    pub status: u32,
    /// Raw reported buffer-upload field.
    pub uploaded: u32,
    /// Original repeat-result words (maximum five).
    repeats: &'a [u8],
}

impl<'a> Completion<'a> {
    /// Decode the fixed record and repeat array as recovered from the host
    /// attribute table. Never interpret absent status as success.
    ///
    /// # Errors
    /// Wrong ID/tag, malformed length, excess repeat records or trailing data.
    pub fn parse(message: Message<'a>) -> Result<Self, Error> {
        if message.header.id.get() != 0x1d026 {
            return Err(Error::Wire);
        }
        let mut tlvs = message.tlvs.iter();
        let fixed = tlvs.next().ok_or(Error::Wire)?;
        let [vdev, status, uploaded] = words::<3>(fixed, Tag(0x492))?;
        let array = tlvs.next().ok_or(Error::Wire)?;
        if array.tag != Tag::ARRAY_U32
            || !array.value.len().is_multiple_of(4)
            || array.value.len() > REPEATS as usize * 4
            || tlvs.next().is_some()
        {
            return Err(Error::Wire);
        }
        Ok(Self {
            vdev,
            status,
            uploaded,
            repeats: array.value,
        })
    }

    /// Original repeat-result words, without inventing their semantics.
    pub fn repeat_words(self) -> impl ExactSizeIterator<Item = u32> + 'a {
        self.repeats
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(u32::from_le_bytes)
    }
}

fn words<const N: usize>(tlv: Tlv<'_>, tag: Tag) -> Result<[u32; N], Error> {
    let (chunks, tail) = tlv.value.as_chunks::<4>();
    if tlv.tag != tag || !tail.is_empty() || chunks.len() != N {
        return Err(Error::Wire);
    }
    Ok(core::array::from_fn(|i| u32::from_le_bytes(chunks[i])))
}

/// DMA payload range described by firmware, never an unchecked pointer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Range {
    /// Byte offset from the original mapping.
    pub offset: u32,
    /// Byte count.
    pub length: u16,
}
impl Range {
    const fn end(self) -> Option<u32> {
        self.offset.checked_add(self.length as u32)
    }
    /// Borrow the exact bounded range from an already synchronized mapping.
    ///
    /// # Errors
    /// Invalid offset or extent.
    pub fn slice(self, bytes: &[u8]) -> Result<&[u8], Error> {
        let end = self.end().ok_or(Error::Geometry)?;
        bytes
            .get(self.offset as usize..end as usize)
            .ok_or(Error::Geometry)
    }
}

/// Recovered 32-byte CV metadata including its TLV header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cv {
    /// Raw firmware feedback type.
    pub feedback: u32,
    /// Raw feedback parameters.
    pub parameters: u32,
    /// Average SNR bytes.
    pub average: Range,
    /// Differential SNR bytes.
    pub differential: Range,
    /// Original link peer MAC.
    pub peer: [u8; 6],
    /// Remaining raw field.
    pub extension: u32,
}

const fn pair(raw: u32) -> Range {
    Range {
        offset: raw >> 16,
        length: u16::from_le_bytes([raw.to_le_bytes()[0], raw.to_le_bytes()[1]]),
    }
}

const fn address(low: u32, high: u32) -> [u8; 6] {
    let lo = low.to_le_bytes();
    let hi = high.to_le_bytes();
    [lo[0], lo[1], lo[2], lo[3], hi[0], hi[1]]
}

impl Cv {
    /// Decode a record with its independently qualified nested tag.
    ///
    /// # Errors
    /// Wrong tag, extent or non-unicast peer.
    pub fn parse(tlv: Tlv<'_>, tag: Tag) -> Result<Self, Error> {
        let [
            feedback,
            parameters,
            average,
            differential,
            low,
            high,
            extension,
        ] = words::<7>(tlv, tag)?;
        let peer = address(low, high);
        if !unicast(peer) {
            return Err(Error::Identity);
        }
        Ok(Self {
            feedback,
            parameters,
            average: pair(average),
            differential: pair(differential),
            peer,
            extension,
        })
    }

    /// Borrow only the declared average and differential bytes. Neither is
    /// automatically a standard beamforming report or calibrated SNR.
    ///
    /// # Errors
    /// Out-of-mapping or overlapping nonempty ranges.
    pub fn payload(self, bytes: &[u8]) -> Result<[&[u8]; 2], Error> {
        let a = self.average.slice(bytes)?;
        let d = self.differential.slice(bytes)?;
        if !a.is_empty()
            && !d.is_empty()
            && self.average.offset < self.differential.end().ok_or(Error::Geometry)?
            && self.differential.offset < self.average.end().ok_or(Error::Geometry)?
        {
            return Err(Error::Geometry);
        }
        Ok([a, d])
    }
}

/// One of three CQI slots. The offset is computed from its actual slot
/// index, not its compact ordinal within the active-mask population.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CqiSlot {
    /// Original sparse slot index.
    pub index: u8,
    /// Raw two-bit slot selector.
    pub selector: u8,
    /// Original peer address.
    pub peer: [u8; 6],
    /// Exact bounded data extent.
    pub range: Range,
}

/// Recovered 36-byte CQI metadata including its TLV header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cqi {
    /// Complete original flags word.
    pub flags: u32,
    base: Range,
    peers: [[u8; 6]; 3],
}

impl Cqi {
    /// Decode the original mask, peer records and common extent.
    ///
    /// # Errors
    /// Wrong record type, invalid active peer or overlapping slots.
    pub fn parse(tlv: Tlv<'_>, tag: Tag) -> Result<Self, Error> {
        let [extent, lo0, hi0, lo1, hi1, lo2, hi2, flags] = words::<8>(tlv, tag)?;
        let peers = [address(lo0, hi0), address(lo1, hi1), address(lo2, hi2)];
        let base = pair(extent);
        for (i, peer) in peers.iter().enumerate() {
            if flags & (1 << i) != 0 && !unicast(*peer) {
                return Err(Error::Identity);
            }
        }
        let result = Self { flags, base, peers };
        let mut previous_end = 0;
        for slot in result.slots() {
            if slot.range.offset < previous_end {
                return Err(Error::Geometry);
            }
            previous_end = slot.range.end().ok_or(Error::Geometry)?;
        }
        Ok(result)
    }

    /// Iterate only actual active slots, preserving original spacing.
    pub fn slots(self) -> impl Iterator<Item = CqiSlot> {
        [0u8, 1, 2]
            .into_iter()
            .filter(move |&i| self.flags & (1 << i) != 0)
            .map(move |i| CqiSlot {
                index: i,
                selector: ((self.flags >> (3 + 2 * i)) & 3) as u8,
                peer: self.peers[usize::from(i)],
                range: Range {
                    offset: self.base.offset + u32::from(i) * 512,
                    ..self.base
                },
            })
    }

    /// Verify every active slot fits the original DMA mapping.
    ///
    /// # Errors
    /// Any active extent is out of bounds.
    pub fn validate_payload(self, bytes: &[u8]) -> Result<(), Error> {
        for slot in self.slots() {
            slot.range.slice(bytes)?;
        }
        Ok(())
    }
}

/// Original ingress identity for a command result or data indication. No
/// nonce exists on the wire, so the adapter must serialize and fence
/// old producers before assigning a successor generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ingress {
    /// Original VIF incarnation, including radio boot.
    pub vif: VifTarget,
    /// Original command generation, captured before deferred work.
    pub generation: NonZeroU64,
    /// Original observation time.
    pub at: Stamp,
}

/// Original completion fields, retained independently of DMA data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StatusEvidence {
    /// Raw completion status.
    pub status: u32,
    /// Raw reported buffer-upload field.
    pub uploaded: u32,
    repeats: [u32; REPEATS as usize],
    count: usize,
}

impl StatusEvidence {
    /// Actual original repeat-result words, excluding unused storage.
    #[must_use = "preserve the original repeat evidence"]
    pub fn repeats(&self) -> &[u32] {
        &self.repeats[..self.count]
    }
}

/// Driver command-level observation join.
///
/// Stores no DMA ownership and no
/// competing beamforming policy. The shared per-peer owner controls report
/// completion; the ring owner controls actual mapping retirement.
#[derive(Debug)]
pub struct Exchange<'a> {
    request: Request<'a>,
    seen: &'a mut [Option<wire::Descriptor>],
    status: Option<StatusEvidence>,
    cancelled: bool,
}

impl<'a> Exchange<'a> {
    /// Bind one bounded observation inventory to an original request.
    ///
    /// # Errors
    /// Invalid request or occupied/empty caller storage.
    pub fn new(
        request: Request<'a>,
        seen: &'a mut [Option<wire::Descriptor>],
    ) -> Result<Self, Error> {
        request.validate()?;
        if seen.is_empty() || seen.iter().any(Option::is_some) {
            return Err(Error::Geometry);
        }
        Ok(Self {
            request,
            seen,
            status: None,
            cancelled: false,
        })
    }

    fn check(&self, ingress: Ingress) -> Result<(), Error> {
        if ingress.vif != self.request.vif || ingress.generation != self.request.generation {
            return Err(Error::Identity);
        }
        if self.cancelled {
            return Err(Error::Expired);
        }
        let age = ingress
            .at
            .elapsed_ns(self.request.started)
            .ok_or(Error::Clock)?;
        if age >= self.request.timeout_ns.get() {
            return Err(Error::Expired);
        }
        Ok(())
    }

    /// Accept status independently of data arrival. The raw uploaded field
    /// is not assumed to be the number of unique mappings.
    ///
    /// # Errors
    /// Wrong ingress, duplicate status, repeat count beyond request or timeout.
    pub fn status(&mut self, ingress: Ingress, event: Completion<'_>) -> Result<(), Error> {
        self.check(ingress)?;
        if event.vdev != self.request.vif.vdev {
            return Err(Error::Identity);
        }
        if self.status.is_some() {
            return Err(Error::Duplicate);
        }
        if event.repeat_words().len() > self.request.parameters.repeats as usize {
            return Err(Error::Geometry);
        }
        let mut repeats = [0; REPEATS as usize];
        let count = event.repeat_words().len();
        for (dst, word) in repeats.iter_mut().zip(event.repeat_words()) {
            *dst = word;
        }
        self.status = Some(StatusEvidence {
            status: event.status,
            uploaded: event.uploaded,
            repeats,
            count,
        });
        Ok(())
    }

    /// Record one original released buffer after validating every active
    /// peer and DMA extent. The supplied peer identities must be those
    /// resolved at original ingress, not reconstructed after retune.
    ///
    /// # Errors
    /// Wrong or stale identity, malformed metadata, extent, duplicate or
    /// full observation inventory.
    pub fn observe<T>(
        &mut self,
        ingress: Ingress,
        released: &direct_buffer::Released<T>,
        metadata: wire::Metadata<'_>,
        tags: wire::FeedbackTags,
        peers: &[Peer],
        bytes: &[u8],
    ) -> Result<(), Error> {
        self.check(ingress)?;
        let descriptor = released.descriptor;
        if descriptor.encode().is_err()
            || descriptor.manager != 0
            || released.buffer.address != descriptor.address
            || bytes.len() != released.buffer.bytes as usize
        {
            return Err(Error::Geometry);
        }
        if self
            .seen
            .iter()
            .flatten()
            .any(|old| old.cookie == descriptor.cookie)
        {
            return Err(Error::Duplicate);
        }
        if peers
            .iter()
            .enumerate()
            .any(|(i, p)| !self.request.peers.contains(p) || peers[..i].contains(p))
        {
            return Err(Error::Identity);
        }
        let has_peer = |address| peers.iter().any(|p| p.target.address == address);
        match (metadata.cv, metadata.cqi, metadata.primary) {
            (Some(tlv), None, None) => {
                let cv = Cv::parse(tlv, tags.cv)?;
                if peers.len() != 1 || !has_peer(cv.peer) {
                    return Err(Error::Identity);
                }
                cv.payload(bytes)?;
            }
            (None, Some(tlv), None) => {
                let cqi = Cqi::parse(tlv, tags.cqi)?;
                if peers.is_empty()
                    || !cqi.slots().all(|slot| has_peer(slot.peer))
                    || !peers
                        .iter()
                        .all(|p| cqi.slots().any(|slot| slot.peer == p.target.address))
                {
                    return Err(Error::Identity);
                }
                cqi.validate_payload(bytes)?;
            }
            _ => return Err(Error::Wire),
        }
        let slot = self
            .seen
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Error::Geometry)?;
        *slot = Some(descriptor);
        Ok(())
    }

    /// Stop accepting logical observations on retune or peer retirement.
    /// This does not release a DMA owner or prove a producer fence.
    pub const fn cancel(&mut self) {
        self.cancelled = true;
    }

    /// Raw independent evidence: status and count of distinct validated
    /// mappings, not proof of a measured report or successful sounding.
    #[must_use = "retain status independently from received data"]
    pub fn evidence(&self) -> (Option<StatusEvidence>, usize) {
        (self.status, self.seen.iter().flatten().count())
    }
}
