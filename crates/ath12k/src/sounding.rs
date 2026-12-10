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
    /// Firmware reports no valid feedback in this mapping.
    NoFeedback,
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
    /// Bandwidth selector: 0/1/2/3/4 = 20/40/80/160/320 MHz.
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
            || self.bandwidth > 4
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

/// Firmware standalone sounding completion status from QSDK.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SoundStatus {
    /// Command succeeded.
    Ok,
    /// Too many peers.
    PeerCount,
    /// Invalid grouping.
    Grouping,
    /// Too many repeats.
    RepeatCount,
    /// Peer does not support requested bandwidth.
    Bandwidth,
    /// Invalid peer.
    Peer,
    /// Invalid VDEV.
    Vdev,
    /// Peer does not support MU feedback.
    MuFeedback,
    /// DMA ring not configured.
    DmaNotConfigured,
    /// Complete failure.
    CompleteFailure,
    /// Preserve other firmware statuses without assuming success.
    Unknown(u32),
}

impl SoundStatus {
    /// Decode the published status enumeration, retaining unknown values.
    #[must_use = "preserve firmware status semantics"]
    pub const fn from_raw(raw: u32) -> Self {
        match raw {
            0 => Self::Ok,
            1 => Self::PeerCount,
            2 => Self::Grouping,
            3 => Self::RepeatCount,
            4 => Self::Bandwidth,
            5 => Self::Peer,
            6 => Self::Vdev,
            7 => Self::MuFeedback,
            8 => Self::DmaNotConfigured,
            9 => Self::CompleteFailure,
            other => Self::Unknown(other),
        }
    }
}

/// Firmware status event. Neither status nor the reported CV upload count
/// alone is a physical producer fence. Repeat words are failure counts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Completion<'a> {
    /// Firmware VDEV.
    pub vdev: u32,
    /// Original firmware status code.
    pub status: u32,
    /// Firmware-reported number of CV buffers uploaded.
    pub uploaded: u32,
    /// Original repeat failure counts (maximum five).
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

    /// Published status code, retaining unknown values.
    #[must_use = "distinguish command status from observed data"]
    pub const fn outcome(self) -> SoundStatus {
        SoundStatus::from_raw(self.status)
    }

    /// Firmware-reported failures for each sounding repetition.
    pub fn repeat_failures(self) -> impl ExactSizeIterator<Item = u32> + 'a {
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
    /// Original validity word; zero indicates no valid CV.
    pub validity: u32,
    /// Raw firmware feedback type.
    pub feedback: u32,
    /// Average SNR bytes.
    pub average: Range,
    /// Differential SNR bytes.
    pub differential: Range,
    /// Original link peer MAC.
    pub peer: [u8; 6],
    /// Original packed Nc/NSS/DDR-buffer-index word, including reserved bits.
    pub feedback_parameters: u32,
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
    /// Decode the exact original CV record.
    ///
    /// # Errors
    /// Wrong tag, extent or non-unicast peer.
    pub fn parse(tlv: Tlv<'_>) -> Result<Self, Error> {
        let [
            validity,
            feedback,
            average,
            differential,
            low,
            high,
            feedback_parameters,
        ] = words::<7>(tlv, wire::CV_TAG)?;
        let peer = address(low, high);
        if validity != 0 && !unicast(peer) {
            return Err(Error::Identity);
        }
        Ok(Self {
            validity,
            feedback,
            average: pair(average),
            differential: pair(differential),
            peer,
            feedback_parameters,
        })
    }

    /// Whether firmware marks the CV as valid.
    #[must_use = "invalid feedback is not a measurement"]
    pub const fn is_valid(self) -> bool {
        self.validity != 0
    }

    /// Raw two-bit Nc code.
    #[must_use = "retain the original geometry code"]
    pub const fn nc(self) -> u8 {
        (self.feedback_parameters & 3) as u8
    }

    /// Raw two-bit NSS code.
    #[must_use = "retain the original geometry code"]
    pub const fn nss(self) -> u8 {
        ((self.feedback_parameters >> 2) & 3) as u8
    }

    /// Raw two-bit DDR buffer index, not a DMA ownership token.
    #[must_use = "retain the original buffer index"]
    pub const fn ddr_buffer_index(self) -> u8 {
        ((self.feedback_parameters >> 4) & 3) as u8
    }

    /// Borrow only the declared average and differential bytes. Neither is
    /// automatically a standard beamforming report or calibrated SNR.
    ///
    /// # Errors
    /// Invalid feedback, out-of-mapping or overlapping nonempty ranges.
    pub fn payload(self, bytes: &[u8]) -> Result<[&[u8]; 2], Error> {
        if !self.is_valid() {
            return Err(Error::NoFeedback);
        }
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
    /// Raw two-bit Nc code for this peer.
    pub nc: u8,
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
    pub fn parse(tlv: Tlv<'_>) -> Result<Self, Error> {
        let [extent, lo0, hi0, lo1, hi1, lo2, hi2, flags] = words::<8>(tlv, wire::CQI_TAG)?;
        let peers = [address(lo0, hi0), address(lo1, hi1), address(lo2, hi2)];
        let base = pair(extent);
        for (i, peer) in peers.iter().enumerate() {
            if flags & (1 << i) != 0
                && (!unicast(*peer)
                    || peers[..i]
                        .iter()
                        .enumerate()
                        .any(|(j, old)| flags & (1 << j) != 0 && old == peer))
            {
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
                nc: ((self.flags >> (3 + 2 * i)) & 3) as u8,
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
    /// Firmware-reported number of CV buffers uploaded.
    pub uploaded: u32,
    repeats: [u32; REPEATS as usize],
    count: usize,
}

impl StatusEvidence {
    /// Published status code, retaining unknown values.
    #[must_use = "distinguish firmware status from observed data"]
    pub const fn outcome(&self) -> SoundStatus {
        SoundStatus::from_raw(self.status)
    }

    /// Actual firmware-reported repeat failure counts, excluding unused storage.
    #[must_use = "preserve the original repeat evidence"]
    pub fn repeat_failures(&self) -> &[u32] {
        &self.repeats[..self.count]
    }
}

/// One validated channel-quality sample, with its exact original peer
/// and sparse hardware slot. Bytes are borrowed from the released mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CqiSample<'a> {
    /// Original ingress association and link identity.
    pub peer: &'a Peer,
    /// Original slot metadata and extent.
    pub slot: CqiSlot,
    /// Raw average SNR bytes.
    pub average: &'a [u8],
}

/// Qualified raw feedback, not a normalized IEEE beamforming report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Feedback<'a> {
    /// Channel-vector metadata and its two original data spans.
    Cv {
        /// Original ingress association and link identity.
        peer: &'a Peer,
        /// Original metadata including reserved bits.
        metadata: Cv,
        /// Raw average SNR bytes.
        average: &'a [u8],
        /// Raw differential SNR bytes.
        differential: &'a [u8],
    },
    /// Channel-quality metadata and original sparse sample inventory.
    Cqi {
        /// Original flags and geometry.
        metadata: Cqi,
        /// Samples at their actual hardware slot indices.
        samples: [Option<CqiSample<'a>>; MAX_PEERS],
    },
}

/// Original released mapping evidence, with borrowed raw feedback and
/// original command identity. The lifetime is bounded by the released
/// mapping, caller's CPU-visible bytes and captured peer inventory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation<'a> {
    /// Original command, VIF and receipt identity.
    pub ingress: Ingress,
    /// Original descriptor, not a reconstructed mapping.
    pub descriptor: wire::Descriptor,
    /// Original qualified raw spans.
    pub feedback: Feedback<'a>,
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
    /// is a firmware CV count, not proof of unique observed mappings.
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
        if event.repeat_failures().len() > self.request.parameters.repeats as usize {
            return Err(Error::Geometry);
        }
        let mut repeats = [0; REPEATS as usize];
        let count = event.repeat_failures().len();
        for (dst, word) in repeats.iter_mut().zip(event.repeat_failures()) {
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

    /// Record and expose one original released buffer after validating every
    /// active peer and DMA extent. The adapter supplies the CPU-visible
    /// bytes of that exact mapping, not a separately fetched sample. The supplied peer identities must be those
    /// resolved at original ingress, not reconstructed after retune.
    ///
    /// # Errors
    /// Wrong or stale identity, malformed metadata, extent, duplicate or
    /// full observation inventory.
    pub fn observe<'b, T>(
        &mut self,
        ingress: Ingress,
        released: &'b direct_buffer::Released<T>,
        metadata: wire::Metadata<'_>,
        peers: &'b [Peer],
        bytes: &'b [u8],
    ) -> Result<Observation<'b>, Error> {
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
        let find_peer = |address| peers.iter().find(|p| p.target.address == address);
        let feedback = match (metadata.cv, metadata.cqi, metadata.primary) {
            (Some(tlv), None, None) => {
                let cv = Cv::parse(tlv)?;
                if !cv.is_valid() {
                    return Err(Error::NoFeedback);
                }
                if peers.len() != 1 {
                    return Err(Error::Identity);
                }
                let peer = find_peer(cv.peer).ok_or(Error::Identity)?;
                let [average, differential] = cv.payload(bytes)?;
                Feedback::Cv {
                    peer,
                    metadata: cv,
                    average,
                    differential,
                }
            }
            (None, Some(tlv), None) => {
                let cqi = Cqi::parse(tlv)?;
                if cqi.slots().next().is_none() {
                    return Err(Error::NoFeedback);
                }
                if !peers
                    .iter()
                    .all(|p| cqi.slots().any(|slot| slot.peer == p.target.address))
                {
                    return Err(Error::Identity);
                }
                let mut samples = [None; MAX_PEERS];
                for slot in cqi.slots() {
                    let peer = find_peer(slot.peer).ok_or(Error::Identity)?;
                    samples[usize::from(slot.index)] = Some(CqiSample {
                        peer,
                        slot,
                        average: slot.range.slice(bytes)?,
                    });
                }
                Feedback::Cqi {
                    metadata: cqi,
                    samples,
                }
            }
            (None, None, None) => return Err(Error::NoFeedback),
            _ => return Err(Error::Wire),
        };
        let slot = self
            .seen
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Error::Geometry)?;
        *slot = Some(descriptor);
        Ok(Observation {
            ingress,
            descriptor,
            feedback,
        })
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
