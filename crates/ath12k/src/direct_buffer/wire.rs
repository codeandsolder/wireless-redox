// SPDX-License-Identifier: GPL-2.0-only
//! Direct-buffer capability, configuration and release WMI records.
use super::{Error, Module};
use crate::{
    transport::Radio,
    wmi::{Message, Tag, Tlv, Tlvs},
};

/// Advertised minimum ring dimensions for one firmware radio and module.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capability {
    /// Firmware physical radio.
    pub pdev: u32,
    /// Consumer of the direct buffer.
    pub module: Module,
    /// Minimum physical ring entries.
    pub entries: u32,
    /// Minimum buffer bytes.
    pub bytes: u32,
    /// Required DMA alignment.
    pub alignment: u32,
}

impl Capability {
    /// Decode one advertised capability.
    ///
    /// # Errors
    /// Invalid record type, extent or ring dimensions.
    pub fn parse(tlv: Tlv<'_>) -> Result<Self, Error> {
        let [pdev, module, entries, bytes, alignment] = words::<5>(tlv, 0x2bf)?;
        if entries < 2 || bytes == 0 || !alignment.is_power_of_two() {
            return Err(Error::Geometry);
        }
        Ok(Self {
            pdev,
            module: Module::parse(module)?,
            entries,
            bytes,
            alignment,
        })
    }
}

/// DMA configuration for an independently initialized physical ring.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Config {
    /// Descriptor ring DMA address.
    pub base: u64,
    /// Head pointer DMA address.
    pub head: u64,
    /// Tail pointer DMA address.
    pub tail: u64,
    /// Physical entries, including the reserved empty slot.
    pub entries: u32,
    /// Each mapped buffer's extent.
    pub bytes: u32,
    /// Maximum releases per event.
    pub responses: u32,
    /// Firmware batching timeout in milliseconds.
    pub timeout_ms: u32,
}

impl Config {
    /// Encode the Wave 7 direct-ring configuration command.
    ///
    /// # Errors
    /// Dimensions or DMA extents incompatible with the advertisement.
    pub fn encode(self, cap: Capability) -> Result<[u8; 56], Error> {
        let ring_bytes = u64::from(self.entries) * 8;
        if cap.entries < 2
            || cap.bytes == 0
            || !cap.alignment.is_power_of_two()
            || self.entries < cap.entries
            || self.entries < 2
            || self.bytes < cap.bytes
            || self.responses == 0
            || self.responses >= self.entries
            || self.timeout_ms == 0
            || !extent(self.base, ring_bytes)
            || !extent(self.head, 4)
            || !extent(self.tail, 4)
            || self.head == self.tail
            || (self.base..self.base + ring_bytes).contains(&self.head)
            || (self.base..self.base + ring_bytes).contains(&self.tail)
        {
            return Err(Error::Geometry);
        }
        let mut out = [0; 56];
        put(&mut out, 0, 0x4034);
        put(&mut out, 4, 0x02c0_0030);
        put(&mut out, 8, cap.pdev);
        put(&mut out, 12, cap.module as u32);
        for (offset, addr) in [(16, self.base), (24, self.head), (32, self.tail)] {
            out[offset..offset + 8].copy_from_slice(&addr.to_le_bytes());
        }
        for (index, word) in [self.entries, self.bytes, self.responses, self.timeout_ms]
            .into_iter()
            .enumerate()
        {
            put(&mut out, 40 + 4 * index, word);
        }
        Ok(out)
    }
}

/// Firmware acknowledgement of a specific DBR ring configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfigReply {
    /// Original firmware physical radio identifier.
    pub pdev: u32,
    /// Original ring module.
    pub module: Module,
    /// Raw `A_STATUS` configuration result; zero is success.
    pub status: u32,
}

impl ConfigReply {
    /// Decode the original 0x401b / 0x2c1 configuration response.
    ///
    /// # Errors
    /// Wrong event, malformed TLV, unsupported module or trailing data.
    pub fn parse(message: Message<'_>) -> Result<Self, Error> {
        if message.header.id.get() != 0x401b {
            return Err(Error::Wire);
        }
        let mut tlvs = message.tlvs.iter();
        let [pdev, module, status] = words::<3>(tlvs.next().ok_or(Error::Wire)?, 0x2c1)?;
        if tlvs.next().is_some() {
            return Err(Error::Wire);
        }
        Ok(Self {
            pdev,
            module: Module::parse(module)?,
            status,
        })
    }
}

/// Acknowledgement failure, preserving the original firmware result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigAckError {
    /// Wrong original boot, radio or module.
    Identity,
    /// Firmware rejected configuration.
    Firmware(u32),
}

/// The single outstanding configuration for one original radio/module.
///
/// There is no wire nonce. The actual owner serializes configuration and
/// retains the ingress boot before deferral; no ring-local reconfiguration
/// is permitted until its independent producer/event fence is established.
#[derive(Debug)]
pub struct PendingConfig {
    radio: Radio,
    cap: Capability,
    config: Config,
}

/// Receipt for a successfully acknowledged original physical ring.
/// This proves the command result, not DMA quiescence or RF admission.
/// The adapter retains the exact original ring while using the receipt.
#[derive(Debug)]
pub struct ConfiguredRing {
    radio: Radio,
    cap: Capability,
    config: Config,
}

impl PendingConfig {
    /// Retain the exact already prepared ring and serialize its request.
    ///
    /// # Errors
    /// Incompatible original radio, capability or configuration extent.
    pub fn prepare(
        radio: Radio,
        cap: Capability,
        config: Config,
    ) -> Result<(Self, [u8; 56]), Error> {
        if cap.pdev != radio.firmware_pdev {
            return Err(Error::Identity);
        }
        let bytes = config.encode(cap)?;
        Ok((Self { radio, cap, config }, bytes))
    }

    /// Qualify a correlated reply against the original ingress radio.
    /// A mismatched reply does not consume the pending configuration.
    ///
    /// # Errors
    /// Missing pending owner, wrong original identity or firmware failure.
    pub fn acknowledge(
        pending: &mut Option<Self>,
        ingress: Radio,
        reply: ConfigReply,
    ) -> Result<ConfiguredRing, ConfigAckError> {
        let request = pending.as_ref().ok_or(ConfigAckError::Identity)?;
        if ingress != request.radio
            || reply.pdev != request.cap.pdev
            || reply.module != request.cap.module
        {
            return Err(ConfigAckError::Identity);
        }
        let request = pending.take().ok_or(ConfigAckError::Identity)?;
        if reply.status != 0 {
            return Err(ConfigAckError::Firmware(reply.status));
        }
        Ok(ConfiguredRing {
            radio: request.radio,
            cap: request.cap,
            config: request.config,
        })
    }
}

impl ConfiguredRing {
    /// Original physical ring incarnation.
    #[must_use = "retain the original radio boot"]
    pub const fn radio(&self) -> Radio {
        self.radio
    }

    /// Original advertised capability used for this configuration.
    #[must_use = "retain the actual firmware capability"]
    pub const fn capability(&self) -> Capability {
        self.cap
    }

    /// Exact acknowledged ring geometry, not an inferred capability.
    #[must_use = "retain the acknowledged ring geometry"]
    pub const fn config(&self) -> Config {
        self.config
    }
}

fn extent(address: u64, bytes: u64) -> bool {
    address.is_multiple_of(4) && address.checked_add(bytes).is_some_and(|end| end <= 1 << 40)
}

pub(super) fn put(out: &mut [u8], offset: usize, word: u32) {
    out[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
}

pub(super) fn words<const N: usize>(tlv: Tlv<'_>, tag: u16) -> Result<[u32; N], Error> {
    let (data, tail) = tlv.value.as_chunks::<4>();
    if tlv.tag != Tag(tag) || !tail.is_empty() || data.len() != N {
        return Err(Error::Wire);
    }
    Ok(core::array::from_fn(|i| u32::from_le_bytes(data[i])))
}

/// Exact address and opaque context returned in a direct-buffer descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Descriptor {
    /// Raw 40-bit address field; the admitted Wave7 owner uses 32 bits.
    pub address: u64,
    /// Raw bits 12..31 of the high word; the OEM uses bits 12..30 only.
    pub cookie: u32,
    /// Four-bit return manager.
    pub manager: u8,
}

impl Descriptor {
    /// Encode the eight-byte direct-buffer descriptor.
    ///
    /// # Errors
    /// A field exceeds its wire width.
    pub fn encode(self) -> Result<[u8; 8], Error> {
        if self.address >= 1 << 40 || self.cookie >= 1 << 20 || self.manager >= 16 {
            return Err(Error::Geometry);
        }
        let mut out = self.address.to_le_bytes();
        let upper = (u32::from(out[4])) | (u32::from(self.manager) << 8) | (self.cookie << 12);
        put(&mut out, 4, upper);
        Ok(out)
    }

    /// Decode a firmware-echoed descriptor.
    #[must_use = "retain both address and cookie for ownership qualification"]
    pub const fn decode(low: u32, high: u32) -> Self {
        Self {
            address: low as u64 | (((high & 255) as u64) << 32),
            cookie: high >> 12,
            manager: ((high >> 8) & 15) as u8,
        }
    }
}

/// Spectral metadata accompanying a released sample buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpectralMetadata {
    /// Per-chain raw signed noise floor values.
    pub noise: [i32; 8],
    /// Firmware reset delay.
    pub reset_delay: u32,
    /// First center frequency.
    pub frequency1: u32,
    /// Second center frequency.
    pub frequency2: u32,
    /// Firmware bandwidth selector.
    pub width: u32,
}

impl SpectralMetadata {
    /// Decode the exact spectral metadata record.
    ///
    /// # Errors
    /// Invalid record type or length.
    pub fn parse(tlv: Tlv<'_>) -> Result<Self, Error> {
        let data = words::<12>(tlv, 0x2e7)?;
        Ok(Self {
            noise: core::array::from_fn(|i| i32::from_le_bytes(data[i].to_le_bytes())),
            reset_delay: data[8],
            frequency1: data[9],
            frequency2: data[10],
            width: data[11],
        })
    }
}

/// CV upload metadata tag in the QSDK Wave7-compatible WMI schema.
pub const CV_TAG: Tag = Tag(0x490);
/// CQI upload metadata tag in the same schema.
pub const CQI_TAG: Tag = Tag(0x4b5);

/// Original, per-buffer borrowed metadata. Array order is not guessed.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Metadata<'a> {
    /// Spectral or CFR metadata from the first metadata array.
    pub primary: Option<Tlv<'a>>,
    /// Channel-vector metadata.
    pub cv: Option<Tlv<'a>>,
    /// Channel-quality metadata.
    pub cqi: Option<Tlv<'a>>,
}

/// Fully validated release batch. Metadata remains borrowed, not copied.
#[derive(Clone, Copy, Debug)]
pub struct Release<'a> {
    /// Firmware radio identifier.
    pub pdev: u32,
    /// Buffer consumer.
    pub module: Module,
    entries: Tlvs<'a>,
    primary: Tlvs<'a>,
    cv: Option<Tlvs<'a>>,
    cqi: Option<Tlvs<'a>>,
    count: usize,
}

impl<'a> Release<'a> {
    /// Parse a complete release before permitting any owner to be transferred.
    /// Sounding uses the exact CV/CQI tags from the matching QSDK schema.
    ///
    /// # Errors
    /// Wrong event, malformed entry, inconsistent count or ambiguous arrays.
    pub fn parse(message: Message<'a>) -> Result<Self, Error> {
        if message.header.id.get() != 0x401c {
            return Err(Error::Wire);
        }
        let mut tlvs = message.tlvs.iter();
        let [pdev, module, count, meta_count] = words::<4>(tlvs.next().ok_or(Error::Wire)?, 0x2c2)?;
        let module = Module::parse(module)?;
        let entries = array(tlvs.next().ok_or(Error::Wire)?)?;
        let primary = array(tlvs.next().ok_or(Error::Wire)?)?;
        let count = count as usize;
        let meta_count = meta_count as usize;
        if entries.iter().count() != count {
            return Err(Error::Wire);
        }
        for entry in entries.iter() {
            words::<2>(entry, 0x2c3)?;
        }
        let (cv, cqi) = if module == Module::Sounding {
            if primary.iter().next().is_some() || (meta_count != count && meta_count != 0) {
                return Err(Error::Wire);
            }
            let cv = array(tlvs.next().ok_or(Error::Wire)?)?;
            let cqi = array(tlvs.next().ok_or(Error::Wire)?)?;
            let cv_count = cv.iter().count();
            let cqi_count = cqi.iter().count();
            // The stock handler chooses one feedback class per buffer.
            // Mixed, sparse or overlapping arrays lack a qualified mapping.
            if !((cv_count == meta_count && cqi_count == 0)
                || (cqi_count == meta_count && cv_count == 0))
            {
                return Err(Error::Wire);
            }
            for record in cv.iter() {
                words::<7>(record, CV_TAG.0)?;
            }
            for record in cqi.iter() {
                words::<8>(record, CQI_TAG.0)?;
            }
            (Some(cv), Some(cqi))
        } else {
            if primary.iter().count() != meta_count
                || (meta_count != count && (module == Module::Spectral || meta_count != 0))
            {
                return Err(Error::Wire);
            }
            if module == Module::Spectral {
                for meta in primary.iter() {
                    SpectralMetadata::parse(meta)?;
                }
            }
            (None, None)
        };
        // The final 44-byte-record array belongs to the distinct Wi-Fi
        // radar module (0x4cd), not sounding, CFR or spectral. Do not
        // silently lose nonempty records from another module.
        let max_trailing = if module == Module::Sounding { 1 } else { 3 };
        for (index, trailing) in tlvs.enumerate() {
            if index >= max_trailing
                || trailing.tag != Tag::ARRAY_STRUCT
                || !trailing.value.is_empty()
            {
                return Err(Error::Wire);
            }
        }
        Ok(Self {
            pdev,
            module,
            entries,
            primary,
            cv,
            cqi,
            count,
        })
    }

    /// Number of released mappings.
    #[must_use = "size the output owner inventory"]
    pub const fn count(self) -> usize {
        self.count
    }

    /// Iterate the validated address and context records.
    #[must_use = "qualify every release before transferring any owner"]
    pub fn descriptors(self) -> impl Iterator<Item = Descriptor> + 'a {
        self.entries
            .iter()
            .filter_map(|tlv| words::<2>(tlv, 0x2c3).ok())
            .map(|[low, high]| Descriptor::decode(low, high))
    }

    /// One metadata tuple per original released mapping, in wire order.
    #[must_use = "retain each metadata tuple with its matching owner"]
    pub fn metadata(self) -> impl ExactSizeIterator<Item = Metadata<'a>> + 'a {
        let mut primary = self.primary.iter();
        let mut cv = self.cv.map(Tlvs::iter);
        let mut cqi = self.cqi.map(Tlvs::iter);
        (0..self.count).map(move |_| Metadata {
            primary: primary.next(),
            cv: cv.as_mut().and_then(Iterator::next),
            cqi: cqi.as_mut().and_then(Iterator::next),
        })
    }
}

fn array(tlv: Tlv<'_>) -> Result<Tlvs<'_>, Error> {
    if tlv.tag != Tag::ARRAY_STRUCT {
        return Err(Error::Wire);
    }
    tlv.nested().map_err(|_| Error::Wire)
}

/// Spectral scan configuration of the stock Wave 7 104-byte body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpectralConfig {
    /// Firmware virtual interface.
    pub vdev: u32,
    /// Scan count, period, priority, FFT size, gain control, restart,
    /// noise reference, init delay, narrowband threshold, strong-bin
    /// threshold, wideband mode, RSSI mode, RSSI threshold, power format,
    /// report mode, bin scale, dBm adjustment and chain mask, in that order.
    pub parameters: [u32; 18],
    /// Raw firmware scan-mode selector.
    pub mode: u32,
    /// Center frequency of the requested scan.
    pub center1: u32,
    /// Firmware bandwidth selector.
    pub width: u32,
    /// Scan channel frequency.
    pub channel: u32,
    /// Additional recovered but not semantically qualified parameter.
    pub extension: u32,
}

impl SpectralConfig {
    /// Serialize the Wave 7 command without assuming agile-mode support.
    #[must_use = "send only after radio and spectral capability qualification"]
    pub fn encode(self) -> [u8; 108] {
        let mut out = [0; 108];
        put(&mut out, 0, 0x15001);
        put(&mut out, 4, 0x008d_0064);
        put(&mut out, 8, self.vdev);
        for (index, word) in self.parameters.into_iter().enumerate() {
            put(&mut out, 12 + index * 4, word);
        }
        for (index, word) in [
            self.mode,
            self.center1,
            0,
            self.width,
            self.channel,
            self.extension,
        ]
        .into_iter()
        .enumerate()
        {
            put(&mut out, 84 + index * 4, word);
        }
        out
    }
}

/// Independent trigger or enable state transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Toggle {
    /// Leave this field unchanged.
    Unchanged = 0,
    /// Trigger or enable.
    On = 1,
    /// Clear or disable.
    Off = 2,
}

/// Encode spectral enable/trigger without implicitly enabling capture.
///
/// Raw mode must be qualified by the caller against the live firmware.
#[must_use = "retain independent enable and trigger decisions"]
pub fn spectral_enable(vdev: u32, trigger: Toggle, enable: Toggle, mode: u32) -> [u8; 24] {
    let mut out = [0; 24];
    for (i, word) in [
        0x15002,
        0x008e_0010,
        vdev,
        trigger as u32,
        enable as u32,
        mode,
    ]
    .into_iter()
    .enumerate()
    {
        put(&mut out, i * 4, word);
    }
    out
}
