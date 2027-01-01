// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire definitions from ath12k/wmi.h and wmi.c; Wave 7 patch 761.
//! WMI message headers, validated TLV sequences and service capabilities.

/// A 24-bit WMI command or event identifier, not a TLV tag.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct MessageId(u32);

impl MessageId {
    /// Initialize firmware using the negotiated resource configuration.
    pub const INIT: Self = Self(1);
    /// Base service-ready capability event.
    pub const SERVICE_READY: Self = Self(1);
    /// Unified-ready initialization response event.
    pub const READY: Self = Self(2);
    /// Additional firmware service bitmap event.
    pub const SERVICE_AVAILABLE: Self = Self(3);
    /// First service-ready capability extension event.
    pub const SERVICE_READY_EXT: Self = Self(0x4009);
    /// Second service-ready capability extension event.
    pub const SERVICE_READY_EXT2: Self = Self(0x4022);
    /// Install or remove a firmware key.
    pub const INSTALL_KEY: Self = Self(0x5009);
    /// Firmware key programming completion event.
    pub const INSTALL_KEY_COMPLETE: Self = Self(0x5003);
    /// Firmware management receive event.
    pub const MGMT_RX: Self = Self(0x7001);
    /// Program a firmware-generated beacon template.
    pub const BEACON_TEMPLATE: Self = Self(0x7003);
    /// Management frame transmission command.
    pub const MGMT_TX: Self = Self(0x7008);
    /// Firmware beacon offload transmission status event.
    pub const BEACON_TX_STATUS: Self = Self(0x7004);
    /// Management frame transmission completion event.
    pub const MGMT_TX_COMPLETE: Self = Self(0x7006);
    /// Query one physical radio's temperature.
    pub const GET_TEMPERATURE: Self = Self(0x4010);
    /// Physical radio's temperature observation (no transaction ID).
    pub const TEMPERATURE: Self = Self(0x4008);
    /// Query the `SoC` calibration metadata and board version.
    pub const CAL_VERSION_QUERY: Self = Self(0x402a);
    /// Firmware calibration-version response.
    pub const CAL_VERSION_REPORT: Self = Self(0x4017);
    /// Enable firmware DFS PHY-error offload for the original PDEV.
    pub const DFS_OFFLOAD_ENABLE: Self = Self(0xa005);
    /// Physical-device firmware DFS radar event.
    pub const RADAR_DETECTED: Self = Self(0xa001);
    /// Start-scan command and scan event identifier in their respective directions.
    pub const SCAN: Self = Self(0x3001);
    /// Stop a firmware scan.
    pub const STOP_SCAN: Self = Self(0x3002);
    /// Replace or append the firmware scan-channel inventory.
    pub const SCAN_CHANNEL_LIST: Self = Self(0x3003);
    /// Update the firmware country.
    pub const SET_CURRENT_COUNTRY: Self = Self(0x3a001);
    /// Select the firmware initial regulatory country/domain.
    pub const SET_INIT_COUNTRY: Self = Self(0x3a004);
    /// Extended country regulatory rule event.
    pub const REG_CHAN_LIST_EXT: Self = Self(0x3a003);
    /// Request HALPHY control-path statistics, including the PDEV TPC table.
    pub const REQUEST_HALPHY_CTRL_PATH_STATS: Self = Self(0x16012);
    /// HALPHY control-path statistics event.
    pub const HALPHY_CTRL_PATH_STATS: Self = Self(0x1600f);
    /// Suspend the original physical radio and HTC transport.
    pub const PDEV_SUSPEND: Self = Self(0x11001);
    /// Resume the physical radio; terminal retirement does not own this.
    pub const PDEV_RESUME: Self = Self(0x11002);
    /// Create a firmware virtual device.
    pub const VDEV_CREATE: Self = Self(0x5001);
    /// Delete a firmware virtual device.
    pub const VDEV_DELETE: Self = Self(0x5002);
    /// Start a firmware virtual device.
    pub const VDEV_START: Self = Self(0x5003);
    /// Restart a firmware virtual device.
    pub const VDEV_RESTART: Self = Self(0x5004);
    /// Bring a started firmware virtual device up.
    pub const VDEV_UP: Self = Self(0x5005);
    /// Stop a firmware virtual device.
    pub const VDEV_STOP: Self = Self(0x5006);
    /// Bring a firmware virtual device down.
    pub const VDEV_DOWN: Self = Self(0x5007);
    /// Set a VDEV parameter.
    pub const VDEV_SET_PARAM: Self = Self(0x5008);
    /// Set all four VDEV WMM queues.
    pub const VDEV_SET_WMM_PARAMS: Self = Self(0x500d);
    /// Virtual-device start or restart response event.
    pub const VDEV_STARTED: Self = Self(0x5001);
    /// Virtual-device stop response event.
    pub const VDEV_STOPPED: Self = Self(0x5002);
    /// Virtual-device deletion response event.
    pub const VDEV_DELETED: Self = Self(0x5006);
    /// Create a link peer context.
    pub const PEER_CREATE: Self = Self(0x6001);
    /// Delete a link peer context.
    pub const PEER_DELETE: Self = Self(0x6002);
    /// Set a parameter on a mapped peer.
    pub const PEER_SET_PARAM: Self = Self(0x6004);
    /// Configure peer association and negotiated capabilities.
    pub const PEER_ASSOC: Self = Self(0x6005);
    /// Association confirmation event.
    pub const PEER_ASSOCIATED: Self = Self(0x6006);
    /// Peer deletion confirmation event.
    pub const PEER_DELETED: Self = Self(0x6007);

    /// Configure original hardware-link group on this PDEV.
    pub const MLO_SETUP: Self = Self(0x48002);
    /// Original hardware-link setup completion event.
    pub const MLO_SETUP_COMPLETE: Self = Self(0x48002);
    /// Publish readiness after every original hardware link completed setup.
    pub const MLO_READY: Self = Self(0x48003);
    /// Original hardware-group teardown command.
    pub const MLO_TEARDOWN: Self = Self(0x48004);
    /// Original hardware-group teardown completion event (event direction).
    pub const MLO_TEARDOWN_COMPLETE: Self = Self(0x48003);

    /// Manual single-user UL trigger command / trigger feedback event.
    pub const UL_OFDMA_SU: Self = Self(0x4d001);
    /// Manual multi-user UL trigger command / RX user information event.
    pub const UL_OFDMA_MU: Self = Self(0x4d002);

    /// Validate that an identifier fits the 24-bit WMI header field.
    #[must_use = "the identifier must fit the wire field"]
    pub const fn new(value: u32) -> Option<Self> {
        if value <= 0x00ff_ffff {
            Some(Self(value))
        } else {
            None
        }
    }

    /// Numeric 24-bit message identifier for encoding or dispatch.
    #[must_use = "use the identifier to dispatch the message"]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// The high byte is preserved for receive inspection, not part of the ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    /// Command or event identifier in the low 24 header bits.
    pub id: MessageId,
    /// Original high header byte retained independently of the identifier.
    pub upper: u8,
}

impl Header {
    /// Decode the little-endian four-byte WMI message header.
    #[must_use = "the header identifies the firmware message"]
    pub const fn from_wire(bytes: [u8; 4]) -> Self {
        Self {
            id: MessageId(u32::from_le_bytes(bytes) & 0x00ff_ffff),
            upper: bytes[3],
        }
    }

    /// Encode the complete four-byte WMI message header.
    #[must_use = "the returned bytes encode the message header"]
    pub const fn to_wire(self) -> [u8; 4] {
        (self.id.0 | ((self.upper as u32) << 24)).to_le_bytes()
    }
}

/// Numeric 16-bit WMI TLV tag, separate from message identifiers.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Tag(pub u16);

impl Tag {
    /// PDEV temperature command (reserved parameter followed by PDEV ID).
    pub const GET_TEMPERATURE: Self = Self(342);
    /// PDEV temperature report (signed Celsius followed by PDEV ID).
    pub const TEMPERATURE: Self = Self(343);
    /// Wave 7 calibration-version response record.
    pub const CAL_VERSION_REPORT: Self = Self(0x274);
    /// Fixed PDEV DFS PHY-error offload enable command record.
    pub const DFS_OFFLOAD_ENABLE: Self = Self(592);
    /// Physical-device firmware radar detection record.
    pub const RADAR_DETECTED: Self = Self(596);
    /// Fixed firmware initialization command record.
    pub const INIT: Self = Self(74);
    /// Firmware resource configuration record.
    pub const RESOURCE_CONFIG: Self = Self(75);
    /// Physical-device hardware-mode selection record.
    pub const PDEV_SET_HW_MODE: Self = Self(515);
    /// Band-to-MAC mapping record.
    pub const PDEV_BAND_TO_MAC: Self = Self(587);

    /// Array of little-endian unsigned 32-bit words.
    pub const ARRAY_U32: Self = Self(16);
    /// Array of bytes.
    pub const ARRAY_BYTE: Self = Self(17);
    /// Array of nested typed TLV records.
    pub const ARRAY_STRUCT: Self = Self(18);
    /// Array of fixed-size untagged structures.
    pub const ARRAY_FIXED_STRUCT: Self = Self(19);
    /// Array of signed 16-bit values.
    pub const ARRAY_I16: Self = Self(20);
    /// Base service-ready capability record.
    pub const SERVICE_READY: Self = Self(32);
    /// Unified-ready response record.
    pub const READY: Self = Self(35);
    /// First service-ready extension record.
    pub const SERVICE_READY_EXT: Self = Self(428);
    /// Per-mode MAC/PHY capability record.
    pub const MAC_PHY_CAPABILITIES: Self = Self(528);
    /// Hardware-mode capability record.
    pub const HW_MODE_CAPABILITIES: Self = Self(529);
    /// Aggregate MAC/PHY hardware-mode capability record.
    pub const SOC_MAC_PHY_HW_MODE_CAPS: Self = Self(530);
    /// Extended per-PHY regulatory capability record.
    pub const HAL_REG_CAPABILITIES_EXT: Self = Self(531);
    /// Aggregate regulatory capability record.
    pub const SOC_HAL_REG_CAPABILITIES: Self = Self(532);
    /// Second service-ready extension record.
    pub const SERVICE_READY_EXT2: Self = Self(820);
    /// Extended MAC/PHY capability record.
    pub const MAC_PHY_CAPABILITIES_EXT: Self = Self(879);
    /// Additional service bitmap record.
    pub const SERVICE_AVAILABLE: Self = Self(559);
    /// Fixed key programming command record.
    pub const INSTALL_KEY: Self = Self(96);
    /// Fixed key programming completion record.
    pub const INSTALL_KEY_COMPLETE: Self = Self(42);
    /// Management receive header record.
    pub const MGMT_RX_HEADER: Self = Self(44);
    /// Fixed beacon template command record.
    pub const BEACON_TEMPLATE: Self = Self(103);
    /// Beacon/probe information record.
    pub const BEACON_PROBE_INFO: Self = Self(105);
    /// Firmware beacon offload transmission status record.
    pub const BEACON_TX_STATUS: Self = Self(222);
    /// Fixed management transmit command record.
    pub const MGMT_TX: Self = Self(422);
    /// Fixed management transmit completion record.
    pub const MGMT_TX_COMPLETE: Self = Self(423);
    /// Management transmission parameter record.
    pub const TX_SEND_PARAMS: Self = Self(644);
    /// Multi-link transmission parameter record.
    pub const MLO_TX_SEND_PARAMS: Self = Self(966);
    /// Fixed HALPHY control-path statistics request record.
    pub const HALPHY_CTRL_PATH_CMD_FIXED_PARAM: Self = Self(0x442);
    /// Fixed HALPHY control-path statistics response record.
    pub const HALPHY_CTRL_PATH_EVENT_FIXED_PARAM: Self = Self(0x443);
    /// TPC statistics request metadata record.
    pub const TPC_STATS_GET_CMD: Self = Self(0x38b);
    /// TPC statistics configuration record.
    pub const TPC_STATS_CONFIG_EVENT: Self = Self(0x38d);
    /// TPC regulatory allowed-power dimensions record.
    pub const TPC_STATS_REG_PWR_ALLOWED: Self = Self(0x38e);
    /// TPC rates-array dimensions record.
    pub const TPC_STATS_RATES_ARRAY: Self = Self(0x38f);
    /// TPC CTL-power table dimensions record.
    pub const TPC_STATS_CTL_PWR_TABLE_EVENT: Self = Self(0x390);
}

/// WMI message, TLV or service capability validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Input is shorter than its required message or TLV header.
    TruncatedHeader,
    /// TLV value extends beyond the available input bytes.
    TruncatedValue {
        /// Tag of the truncated record.
        tag: Tag,
        /// Advertised byte length of the record's value.
        declared: u16,
        /// Number of bytes remaining for the record's value.
        remaining: usize,
    },
    /// TLV value length exceeds its 16-bit wire field.
    ValueTooLong,
    /// Caller-provided destination is too short for the encoded record.
    BufferTooShort,
    /// Word array contains a partial trailing word.
    UnalignedArray,
    /// Required base service bitmap is absent.
    MissingBaseBitmap,
    /// Base service bitmap is shorter than its mandatory prefix.
    ShortBaseBitmap,
    /// Additional service bitmap segment is too short.
    ShortServiceSegment,
    /// Advertised segment offset is outside the supported service domain.
    InvalidSegmentOffset(u32),
    /// Event identifier does not match the requested parser.
    WrongMessage,
}

/// Validated borrowed TLV record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tlv<'a> {
    /// Numeric record tag.
    pub tag: Tag,
    /// Borrowed record value excluding its header.
    pub value: &'a [u8],
}

impl<'a> Tlv<'a> {
    /// Interpret a word array without casts or alignment requirements.
    ///
    /// # Errors
    /// Rejects a partial trailing word.
    pub fn words(self) -> Result<impl ExactSizeIterator<Item = u32> + 'a, Error> {
        let (words, tail) = self.value.as_chunks::<4>();
        if !tail.is_empty() {
            return Err(Error::UnalignedArray);
        }
        Ok(words.iter().copied().map(u32::from_le_bytes))
    }

    /// Parse nested struct TLVs, with no implicit padding between records.
    ///
    /// # Errors
    /// Rejects an incomplete nested TLV stream.
    pub fn nested(self) -> Result<Tlvs<'a>, Error> {
        Tlvs::parse(self.value)
    }

    /// Encode one TLV with exactly its declared payload length.
    ///
    /// # Errors
    /// Rejects oversized values or insufficient storage before writing.
    pub fn write(self, dst: &mut [u8]) -> Result<&mut [u8], Error> {
        let len = u16::try_from(self.value.len()).map_err(|_| Error::ValueTooLong)?;
        let (out, _) = dst
            .split_at_mut_checked(4 + usize::from(len))
            .ok_or(Error::BufferTooShort)?;
        let (header, value) = out.split_at_mut(4);
        header.copy_from_slice(&(u32::from(len) | (u32::from(self.tag.0) << 16)).to_le_bytes());
        value.copy_from_slice(self.value);
        Ok(out)
    }
}

/// A whole structurally validated TLV stream. Unknown tags remain accessible.
/// Individual message decoders enforce their own required fields and lengths.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tlvs<'a>(&'a [u8]);

fn split_tlv(bytes: &[u8]) -> Result<(Tlv<'_>, &[u8]), Error> {
    let ([l0, l1, t0, t1], tail) = bytes
        .split_first_chunk::<4>()
        .ok_or(Error::TruncatedHeader)?;
    let len = u16::from_le_bytes([*l0, *l1]);
    let tag = Tag(u16::from_le_bytes([*t0, *t1]));
    let (value, remaining) =
        tail.split_at_checked(usize::from(len))
            .ok_or(Error::TruncatedValue {
                tag,
                declared: len,
                remaining: tail.len(),
            })?;
    Ok((Tlv { tag, value }, remaining))
}

impl<'a> Tlvs<'a> {
    /// Validate every record before exposing any value.
    ///
    /// # Errors
    /// Rejects truncated headers and values.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let mut tail = bytes;
        while !tail.is_empty() {
            let (_, next) = split_tlv(tail)?;
            tail = next;
        }
        Ok(Self(bytes))
    }

    pub(crate) const fn bytes(self) -> &'a [u8] {
        self.0
    }

    /// Iterate the complete validated sequence of records.
    #[must_use = "iterate the validated TLV records"]
    pub const fn iter(self) -> Iter<'a> {
        Iter(self.0)
    }
}

/// Iterator over the validated original TLV byte sequence.
#[derive(Clone, Debug)]
pub struct Iter<'a>(&'a [u8]);

impl<'a> Iterator for Iter<'a> {
    type Item = Tlv<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        let (record, tail) = split_tlv(self.0).ok()?;
        self.0 = tail;
        Some(record)
    }
}
impl core::iter::FusedIterator for Iter<'_> {}

/// Complete parsed WMI message and validated TLV sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Message<'a> {
    /// Parsed WMI message header.
    pub header: Header,
    /// Validated borrowed sequence of message TLVs.
    pub tlvs: Tlvs<'a>,
}
impl<'a> Message<'a> {
    /// Decode the command/event header and entire TLV body.
    ///
    /// # Errors
    /// Rejects truncated header or malformed TLVs.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let (header, body) = bytes
            .split_first_chunk::<4>()
            .ok_or(Error::TruncatedHeader)?;
        Ok(Self {
            header: Header::from_wire(*header),
            tlvs: Tlvs::parse(body)?,
        })
    }
}

/// A service bitmap and its original TLV, borrowed from the received message.
///
/// The original value includes bytes outside the interpreted prefix. It
/// is evidence of what the firmware sent, not proof of hardware support.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceBitmap<'a> {
    /// Original TLV tag and complete value.
    pub original: Tlv<'a>,
    /// First service identifier represented by this bitmap.
    pub offset: u32,
    words: &'a [[u8; 4]],
}

impl<'a> ServiceBitmap<'a> {
    /// Original complete words used by the capability decoder. The base
    /// uses four service bits per word; extended bitmaps use all 32.
    #[must_use = "retain the original advertised service words"]
    pub const fn words(self) -> &'a [[u8; 4]] {
        self.words
    }
}

impl<'a> Message<'a> {
    /// Visit the exact bitmap records used by the capability decoder.
    ///
    /// The base event uses the first U32 array and its mandatory prefix.
    /// Additional events retain each fixed segment and extension array.
    /// A callback may run before a later malformed segment is detected;
    /// commit any derived state only after this method succeeds. For
    /// diagnostics call this on an already accepted original event.
    ///
    /// # Errors
    /// Wrong event, missing or short base, malformed extension segment.
    pub fn visit_service_bitmaps(
        self,
        mut visit: impl FnMut(ServiceBitmap<'a>),
    ) -> Result<(), Error> {
        match self.header.id {
            MessageId::SERVICE_READY => {
                let original = self
                    .tlvs
                    .iter()
                    .find(|tlv| tlv.tag == Tag::ARRAY_U32)
                    .ok_or(Error::MissingBaseBitmap)?;
                let (words, _) = original.value.as_chunks::<4>();
                visit(ServiceBitmap {
                    original,
                    offset: 0,
                    words: words.get(..32).ok_or(Error::ShortBaseBitmap)?,
                });
            }
            MessageId::SERVICE_AVAILABLE => {
                for original in self.tlvs.iter() {
                    let (offset, words) = match original.tag {
                        Tag::SERVICE_AVAILABLE => {
                            let (offset, body) = original
                                .value
                                .split_first_chunk::<4>()
                                .ok_or(Error::ShortServiceSegment)?;
                            let offset = u32::from_le_bytes(*offset);
                            let bytes = body.get(..16).ok_or(Error::ShortServiceSegment)?;
                            if offset < u32::from(BASE_LIMIT) {
                                return Err(Error::InvalidSegmentOffset(offset));
                            }
                            (offset, bytes.as_chunks::<4>().0)
                        }
                        Tag::ARRAY_U32 => {
                            let (words, tail) = original.value.as_chunks::<4>();
                            if !tail.is_empty() {
                                return Err(Error::UnalignedArray);
                            }
                            (u32::from(EXT_LIMIT), words)
                        }
                        _ => continue,
                    };
                    visit(ServiceBitmap {
                        original,
                        offset,
                        words,
                    });
                }
            }
            _ => return Err(Error::WrongMessage),
        }
        Ok(())
    }
}

/// Supported service identifiers are 0..462 in the pinned source.
pub const SERVICE_LIMIT: u16 = 462;
/// Firmware advertises DFS PHY-error offload. This is not detector qualification.
pub const DFS_PHYERR_OFFLOAD: u16 = 113;
/// Firmware supports the read-only calibration-version check.
pub const CHECK_CAL_VERSION: u16 = 122;
/// Firmware service identifier for Ethernet offload.
pub const ETH_OFFLOAD: u16 = 461;
const BASE_LIMIT: u16 = 128;
const EXT_LIMIT: u16 = 256;

/// Per-SoC firmware capabilities. Build a fresh map on every boot epoch.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Services([u64; 8]);

impl Services {
    /// Whether the specified service is advertised by the current firmware.
    #[must_use = "the capability determines whether an operation is available"]
    pub fn contains(&self, service: u16) -> bool {
        service < SERVICE_LIMIT
            && self.0[usize::from(service / 64)] & (1_u64 << (service % 64)) != 0
    }

    fn set(&mut self, service: u16) {
        self.0[usize::from(service / 64)] |= 1_u64 << (service % 64);
    }

    /// Decode the base service-ready bitmap: four meaningful low bits per
    /// little-endian 32-bit word, not 32 contiguous bits.
    ///
    /// # Errors
    /// Requires at least 32 complete words. Extra words are not interpreted.
    pub fn add_base(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let (words, _) = bytes.as_chunks::<4>();
        let base = words.get(..32).ok_or(Error::ShortBaseBitmap)?;
        self.add_base_words(base);
        Ok(())
    }

    fn add_base_words(&mut self, words: &[[u8; 4]]) {
        for (index, word) in (0u16..).zip(words) {
            for bit in 0..4 {
                if word[0] & (1 << bit) != 0 {
                    self.set(index * 4 + bit);
                }
            }
        }
    }

    fn add_segment(&mut self, offset: u32, words: impl Iterator<Item = u32>) {
        // Stop before narrowing the untrusted offset; no wrap at u32::MAX.
        if offset >= u32::from(SERVICE_LIMIT) {
            return;
        }
        for (start, word) in ((offset..u32::from(SERVICE_LIMIT)).step_by(32)).zip(words) {
            for bit in 0..32 {
                if start + bit >= u32::from(SERVICE_LIMIT) {
                    break;
                }
                if word & (1 << bit) != 0 {
                    let [lo, hi, ..] = (start + bit).to_le_bytes();
                    self.set(u16::from_le_bytes([lo, hi]));
                }
            }
        }
    }

    /// Add the first u32 array in a service-ready event, as in Linux.
    ///
    /// # Errors
    /// Requires the matching event and a complete base bitmap.
    pub fn service_ready(&mut self, message: Message<'_>) -> Result<(), Error> {
        if message.header.id != MessageId::SERVICE_READY {
            return Err(Error::WrongMessage);
        }
        message.visit_service_bitmaps(|bitmap| self.add_base_words(bitmap.words()))
    }

    /// Decode all service-available TLVs transactionally. The explicit
    /// segment offset need not be word aligned. Extension arrays start at
    /// 256; unknown tags are ignored. Padding outside the supported range
    /// is ignored. This preserves Wave 7 patch 761.
    ///
    /// # Errors
    /// Rejects wrong events, short fixed segments, offsets below 128 and
    /// extension arrays with partial words, leaving this map unchanged.
    pub fn service_available(&mut self, message: Message<'_>) -> Result<(), Error> {
        if message.header.id != MessageId::SERVICE_AVAILABLE {
            return Err(Error::WrongMessage);
        }
        let mut next = *self;
        message.visit_service_bitmaps(|bitmap| {
            next.add_segment(
                bitmap.offset,
                bitmap.words().iter().copied().map(u32::from_le_bytes),
            );
        })?;
        *self = next;
        Ok(())
    }

    /// Intersection across all participating `SoCs`. An empty group advertises
    /// no capabilities. Do not combine independent firmware maps with OR.
    #[must_use = "advertise only capabilities common to every participating radio"]
    pub fn common(radios: &[Self]) -> Self {
        let Some((first, rest)) = radios.split_first() else {
            return Self::default();
        };
        let mut map = *first;
        for radio in rest {
            for (common, other) in map.0.iter_mut().zip(radio.0) {
                *common &= other;
            }
        }
        map
    }

    /// Iterate advertised service identifiers in ascending numeric order.
    pub fn iter(&self) -> impl Iterator<Item = u16> + '_ {
        (0..SERVICE_LIMIT).filter(|&id| self.contains(id))
    }
}
