// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire definitions from ath12k/wmi.h and wmi.c in backports 7.2.
//! WMI service discovery and unified-ready event codecs.
//!
//! The extension arrays are borrowed from the validated original message.
//! Preserve the full firmware records for hardware selection, rather than
//! flattening separate PHY/mode records into a single capability bitmap.

use crate::{
    htc::Endpoint,
    transport::BootIdentity,
    wmi::{self, Message, MessageId, Services, Tag, Tlv, Tlvs},
};

/// Service bitmap index requiring the second service-ready extension.
pub const EXT2_SERVICE: u16 = 220;
/// Fixed word count of the base service-ready capability record.
pub const BASE_WORDS: usize = 32;
/// Fixed word count of the first service-ready extension.
pub const EXT_WORDS: usize = 19;
/// Fixed word count of the second service-ready extension.
pub const EXT2_WORDS: usize = 13;
/// Mandatory prefix word count of the unified-ready event.
pub const READY_MIN_WORDS: usize = 13;

/// Startup capability parsing or discovery state failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Underlying WMI message or TLV validation failure.
    Wire(wmi::Error),
    /// Event message identifier differs from the expected startup event.
    WrongMessage,
    /// Mandatory capability tag is absent.
    Missing(Tag),
    /// Mandatory unique capability tag occurs more than once.
    Duplicate(Tag),
    /// Capability record is shorter than its mandatory prefix.
    Short(Tag),
    /// Typed array entry does not have the required tag.
    ArrayTag {
        /// Required nested record tag.
        expected: Tag,
        /// Tag actually present in the nested array.
        actual: Tag,
    },
    /// Capability array length disagrees with its advertised count.
    Count(Tag),
    /// Event belongs to a different firmware boot.
    WrongBoot,
    /// Event arrived on an unrelated HTC endpoint.
    WrongEndpoint,
    /// Startup event is out of order or the discovery barrier is closed.
    Order,
    /// Firmware rejected initialization with the given status.
    Rejected(u32),
}

impl From<wmi::Error> for Error {
    fn from(error: wmi::Error) -> Self {
        Self::Wire(error)
    }
}

fn expect(message: Message<'_>, id: MessageId) -> Result<(), Error> {
    if message.header.id == id {
        Ok(())
    } else {
        Err(Error::WrongMessage)
    }
}

fn unique(tlvs: Tlvs<'_>, tag: Tag) -> Result<Tlv<'_>, Error> {
    let mut records = tlvs.iter().filter(|tlv| tlv.tag == tag);
    let first = records.next().ok_or(Error::Missing(tag))?;
    if records.next().is_some() {
        return Err(Error::Duplicate(tag));
    }
    Ok(first)
}

fn words<const N: usize>(tlv: Tlv<'_>) -> Result<[u32; N], Error> {
    let (words, _) = tlv.value.as_chunks::<4>();
    let prefix = words.first_chunk::<N>().ok_or(Error::Short(tlv.tag))?;
    Ok(prefix.map(u32::from_le_bytes))
}

/// Firmware ABI is six independent words, not one packed version number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Abi {
    /// Original two firmware ABI version words.
    pub version: [u32; 2],
    /// Original four firmware ABI namespace words.
    pub namespace: [u32; 4],
}

impl Abi {
    const fn decode([version0, version1, ns0, ns1, ns2, ns3]: [u32; 6]) -> Self {
        Self {
            version: [version0, version1],
            namespace: [ns0, ns1, ns2, ns3],
        }
    }
}

/// Fixed service-ready capabilities from the target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Base {
    /// Firmware build version word.
    pub build: u32,
    /// Firmware ABI version and namespace.
    pub abi: Abi,
    /// Raw physical-layer capability mask.
    pub phy_capability: u32,
    /// Maximum firmware fragment-table entry count.
    pub max_frag_entry: u32,
    /// Advertised RF chain count.
    pub num_rf_chains: u32,
    /// Raw HT capability information.
    pub ht_cap_info: u32,
    /// Raw VHT capability information.
    pub vht_cap_info: u32,
    /// Advertised VHT MCS support word.
    pub vht_supp_mcs: u32,
    /// Minimum advertised transmit-power value.
    pub min_tx_power: u32,
    /// Maximum advertised transmit-power value.
    pub max_tx_power: u32,
    /// Raw system capability flags.
    pub sys_cap_info: u32,
    /// Minimum packet size capability flag.
    pub min_pkt_size_enable: u32,
    /// Maximum supported beacon information-element size.
    pub max_bcn_ie_size: u32,
    /// Advertised host memory request count.
    pub num_mem_reqs: u32,
    /// Maximum supported scan-channel count.
    pub max_scan_channels: u32,
    /// Firmware board identifier.
    pub board_id: u32,
    /// Original five board-information words.
    pub board_info: [u32; 5],
    /// Maximum supported MAC count.
    pub max_supported_macs: u32,
    /// Raw firmware subfeature capability flags.
    pub fw_sub_feat_caps: u32,
    /// Number of supported DBS hardware modes.
    pub num_dbs_hw_modes: u32,
    /// Raw combined TX/RX chainmask.
    pub txrx_chainmask: u32,
    /// Firmware default hardware-mode identifier.
    pub default_hw_mode: u32,
    /// Advertised MSDU descriptor count.
    pub num_msdu_desc: u32,
}

impl Base {
    /// Decode the fixed record and add the base service bitmap atomically.
    ///
    /// # Errors
    /// Requires the fixed capabilities and complete first service array.
    pub fn parse(message: Message<'_>, services: &mut Services) -> Result<Self, Error> {
        expect(message, MessageId::SERVICE_READY)?;
        let w = words::<BASE_WORDS>(unique(message.tlvs, Tag::SERVICE_READY)?)?;
        let mut next = *services;
        next.service_ready(message)?;
        *services = next;
        Ok(Self {
            build: w[0],
            abi: Abi::decode([w[1], w[2], w[3], w[4], w[5], w[6]]),
            phy_capability: w[7],
            max_frag_entry: w[8],
            num_rf_chains: w[9],
            ht_cap_info: w[10],
            vht_cap_info: w[11],
            vht_supp_mcs: w[12],
            min_tx_power: w[13],
            max_tx_power: w[14],
            sys_cap_info: w[15],
            min_pkt_size_enable: w[16],
            max_bcn_ie_size: w[17],
            num_mem_reqs: w[18],
            max_scan_channels: w[19],
            board_id: w[20],
            board_info: [w[21], w[22], w[23], w[24], w[25]],
            max_supported_macs: w[26],
            fw_sub_feat_caps: w[27],
            num_dbs_hw_modes: w[28],
            txrx_chainmask: w[29],
            default_hw_mode: w[30],
            num_msdu_desc: w[31],
        })
    }
}

/// Validate a complete typed nested array before exposing any records.
/// Extra fields in individual records remain available to newer consumers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Records<'a> {
    tlvs: Tlvs<'a>,
    count: usize,
}

impl<'a> Records<'a> {
    fn parse(tlv: Tlv<'a>, expected: Tag, min_words: usize) -> Result<Self, Error> {
        let tlvs = tlv.nested()?;
        let mut count = 0;
        for record in tlvs.iter() {
            if record.tag != expected {
                return Err(Error::ArrayTag {
                    expected,
                    actual: record.tag,
                });
            }
            if record.value.len() / 4 < min_words {
                return Err(Error::Short(expected));
            }
            count += 1;
        }
        Ok(Self { tlvs, count })
    }

    /// Number of validated typed nested records.
    #[must_use = "compare declared hardware inventory with its decoded records"]
    pub const fn len(self) -> usize {
        self.count
    }

    /// Whether the validated nested record array is empty.
    #[must_use = "check whether the advertised record array is empty"]
    pub const fn is_empty(self) -> bool {
        self.count == 0
    }

    /// Iterate validated nested TLVs in wire order.
    pub fn iter(self) -> impl Iterator<Item = Tlv<'a>> {
        self.tlvs.iter()
    }
}

/// Hardware-mode capability record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mode {
    /// Firmware hardware-mode identifier.
    pub id: u32,
    /// PHY membership bitmap for this mode.
    pub phy_map: u32,
    /// Firmware hardware-mode configuration type.
    pub config_type: u32,
}

impl Mode {
    /// # Errors
    /// Requires the hardware-mode tag and its three fixed words.
    pub fn parse(tlv: Tlv<'_>) -> Result<Self, Error> {
        if tlv.tag != Tag::HW_MODE_CAPABILITIES {
            return Err(Error::ArrayTag {
                expected: Tag::HW_MODE_CAPABILITIES,
                actual: tlv.tag,
            });
        }
        let [id, phy_map, config_type] = words::<3>(tlv)?;
        Ok(Self {
            id,
            phy_map,
            config_type,
        })
    }
}

/// Per-mode PHY inventory. The first 22 words include all band masks and
/// chain masks; retain the complete original record for HE/EHT selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Phy<'a> {
    /// Firmware hardware mode to which this PHY belongs.
    pub mode: u32,
    /// Firmware physical-device identifier.
    pub pdev: u16,
    /// Hardware link identifier.
    pub hw_link: u16,
    /// PHY identifier within the mode inventory.
    pub id: u32,
    /// Raw supported capability flags.
    pub supported_flags: u32,
    /// Supported frequency-band bitmap.
    pub supported_bands: u32,
    /// Advertised A-MPDU density value.
    pub ampdu_density: u32,
    /// Maximum bandwidth selector for the 2.4 GHz band.
    pub max_bw_2g: u32,
    /// Supported 2.4 GHz transmit chainmask.
    pub tx_chain_2g: u32,
    /// Supported 2.4 GHz receive chainmask.
    pub rx_chain_2g: u32,
    /// Maximum bandwidth selector for the 5 GHz capability record.
    pub max_bw_5g: u32,
    /// Supported 5 GHz transmit chainmask.
    pub tx_chain_5g: u32,
    /// Supported 5 GHz receive chainmask.
    pub rx_chain_5g: u32,
    /// Original validated capability record retaining additional fields.
    pub record: Tlv<'a>,
}

impl<'a> Phy<'a> {
    /// # Errors
    /// Requires the MAC/PHY tag and the mandatory band/chain fields.
    pub fn parse(record: Tlv<'a>) -> Result<Self, Error> {
        if record.tag != Tag::MAC_PHY_CAPABILITIES {
            return Err(Error::ArrayTag {
                expected: Tag::MAC_PHY_CAPABILITIES,
                actual: record.tag,
            });
        }
        let w = words::<22>(record)?;
        let [p0, p1, l0, l1] = w[1].to_le_bytes();
        Ok(Self {
            mode: w[0],
            pdev: u16::from_le_bytes([p0, p1]),
            hw_link: u16::from_le_bytes([l0, l1]),
            id: w[2],
            supported_flags: w[3],
            supported_bands: w[4],
            ampdu_density: w[5],
            max_bw_2g: w[6],
            tx_chain_2g: w[12],
            rx_chain_2g: w[13],
            max_bw_5g: w[14],
            tx_chain_5g: w[20],
            rx_chain_5g: w[21],
            record,
        })
    }
}

/// Complete selected EXT PHY record, retained independently of the DMA
/// initialization plan. These words use the original firmware layout.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PhyDetails {
    /// Original HT capability words (2.4 GHz, upper bands).
    pub ht: [u32; 2],
    /// Original VHT capability words.
    pub vht: [u32; 2],
    /// Original HE MAC capability words, including the extension.
    pub he_mac: [[u32; 2]; 2],
    /// Original HE PHY capability words.
    pub he_phy: [[u32; 3]; 2],
    /// Original HE PPE records (NSS minus one, RU mask, eight NSS words).
    pub he_ppe: [[u32; 10]; 2],
    /// Advertised VHT MCS words.
    pub vht_mcs: [u32; 2],
    /// Advertised HE MCS words.
    pub he_mcs: [u32; 2],
    /// Original bandwidth-dependent NSS ratio word.
    pub nss_ratio: u32,
}

impl Phy<'_> {
    /// Retain the complete PHY capabilities while the event is borrowed.
    /// # Errors
    /// The firmware supplied only a truncated capability record.
    pub fn details(self) -> Result<PhyDetails, Error> {
        let w = words::<59>(self.record)?;
        Ok(PhyDetails {
            ht: [w[7], w[15]],
            vht: [w[8], w[16]],
            vht_mcs: [w[9], w[17]],
            he_mcs: [w[11], w[19]],
            he_mac: [[w[10], w[50]], [w[18], w[51]]],
            he_phy: [[w[22], w[23], w[24]], [w[25], w[26], w[27]]],
            he_ppe: [
                core::array::from_fn(|i| w[28 + i]),
                core::array::from_fn(|i| w[38 + i]),
            ],
            nss_ratio: w[58],
        })
    }
}

/// Per-PHY extended regulatory capability record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Regulatory {
    /// Firmware PHY identifier.
    pub phy: u32,
    /// Regulatory domain identifier.
    pub domain: u32,
    /// Extended regulatory domain identifier.
    pub domain_ext: u32,
    /// Original regulatory capability words.
    pub regcap: [u32; 2],
    /// Raw permitted wireless-mode bitmap.
    pub wireless_modes: u32,
    /// Low and high bounds of the 2.4 GHz channel range.
    pub range_2g: [u32; 2],
    /// Low and high bounds of the 5 GHz channel range.
    pub range_5g: [u32; 2],
}

impl Regulatory {
    /// # Errors
    /// Requires a complete extended regulatory capability record.
    pub fn parse(tlv: Tlv<'_>) -> Result<Self, Error> {
        if tlv.tag != Tag::HAL_REG_CAPABILITIES_EXT {
            return Err(Error::ArrayTag {
                expected: Tag::HAL_REG_CAPABILITIES_EXT,
                actual: tlv.tag,
            });
        }
        let w = words::<10>(tlv)?;
        Ok(Self {
            phy: w[0],
            domain: w[1],
            domain_ext: w[2],
            regcap: [w[3], w[4]],
            wireless_modes: w[5],
            range_2g: [w[6], w[7]],
            range_5g: [w[8], w[9]],
        })
    }
}

/// Validated first service-ready extension and its typed arrays.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Extension<'a> {
    /// Original fixed extension capability words.
    pub fixed: [u32; EXT_WORDS],
    /// Advertised chainmask-table count.
    pub chainmask_tables: u32,
    /// Validated hardware-mode records.
    pub modes: Records<'a>,
    /// Validated per-mode MAC/PHY capability records.
    pub phys: Records<'a>,
    /// Validated per-PHY extended regulatory records.
    pub regulatory: Records<'a>,
    // Other arrays are retained in the original validated TLV stream,
    // including DMA ring capability and chainmask records.
    /// Original validated message retaining additional capability arrays.
    pub message: Message<'a>,
}

impl<'a> Extension<'a> {
    /// Decode the first three positional arrays according to the original
    /// service-ready-extended parser and validate their nested extents.
    ///
    /// # Errors
    /// Rejects missing fixed records, malformed arrays and inconsistent counts.
    pub fn parse(message: Message<'a>) -> Result<Self, Error> {
        expect(message, MessageId::SERVICE_READY_EXT)?;
        let fixed = words::<EXT_WORDS>(unique(message.tlvs, Tag::SERVICE_READY_EXT)?)?;
        let [mode_count, chainmask_tables] =
            words::<2>(unique(message.tlvs, Tag::SOC_MAC_PHY_HW_MODE_CAPS)?)?;
        let [phy_count] = words::<1>(unique(message.tlvs, Tag::SOC_HAL_REG_CAPABILITIES)?)?;
        let mut arrays = message
            .tlvs
            .iter()
            .filter(|tlv| tlv.tag == Tag::ARRAY_STRUCT);
        let mut array =
            |tag, minimum| Records::parse(arrays.next().ok_or(Error::Missing(tag))?, tag, minimum);
        let modes = array(Tag::HW_MODE_CAPABILITIES, 3)?;
        let phys = array(Tag::MAC_PHY_CAPABILITIES, 22)?;
        let regulatory = array(Tag::HAL_REG_CAPABILITIES_EXT, 10)?;
        if modes.is_empty() || u32::try_from(modes.len()).ok() != Some(mode_count) {
            return Err(Error::Count(Tag::HW_MODE_CAPABILITIES));
        }
        if regulatory.is_empty() || u32::try_from(regulatory.len()).ok() != Some(phy_count) {
            return Err(Error::Count(Tag::HAL_REG_CAPABILITIES_EXT));
        }
        let mut max_phys = 0usize;
        for mode in modes.iter() {
            let mode = Mode::parse(mode)?;
            let width = mode.phy_map.bit_width();
            max_phys = max_phys
                .checked_add(
                    usize::try_from(width).map_err(|_| Error::Count(Tag::MAC_PHY_CAPABILITIES))?,
                )
                .ok_or(Error::Count(Tag::MAC_PHY_CAPABILITIES))?;
        }
        if phys.is_empty() || phys.len() > max_phys {
            return Err(Error::Count(Tag::MAC_PHY_CAPABILITIES));
        }
        // Every later ARRAY_STRUCT still contains a complete TLV sequence
        // except the DBS/SBS fixed-record array in EXT2.
        for tlv in arrays {
            tlv.nested()?;
        }
        Ok(Self {
            fixed,
            chainmask_tables,
            modes,
            phys,
            regulatory,
            message,
        })
    }
}

/// Complete per-mode EHT capability prefix from the EXT2 PHY array.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EhtPhy {
    /// Firmware hardware-mode identifier.
    pub mode: u32,
    /// Firmware physical-device identifier.
    pub pdev: u16,
    /// Hardware link identifier.
    pub hw_link: u16,
    /// PHY identifier associated with this extended record.
    pub phy: u32,
    /// Raw supported wireless-mode bitmap.
    pub wireless_modes: u32,
    /// EHT MAC capability words for the 2.4 GHz band.
    pub mac_2g: [u32; 2],
    /// EHT MAC capability words for the 5 GHz capability record.
    pub mac_5g: [u32; 2],
    /// EHT PHY capability words for the 2.4 GHz band.
    pub phy_2g: [u32; 3],
    /// EHT PHY capability words for the 5 GHz capability record.
    pub phy_5g: [u32; 3],
    /// Original 2.4 GHz PPE threshold capability words.
    pub ppe_2g: [u32; 10],
    /// Original 5 GHz PPE threshold capability words.
    pub ppe_5g: [u32; 10],
    /// Raw internal EHT capability word.
    pub internal: u32,
    /// Advertised EHT MCS words for 2.4 GHz.
    pub mcs_2g: [u32; 2],
    /// Advertised EHT MCS words for the 5 GHz capability record.
    pub mcs_5g: [u32; 4],
    /// Enhanced multi-link capability word.
    pub eml: u32,
    /// Multi-link device capability word.
    pub mld: u32,
}

impl EhtPhy {
    /// # Errors
    /// Requires the full extended MAC/PHY capability prefix.
    pub fn parse(tlv: Tlv<'_>) -> Result<Self, Error> {
        if tlv.tag != Tag::MAC_PHY_CAPABILITIES_EXT {
            return Err(Error::ArrayTag {
                expected: Tag::MAC_PHY_CAPABILITIES_EXT,
                actual: tlv.tag,
            });
        }
        let w = words::<45>(tlv)?;
        let [p0, p1, l0, l1] = w[1].to_le_bytes();
        Ok(Self {
            mode: w[0],
            pdev: u16::from_le_bytes([p0, p1]),
            hw_link: u16::from_le_bytes([l0, l1]),
            phy: w[2],
            wireless_modes: w[3],
            mac_2g: [w[4], w[5]],
            mac_5g: [w[6], w[7]],
            phy_2g: [w[10], w[11], w[12]],
            phy_5g: [w[13], w[14], w[15]],
            ppe_2g: core::array::from_fn(|i| w[16 + i]),
            ppe_5g: core::array::from_fn(|i| w[26 + i]),
            internal: w[36],
            mcs_2g: [w[37], w[38]],
            mcs_5g: [w[39], w[40], w[41], w[42]],
            eml: w[43],
            mld: w[44],
        })
    }
}

/// Validated second service-ready extension and its retained arrays.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Extension2<'a> {
    /// Original fixed EXT2 capability words.
    pub fixed: [u32; EXT2_WORDS],
    /// Extended per-mode PHY capability records, if advertised.
    pub phys: Option<Records<'a>>,
    /// Original message retaining additional validated capability arrays.
    pub message: Message<'a>,
}

impl<'a> Extension2<'a> {
    /// Decode the fixed EXT2 capabilities, retaining the remaining firmware
    /// arrays for EHT, DMA-ring, regulatory and scan capability selection.
    ///
    /// # Errors
    /// Rejects missing, duplicate or incomplete fixed capability records.
    pub fn parse(message: Message<'a>) -> Result<Self, Error> {
        expect(message, MessageId::SERVICE_READY_EXT2)?;
        let fixed = words::<EXT2_WORDS>(unique(message.tlvs, Tag::SERVICE_READY_EXT2)?)?;
        // The reference's first arrays describe DMA rings, spectral
        // scaling and extended PHY capabilities, in that order. Keep
        // unknown array formats as raw validated outer TLVs.
        let phys = message
            .tlvs
            .iter()
            .filter(|tlv| tlv.tag == Tag::ARRAY_STRUCT)
            .nth(2)
            .map(|tlv| Records::parse(tlv, Tag::MAC_PHY_CAPABILITIES_EXT, 45))
            .transpose()?;
        Ok(Self {
            fixed,
            phys,
            message,
        })
    }

    /// Firmware-advertised peer metadata layout selector.
    #[must_use = "negotiate the advertised datapath peer metadata version"]
    pub const fn peer_metadata_version(self) -> u32 {
        self.fixed[7] & 3
    }
}

/// Unified-ready event associated with firmware initialization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnifiedReady<'a> {
    /// Firmware ABI reported after initialization.
    pub abi: Abi,
    /// Primary device MAC address.
    pub mac: [u8; 6],
    /// Firmware initialization status.
    pub status: u32,
    /// Advertised DSCP table count.
    pub dscp_tables: u32,
    /// Advertised additional MAC address count.
    pub extra_mac_count: u32,
    /// Total firmware peer capacity.
    pub total_peers: u32,
    /// Additional firmware peer capacity.
    pub extra_peers: u32,
    /// Maximum address-search-table index, when supplied.
    pub max_ast_index: Option<u32>,
    /// Packet-log checksum, when supplied.
    pub pktlog_checksum: Option<u32>,
    extra: &'a [[u8; 8]],
}

impl<'a> UnifiedReady<'a> {
    /// Decode the original mandatory ready prefix and optional tail words.
    /// Additional MAC addresses are 8-byte wire records, not six-byte arrays.
    ///
    /// # Errors
    /// Rejects missing or short fixed fields and truncated address inventory.
    pub fn parse(message: Message<'a>) -> Result<Self, Error> {
        expect(message, MessageId::READY)?;
        let tlv = unique(message.tlvs, Tag::READY)?;
        let w = words::<READY_MIN_WORDS>(tlv)?;
        let mac = tlv.value[24..30]
            .try_into()
            .map_err(|_| Error::Short(Tag::READY))?;
        let count = usize::try_from(w[10]).map_err(|_| Error::Count(Tag::ARRAY_FIXED_STRUCT))?;
        let extra = match message
            .tlvs
            .iter()
            .find(|tlv| tlv.tag == Tag::ARRAY_FIXED_STRUCT)
        {
            Some(tlv) => {
                let (records, tail) = tlv.value.as_chunks::<8>();
                if !tail.is_empty() {
                    return Err(Error::Count(Tag::ARRAY_FIXED_STRUCT));
                }
                records
                    .get(..count)
                    .ok_or(Error::Count(Tag::ARRAY_FIXED_STRUCT))?
            }
            None if count == 0 => &[],
            None => return Err(Error::Missing(Tag::ARRAY_FIXED_STRUCT)),
        };
        let (all, _) = tlv.value.as_chunks::<4>();
        Ok(Self {
            abi: Abi::decode([w[0], w[1], w[2], w[3], w[4], w[5]]),
            mac,
            status: w[8],
            dscp_tables: w[9],
            extra_mac_count: w[10],
            total_peers: w[11],
            extra_peers: w[12],
            max_ast_index: all.get(13).copied().map(u32::from_le_bytes),
            pktlog_checksum: all.get(14).copied().map(u32::from_le_bytes),
            extra,
        })
    }

    /// Reject the firmware's explicit initialization failure.
    ///
    /// # Errors
    /// Returns the original firmware status, without authorizing runtime.
    pub const fn accepted(self) -> Result<Self, Error> {
        if self.status == 0 {
            Ok(self)
        } else {
            Err(Error::Rejected(self.status))
        }
    }

    /// Iterate additional MAC addresses from the validated array.
    pub fn extra_macs(self) -> impl Iterator<Item = [u8; 6]> + 'a {
        self.extra
            .iter()
            .map(|&[a0, a1, a2, a3, a4, a5, _, _]| [a0, a1, a2, a3, a4, a5])
    }
}

/// Whether an event belongs to the primary WMI capability discovery lane.
#[must_use = "route capability events to the original discovery owner"]
pub const fn is_discovery(id: MessageId) -> bool {
    matches!(
        id,
        MessageId::SERVICE_AVAILABLE
            | MessageId::SERVICE_READY
            | MessageId::SERVICE_READY_EXT
            | MessageId::SERVICE_READY_EXT2
    )
}

/// Native service discovery barrier. It intentionally does not claim
/// the radio initialized until a separately published WMI INIT succeeds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// Await the base service-ready event.
    Base,
    /// Await the mandatory first capability extension.
    Extension,
    /// Await the second capability extension advertised by the service bitmap.
    Extension2,
    /// All required startup capabilities have arrived.
    Complete,
    /// Discovery closed permanently for this firmware boot.
    Closed,
}

/// Validated event received during capability discovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiscoveryEvent<'a> {
    /// Service bitmap updated without advancing the discovery milestone.
    Services,
    /// Base service-ready capability record accepted.
    Base(Base),
    /// First service-ready extension accepted.
    Extension(Extension<'a>),
    /// Second service-ready extension accepted.
    Extension2(Extension2<'a>),
    /// Other WMI event preserved for the normal dispatcher.
    Other(Message<'a>),
}

/// Per-boot service discovery state and negotiated endpoint.
#[derive(Debug)]
pub struct Discovery {
    boot: BootIdentity,
    endpoint: Endpoint,
    phase: Phase,
    services: Services,
}

impl Discovery {
    /// Initialize an empty discovery state bound to the exact boot and endpoint.
    #[must_use = "retain per-device capability discovery until WMI initialization"]
    pub fn new(boot: BootIdentity, endpoint: Endpoint) -> Self {
        Self {
            boot,
            endpoint,
            phase: Phase::Base,
            services: Services::default(),
        }
    }

    /// Current required discovery milestone.
    #[must_use = "do not initialize radio before all advertised extensions arrive"]
    pub const fn phase(&self) -> Phase {
        self.phase
    }

    /// Service bitmap accumulated only for the current firmware boot.
    #[must_use = "the map belongs only to the current firmware epoch"]
    pub const fn services(&self) -> &Services {
        &self.services
    }

    /// Receive events on the negotiated WMI endpoint. On rejection no
    /// capability or discovery milestone is committed.
    ///
    /// # Errors
    /// Rejects stale endpoints, wrong sequence and malformed startup data.
    pub fn receive<'a>(
        &mut self,
        boot: BootIdentity,
        endpoint: Endpoint,
        message: Message<'a>,
    ) -> Result<DiscoveryEvent<'a>, Error> {
        if boot != self.boot {
            return Err(Error::WrongBoot);
        }
        if endpoint != self.endpoint {
            return Err(Error::WrongEndpoint);
        }
        if self.phase == Phase::Closed {
            return Err(Error::Order);
        }
        match message.header.id {
            MessageId::SERVICE_AVAILABLE => {
                let mut next = self.services;
                next.service_available(message)?;
                if self.phase == Phase::Complete
                    && next.contains(EXT2_SERVICE)
                    && !self.services.contains(EXT2_SERVICE)
                {
                    // A late new EXT2 requirement must not silently invalidate
                    // a previously consumed discovery barrier.
                    return Err(Error::Order);
                }
                self.services = next;
                Ok(DiscoveryEvent::Services)
            }
            MessageId::SERVICE_READY if self.phase == Phase::Base => {
                let base = Base::parse(message, &mut self.services)?;
                self.phase = Phase::Extension;
                Ok(DiscoveryEvent::Base(base))
            }
            MessageId::SERVICE_READY_EXT if self.phase == Phase::Extension => {
                let extension = Extension::parse(message)?;
                self.phase = if self.services.contains(EXT2_SERVICE) {
                    Phase::Extension2
                } else {
                    Phase::Complete
                };
                Ok(DiscoveryEvent::Extension(extension))
            }
            MessageId::SERVICE_READY_EXT2 if self.phase == Phase::Extension2 => {
                let extension = Extension2::parse(message)?;
                self.phase = Phase::Complete;
                Ok(DiscoveryEvent::Extension2(extension))
            }
            MessageId::SERVICE_READY
            | MessageId::SERVICE_READY_EXT
            | MessageId::SERVICE_READY_EXT2
            | MessageId::READY => Err(Error::Order),
            _ => Ok(DiscoveryEvent::Other(message)),
        }
    }

    /// Permanently close this discovery state against subsequent events.
    pub const fn close(&mut self) {
        self.phase = Phase::Closed;
    }
}
