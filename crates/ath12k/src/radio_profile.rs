// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Capability projection from pinned backports 7.2 ath12k/mac.c, wmi.c,
// wmi.h and hw.h. The monitor role exposes PHY receive capabilities only.
//! Boot-derived band inventory and Linux IEEE capability fields.

use wireless_cfg80211::inventory::capability::Role;
use wireless_ieee80211::{
    channel::{Band, Channel},
    phy::capability::{Eht, He, Ht, Vht},
};

use crate::{wmi_init::Capabilities, wmi_startup::EhtPhy, wmi_vdev::Streams};

/// Firmware service IDs from the original WMI service enumeration.
pub const VHT_SERVICE: u16 = 8;
/// Firmware HE service.
pub const HE_SERVICE: u16 = 98;
/// Firmware EHT service.
pub const EHT_SERVICE: u16 = 289;
/// Firmware 5.9 GHz extension service.
pub const UPPER_5G_SERVICE: u16 = 247;

/// Profile construction failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Physical band or stream geometry is unusable.
    Geometry,
    /// EHT advertised without a matching complete PHY record.
    MissingEht,
    /// A firmware PPE field cannot be encoded in the IEEE element.
    Ppe,
}

/// Original legacy rate with hardware selector and preamble flags.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rate {
    /// 100 kbit/s units.
    pub bitrate: u16,
    /// Firmware rate selector.
    pub value: u16,
    /// Short preamble selector, zero when absent.
    pub short: u16,
    /// Linux rate flags from the original table.
    pub flags: u32,
}

const fn rate(bitrate: u16, value: u16, short: u16, flags: u32) -> Rate {
    Rate {
        bitrate,
        value,
        short,
        flags,
    }
}

const RATES: [Rate; 12] = [
    rate(10, 3, 0, 0),
    rate(20, 2, 6, 1),
    rate(55, 1, 5, 1),
    rate(110, 0, 4, 1),
    rate(60, 3, 0, 1 << 1),
    rate(90, 7, 0, 1 << 1),
    rate(120, 2, 0, 1 << 1),
    rate(180, 6, 0, 1 << 1),
    rate(240, 1, 0, 1 << 1),
    rate(360, 5, 0, 1 << 1),
    rate(480, 0, 0, 1 << 1),
    rate(540, 4, 0, 1 << 1),
];

/// Resolved band capabilities. Regulatory power and board channel policy
/// are independent inputs to registration, not inferred from these bits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BandProfile {
    band: Band,
    range: [u32; 2],
    upper_5g: bool,
    nss_ratio: u32,
    /// Actual physical TX/RX antenna masks.
    pub antennas: [u32; 2],
    /// HT capability, absent in 6 GHz.
    pub ht: Option<Ht>,
    /// VHT capability, only in 5 GHz.
    pub vht: Option<Vht>,
    /// HE capability.
    pub he: Option<He>,
    /// EHT capability.
    pub eht: Option<Eht>,
}

fn prefix<const N: usize>(words: &[u32]) -> [u8; N] {
    core::array::from_fn(|i| words[i / 4].to_le_bytes()[i % 4])
}

fn mcs_map(streams: u8) -> [u8; 2] {
    // Reference uses MCS 0-9 (VHT) or 0-11 (HE), both encoded as 2.
    let map = (0..streams).fold(u16::MAX, |map, nss| map & !(1 << (nss * 2)));
    map.to_le_bytes()
}

fn ht(raw: u32, vht: u32, streams: Streams, wide: bool) -> Option<Ht> {
    if raw & 1 == 0 {
        return None;
    }
    let bit = |mask, value| if raw & mask != 0 { value } else { 0 };
    let mut cap = bit(2, 0x20) | bit(4, 4) | bit(8, 0x80) | bit(0x1000, 1) | bit(0x80, 0x8000);
    cap |= u16::try_from((raw & 0x30) << 4).ok()?;
    if wide {
        cap |= 0x1002 | bit(0x800, 0x40);
    }
    if vht & 3 != 0 {
        cap |= 0x800;
    }
    let mut mcs = [0; 16];
    mcs[..usize::from(streams.rx)].fill(0xff);
    mcs[12] = 1;
    Some(Ht {
        cap,
        factor: 3,
        density: 0,
        mcs,
    })
}

fn vht(mut cap: u32, streams: Streams, ratio: u32) -> Vht {
    if streams.tx < 2 {
        cap &= !((1 << 11) | (1 << 7));
    }
    if cap & (1 << 11) == 0 {
        cap &= !((1 << 19) | (7 << 16));
    } else {
        let dim = ((cap >> 16) & 7).min(u32::from(streams.tx - 1));
        cap = (cap & !(7 << 16)) | (dim << 16);
    }
    if cap & (1 << 12) == 0 {
        cap &= !((1 << 20) | (7 << 13));
    }
    // Preserve contiguous 160 when firmware's width field includes 80+80,
    // but do not advertise the latter (unsupported by this driver).
    if cap & 0xc == 8 {
        cap = (cap & !0xc) | 4;
    }
    if ratio >> 1 & 15 == 2 {
        cap &= !(3 << 30);
    }
    let mut mcs = [0; 8];
    mcs[..2].copy_from_slice(&mcs_map(streams.rx));
    mcs[4..6].copy_from_slice(&mcs_map(streams.tx));
    if ratio & 1 != 0 {
        mcs[7] = 0x20;
    }
    Vht { cap, mcs }
}

const fn wide_streams(nss: u8, ratio: u32) -> u8 {
    // Both supported chips have the original half/one NSS implementations.
    match (ratio >> 1) & 15 {
        0 => nss / 2,
        2 => nss,
        _ => 0,
    }
}

fn ppe<const N: usize>(words: [u32; 10], eht: bool) -> Result<[u8; N], Error> {
    let nss = usize::try_from(words[0]).map_err(|_| Error::Ppe)?;
    let ru = words[1];
    let (shift, count, header) = if eht { (4, 5, 9) } else { (3, 4, 7) };
    if nss >= 8 || ru == 0 || ru >= (1 << count) {
        return Err(Error::Ppe);
    }
    let mut output = [0; N];
    let header_word = words[0] | (ru << shift);
    let mut bit = 0;
    let mut write = |val: u32, bits: usize| -> Result<(), Error> {
        for i in 0..bits {
            let byte = output.get_mut(bit / 8).ok_or(Error::Ppe)?;
            *byte |= u8::from(val & (1 << i) != 0) << (bit % 8);
            bit += 1;
        }
        Ok(())
    };
    write(header_word, header)?;
    for word in &words[2..=2 + nss] {
        for r in 0..count {
            if ru & (1 << r) == 0 {
                continue;
            }
            let val = (word >> (r * 6)) & 0x3f;
            // Original HE writes the two 3-bit thresholds MSB-first;
            // EHT writes the firmware's six bits LSB-first.
            let val = if eht {
                val
            } else {
                ((val & 7).reverse_bits() >> 29) | (((val >> 3).reverse_bits() >> 29) << 3)
            };
            write(val, 6)?;
        }
    }
    Ok(output)
}

fn he(caps: &Capabilities, index: usize, band: Band, streams: Streams) -> Result<He, Error> {
    let mut mac = prefix(&caps.phy.he_mac[index]);
    let mut phy = prefix(&caps.phy.he_phy[index]);
    mac[1] &= 0x0c;
    phy[0] &= if band == Band::Ghz2 { 2 } else { 0x0c };
    phy[5] = (phy[5] & !7) | (streams.tx - 1);
    let ratio = caps.phy.nss_ratio;
    let tx160 = wide_streams(streams.tx, ratio);
    let rx160 = wide_streams(streams.rx, ratio);
    if tx160 == 0 || rx160 == 0 {
        phy[0] &= !8;
    }
    let mut mcs = [0xff; 12];
    mcs[..2].copy_from_slice(&mcs_map(streams.rx));
    mcs[2..4].copy_from_slice(&mcs_map(streams.tx));
    if phy[0] & 8 != 0 {
        mcs[4..6].copy_from_slice(&mcs_map(rx160));
        mcs[6..8].copy_from_slice(&mcs_map(tx160));
    }
    let ppe = if phy[6] & 0x80 != 0 {
        ppe(caps.phy.he_ppe[index], false)?
    } else {
        [0; 25]
    };
    let vht = caps.phy.vht[index];
    let smps = if caps.phy.ht[index] & 4 != 0 { 1 } else { 3 };
    let six_ghz = if band == Band::Ghz6 {
        let bits = ((vht >> 23) & 7) << 3 | (vht & 3) << 6 | smps << 9 | ((vht >> 28) & 3) << 12;
        u16::try_from(bits)
            .map_err(|_| Error::Geometry)?
            .to_le_bytes()
    } else {
        [0; 2]
    };
    Ok(He {
        mac,
        phy,
        mcs,
        ppe,
        six_ghz,
    })
}

fn eht(raw: EhtPhy, band: Band, he: &He) -> Result<Eht, Error> {
    let low = band == Band::Ghz2;
    let (mac, phy, thresholds, words) = if low {
        (
            raw.mac_2g,
            raw.phy_2g,
            raw.ppe_2g,
            [raw.mcs_2g[0], raw.mcs_2g[1], 0, 0],
        )
    } else {
        (raw.mac_5g, raw.phy_5g, raw.ppe_5g, raw.mcs_5g)
    };
    let mac = prefix(&mac);
    let mut phy: [u8; 9] = prefix(&phy);
    if band != Band::Ghz6 || he.phy[0] & 8 == 0 {
        phy[0] &= !2;
    }
    let mut mcs = [0; 9];
    if he.phy[0] & 0x0e == 0 {
        mcs[..4].copy_from_slice(&words[0].to_le_bytes());
    } else {
        mcs[..3].copy_from_slice(&words[1].to_le_bytes()[..3]);
        if he.phy[0] & 8 != 0 {
            mcs[3..6].copy_from_slice(&words[2].to_le_bytes()[..3]);
        }
        if phy[0] & 2 != 0 {
            mcs[6..].copy_from_slice(&words[3].to_le_bytes()[..3]);
        }
    }
    let ppe = if phy[5] & 8 != 0 {
        ppe(thresholds, true)?
    } else {
        [0; 32]
    };
    Ok(Eht { mac, phy, mcs, ppe })
}

/// Original physical channel table before chip/board/rule qualification.
pub fn channel_inventory(band: Band) -> impl Iterator<Item = Channel> {
    let low = (1..=14).filter(move |_| band == Band::Ghz2);
    let mid = (36..=64)
        .step_by(4)
        .chain((100..=144).step_by(4))
        .chain((149..=177).step_by(4))
        .filter(move |_| band == Band::Ghz5);
    let high = core::iter::once(2)
        .chain((1..=233).step_by(4))
        .filter(move |_| band == Band::Ghz6);
    low.chain(mid)
        .chain(high)
        .map(move |number| Channel { band, number })
}

/// Original upper-5 GHz service/DFS-region restriction. Both the Linux
/// regulatory view and the firmware regulatory event must permit it.
#[must_use = "restrict channels 169 through 177 without the upper-5 GHz service"]
pub fn permits_region(
    band: Band,
    upper_5g: bool,
    center_mhz: u32,
    width_mhz: u16,
    dfs_region: u8,
) -> bool {
    if band != Band::Ghz5 || upper_5g || matches!(dfs_region, 2 | 3) {
        return true;
    }
    let edge = (u32::from(width_mhz) / 2).saturating_sub(10);
    center_mhz.saturating_add(edge) < 5845 || center_mhz.saturating_sub(edge) > 5885
}

impl BandProfile {
    /// Derive the selected band's physical capability inventory. Board
    /// policy may suppress EHT, never invent a missing capability.
    ///
    /// # Errors
    /// Invalid chains or malformed firmware capability fields.
    pub fn new(caps: &Capabilities, band: Band, allow_eht: bool) -> Result<Option<Self>, Error> {
        let Some(limits) = caps.radio.band(band) else {
            return Ok(None);
        };
        let streams = limits
            .streams()
            .filter(|s| s.tx <= 8 && s.rx <= 8)
            .ok_or(Error::Geometry)?;
        let index = usize::from(band != Band::Ghz2);
        let he = caps
            .services
            .contains(HE_SERVICE)
            .then(|| he(caps, index, band, streams))
            .transpose()?;
        if band == Band::Ghz6 && he.is_none() {
            return Ok(None);
        }
        let eht = if allow_eht && caps.services.contains(EHT_SERVICE) {
            let raw = caps.eht.ok_or(Error::MissingEht)?;
            he.as_ref().map(|he| eht(raw, band, he)).transpose()?
        } else {
            None
        };
        let wide = he.as_ref().is_none_or(|he| he.phy[0] & 0x0e != 0);
        let ht = (band != Band::Ghz6)
            .then(|| ht(caps.phy.ht[index], caps.phy.vht[index], streams, wide))
            .flatten();
        let vht = (band == Band::Ghz5 && caps.services.contains(VHT_SERVICE))
            .then(|| vht(caps.phy.vht[index], streams, caps.phy.nss_ratio));
        Ok(Some(Self {
            band,
            range: limits.range,
            upper_5g: caps.services.contains(UPPER_5G_SERVICE),
            nss_ratio: caps.phy.nss_ratio,
            antennas: [limits.tx_chains, limits.rx_chains],
            ht,
            vht,
            he,
            eht,
        }))
    }

    /// Apply the original firmware 160 MHz NSS ratio to a qualified chain count.
    #[must_use = "bound wide-channel spatial streams"]
    pub const fn wide_streams(&self, streams: u8) -> u8 {
        wide_streams(streams, self.nss_ratio)
    }

    /// The physical band represented by this profile.
    #[must_use = "use the original band identity"]
    pub const fn band(&self) -> Band {
        self.band
    }

    /// The original firmware capabilities projected for a supported data
    /// role, using the reference ath12k HE/EHT role restrictions. Monitor
    /// has no association capability record; the caller separately gates
    /// roles by implemented host operations.
    #[must_use = "publish the PHY fields for the actual interface role"]
    pub fn role_phy(&self, role: Role) -> Option<(He, Option<Eht>)> {
        let mut he = self.he?;
        let mut eht = self.eht;
        match role {
            Role::Ap => {
                he.mac[2] &= !0x10;
                he.phy[3] &= !3;
                he.phy[9] |= 8;
                if let Some(eht) = &mut eht {
                    eht.phy[0] &= !4;
                    eht.phy[4] &= !1;
                    eht.phy[5] &= !2;
                }
            }
            Role::Station => {
                he.mac[0] = (he.mac[0] & !4) | 2;
                he.phy[9] |= 4;
                if let Some(eht) = &mut eht {
                    eht.phy[7] &= !0x7e;
                }
            }
            Role::Mesh => {
                // Masks are the union of the named fields in the pinned
                // ath12k_mac_filter_{he,eht}_cap_mesh routines.
                for (value, mask) in he.mac.iter_mut().zip([6, 0, 0x54, 0x50, 5, 0xcc]) {
                    *value &= !mask;
                }
                for (value, mask) in he
                    .phy
                    .iter_mut()
                    .zip([0, 0, 0xc0, 0x5b, 2, 0x80, 0x5a, 0xc3, 0x0f, 0x3f, 0])
                {
                    *value &= !mask;
                }
                if let Some(eht) = &mut eht {
                    eht.mac[0] &= !1;
                    for (value, mask) in eht
                        .phy
                        .iter_mut()
                        .zip([0x10, 0, 0, 0xd4, 0x0f, 0xc7, 7, 0x7e, 0])
                    {
                        *value &= !mask;
                    }
                }
            }
            _ => return None,
        }
        Some((he, eht))
    }

    /// Original physical channel table, restricted to the selected PHY's
    /// range. The 5.9 GHz FCC restriction is checked on channel admission.
    pub fn channels(&self) -> impl Iterator<Item = Channel> + '_ {
        channel_inventory(self.band).filter(|channel| {
            channel
                .frequency_khz()
                .is_some_and(|khz| (self.range[0]..=self.range[1]).contains(&(khz / 1000)))
        })
    }

    /// The exact band-specific legacy-rate inventory.
    #[must_use = "publish the actual hardware rate selectors"]
    pub fn rates(&self) -> &'static [Rate] {
        if self.band == Band::Ghz2 {
            &RATES
        } else {
            &RATES[4..]
        }
    }

    /// Enforce the firmware's 5.9 GHz service restriction for FCC regions.
    /// An unknown DFS region does not establish the non-FCC exception.
    #[must_use = "qualify the complete occupied channel against firmware service limits"]
    pub fn permits_region(&self, center_mhz: u32, width_mhz: u16, dfs_region: u8) -> bool {
        permits_region(self.band, self.upper_5g, center_mhz, width_mhz, dfs_region)
    }

    // OFDM/HT/VHT, HE and EHT are independent waveform capabilities.
    // In particular a 160 MHz HE PHY cannot authorize a 160 MHz VHT VDEV.
    fn waveform_widths(&self) -> [u32; 3] {
        let ofdm = if self.band == Band::Ghz6 {
            0
        } else if self.vht.is_some_and(|vht| vht.cap & 0xc == 4) {
            160_000
        } else if self.vht.is_some() {
            80_000
        } else if self.ht.is_some_and(|ht| ht.cap & 2 != 0) {
            40_000
        } else {
            20_000
        };
        let he = self.he.map_or(0, |he| {
            if self.band == Band::Ghz2 {
                if he.phy[0] & 2 != 0 { 40_000 } else { 20_000 }
            } else if he.phy[0] & 8 != 0 {
                160_000
            } else if he.phy[0] & 4 != 0 {
                80_000
            } else {
                20_000
            }
        });
        let eht = self.eht.map_or(0, |eht| {
            if self.band == Band::Ghz6 && eht.phy[0] & 2 != 0 {
                320_000
            } else {
                he
            }
        });
        [ofdm, he, eht]
    }

    /// Whether the physical PHY profile permits the contiguous width.
    #[must_use = "intersect regulatory authorization with PHY width capability"]
    pub fn supports_width(&self, mhz: u16) -> bool {
        matches!(mhz, 20 | 40 | 80 | 160 | 320)
            && self
                .waveform_widths()
                .into_iter()
                .any(|width| width >= u32::from(mhz) * 1000)
    }

    /// Narrow the independently qualified board channel to the actual boot PHY.
    /// No detector, puncturing or power permission is inferred from PHY service bits.
    #[must_use = "retain only physically qualified channel capabilities"]
    pub fn qualify_channel(
        &self,
        mut channel: wireless_cfg80211::regulatory::RadioChannel,
    ) -> Option<wireless_cfg80211::regulatory::RadioChannel> {
        use wireless_cfg80211::regulatory::RadioFeatures as Features;
        if !self.channels().any(|original| original == channel.channel) {
            return None;
        }
        let [ofdm, he, eht] = self.waveform_widths();
        channel.ofdm_bw_khz = channel.ofdm_bw_khz.min(ofdm).min(channel.max_bw_khz);
        channel.he_bw_khz = channel.he_bw_khz.min(he).min(channel.max_bw_khz);
        channel.eht_bw_khz = channel.eht_bw_khz.min(eht).min(channel.max_bw_khz);
        let mut features = Features::NONE;
        for (feature, supported) in [
            (Features::CCK, self.band == Band::Ghz2),
            (Features::PUNCTURING, channel.eht_bw_khz >= 80_000),
            (Features::RADAR, true),
        ] {
            if supported && channel.features.contains(feature) {
                features = features.union(feature);
            }
        }
        // The native PHY profile explicitly removes unsupported 80+80.
        channel.features = features;
        let cck = if features.contains(Features::CCK) {
            20_000
        } else {
            0
        };
        channel.max_bw_khz = channel.max_bw_khz.min(
            channel
                .ofdm_bw_khz
                .max(channel.he_bw_khz)
                .max(channel.eht_bw_khz)
                .max(cck),
        );
        (channel.max_bw_khz >= 20_000).then_some(channel)
    }
}

/// Immutable RF path selected by the Acer Wave 7 device tree and matching
/// board/calibration package. This is not a QMI board-data lookup identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Wave7Rf {
    /// Integrated 2.4 GHz front end.
    Integrated,
    /// External QCN6432 switched to its 5 GHz front end.
    External5,
    /// External QCN6432 switched to its 6 GHz front end.
    External6,
}

/// External RF selection is absent or not qualified for this board.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnqualifiedRf;

impl Wave7Rf {
    /// Decode the original physical chip and DT board ID.
    /// # Errors
    /// An absent or unknown external RF selection is not qualified.
    pub const fn from_board(
        chip: crate::ce_hw::Chip,
        board_id: Option<u32>,
    ) -> Result<Self, UnqualifiedRf> {
        match (chip, board_id) {
            (crate::ce_hw::Chip::Ipq5332, _) => Ok(Self::Integrated),
            (crate::ce_hw::Chip::Qcn6432, Some(0x53)) => Ok(Self::External5),
            (crate::ce_hw::Chip::Qcn6432, Some(0x91)) => Ok(Self::External6),
            _ => Err(UnqualifiedRf),
        }
    }

    /// Physical chip that owns the selected RF path.
    #[must_use = "bind the operation to the actual physical chip"]
    pub const fn chip(self) -> crate::ce_hw::Chip {
        match self {
            Self::Integrated => crate::ce_hw::Chip::Ipq5332,
            Self::External5 | Self::External6 => crate::ce_hw::Chip::Qcn6432,
        }
    }

    /// Complete physical primary inventory for durable history, including
    /// the other switch position of the same QCN6432 radio. This is not
    /// a capability or transmit grant for the disconnected band.
    pub fn physical_channels(self) -> impl Iterator<Item = Channel> {
        [Band::Ghz2, Band::Ghz5, Band::Ghz6]
            .into_iter()
            .filter(move |band| match self.chip() {
                crate::ce_hw::Chip::Ipq5332 => *band == Band::Ghz2,
                crate::ce_hw::Chip::Qcn6432 => *band != Band::Ghz2,
            })
            .flat_map(channel_inventory)
    }

    /// The one physically connected band of this radio.
    #[must_use = "preserve the actual qualified physical band"]
    pub const fn band(self) -> Band {
        match self {
            Self::Integrated => Band::Ghz2,
            Self::External5 => Band::Ghz5,
            Self::External6 => Band::Ghz6,
        }
    }
}

/// Exact boot-scoped band inventory, independent of regulatory permission.
/// Construct all selected bands atomically, before publishing a radio.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootBands {
    radio: crate::transport::Radio,
    bands: [Option<BandProfile>; 3],
}

impl BootBands {
    /// Build the complete physical band inventory in stable nl80211 order.
    ///
    /// Intersect acknowledged firmware capabilities with the actual board
    /// wiring. Unconnected bands must not appear even if firmware reports them.
    ///
    /// # Errors
    /// Malformed PHY capability, or no usable channel in any selected band.
    pub fn new(caps: &Capabilities, allow_eht: bool, physical: &[Band]) -> Result<Self, Error> {
        let mut bands = [None; 3];
        for (slot, band) in bands.iter_mut().zip([Band::Ghz2, Band::Ghz5, Band::Ghz6]) {
            if !physical.contains(&band) {
                continue;
            }
            *slot = BandProfile::new(caps, band, allow_eht)?
                .filter(|profile| profile.channels().next().is_some());
        }
        if bands.iter().all(Option::is_none) {
            return Err(Error::Geometry);
        }
        Ok(Self {
            radio: crate::transport::Radio {
                boot: caps.boot,
                firmware_pdev: u32::from(caps.radio.pdev()),
            },
            bands,
        })
    }

    /// The physical radio incarnation that supplied these capabilities.
    #[must_use = "bind the value to its original physical radio"]
    pub const fn radio(&self) -> crate::transport::Radio {
        self.radio
    }

    /// Repeatable, ordered original physical bands.
    pub fn bands(&self) -> impl Iterator<Item = &BandProfile> {
        self.bands.iter().flatten()
    }

    /// Contiguous physical spectrum ranges in kHz, before regulatory admission.
    pub fn spectral_ranges(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        wireless_ieee80211::channel::spectral_ranges_20mhz(
            self.bands().flat_map(BandProfile::channels),
        )
    }

    /// Look up the selected physical band, preserving gaps.
    #[must_use = "preserve the actual qualified physical band"]
    pub fn band(&self, band: Band) -> Option<&BandProfile> {
        self.bands().find(|profile| profile.band() == band)
    }
}
