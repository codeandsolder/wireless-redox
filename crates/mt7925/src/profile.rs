// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (C) 2023 MediaTek Inc.
// Capability values: mt7925/main.c, init.c, mac80211.c and mt76_connac_mac.c.
//! Boot-derived Linux PHY advertisement, separate from RF permission.
//!
//! Every published band, width and mode is an intersection of the original
//! NIC inventory and explicit frontend limits. The profile does not confer
//! regulatory or association authority, and never enables 320 MHz or MLO.

use wireless_ieee80211::channel::{Band, Channel};

use crate::{
    capability::{Capabilities, Phy},
    legacy,
    regulatory::{self, flags},
};

/// Native contiguous operating width. No 80+80 or 320 MHz is advertised.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Width {
    /// 20 MHz.
    Mhz20,
    /// 40 MHz.
    Mhz40,
    /// 80 MHz.
    Mhz80,
    /// 160 MHz.
    Mhz160,
}

impl Width {
    /// Decode the NIC PHY capability TLV, not the channel command enum.
    /// Vendor `CAP_PHY_CAP` documents 4=80+80, 5=320; the second 320 MHz
    /// arrangement is 6. The native MT7925 path stops at contiguous 160.
    #[must_use = "reject unknown firmware width rather than inventing support"]
    pub const fn from_firmware(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Mhz20),
            1 => Some(Self::Mhz40),
            2 => Some(Self::Mhz80),
            3..=6 => Some(Self::Mhz160),
            _ => None,
        }
    }

    /// Width in MHz.
    #[must_use = "bound actual radio geometry"]
    pub const fn mhz(self) -> u32 {
        match self {
            Self::Mhz20 => 20,
            Self::Mhz40 => 40,
            Self::Mhz80 => 80,
            Self::Mhz160 => 160,
        }
    }

    /// HE cannot signal a 40-only non-2GHz capability: its width bit
    /// represents both 40 and 80 MHz. On 2.4GHz the maximum is 40 MHz.
    #[must_use = "bound the PHY-specific width advertisement"]
    pub fn for_he(self, band: Band) -> Self {
        if band == Band::Ghz2 {
            self.min(Self::Mhz40)
        } else if self == Self::Mhz40 {
            Self::Mhz20
        } else {
            self
        }
    }

    /// Linux channel flags for wider unsupported geometries.
    #[must_use = "publish the actual upper width limit"]
    pub fn restrictions(self) -> u32 {
        let mut flags = flags::NO_320;
        if self < Self::Mhz160 {
            flags |= flags::NO_160;
        }
        if self < Self::Mhz80 {
            flags |= flags::NO_80;
        }
        if self < Self::Mhz40 {
            flags |= flags::NO_HT40_PLUS | flags::NO_HT40_MINUS;
        }
        flags
    }
}

/// Interface role, in the native wiphy bridge's explicit order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Role {
    /// Infrastructure station.
    Station = 0,
    /// Access point.
    Ap = 1,
    /// P2P client, with station PHY capabilities.
    P2pClient = 2,
    /// P2P group owner, with AP PHY capabilities.
    P2pGo = 3,
}

impl Role {
    /// All representable roles.
    pub const ALL: [Self; 4] = [Self::Station, Self::Ap, Self::P2pClient, Self::P2pGo];

    const fn client(self) -> bool {
        matches!(self, Self::Station | Self::P2pClient)
    }
}

/// Roles actually implemented by the upper frontend, not inferred from
/// the ability to encode a firmware BSS record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Roles(u8);

impl Roles {
    /// One qualified role.
    #[must_use = "retain only qualified interface roles"]
    pub const fn one(role: Role) -> Self {
        Self(1 << role as u8)
    }

    /// Include another qualified role.
    #[must_use = "retain the resulting role set"]
    pub const fn with(self, role: Role) -> Self {
        Self(self.0 | (1 << role as u8))
    }

    /// Explicit bridge mask.
    #[must_use = "publish the qualified role mask"]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Whether this role is admitted.
    #[must_use = "do not advertise unsupported roles"]
    pub const fn contains(self, role: Role) -> bool {
        self.0 & (1 << role as u8) != 0
    }
}

/// PHY mode in the advertised inventory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Mode {
    /// HT.
    Ht,
    /// VHT.
    Vht,
    /// HE.
    He,
    /// EHT.
    Eht,
}

/// Modes supported by the actual frontend in this band.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Modes(u8);

impl Modes {
    /// Legacy-only operation.
    pub const LEGACY: Self = Self(0);
    /// All four advanced modes, subject to boot inventory and band limits.
    pub const ALL: Self = Self(0xf);

    /// Include a qualified PHY mode.
    #[must_use = "retain the qualified mode set"]
    pub const fn with(self, mode: Mode) -> Self {
        Self(self.0 | (1 << mode as u8))
    }

    /// Whether a mode is qualified.
    #[must_use = "use only the resolved PHY modes"]
    pub const fn contains(self, mode: Mode) -> bool {
        self.0 & (1 << mode as u8) != 0
    }

    const fn include(self, mode: Mode, enabled: bool) -> Self {
        if enabled { self.with(mode) } else { self }
    }
}

/// Explicit frontend and board limits for a band.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BandLimit {
    /// Maximum contiguous width.
    pub width: Width,
    /// Qualified PHY modes.
    pub modes: Modes,
    /// Maximum power advertised to cfg80211 in integral dBm.
    /// Must be at least -63 dBm; the reference hardware ceiling is 30 dBm.
    /// Actual conducted power still requires the live regulatory owner.
    pub power_dbm: i32,
}

/// Frontend capability contract. Disabled bands are None.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Qualified roles.
    pub roles: Roles,
    /// 2.4, 5 and 6 GHz limits, in that order.
    pub bands: [Option<BandLimit>; 3],
    /// Maximum NSS supported by the actual RX/TX frontend.
    pub streams: u8,
    /// Frontend implements immediate scan random addresses.
    pub random_scan: bool,
}

/// Failure to construct a truthful advertisement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid or missing permanent address.
    Mac,
    /// Invalid stream or width inventory.
    Geometry,
    /// No jointly supported band.
    NoBand,
}

/// HT wire advertisement (little-endian MCS bytes).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ht {
    /// HT capability word.
    pub cap: u16,
    /// AMPDU exponent.
    pub factor: u8,
    /// Minimum MPDU spacing encoding.
    pub density: u8,
    /// Complete supported MCS field.
    pub mcs: [u8; 16],
}

/// VHT wire advertisement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Vht {
    /// Capability word.
    pub cap: u32,
    /// RX/TX MCS maps and highest-rate fields.
    pub mcs: [u8; 8],
}

/// HE wire advertisement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct He {
    /// MAC capability bytes.
    pub mac: [u8; 6],
    /// PHY capability bytes.
    pub phy: [u8; 11],
    /// <=80, 160 and 80+80 MHz RX/TX maps, in wire order.
    pub mcs: [u8; 12],
    /// PPE threshold storage.
    pub ppe: [u8; 25],
    /// 6 GHz capabilities, zero for other bands.
    pub six_ghz: [u8; 2],
}

/// EHT wire advertisement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Eht {
    /// MAC capability bytes.
    pub mac: [u8; 2],
    /// PHY capability bytes.
    pub phy: [u8; 9],
    /// Kernel union: 20 MHz-only station or <=80/160/320 maps.
    pub mcs: [u8; 9],
    /// EHT PPE threshold storage.
    pub ppe: [u8; 32],
}

/// Resolved band. All fields are private to prevent mutation after derivation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BandProfile {
    band: Band,
    width: Width,
    he_width: Width,
    modes: Modes,
    streams: u8,
    coding: [u8; 4],
    power_dbm: i32,
    roles: Roles,
}

const fn coding(flag: u8) -> bool {
    flag & 1 != 0
}

fn mcs_map(streams: u8, value: u16) -> [u8; 2] {
    let mut map = u16::MAX;
    for stream in 0..streams {
        let shift = stream * 2;
        map = (map & !(3 << shift)) | (value << shift);
    }
    map.to_le_bytes()
}

impl BandProfile {
    /// Restrict the boot-derived inventory to the original connection's
    /// operating width, stream inventory and userspace generation ceiling.
    /// The HE 40/80 bit in non-2GHz bands remains set on a 40 MHz
    /// connection if the boot profile qualified that combined capability.
    ///
    /// # Errors
    /// The original channel exceeds the qualified width or stream count.
    pub fn connection(
        mut self,
        width: Width,
        disabled: u8,
        streams: [u8; 2],
    ) -> Result<Self, Error> {
        if width > self.width
            || streams
                .iter()
                .any(|&count| count == 0 || count > self.streams)
        {
            return Err(Error::Geometry);
        }
        self.width = width;
        let he_limit = if width == Width::Mhz40 && self.band != Band::Ghz2 {
            Width::Mhz80
        } else {
            width.for_he(self.band)
        };
        self.he_width = self.he_width.min(he_limit);
        // The firmware boot profile advertises a symmetric spatial-stream
        // capability. A narrower physical chain selection must cap it in
        // both directions, including the HT equal RX/TX MCS field.
        self.streams = streams[0].min(streams[1]);
        let ceiling = disabled.trailing_zeros().min(4);
        self.modes.0 &= (1u8 << ceiling) - 1;
        Ok(self)
    }

    /// Original band.
    #[must_use = "retain band identity"]
    pub const fn band(self) -> Band {
        self.band
    }

    /// Resolved contiguous width.
    #[must_use = "do not exceed the advertised width"]
    pub const fn width(self) -> Width {
        self.width
    }

    /// Actual HE/EHT width (the non-2GHz HE bit represents both 40 and 80).
    #[must_use = "use the PHY-specific geometry"]
    pub const fn he_width(self) -> Width {
        self.he_width
    }

    /// Maximum legacy/HT/VHT width, independent of HE/EHT.
    #[must_use = "do not infer legacy wide operation from HE"]
    pub fn ofdm_width(self) -> Width {
        if self.modes.contains(Mode::Vht) {
            self.width
        } else if self.modes.contains(Mode::Ht) {
            self.width.min(Width::Mhz40)
        } else {
            Width::Mhz20
        }
    }

    /// Jointly supported modes.
    #[must_use = "use the actual advertised modes"]
    pub const fn modes(self) -> Modes {
        self.modes
    }

    /// Advertised conducted-power ceiling, before live regulatory policy.
    #[must_use = "preserve the frontend ceiling"]
    pub const fn power_dbm(self) -> i32 {
        self.power_dbm
    }

    /// All original primary channels, including listen-only possibilities.
    pub fn channels(self) -> impl Iterator<Item = Channel> {
        regulatory::primary_channels(self.band)
    }

    /// Restrictions that are intrinsic to the advertised native profile.
    #[must_use = "retain restrictions across Linux regulatory recomputation"]
    pub fn flags(self) -> u32 {
        self.width.restrictions()
            | if self.modes.contains(Mode::He) {
                0
            } else {
                flags::NO_HE
            }
            | if self.modes.contains(Mode::Eht) {
                0
            } else {
                flags::NO_EHT
            }
    }

    /// Legacy rate inventory, independent of negotiated MCS.
    #[must_use = "advertise the exact firmware rate inventory"]
    pub fn rates(self) -> &'static [legacy::Rate] {
        legacy::rates(self.band)
    }

    /// HT capabilities, including exact stream count and directional coding.
    #[must_use = "publish only supported HT capability"]
    pub fn ht(self) -> Option<Ht> {
        if !self.modes.contains(Mode::Ht) {
            return None;
        }
        let mut cap = 0x0010 | 0x0020 | 0x0800; // Greenfield, SGI20, max AMSDU.
        if self.width >= Width::Mhz40 {
            cap |= 0x0002 | 0x0040;
        }
        if coding(self.coding[1]) {
            cap |= 1;
        }
        if coding(self.coding[2]) && self.streams > 1 {
            cap |= 0x0080;
        }
        if coding(self.coding[3]) {
            cap |= 0x0100;
        }
        let mut mcs = [0; 16];
        mcs[..usize::from(self.streams)].fill(0xff);
        mcs[12] = 1; // TX MCS set defined, equal to RX.
        Some(Ht {
            cap,
            factor: 3,
            density: density(self.band),
            mcs,
        })
    }

    /// VHT capabilities and maps. No VHT on 2.4 or 6 GHz.
    #[must_use = "publish only supported VHT capability"]
    pub fn vht(self) -> Option<Vht> {
        if !self.modes.contains(Mode::Vht) {
            return None;
        }
        let mut cap = 0x3000_0000 | 0x0010_7002 | (7 << 23) | 0x20;
        if self.width >= Width::Mhz160 {
            cap |= 0x04 | 0x40;
        }
        if coding(self.coding[1]) {
            cap |= 0x10;
        }
        if coding(self.coding[2]) && self.streams > 1 {
            cap |= 0x80;
        }
        if coding(self.coding[3]) {
            cap |= 0x100;
        }
        let map = mcs_map(self.streams, 2);
        let mut mcs = [0; 8];
        mcs[..2].copy_from_slice(&map);
        mcs[4..6].copy_from_slice(&map);
        Some(Vht { cap, mcs })
    }

    /// HE capabilities for an exact qualified role.
    #[must_use = "retain the correct role-specific HE record"]
    pub fn he(self, role: Role) -> Option<He> {
        if !self.modes.contains(Mode::He) || !self.roles.contains(role) {
            return None;
        }
        Some(he(self, role))
    }

    /// EHT capabilities for an exact qualified role.
    #[must_use = "retain the correct role-specific EHT record"]
    pub fn eht(self, role: Role) -> Option<Eht> {
        if !self.modes.contains(Mode::Eht) || !self.roles.contains(role) {
            return None;
        }
        Some(eht(self, role))
    }
}

const fn density(band: Band) -> u8 {
    // Match the final reference assignments: 2 GHz = 1us, 5 GHz = none.
    if matches!(band, Band::Ghz2) { 3 } else { 0 }
}

fn he(profile: BandProfile, role: Role) -> He {
    let width = profile.he_width;
    let wide = width >= Width::Mhz160;
    let two = profile.band == Band::Ghz2;
    let mut mac = [1, 0, 0, 0x1a, 0x40, 0];
    let mut phy = [0; 11];
    phy[0] = if two {
        if width >= Width::Mhz40 { 2 } else { 0 }
    } else {
        (if width >= Width::Mhz80 { 4 } else { 0 }) | if wide { 8 } else { 0 }
    };
    phy[1] = if coding(profile.coding[1]) { 0x20 } else { 0 };
    phy[2] =
        0xc2 | if coding(profile.coding[2]) && profile.streams > 1 {
            4
        } else {
            0
        } | if coding(profile.coding[3]) { 8 } else { 0 };
    phy[3] = 0x12; // DCM TX/RX QPSK.
    phy[6] = 0xa0; // partial BW extended range, PPE present.
    phy[9] = if coding(profile.coding[0]) { 4 } else { 0 }
        | if coding(profile.coding[1]) { 8 } else { 0 };
    if role.client() {
        mac[1] = 8;
        phy[0] |= if two { 0x20 } else { 0x40 };
        phy[1] |= 0x50;
        phy[4] = 0x0d | if wide { 0x60 } else { 0 };
        phy[5] = 0xc0;
        phy[6] |= 0x13;
        phy[7] = 6;
        phy[8] = if width >= Width::Mhz40 { 0x40 } else { 0 }
            | if two && width >= Width::Mhz40 { 2 } else { 0 }
            | if wide { 0x0c } else { 0 };
        phy[9] |= 0x33;
    } else {
        mac[2] = 8;
        mac[4] |= 4;
        mac[5] = 0x10;
    }
    // BCC supports up to MCS9 and <=242-tone RUs. Only directions
    // with LDPC may advertise MCS10/11; wide HE needs both directions.
    let rx = mcs_map(
        profile.streams,
        if coding(profile.coding[1]) { 2 } else { 1 },
    );
    let tx = mcs_map(
        profile.streams,
        if coding(profile.coding[0]) { 2 } else { 1 },
    );
    let mut mcs = [0xff; 12];
    mcs[..2].copy_from_slice(&rx);
    mcs[2..4].copy_from_slice(&tx);
    if wide {
        mcs[4..6].copy_from_slice(&rx);
        mcs[6..8].copy_from_slice(&tx);
    }
    let six_ghz = if profile.band == Band::Ghz6 {
        (0x3000_u16 | (7 << 3) | (2 << 6) | u16::from(density(Band::Ghz5))).to_le_bytes()
    } else {
        [0; 2]
    };
    He {
        mac,
        phy,
        mcs,
        ppe: ppe(profile.streams, width),
        six_ghz,
    }
}

fn ppe(streams: u8, width: Width) -> [u8; 25] {
    // One RU pair per supported RU size and stream, packed immediately
    // after the 7-bit header. Original mt76 uses PPET16=0, PPET8=7.
    let rus = match width {
        Width::Mhz20 => 1,
        Width::Mhz40 => 2,
        Width::Mhz80 => 3,
        Width::Mhz160 => 4,
    };
    let mut ppe = [0; 25];
    ppe[0] = (streams - 1) | (((1 << rus) - 1) << 3);
    for pair in 0..usize::from(streams) * rus {
        for bit in 3..6 {
            let at = 7 + pair * 6 + bit;
            ppe[at / 8] |= 1 << (at % 8);
        }
    }
    ppe
}

fn eht(profile: BandProfile, role: Role) -> Eht {
    let width = profile.he_width;
    let wide = width >= Width::Mhz160;
    let val = (profile.streams - 1).max(3);
    let sounding = profile.streams - 1;
    let mut phy = [0; 9];
    phy[0] = 0x68 | ((val & 1) << 7);
    phy[1] = val >> 1 | if wide { val << 2 } else { 0 };
    phy[2] = sounding | if wide { sounding << 3 } else { 0 };
    phy[3] = 0xfe;
    phy[4] = sounding.min(2) << 4;
    phy[5] = 0x61;
    // MCS15 bandwidth support, derived from maximum width, not the
    // current operating chandef (which is not set at registration).
    phy[6] = 4 | match width {
        Width::Mhz20 | Width::Mhz40 => 0x08,
        Width::Mhz80 => 0x18,
        Width::Mhz160 => 0x38,
    };
    phy[7] = 0x12 | if wide { 0x24 } else { 0 };
    let nss = profile.streams | (profile.streams << 4);
    let mut mcs = [0; 9];
    // The station 20 MHz-only format has four groups; AP format has three.
    let first = if width == Width::Mhz20 && role.client() {
        4
    } else {
        3
    };
    mcs[..first].fill(nss);
    if wide {
        mcs[3..6].fill(nss);
    }
    Eht {
        mac: [3, 0],
        phy,
        mcs,
        ppe: [0; 32],
    }
}

/// Boot-derived advertisement for the original hardware inventory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Profile {
    mac: [u8; 6],
    roles: Roles,
    streams: u8,
    bands: [Option<BandProfile>; 3],
    random_scan: bool,
}

impl Profile {
    /// Construct the joint profile. Legacy/HE/EHT capability flags and
    /// coding support must come from the original NIC response; missing
    /// optional capability bytes cannot enable a mode.
    /// # Errors
    /// Missing MAC, invalid geometry or no supported band.
    pub fn new(caps: Capabilities, limits: Limits) -> Result<Self, Error> {
        let mac = caps.unicast_mac().ok_or(Error::Mac)?;
        if !(1..=4).contains(&limits.streams)
            || limits
                .bands
                .iter()
                .flatten()
                .any(|band| band.power_dbm < -63)
        {
            return Err(Error::Geometry);
        }
        let width = Width::from_firmware(caps.phy.max_bw).ok_or(Error::Geometry)?;
        let streams = caps.phy.nss().min(limits.streams);
        let bands = [Band::Ghz2, Band::Ghz5, Band::Ghz6];
        let bands = core::array::from_fn(|i| {
            let limit = limits.bands[i]?;
            if !caps.supports_band(bands[i]) {
                return None;
            }
            make_band(bands[i], caps.phy, limits.roles, streams, width, limit)
        });
        if bands.iter().all(Option::is_none) {
            return Err(Error::NoBand);
        }
        Ok(Self {
            mac,
            roles: limits.roles,
            streams,
            bands,
            random_scan: limits.random_scan,
        })
    }

    /// Validated boot MAC.
    #[must_use = "use the original MAC address"]
    pub const fn mac(self) -> [u8; 6] {
        self.mac
    }

    /// Qualified interface roles.
    #[must_use = "publish only qualified roles"]
    pub const fn roles(self) -> Roles {
        self.roles
    }

    /// Qualified stream count.
    #[must_use = "retain the frontend stream ceiling"]
    pub const fn streams(self) -> u8 {
        self.streams
    }

    /// Published antenna mask, bounded by the frontend RX metadata.
    #[must_use = "retain the qualified antenna inventory"]
    pub const fn antenna_mask(self) -> u8 {
        (1 << self.streams) - 1
    }

    /// Actual immediate-scan random address support.
    #[must_use = "advertise only implemented scan options"]
    pub const fn random_scan(self) -> bool {
        self.random_scan
    }

    /// Resolved bands in Linux bridge order.
    pub fn bands(self) -> impl Iterator<Item = BandProfile> {
        self.bands.into_iter().flatten()
    }

    /// Contiguous physical spectrum ranges in kHz, before regulatory
    /// admission. Build from the actual enabled primary-channel inventory:
    /// overlapping/touching 20 MHz intervals merge, gaps remain gaps.
    /// No wider operating channel is authorized by this projection.
    pub fn spectral_ranges(self) -> impl Iterator<Item = (u32, u32)> {
        let mut centers = self
            .bands()
            .flat_map(BandProfile::channels)
            .filter_map(Channel::frequency_khz)
            .peekable();
        core::iter::from_fn(move || {
            let first = centers.next()?;
            let low = first - 10_000;
            let mut high = first + 10_000;
            while let Some(&next) = centers.peek() {
                if next - 10_000 > high {
                    break;
                }
                high = high.max(next + 10_000);
                let _ = centers.next();
            }
            Some((low, high))
        })
    }
}

fn make_band(
    band: Band,
    phy: Phy,
    roles: Roles,
    streams: u8,
    width: Width,
    limit: BandLimit,
) -> Option<BandProfile> {
    let width = width.min(limit.width).min(if band == Band::Ghz2 {
        Width::Mhz40
    } else {
        Width::Mhz160
    });
    let he = limit.modes.contains(Mode::He) && phy.supports_he();
    let modes = Modes::LEGACY
        .include(
            Mode::Ht,
            band != Band::Ghz6 && limit.modes.contains(Mode::Ht) && coding(phy.ht),
        )
        .include(
            Mode::Vht,
            band == Band::Ghz5
                && width >= Width::Mhz80
                && limit.modes.contains(Mode::Vht)
                && coding(phy.ht)
                && coding(phy.vht)
                && limit.modes.contains(Mode::Ht),
        )
        .include(Mode::He, he)
        .include(
            Mode::Eht,
            he && limit.modes.contains(Mode::Eht) && phy.supports_eht(),
        );
    if band == Band::Ghz6 && !he {
        return None;
    }
    let he_width = if phy.ldpc() {
        width.for_he(band)
    } else {
        Width::Mhz20
    };
    let legacy_width = if modes.contains(Mode::Vht) {
        width
    } else if modes.contains(Mode::Ht) {
        width.min(Width::Mhz40)
    } else {
        Width::Mhz20
    };
    let width = if modes.contains(Mode::He) {
        legacy_width.max(he_width)
    } else {
        legacy_width
    };
    Some(BandProfile {
        band,
        width,
        he_width: he_width.min(width),
        modes,
        streams,
        coding: phy.coding,
        power_dbm: limit.power_dbm.min(30),
        roles,
    })
}
