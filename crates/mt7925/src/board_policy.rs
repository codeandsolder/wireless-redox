// SPDX-License-Identifier: GPL-2.0-only
//! Wyse 5470 installation of the HP MT7925 (103c:8c38).
//!
//! The two captured country sources are independent upper bounds, not
//! antenna, SAR or transmit calibration. The real boot must additionally
//! select the current board CLC and acknowledge its signed PL record.
//! Missing installation evidence permits only reception.

#[path = "board_policy/frontend.rs"]
pub mod frontend;
#[path = "board_policy/record.rs"]
pub mod record;
#[path = "board_policy/stock.rs"]
pub mod stock;

use wireless_cfg80211::regulatory as rf;
use wireless_ieee80211::channel::{Band, Channel};

use crate::{
    capability::Capabilities,
    clc::{Clc, Country, Environment},
    host_regulatory::{BoardLimit, ChannelSnapshot, Domain, Program, Snapshot},
    profile::{self, BandProfile, Mode, Modes, Profile, Width},
    regulatory::{Access, flags},
};

/// Exact PCI identity, including the module subsystem, not just the chip ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity {
    /// PCI vendor.
    pub vendor: u16,
    /// PCI device.
    pub device: u16,
    /// PCI subsystem vendor.
    pub subsystem_vendor: u16,
    /// PCI subsystem device.
    pub subsystem_device: u16,
}

impl Identity {
    /// The installed Wyse radio.
    pub const WYSE: Self = Self {
        vendor: 0x14c3,
        device: 0x7925,
        subsystem_vendor: 0x103c,
        subsystem_device: 0x8c38,
    };
}

/// Identity of the actual retained firmware images, not a filename or
/// a reported version. The stock country envelope is pinned to this pair.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Digests {
    /// SHA-256 of the entire uncompressed RAM firmware.
    pub ram: [u8; 32],
    /// SHA-256 of the entire uncompressed patch.
    pub patch: [u8; 32],
}

impl Digests {
    /// Exact images retrieved from the Wyse installation.
    pub const WYSE: Self = Self {
        ram: [
            0x23, 0xff, 0x53, 0xb4, 0xbb, 0x63, 0x9b, 0x30, 0x48, 0x1e, 0x2e, 0x06, 0xbb, 0x16,
            0x88, 0x56, 0x9a, 0xd1, 0xba, 0x97, 0x1b, 0x89, 0x79, 0x36, 0xdb, 0x53, 0x98, 0x82,
            0xab, 0xfb, 0xd1, 0x20,
        ],
        patch: [
            0x8e, 0xb4, 0x60, 0x14, 0xd2, 0xa6, 0xb4, 0x12, 0x44, 0x72, 0xee, 0xe7, 0x47, 0x6d,
            0x99, 0x50, 0x08, 0xa6, 0xf4, 0x0b, 0x1d, 0xaf, 0xfe, 0xf8, 0x7e, 0xb4, 0x2f, 0x30,
            0xd9, 0x86, 0x99, 0xe1,
        ],
    };
}

/// Independent installation evidence, not the regulatory antenna maximum.
///
/// Every bound must hold for all qualified rates, widths, chain selections,
/// and waveforms within the associated spectral interval. All dB quantities
/// are signed half-dB units; power is total programmed conducted power.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Power {
    /// Strongest operation qualified by the installation owner.
    pub access: Access,
    /// Board conducted-power ceiling.
    pub conducted: i8,
    /// Installed SAR/exposure ceiling.
    pub sar: i8,
    /// User/thermal ceiling.
    pub user: i8,
    /// Upper bound of individual antenna gain.
    pub antenna_gain: i16,
    /// Upper bound of gain from programmed power to EIRP, including chains.
    pub eirp_gain: i16,
}

impl Power {
    fn valid(self) -> bool {
        [self.conducted, self.sar, self.user]
            .into_iter()
            .all(|power| power > -127)
    }

    fn intersect(self, other: Self) -> Self {
        Self {
            access: self.access.min(other.access),
            conducted: self.conducted.min(other.conducted),
            sar: self.sar.min(other.sar),
            user: self.user.min(other.user),
            antenna_gain: self.antenna_gain.max(other.antenna_gain),
            eirp_gain: self.eirp_gain.max(other.eirp_gain),
        }
    }

    fn ceiling(self) -> i8 {
        self.conducted.min(self.sar).min(self.user)
    }

    const fn board_limit(self) -> BoardLimit<'static> {
        BoardLimit {
            access: self.access,
            conducted: self.conducted,
            sar: self.sar,
            user: self.user,
            antenna_gain: self.antenna_gain,
            eirp_gain: self.eirp_gain,
            rates: None,
            spreading: None,
        }
    }
}

/// Qualified occupied spectrum interval, not merely a primary center.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PowerRange {
    /// Inclusive lower spectral edge, kHz.
    pub start_khz: u32,
    /// Inclusive upper spectral edge, kHz.
    pub end_khz: u32,
    /// Evidence valid over the whole interval.
    pub power: Power,
}

/// Installation inputs from the actual board owner. Empty power ranges
/// are useful for first receive-only boot. No environment is inferred
/// from the regulatory country or country IE.
#[derive(Clone, Copy, Debug)]
pub struct Installation<R> {
    /// Independently selected country; this captured policy is PL only.
    pub country: Country,
    /// Confirmed installation environment.
    pub environment: Environment,
    /// Absolute monotonic expiry of this authority.
    pub expires_ms: u64,
    /// Optional installed stock controller, mutually exclusive with measured ranges.
    pub reference: Option<stock::Reference>,
    /// Sorted, disjoint power evidence intervals. Gaps confer no TX grant.
    pub ranges: R,
}

/// Qualification failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Foreign PCI subsystem or unqualified country.
    Identity,
    /// Missing current board CLC or signed regulatory record.
    Firmware,
    /// Expired authority or invalid/overlapping installation evidence.
    Installation,
    /// Wrong size for caller-owned output.
    Output,
}

const SPECTRUM: [(Band, u32, u32); 3] = [
    (Band::Ghz2, 2_400_000, 2_483_500),
    (Band::Ghz5, 5_150_000, 5_875_000),
    (Band::Ghz6, 5_945_000, 6_425_000),
];

const fn ac(min: u16, max: u16, aifsn: u8, cot: u16) -> rf::Edca {
    rf::Edca {
        cw_min: min,
        cw_max: max,
        aifsn,
        cot,
    }
}

// regulatory.db v20 PL WMM record, VO/VI/BE/BK. Source COT is ms;
// convert down to the shared 32-us unit, never round the burst up.
const ETSI_WMM: rf::Wmm = rf::Wmm {
    client: [
        ac(3, 7, 2, 62),
        ac(7, 15, 2, 125),
        ac(15, 1023, 3, 187),
        ac(15, 1023, 7, 187),
    ],
    ap: [
        ac(3, 7, 1, 62),
        ac(7, 15, 1, 125),
        ac(15, 63, 3, 187),
        ac(15, 1023, 7, 187),
    ],
};

const LEGACY: rf::Classes = rf::Classes::one(rf::PowerClass::Legacy);
const LPI: rf::Classes = rf::Classes::one(rf::PowerClass::Lpi);
const INDOOR: rf::Restrictions = rf::Restrictions::INDOOR;
const DFS: rf::Restrictions = rf::Restrictions::DFS;
const NO_IR: rf::Restrictions = rf::Restrictions::NO_IR;
const NO_320: rf::Restrictions = rf::Restrictions::NO_320;

// Group the spectrum and power tuples to keep unit-bearing inputs explicit.
const fn rule(
    spectrum: (u32, u32, u32),
    power: (i32, Option<i32>),
    classes: rf::Classes,
    restrictions: rf::Restrictions,
    auto_bw: bool,
    wmm: Option<rf::Wmm>,
) -> rf::Rule {
    rf::Rule {
        start_khz: spectrum.0,
        end_khz: spectrum.1,
        max_bw_khz: spectrum.2,
        auto_bw,
        classes,
        restrictions,
        limits: rf::Limits {
            eirp_mbm: Some(power.0),
            psd_mbm_mhz: None,
            antenna_gain_mbi: power.1,
            conducted_mbm: None,
        },
        cac_ms: 0,
        wmm,
    }
}

/// Exact signed kernel regdb PL WLAN rules, verified against wens cert.
///
/// The unrelated 60 GHz rule is outside the physical MT7925 inventory.
/// v20 has no 6 GHz power-class field; only its indoor LPI interpretation
/// is used, not VLP or AFC.
pub const KERNEL_PL: [rf::Rule; 6] = [
    rule(
        (2_400_000, 2_483_500, 40_000),
        (2000, None),
        LEGACY,
        rf::Restrictions::NONE,
        false,
        None,
    ),
    rule(
        (5_150_000, 5_250_000, 80_000),
        (2301, None),
        LEGACY,
        INDOOR,
        true,
        Some(ETSI_WMM),
    ),
    rule(
        (5_250_000, 5_350_000, 80_000),
        (2000, None),
        LEGACY,
        INDOOR.union(DFS),
        true,
        Some(ETSI_WMM),
    ),
    rule(
        (5_470_000, 5_725_000, 160_000),
        (2698, None),
        LEGACY,
        DFS,
        false,
        Some(ETSI_WMM),
    ),
    rule(
        (5_725_000, 5_875_000, 80_000),
        (1397, None),
        LEGACY,
        rf::Restrictions::NONE,
        false,
        None,
    ),
    rule(
        (5_945_000, 6_425_000, 320_000),
        (2300, None),
        LPI,
        INDOOR,
        false,
        Some(ETSI_WMM),
    ),
];

/// Stock self-managed PL firmware country envelope, observed on this
/// exact Wyse module.
///
/// It cannot replace the current firmware CLC ack.
/// The 6 dBi values are regulatory gain ceilings, NOT antenna evidence.
pub const FIRMWARE_PL: [rf::Rule; 6] = [
    rule(
        (2_402_000, 2_482_000, 40_000),
        (2200, Some(600)),
        LEGACY,
        NO_320,
        true,
        None,
    ),
    rule(
        (5_170_000, 5_250_000, 80_000),
        (2200, Some(600)),
        LEGACY,
        NO_320,
        true,
        None,
    ),
    rule(
        (5_250_000, 5_330_000, 80_000),
        (2200, Some(600)),
        LEGACY,
        NO_320.union(DFS).union(NO_IR),
        true,
        None,
    ),
    rule(
        (5_490_000, 5_710_000, 160_000),
        (2200, Some(600)),
        LEGACY,
        NO_320.union(DFS).union(NO_IR),
        false,
        None,
    ),
    rule(
        (5_735_000, 5_835_000, 80_000),
        (2200, Some(600)),
        LEGACY,
        NO_320,
        true,
        None,
    ),
    rule(
        (5_945_000, 6_425_000, 160_000),
        (2200, Some(600)),
        LPI,
        NO_320.union(NO_IR),
        true,
        None,
    ),
];

fn class(band: Band) -> rf::PowerClass {
    if band == Band::Ghz6 {
        rf::PowerClass::Lpi
    } else {
        rf::PowerClass::Legacy
    }
}

const fn environment(value: Environment) -> rf::Environment {
    match value {
        Environment::Any => rf::Environment::Unknown,
        Environment::Indoor => rf::Environment::Indoor,
        Environment::Outdoor => rf::Environment::Outdoor,
    }
}

fn range_valid(range: &PowerRange) -> bool {
    range.start_khz < range.end_khz
        && range.power.valid()
        && SPECTRUM
            .iter()
            .any(|&(_, start, end)| start <= range.start_khz && range.end_khz <= end)
}

fn installation_valid<R: AsRef<[PowerRange]>>(installation: &Installation<R>, now: u64) -> bool {
    let ranges = installation.ranges.as_ref();
    installation.expires_ms > now
        && (installation.reference.is_none()
            || ranges.is_empty() && installation.environment == Environment::Indoor)
        && ranges.iter().all(range_valid)
        && ranges
            .windows(2)
            .all(|pair| pair[0].end_khz <= pair[1].start_khz)
}

/// Board authority bound to the current firmware inventory and installation.
#[derive(Clone, Copy, Debug)]
pub struct Board<R> {
    installation: Installation<R>,
    scan_layout: crate::scan::retirement::Layout,
    station_layout: crate::station::retirement::Layout,
    hif_layout: crate::hif::PcieGateLayout,
    unii: u8,
    eht: bool,
}

impl<R: AsRef<[PowerRange]>> Board<R> {
    /// Validate the actual boot inventory's selected CLC. Both original
    /// power tables and the signed PL entry must exist. Their opaque
    /// contents are verified/programmed by the original native transaction.
    ///
    /// # Errors
    /// Foreign identity/country, incomplete firmware tables, or malformed
    /// installation evidence.
    pub fn new(
        identity: Identity,
        caps: Capabilities,
        digests: Digests,
        clc: Option<Clc<'_>>,
        installation: Installation<R>,
        now: u64,
    ) -> Result<Self, Error> {
        if identity != Identity::WYSE || installation.country.bytes() != *b"PL" {
            return Err(Error::Identity);
        }
        if !installation_valid(&installation, now) {
            return Err(Error::Installation);
        }
        if installation
            .reference
            .is_some_and(|reference| !reference.matches(caps))
        {
            return Err(Error::Identity);
        }
        let scan_layout =
            crate::scan::retirement::Layout::qualify(digests).ok_or(Error::Firmware)?;
        let station_layout =
            crate::station::retirement::Layout::qualify(digests).ok_or(Error::Firmware)?;
        let hif_layout = crate::hif::PcieGateLayout::qualify(digests).ok_or(Error::Firmware)?;
        let clc = clc.ok_or(Error::Firmware)?;
        if !caps.firmware_regulatory()
            || clc
                .regulatory
                .and_then(|db| db.entry(installation.country).ok())
                .is_none_or(|entry| entry.rules == 0)
        {
            return Err(Error::Firmware);
        }
        // The observed board envelope permits only U-NII-5. Current CLC
        // tables can further narrow it; no implicit ACPI fallback grants.
        let mut unii = 0x02;
        for table in [clc.power, clc.extended] {
            let table = table.ok_or(Error::Firmware)?;
            let mut rules = table.rules(installation.country).peekable();
            if rules.peek().is_none() {
                return Err(Error::Firmware);
            }
            for rule in rules {
                unii &= rule.channel_flags();
            }
        }
        let eht = installation.reference.is_none()
            && caps.phy.supports_eht()
            && clc
                .eht
                .is_some_and(|table| !table.blocks_eht(installation.country));
        Ok(Self {
            installation,
            scan_layout,
            station_layout,
            hif_layout,
            unii,
            eht,
        })
    }

    /// The installed stock controller only supports a client on one primary.
    #[must_use = "publish the approved station profile only for its matched installation"]
    pub const fn stock_client(&self) -> bool {
        self.installation.reference.is_some()
    }

    /// Absolute expiry of the already validated installation authority.
    #[must_use = "bound operation lifetime to the qualified installation"]
    pub const fn expires_ms(&self) -> u64 {
        self.installation.expires_ms
    }

    /// Exact layout authority retained from the validated firmware digests.
    #[must_use = "use only the scan layout qualified for the installed firmware"]
    pub const fn scan_layout(&self) -> crate::scan::retirement::Layout {
        self.scan_layout
    }

    /// Exact firmware station cleanup layout.
    #[must_use = "retain the qualified station layout for retirement"]
    pub const fn station_layout(&self) -> crate::station::retirement::Layout {
        self.station_layout
    }

    /// Exact firmware `PCIe` HIF hardware gate layout.
    #[must_use = "retain the qualified HIF gate layout"]
    pub const fn hif_layout(&self) -> crate::hif::PcieGateLayout {
        self.hif_layout
    }

    /// Original native country control input.
    #[must_use = "retain the same domain in both RF owners"]
    pub const fn domain(&self) -> Domain {
        Domain {
            environment: self.installation.environment,
            unii: self.unii,
            eht: self.eht,
            world_fallback: false,
        }
    }

    /// Intersect actual frontend limits with the installed two-chain board.
    /// No conducted-power ceiling is invented for unqualified bands.
    #[must_use = "use these limits to construct the live boot profile"]
    pub fn profile_limits(&self, mut frontend: profile::Limits) -> profile::Limits {
        frontend.streams = frontend.streams.min(2);
        for (limit, &(band, start, end)) in frontend.bands.iter_mut().zip(&SPECTRUM) {
            let Some(limit) = limit.as_mut() else {
                continue;
            };
            let ceiling = self
                .installation
                .ranges
                .as_ref()
                .iter()
                .filter(|range| {
                    start <= range.start_khz
                        && range.end_khz <= end
                        && range.power.access != Access::Listen
                })
                .map(|range| range.power.ceiling())
                .max()
                .unwrap_or(-126);
            let ceiling = if let Some(reference) = self.installation.reference
                && reference.primary().band == band
            {
                limit.width = limit.width.min(reference.calibration.width);
                reference.calibration.ceiling
            } else {
                ceiling
            };
            limit.power_dbm = limit.power_dbm.min(i32::from(ceiling).div_euclid(2));
            if band == Band::Ghz2 {
                limit.width = limit.width.min(Width::Mhz40);
            }
            if !self.eht {
                let mut modes = Modes::LEGACY;
                for mode in [Mode::Ht, Mode::Vht, Mode::He] {
                    if limit.modes.contains(mode) {
                        modes = modes.with(mode);
                    }
                }
                limit.modes = modes;
            }
        }
        frontend
    }

    fn span_power(&self, start: u32, end: u32) -> Option<Power> {
        let mut cursor = start;
        let mut resolved: Option<Power> = None;
        for range in self.installation.ranges.as_ref() {
            if range.end_khz <= cursor {
                continue;
            }
            if range.start_khz > cursor {
                return None;
            }
            cursor = range.end_khz;
            resolved = Some(resolved.map_or(range.power, |old| old.intersect(range.power)));
            if cursor >= end {
                return resolved;
            }
        }
        None
    }

    /// Original native board limit for the full primary occupied spectrum.
    #[must_use = "missing installation evidence means receive-only"]
    pub fn limit(&self, channel: Channel) -> Option<Program<'static>> {
        if let Some(reference) = self.installation.reference {
            return reference
                .component(channel)
                .then_some(Program::Stock(reference));
        }
        let freq = channel.frequency_khz()?;
        self.span_power(freq.checked_sub(10_000)?, freq.checked_add(10_000)?)
            .map(Power::board_limit)
            .map(Program::Bounds)
    }

    /// Shared RF waveform evidence for the entire operating definition,
    /// including every subchannel. No unmeasured PSD spreading credit.
    #[must_use = "use actual installation evidence for every TX grant"]
    pub fn power(&self, definition: rf::ChannelDef) -> Option<rf::PowerEvidence> {
        if let Some(reference) = self.installation.reference {
            return reference.power(definition);
        }
        let mut power: Option<Power> = None;
        for sub in definition.subchannels() {
            let current = self.span_power(sub.center_khz - 10_000, sub.center_khz + 10_000)?;
            power = Some(power.map_or(current, |old| old.intersect(current)));
        }
        let power = power.filter(|p| p.access != Access::Listen)?;
        Some(rf::PowerEvidence::Measured {
            antenna_gain: i32::from(power.antenna_gain) * 50,
            eirp_gain: i32::from(power.eirp_gain) * 50,
            spectral_spreading: 0,
        })
    }

    /// Independent board rules, explicitly partitioning every gap in the
    /// installation evidence. A neighboring TX range cannot authorize a
    /// missing half of an occupied channel. `AUTO_BW` joins contiguous pieces;
    /// each overlapping restriction still applies to every subchannel.
    pub fn board_rules(&self) -> impl Iterator<Item = rf::Rule> + '_ {
        SPECTRUM.into_iter().flat_map(move |(band, start, end)| {
            let stock = self
                .installation
                .reference
                .filter(|reference| reference.primary().band == band)
                .and_then(stock::Reference::span);
            let mut cursor = start;
            let mut ranges = self
                .installation
                .ranges
                .as_ref()
                .iter()
                .filter(move |range| start <= range.start_khz && range.end_khz <= end)
                .peekable();
            core::iter::from_fn(move || {
                if cursor == end {
                    return None;
                }
                // Do not consume a range until its whole extent has been
                // emitted. Country boundaries can cut through it.
                while ranges.peek().is_some_and(|range| range.end_khz <= cursor) {
                    ranges.next();
                }
                let (next, power) = match ranges.peek() {
                    Some(range) if range.start_khz <= cursor => (range.end_khz, Some(range.power)),
                    Some(range) => (range.start_khz, None),
                    None => (end, None),
                };
                let edge = KERNEL_PL
                    .iter()
                    .chain(&FIRMWARE_PL)
                    .flat_map(|rule| [rule.start_khz, rule.end_khz])
                    .chain(stock.into_iter().flat_map(|(lo, hi, _)| [lo, hi]))
                    .filter(|&edge| cursor < edge && edge < next)
                    .min()
                    .unwrap_or(next);
                let mut result = board_rule(band, cursor, edge, power);
                if let Some((lo, hi, ceiling)) = stock
                    && (cursor, edge) == (lo, hi)
                {
                    result.restrictions = NO_IR;
                    result.limits.conducted_mbm = Some(i32::from(ceiling) * 50);
                }
                cursor = edge;
                Some(result)
            })
        })
    }

    /// Populate exact full native inventory and shared RF sources into
    /// caller-owned storage. The returned views borrow that same storage.
    ///
    /// # Errors
    /// Workspace does not exactly fit the real profile/installation.
    pub fn resolve<'out>(
        &self,
        profile: Profile,
        snapshot: &'out mut [ChannelSnapshot],
        radio: &'out mut [rf::RadioChannel],
        board: &'out mut [rf::Rule],
    ) -> Result<Resolved<'out>, Error> {
        let count = profile
            .bands()
            .map(|band| band.channels().count())
            .sum::<usize>();
        if snapshot.len() != count
            || radio.len() != count
            || board.len() != self.board_rules().count()
        {
            return Err(Error::Output);
        }
        if let Some(reference) = self.installation.reference
            && (profile.antenna_mask() != 3
                || profile.streams() != 2
                || !profile.bands().any(|band| reference.matches_band(band)))
        {
            return Err(Error::Installation);
        }
        for ((band, channel), (snap, rf)) in profile
            .bands()
            .flat_map(|band| band.channels().map(move |channel| (band, channel)))
            .zip(snapshot.iter_mut().zip(radio.iter_mut()))
        {
            (*snap, *rf) = self.channel(band, channel);
        }
        for (output, rule) in board.iter_mut().zip(self.board_rules()) {
            *output = rule;
            let ceiling = profile
                .bands()
                .find(|band| {
                    rule.classes.contains(class(band.band()))
                        && SPECTRUM.iter().any(|&(b, start, end)| {
                            b == band.band() && start <= rule.start_khz && rule.end_khz <= end
                        })
                })
                .map(|band| band.power_dbm() * 100);
            if let Some(limit) = output.limits.conducted_mbm {
                output.limits.conducted_mbm = ceiling.map(|cap| cap.min(limit));
                if ceiling.is_none() {
                    output.restrictions = output
                        .restrictions
                        .union(NO_IR)
                        .union(rf::Restrictions::NO_CLIENT);
                }
            }
        }
        Ok(Resolved {
            domain: self.domain(),
            snapshot: Snapshot {
                country: Some(self.installation.country.bytes()),
                country_ie_environment: 0,
                channels: snapshot,
            },
            shared: rf::Policy {
                channels: radio,
                kernel: wireless_cfg80211::regulatory::HostDomain::Managed(rf::Source::ordered(
                    &KERNEL_PL,
                )),
                firmware: rf::Source::ordered(&FIRMWARE_PL),
                board: rf::Source::constraints(board),
                environment: environment(self.installation.environment),
                expires_ms: self.installation.expires_ms,
                dfs_region: rf::DfsRegion::Etsi,
                nop_ms: 1_800_000,
                pre_cac_ms: 0,
                afc: None,
            },
        })
    }

    fn channel(&self, band: BandProfile, channel: Channel) -> (ChannelSnapshot, rf::RadioChannel) {
        let mut snap = ChannelSnapshot {
            channel,
            flags: flags::DISABLED | band.flags(),
            power_dbm: -63,
            reg_power_dbm: -63,
            antenna_gain_dbi: 6,
            dfs_state: 0,
            psd_dbm_mhz: 0,
        };
        let mut radio = rf::RadioChannel {
            channel,
            max_bw_khz: band.width().mhz() * 1000,
            ofdm_bw_khz: if channel.band == Band::Ghz6 {
                0
            } else {
                band.ofdm_width().mhz() * 1000
            },
            he_bw_khz: if band.modes().contains(Mode::He) {
                band.he_width().mhz() * 1000
            } else {
                0
            },
            eht_bw_khz: if band.modes().contains(Mode::Eht) {
                band.width().mhz() * 1000
            } else {
                0
            },
            restrictions: rf::Restrictions::NO_20,
            features: if channel.band == Band::Ghz2 {
                rf::RadioFeatures::CCK
            } else {
                rf::RadioFeatures::NONE
            },
            radar_regions: rf::DfsRegions::NONE,
        };
        if let Some((limits, restrictions, width)) = country_channel(channel)
            && (channel.band != Band::Ghz6 || self.unii & 2 != 0)
        {
            snap.flags = band.flags() | native_flags(restrictions) | width_flags(width);
            // The original native snapshot is integral dBm; round down.
            let dbm = limits.eirp_mbm.unwrap_or(-6300).div_euclid(100);
            snap.reg_power_dbm = dbm;
            snap.power_dbm = dbm.min(band.power_dbm());
            radio.restrictions = restrictions;
            radio.max_bw_khz = radio.max_bw_khz.min(width);
            radio.ofdm_bw_khz = radio.ofdm_bw_khz.min(width);
            radio.he_bw_khz = radio.he_bw_khz.min(width);
            radio.eht_bw_khz = radio.eht_bw_khz.min(width);
        } else {
            // NO_20 alone does not exclude wider waveforms.
            radio.max_bw_khz = 20_000;
            radio.ofdm_bw_khz = 0;
            radio.he_bw_khz = 0;
            radio.eht_bw_khz = 0;
            radio.features = rf::RadioFeatures::NONE;
        }
        (snap, radio)
    }
}

/// Both original RF owner views of the same installation.
#[derive(Debug)]
pub struct Resolved<'a> {
    /// Native firmware country input.
    pub domain: Domain,
    /// Complete original native primary inventory.
    pub snapshot: Snapshot<'a>,
    /// Independent shared RF policy sources.
    pub shared: rf::Policy<'a>,
}

fn board_rule(band: Band, start: u32, end: u32, power: Option<Power>) -> rf::Rule {
    let class = class(band);
    let qualified = power.filter(|p| p.access != Access::Listen).and_then(|p| {
        let find = |rules: &[rf::Rule]| {
            rules
                .iter()
                .copied()
                .find(|r| r.classes.contains(class) && r.start_khz <= start && end <= r.end_khz)
        };
        let limits = find(&KERNEL_PL)?
            .limits
            .intersection(find(&FIRMWARE_PL)?.limits);
        if limits
            .antenna_gain_mbi
            .is_some_and(|gain| i32::from(p.antenna_gain) * 50 > gain)
        {
            return None;
        }
        let eirp = limits.eirp_mbm?.div_euclid(100) * 100;
        let ceiling = (eirp - i32::from(p.eirp_gain) * 50)
            .min(eirp)
            .min(i32::from(p.ceiling()) * 50)
            .min(3000);
        // -127 is the inactive native SKU sentinel.
        (ceiling >= -6300).then_some((p.access, ceiling))
    });
    let (restrictions, conducted) = match qualified {
        Some((access, limit)) => (
            if access == Access::Client {
                NO_IR
            } else {
                rf::Restrictions::NONE
            },
            Some(limit),
        ),
        None => (NO_IR.union(rf::Restrictions::NO_CLIENT), None),
    };
    rf::Rule {
        start_khz: start,
        end_khz: end,
        max_bw_khz: (end - start).min(160_000),
        auto_bw: true,
        classes: rf::Classes::one(class),
        restrictions,
        limits: rf::Limits {
            conducted_mbm: conducted,
            ..rf::Limits::default()
        },
        cac_ms: 0,
        wmm: None,
    }
}

fn country_channel(channel: Channel) -> Option<(rf::Limits, rf::Restrictions, u32)> {
    let center = channel.frequency_khz()?;
    let class = class(channel.band);
    let primary = |rules: &[rf::Rule]| {
        rules.iter().position(|rule| {
            rule.classes.contains(class)
                && rule.start_khz <= center - 10_000
                && center + 10_000 <= rule.end_khz
        })
    };
    let kernel = primary(&KERNEL_PL)?;
    let firmware = primary(&FIRMWARE_PL)?;
    let a = KERNEL_PL[kernel];
    let b = FIRMWARE_PL[firmware];
    let width = rf::Source::ordered(&KERNEL_PL)
        .effective_bandwidth(kernel, class)?
        .min(rf::Source::ordered(&FIRMWARE_PL).effective_bandwidth(firmware, class)?);
    Some((
        a.limits.intersection(b.limits),
        a.restrictions.union(b.restrictions),
        width,
    ))
}

fn native_flags(restrictions: rf::Restrictions) -> u32 {
    [
        (NO_IR, flags::NO_IR),
        (DFS, flags::RADAR),
        (INDOOR, flags::INDOOR_ONLY),
        (NO_320, flags::NO_320),
    ]
    .into_iter()
    .fold(0, |bits, (restriction, flag)| {
        bits | if restrictions.intersects(restriction) {
            flag
        } else {
            0
        }
    })
}

const fn width_flags(width: u32) -> u32 {
    let mut result = 0;
    if width < 40_000 {
        result |= flags::NO_HT40_PLUS | flags::NO_HT40_MINUS;
    }
    if width < 80_000 {
        result |= flags::NO_80;
    }
    if width < 160_000 {
        result |= flags::NO_160;
    }
    result
}
