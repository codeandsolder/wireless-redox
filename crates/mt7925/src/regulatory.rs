// SPDX-License-Identifier: GPL-2.0-only
//! Epoch-bound host/board regulatory policy and firmware power programming.
//!
//! Host input comes from the platform's validated regulatory/channel owner,
//! including SAR, antenna/chain gain, PSD and requested conducted-power
//! ceilings. Vendor tables can narrow that authority, never enlarge it.

use wireless_ieee80211::channel::{Band, Channel};

use crate::{
    capability::Capabilities,
    clc::{self, Country, Environment, Rule, VerifiedRules},
    control::{Bandwidth, ChannelContext},
    device_config::{Config, POWER_LIMIT},
    mcu::{Command, Operation, Response},
    power::{self, Density, Rates},
    profile::Width,
    session::{Epoch, Reply},
    transport::{self, Link, SessionTransport},
};

/// Firmware channel-domain command.
pub const DOMAIN: Command = Command::Unified {
    id: 0x15,
    operation: Operation::Set,
};
/// Maximum primary channels in the supported band inventory.
pub const MAX_CHANNELS: usize = 14 + 28 + 59;
const BANDS: [Band; 3] = [Band::Ghz2, Band::Ghz5, Band::Ghz6];
const SKU_COUNT: usize =
    power::CHANNELS_2GHZ.len() + power::CHANNELS_5GHZ.len() + power::CHANNELS_6GHZ.len();

/// Linux channel restriction bits, passed unchanged to the domain command.
pub mod flags {
    /// Channel is disabled.
    pub const DISABLED: u32 = 1;
    /// No initiating radiation (client operation requires separate host evidence).
    pub const NO_IR: u32 = 1 << 1;
    /// PSD limit is included in the resolved host power ceiling.
    pub const PSD: u32 = 1 << 2;
    /// Radar detection required.
    pub const RADAR: u32 = 1 << 3;
    /// No upper HT40 extension.
    pub const NO_HT40_PLUS: u32 = 1 << 4;
    /// No lower HT40 extension.
    pub const NO_HT40_MINUS: u32 = 1 << 5;
    /// OFDM not permitted.
    pub const NO_OFDM: u32 = 1 << 6;
    /// No 80 MHz operation.
    pub const NO_80: u32 = 1 << 7;
    /// No 160 MHz operation.
    pub const NO_160: u32 = 1 << 8;
    /// Indoor operation only.
    pub const INDOOR_ONLY: u32 = 1 << 9;
    /// No 20 MHz operation.
    pub const NO_20: u32 = 1 << 11;
    /// HE operation prohibited.
    pub const NO_HE: u32 = 1 << 13;
    /// No 320 MHz operation.
    pub const NO_320: u32 = 1 << 19;
    /// EHT operation prohibited.
    pub const NO_EHT: u32 = 1 << 20;
    /// Client operation with a very-low-power AP prohibited.
    pub const NO_VLP_CLIENT: u32 = 1 << 22;
    /// Client operation with an AFC AP prohibited.
    pub const NO_AFC_CLIENT: u32 = 1 << 23;
}

use flags as f;

/// Strongest operation authorized by the host for one primary channel.
/// The host must resolve DFS/CAC, client association, and 6 GHz power
/// classes before granting either transmitting variant.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Access {
    /// Passive reception only.
    Listen,
    /// Transmit under the authority of an existing network.
    Client,
    /// Initiate radiation, including active scan and AP operation.
    Initiate,
}

/// Network class for client operation. The host resolves the actual AP
/// power category and any AFC/DFS restrictions before using this value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Client {
    /// Legacy 2.4/5 GHz client.
    Legacy,
    /// 6 GHz low-power indoor AP.
    Lpi,
    /// 6 GHz very-low-power AP.
    Vlp,
    /// 6 GHz AFC-controlled AP.
    Afc,
}

/// Specific RF operation, including the 6 GHz client power class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Usage {
    /// Receive without initiating radiation.
    Listen,
    /// Transmit under an existing network's authority.
    Client(Client),
    /// Initiate radiation under the resolved host policy.
    Initiate,
}

impl Usage {
    const fn access(self) -> Access {
        match self {
            Self::Listen => Access::Listen,
            Self::Client(_) => Access::Client,
            Self::Initiate => Access::Initiate,
        }
    }
}

/// PHY class used for operation-specific admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phy {
    /// Legacy DSSS/CCK.
    Cck,
    /// Legacy OFDM, HT or VHT.
    Ofdm,
    /// HE.
    He,
    /// EHT.
    Eht,
}

/// Resolved host policy for one primary channel.
#[derive(Clone, Copy, Debug)]
pub struct HostChannel<'a> {
    /// Exact primary channel.
    pub channel: Channel,
    /// Original Linux channel restrictions.
    pub flags: u32,
    /// Maximum contiguous geometry qualified by the frontend.
    pub width: Width,
    /// Maximum legacy/HT/VHT geometry.
    pub ofdm_width: Width,
    /// Maximum HE/EHT geometry.
    pub he_width: Width,
    /// Host-authorized access, including DFS and client requirements.
    pub access: Access,
    /// May contribute to a bonded channel, never serve as its TX primary.
    pub secondary_only: bool,
    /// Total conducted-power ceiling, in signed half-dBm. Includes host
    /// EIRP/PSD, gain, chain, SAR, and board/user constraints.
    pub limit: i8,
    /// Optional additional board per-rate ceilings in the same units.
    pub rates: Option<&'a Rates>,
    /// Qualified PSD bound, including any rate-specific spreading envelope.
    pub density: Option<Density<'a>>,
}

/// Complete host-owned regulatory input for one transition.
#[derive(Clone, Copy, Debug)]
pub struct Policy<'a> {
    /// Host regulatory country.
    pub country: Country,
    /// Confirmed operating environment.
    pub environment: Environment,
    /// Explicit permission for a world/indoor fallback. Only usable when
    /// the host has actually confirmed indoor operation and resolved the
    /// supplied channel and power ceilings against the world domain too.
    pub world_fallback: bool,
    /// Platform/ACPI allowed U-NII bitmap (bits 0 through 4).
    pub unii: u8,
    /// Platform permits EHT.
    pub eht: bool,
    /// Maximum frontend spatial streams (both TX and RX).
    pub streams: u8,
    /// Resolved primary-channel inventory.
    pub channels: &'a [HostChannel<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Entry {
    channel: Channel,
    flags: u32,
    access: Access,
    secondary_only: bool,
    limit: i8,
    no_cck: bool,
    host_index: u8,
    width: Width,
    ofdm_width: Width,
    he_width: Width,
    density_known: bool,
}

const EMPTY: Rule = Rule {
    start_khz: 0,
    end_khz: 0,
    bandwidth_khz: 0,
    eirp: 0,
    flags: 0,
};

// Constant initializer for the caller-owned heap workspace.
static EMPTY_SKU: [[i8; power::SKU_LEN]; SKU_COUNT] = [[-127; power::SKU_LEN]; SKU_COUNT];

/// Persistent caller-owned policy workspace. Allocate separately from
/// the kernel stack. Entries and verified rules are private and cannot
/// be edited while a published generation is in use.
#[derive(Debug)]
pub struct Table {
    entries: [Option<Entry>; MAX_CHANNELS],
    sku_ceiling: [i8; SKU_COUNT],
    // Exact independently qualified country/board rate records, retained
    // so a later network can replace its predecessor's temporary cap.
    base_sku: [[i8; power::SKU_LEN]; SKU_COUNT],
    country: Option<Country>,
    bands: [bool; BANDS.len()],
    rules: [Rule; clc::MAX_REG_RULES],
    rule_count: usize,
    signed_required: bool,
    hardware_width: Width,
    generation: Option<Generation>,
}

impl Default for Table {
    fn default() -> Self {
        Self::new()
    }
}

impl Table {
    /// Empty, non-admitting workspace.
    #[must_use = "retain the complete policy workspace"]
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_CHANNELS],
            sku_ceiling: [-127; SKU_COUNT],
            base_sku: EMPTY_SKU,
            country: None,
            bands: [false; BANDS.len()],
            rules: [EMPTY; clc::MAX_REG_RULES],
            rule_count: 0,
            signed_required: false,
            hardware_width: Width::Mhz20,
            generation: None,
        }
    }

    fn lookup(&self, channel: Channel) -> Option<Entry> {
        self.entries[primary_index(channel)?]
    }

    fn power_ceiling(&self, channel: Channel) -> Option<i8> {
        sku_index(channel).map(|index| self.sku_ceiling[index])
    }

    fn base_ceiling(&self, index: usize) -> i8 {
        self.base_sku[index].iter().copied().max().unwrap_or(-127)
    }

    /// Replay the complete original band inventory. Every rate is the
    /// intersection of its original independent ceiling and the selected
    /// client's additional scalar bound. A previously tightened rate is
    /// never reconstructed from the old maximum.
    #[inline(never)]
    fn program_client_band<L: Link>(
        &self,
        band: Band,
        country: Country,
        caps: &[i8; SKU_COUNT],
        transport: &mut SessionTransport<'_, L>,
        scratch: &mut [u8],
    ) -> Result<(), Failure<L::Error>> {
        for (index, channels) in power::channels(band).chunks(power::BATCH_SIZE).enumerate() {
            let mut records =
                core::array::from_fn::<_, { power::BATCH_SIZE }, _>(|_| power::Record {
                    channel: 0,
                    limits: [-127; power::SKU_LEN],
                });
            for (record, &number) in records.iter_mut().zip(channels) {
                let slot = sku_index(Channel {
                    band,
                    number: u16::from(number),
                })
                .ok_or(Error::Geometry)?;
                record.channel = number;
                for (limit, &base) in record.limits.iter_mut().zip(&self.base_sku[slot]) {
                    *limit = base.min(caps[slot]);
                }
            }
            let len = power::batch(
                country,
                band,
                index * power::BATCH_SIZE,
                &records[..channels.len()],
                scratch,
            )?;
            ack(transport, POWER_LIMIT, &scratch[..len])?;
        }
        Ok(())
    }

    fn verified(&mut self, rules: VerifiedRules<'_>) {
        self.rule_count = 0;
        for (slot, rule) in self.rules.iter_mut().zip(rules.rules()) {
            *slot = rule;
            self.rule_count += 1;
        }
    }

    fn rules(&self) -> &[Rule] {
        &self.rules[..self.rule_count]
    }

    /// The firmware domain payload, ordered by band and primary number.
    ///
    /// # Errors
    /// Output cannot contain the complete domain.
    pub fn domain(&self, country: Country, output: &mut [u8]) -> Result<usize, Error> {
        let count = self.entries.iter().flatten().count();
        let len = 16 + count * 8;
        let out = output.get_mut(..len).ok_or(Error::Output)?;
        out.fill(0);
        out[..2].copy_from_slice(&country.bytes());
        out[4..7].copy_from_slice(&[0, 3, 3]);
        out[8..10].copy_from_slice(&2u16.to_le_bytes());
        out[10..12].copy_from_slice(
            &u16::try_from(len - 8)
                .map_err(|_| Error::Output)?
                .to_le_bytes(),
        );
        for (index, entry) in self.entries.iter().flatten().enumerate() {
            let band_index = match entry.channel.band {
                Band::Ghz2 => 0,
                Band::Ghz5 => 1,
                Band::Ghz6 => 2,
                _ => return Err(Error::Geometry),
            };
            out[12 + band_index] += 1;
            let offset = 16 + index * 8;
            out[offset..offset + 2].copy_from_slice(&entry.channel.number.to_le_bytes());
            out[offset + 4..offset + 8].copy_from_slice(&entry.flags.to_le_bytes());
        }
        Ok(len)
    }

    fn derive(
        &mut self,
        caps: Capabilities,
        policy: Policy<'_>,
        unii: u8,
        eht: bool,
    ) -> Result<(), Error> {
        self.entries.fill(None);
        self.sku_ceiling.fill(-127);
        let width = Width::from_firmware(caps.phy.max_bw).ok_or(Error::Geometry)?;
        self.hardware_width = width;
        for (index, host) in policy.channels.iter().enumerate() {
            let channel = host.channel;
            if host.flags & f::DISABLED != 0
                || !caps.supports_band(channel.band)
                || !unii_allowed(channel, unii)
            {
                continue;
            }
            let freq = channel.frequency_khz().ok_or(Error::Geometry)?;
            let Some(restriction) = restriction(
                &self.rules[..self.rule_count],
                self.signed_required,
                policy.environment,
                freq - 10_000,
                freq + 10_000,
                20_000,
            ) else {
                continue;
            };
            let mut flags = host.flags
                | restriction.flags
                | host.width.restrictions()
                | width_flags(restriction.bandwidth)
                | width
                    .min(if channel.band == Band::Ghz2 {
                        Width::Mhz40
                    } else {
                        Width::Mhz160
                    })
                    .restrictions()
                | if caps.phy.supports_he() { 0 } else { f::NO_HE }
                | if eht { 0 } else { f::NO_EHT };
            let mut access =
                if flags & f::INDOOR_ONLY != 0 && policy.environment != Environment::Indoor {
                    Access::Listen
                } else {
                    host.access.min(restriction.access)
                };
            if flags & f::NO_IR != 0 {
                access = access.min(Access::Client);
            }
            if flags & f::NO_20 != 0
                || !sku_contains(channel)
                || flags & f::PSD != 0 && host.density.is_none()
            {
                access = Access::Listen;
            }
            if access != Access::Initiate {
                flags |= f::NO_IR;
            }
            self.entries[primary_index(channel).ok_or(Error::Geometry)?] = Some(Entry {
                channel,
                flags,
                access,
                secondary_only: host.secondary_only,
                limit: host.limit,
                no_cck: restriction.no_cck,
                host_index: u8::try_from(index).map_err(|_| Error::Geometry)?,
                width: host.width,
                ofdm_width: host.ofdm_width,
                he_width: host.he_width,
                density_known: host.density.is_some(),
            });
        }
        Ok(())
    }

    fn segment(&self, center: Channel, width: u32, environment: Environment) -> Option<Segment> {
        if width > self.hardware_width.mhz() || !valid_center(center, width) {
            return None;
        }
        let freq = center.frequency_khz()?;
        let half = width * 500;
        let start = freq.checked_sub(half)?;
        let end = freq.checked_add(half)?;
        let restriction = restriction(
            self.rules(),
            self.signed_required,
            environment,
            start,
            end,
            width * 1000,
        )?;
        let mut segment = Segment {
            access: restriction.access,
            flags: restriction.flags,
            limit: 126,
            no_cck: restriction.no_cck,
            ofdm_width: Width::Mhz160,
            he_width: Width::Mhz160,
        };
        let mut density_known = true;
        for offset in 0..width / 20 {
            let sub = Channel::from_frequency_khz(center.band, start + 10_000 + offset * 20_000)?;
            let entry = self.lookup(sub)?;
            if width > entry.width.mhz() {
                return None;
            }
            segment.ofdm_width = segment.ofdm_width.min(entry.ofdm_width);
            segment.he_width = segment.he_width.min(entry.he_width);
            density_known &= entry.density_known;
            segment.access = segment.access.min(entry.access);
            segment.flags |= entry.flags;
            segment.limit = segment.limit.min(entry.limit);
            segment.no_cck |= entry.no_cck;
        }
        let mask = match width {
            20 => f::NO_20,
            40 => 0,
            80 => f::NO_80,
            160 => f::NO_80 | f::NO_160,
            _ => return None,
        };
        if segment.flags & mask != 0 {
            return None;
        }
        if width == 40 && center.band != Band::Ghz6 {
            // Directional HT40 restrictions constrain the selected primary,
            // not a channel that is used only as the secondary.
            let low = Channel::from_frequency_khz(center.band, start + 10_000)?;
            let high = Channel::from_frequency_khz(center.band, start + 30_000)?;
            if self.lookup(low)?.flags & f::NO_HT40_PLUS != 0
                && self.lookup(high)?.flags & f::NO_HT40_MINUS != 0
            {
                return None;
            }
        }
        if restriction.flags & f::PSD != 0 && !density_known {
            segment.access = Access::Listen;
        }
        if segment.flags & f::NO_IR != 0 {
            segment.access = segment.access.min(Access::Client);
        }
        Some(segment)
    }

    fn sku(&self, policy: Policy<'_>, channel: Channel, record: &mut power::Record) {
        let mut found = false;
        record.channel = channel.number.to_le_bytes()[0];
        let limits = &mut record.limits;
        limits.fill(126);
        for width in [20, 40, 80, 160] {
            if channel.band == Band::Ghz2 && width > 40 {
                continue;
            }
            let Some(segment) = self.segment(channel, width, policy.environment) else {
                continue;
            };
            if segment.access == Access::Listen {
                continue;
            }
            found = true;
            let freq = channel.frequency_khz().unwrap_or(0);
            let start = freq - width * 500;
            for offset in 0..width / 20 {
                let Some(sub) =
                    Channel::from_frequency_khz(channel.band, start + 10_000 + offset * 20_000)
                else {
                    continue;
                };
                if let Some(entry) = self.lookup(sub) {
                    let host = policy.channels[usize::from(entry.host_index)];
                    if let Some(rates) = host.rates {
                        rates.restrict(channel.band, limits);
                    }
                    if let Some(density) = host.density {
                        density.restrict(channel.band, limits);
                    }
                }
            }
            for limit in &mut *limits {
                *limit = (*limit).min(segment.limit);
            }
            if segment.no_cck {
                limits[..4].fill(-127);
            }
        }
        if !found {
            limits.fill(-127);
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Segment {
    ofdm_width: Width,
    he_width: Width,
    access: Access,
    flags: u32,
    limit: i8,
    no_cck: bool,
}

#[derive(Clone, Copy, Debug)]
struct Restriction {
    bandwidth: u32,
    access: Access,
    flags: u32,
    no_cck: bool,
}

impl Restriction {
    const fn unrestricted() -> Self {
        Self {
            bandwidth: u32::MAX,
            access: Access::Initiate,
            flags: 0,
            no_cck: false,
        }
    }

    fn intersect(&mut self, rule: Rule, environment: Environment) -> Option<()> {
        let bits = rule.flags;
        // NL80211 regulatory rule flags differ from Linux channel flags.
        // Unknown restrictive flags cannot become transmit authorization.
        if bits & !0x07ff_f9ff != 0 {
            return None;
        }
        // Installation restrictions govern emission, not reception.
        // Retain the occupied spectrum and clamp both TX classes.
        if bits & (1 << 2) != 0 && environment != Environment::Outdoor
            || bits & (1 << 3) != 0 && environment != Environment::Indoor
        {
            self.access = Access::Listen;
        }
        self.no_cck |= bits & (1 << 1) != 0;
        if bits & ((1 << 5) | (1 << 6)) != 0 {
            self.access = Access::Listen;
        }
        if bits & ((1 << 7) | (1 << 8)) != 0 {
            self.access = self.access.min(Access::Client);
        }
        for (source, target) in [
            (0, f::NO_OFDM),
            (3, f::INDOOR_ONLY),
            (4, f::RADAR),
            (7, f::NO_IR),
            (8, f::NO_IR),
            (13, f::NO_HT40_MINUS),
            (14, f::NO_HT40_PLUS),
            (15, f::NO_80),
            (16, f::NO_160),
            (17, f::NO_HE),
            (18, f::NO_320),
            (19, f::NO_EHT),
            (20, f::PSD),
            (22, f::NO_VLP_CLIENT),
            (23, f::NO_AFC_CLIENT),
        ] {
            if bits & (1 << source) != 0 {
                self.flags |= target;
            }
        }
        Some(())
    }
}

fn restriction(
    rules: &[Rule],
    required: bool,
    environment: Environment,
    start: u32,
    end: u32,
    width: u32,
) -> Option<Restriction> {
    let mut result = Restriction::unrestricted();
    if !required {
        return Some(result);
    }
    // Each overlapping rule narrows the available bandwidth. AUTO_BW
    // uses the contiguous regulatory range, not just its individual rule.
    let mut cursor = start;
    for rule in rules
        .iter()
        .copied()
        .filter(|r| r.start_khz < end && r.end_khz > start)
    {
        result.intersect(rule, environment)?;
        let bandwidth = if rule.flags & (1 << 11) != 0 {
            contiguous_bandwidth(rules, rule)
        } else {
            rule.bandwidth_khz
        };
        result.bandwidth = result.bandwidth.min(bandwidth);
    }
    if result.bandwidth < width {
        return None;
    }
    // Reject holes even if a rule advertises a large maximum width.
    while cursor < end {
        cursor = rules
            .iter()
            .filter(|r| r.start_khz <= cursor && r.end_khz > cursor)
            .map(|r| r.end_khz)
            .max()?;
    }
    Some(result)
}

fn contiguous_bandwidth(rules: &[Rule], rule: Rule) -> u32 {
    let (mut start, mut end) = (rule.start_khz, rule.end_khz);
    loop {
        let old = (start, end);
        for other in rules {
            if other.start_khz <= end && other.end_khz >= start {
                start = start.min(other.start_khz);
                end = end.max(other.end_khz);
            }
        }
        if old == (start, end) {
            return end - start;
        }
    }
}

const fn width_flags(bandwidth: u32) -> u32 {
    let mut flags = 0;
    if bandwidth < 40_000 {
        flags |= f::NO_HT40_PLUS | f::NO_HT40_MINUS;
    }
    if bandwidth < 80_000 {
        flags |= f::NO_80;
    }
    if bandwidth < 160_000 {
        flags |= f::NO_160;
    }
    flags
}

/// Iterate the exact native primary-channel inventory in firmware order.
/// This is physical geometry, not an RF permit.
pub fn primary_channels(band: Band) -> impl Iterator<Item = Channel> {
    // Invert the canonical primary_index mapping without allocating a table.
    let (start, end) = match band {
        Band::Ghz2 => (1, 14),
        Band::Ghz5 => (36, 177),
        Band::Ghz6 => (1, 233),
        _ => (1, 0),
    };
    (start..=end)
        .map(move |number| Channel { band, number })
        .filter(|channel| primary(*channel))
}

/// Resolve an exact center frequency against the physical primary inventory.
/// The generic IEEE channel arithmetic permits out-of-band numbers; those
/// must not shadow a real primary on another band.
#[must_use = "use the physical primary rather than a generic channel grid"]
pub fn primary_from_frequency_khz(frequency: u32) -> Option<Channel> {
    BANDS.into_iter().find_map(|band| {
        Channel::from_frequency_khz(band, frequency).filter(|channel| primary(*channel))
    })
}

pub(crate) fn primary_index(channel: Channel) -> Option<usize> {
    let n = usize::from(channel.number);
    match channel.band {
        Band::Ghz2 if (1..=14).contains(&n) => Some(n - 1),
        Band::Ghz5 if (36..=64).contains(&n) && n.is_multiple_of(4) => Some(14 + (n - 36) / 4),
        Band::Ghz5 if (100..=144).contains(&n) && n.is_multiple_of(4) => Some(22 + (n - 100) / 4),
        Band::Ghz5 if (149..=177).contains(&n) && n % 4 == 1 => Some(34 + (n - 149) / 4),
        Band::Ghz6 if (1..=233).contains(&n) && n % 4 == 1 => Some(42 + (n - 1) / 4),
        _ => None,
    }
}

fn primary(channel: Channel) -> bool {
    primary_index(channel).is_some()
}

fn valid_center(channel: Channel, width: u32) -> bool {
    if width == 20 {
        return primary(channel);
    }
    let n = channel.number;
    match (channel.band, width) {
        (Band::Ghz2, 40) => (3..=11).contains(&n),
        (Band::Ghz5, 40) => [
            38, 46, 54, 62, 102, 110, 118, 126, 134, 142, 151, 159, 167, 175,
        ]
        .contains(&n),
        (Band::Ghz5, 80) => [42, 58, 106, 122, 138, 155, 171].contains(&n),
        (Band::Ghz5, 160) => [50, 114, 163].contains(&n),
        (Band::Ghz6, 40 | 80 | 160) => {
            let count = width / 5;
            let number = u32::from(n);
            number % count == count / 2 - 1 && number + count / 2 - 2 <= 233
        }
        _ => false,
    }
}

fn sku_index(channel: Channel) -> Option<usize> {
    let offset = match channel.band {
        Band::Ghz2 => 0,
        Band::Ghz5 => power::CHANNELS_2GHZ.len(),
        Band::Ghz6 => power::CHANNELS_2GHZ.len() + power::CHANNELS_5GHZ.len(),
        _ => return None,
    };
    let number = u8::try_from(channel.number).ok()?;
    power::channels(channel.band)
        .iter()
        .position(|&n| n == number)
        .map(|index| offset + index)
}

fn sku_contains(channel: Channel) -> bool {
    sku_index(channel).is_some()
}

const fn unii_allowed(channel: Channel, mask: u8) -> bool {
    let Some(freq) = channel.frequency_khz() else {
        return false;
    };
    let index = match (channel.band, freq) {
        (Band::Ghz5, 5_845_000..=5_925_000) => 0,
        (Band::Ghz6, 5_925_000..=6_424_999) => 1,
        (Band::Ghz6, 6_425_000..=6_524_999) => 2,
        (Band::Ghz6, 6_525_000..=6_874_999) => 3,
        (Band::Ghz6, 6_875_000..=7_125_000) => 4,
        (Band::Ghz6, _) => return false,
        _ => return true,
    };
    mask & (1 << index) != 0
}

/// Published policy identity. A prior generation cannot authorize a new
/// channel or a queued transmission after reconfiguration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Generation {
    epoch: Epoch,
    serial: u64,
}

impl Generation {
    /// Original boot epoch.
    #[must_use = "check the device generation before using a permit"]
    pub const fn epoch(self) -> Epoch {
        self.epoch
    }
}

/// Exact permitted operating context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Permit {
    generation: Generation,
    channel: ChannelContext,
    usage: Usage,
    phy: Phy,
    limit: Option<i8>,
}
impl Permit {
    /// Original regulatory generation.
    #[must_use = "validate queued traffic against the current generation"]
    pub const fn generation(self) -> Generation {
        self.generation
    }
    /// Qualified channel geometry.
    #[must_use = "use only the original operating context"]
    pub const fn channel(self) -> ChannelContext {
        self.channel
    }
    /// Upper bound of the programmed SKU in signed half-dBm. Passive
    /// receive permits have no transmitting power limit.
    #[must_use = "do not exceed the programmed power ceiling"]
    pub const fn limit(self) -> Option<i8> {
        self.limit
    }
    /// Original authorized operation.
    #[must_use = "never turn a passive permit into transmit permission"]
    pub const fn access(self) -> Access {
        self.usage.access()
    }

    /// Exact RF use, including client power class.
    #[must_use = "retain the original network power category"]
    pub const fn usage(self) -> Usage {
        self.usage
    }

    /// Modulation class for which permission was established.
    #[must_use = "check the actual transmitted PHY"]
    pub const fn phy(self) -> Phy {
        self.phy
    }
}

/// Additional power constraints for the selected original client
/// connection.
///
/// Firmware SKU records are indexed by band and center, not
/// by the host's fallback width or PHY; intersect all their constraints.
/// This private plan does not itself authorize any RF publication.
#[derive(Debug)]
pub struct ClientPowerPlan {
    first: Permit,
    caps: [i8; SKU_COUNT],
}

impl ClientPowerPlan {
    /// Start with the actual current native permit and shared conducted
    /// ceiling for one waveform. Independent board and signed-regulatory
    /// bounds remain in the original SKU, not in this transient plan.
    /// # Errors
    /// Non-client permit, missing or unrepresentable transmit power.
    pub fn new(permit: Permit, conducted_mbm: i32) -> Result<Self, Error> {
        let mut plan = Self {
            first: permit,
            caps: [126; SKU_COUNT],
        };
        plan.constrain(permit, conducted_mbm)?;
        Ok(plan)
    }

    /// Original primary waveform. Re-resolve it after the acknowledged
    /// power transaction; this old permit is not renewed implicitly.
    #[must_use = "retain the primary channel permit"]
    pub const fn primary(&self) -> Permit {
        self.first
    }

    /// Convert a ceiling to signed half-dBm, rounding toward lower power
    /// (including negative limits). -127 is the unavailable rate sentinel,
    /// not a usable transmit power; never round an impossible bound up.
    /// # Errors
    /// No usable firmware value is at or below the requested ceiling.
    pub fn ceiling(conducted_mbm: i32) -> Result<i8, Error> {
        let half_dbm = conducted_mbm.div_euclid(50).min(126);
        if half_dbm <= -127 {
            return Err(Error::Denied);
        }
        i8::try_from(half_dbm).map_err(|_| Error::Denied)
    }

    /// Include another possible original firmware waveform.
    /// # Errors
    /// Foreign generation/primary/network class, passive or disabled
    /// permit, invalid SKU center or unrepresentable ceiling.
    pub fn constrain(&mut self, permit: Permit, conducted_mbm: i32) -> Result<(), Error> {
        if permit.generation != self.first.generation
            || permit.usage != self.first.usage
            || !matches!(permit.usage, Usage::Client(_))
            || permit.channel.control != self.first.channel.control
            || permit.limit.is_none_or(|limit| limit <= -127)
        {
            return Err(Error::Denied);
        }
        let slot = sku_index(permit.channel.center).ok_or(Error::Geometry)?;
        self.caps[slot] = self.caps[slot].min(Self::ceiling(conducted_mbm)?);
        Ok(())
    }
}

/// Discovery-only view of the actual acknowledged channel inventory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChannelAdvertisement {
    /// Resolved native channel restrictions.
    pub flags: u32,
    /// Upper bound on programmed conducted power in half-dBm for this primary,
    /// if any transmitting rate is permitted. Not a transmit permit.
    pub conducted: Option<i8>,
}

/// Regulatory failure before or during a firmware transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid, duplicate or unsupported host channel geometry.
    Geometry,
    /// Country/location table rejected or unavailable.
    Clc(clc::Error),
    /// SKU packing failure.
    Power(power::Error),
    /// Output workspace too small.
    Output,
    /// Policy or epoch not ready.
    State,
    /// Current policy does not permit the requested channel/operation.
    Denied,
}

impl From<clc::Error> for Error {
    fn from(error: clc::Error) -> Self {
        Self::Clc(error)
    }
}
impl From<power::Error> for Error {
    fn from(error: power::Error) -> Self {
        Self::Power(error)
    }
}

/// Firmware transaction failure. Partial programming retains closed admission.
#[derive(Debug, Eq, PartialEq)]
pub enum Failure<E> {
    /// Local policy or wire error.
    Policy(Error),
    /// MCU transport error.
    Transport(transport::Error<E>),
    /// Nonzero unified command result.
    Status(u32),
    /// Unexpected response dialect.
    Response,
}
impl<E> From<Error> for Failure<E> {
    fn from(error: Error) -> Self {
        Self::Policy(error)
    }
}
impl<E> From<clc::Error> for Failure<E> {
    fn from(error: clc::Error) -> Self {
        Self::Policy(error.into())
    }
}
impl<E> From<power::Error> for Failure<E> {
    fn from(error: power::Error) -> Self {
        Self::Policy(error.into())
    }
}

/// Device-wide regulatory state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// No channel permission is published.
    Closed,
    /// A complete policy is being programmed.
    Applying,
    /// All country, domain and SKU commands accepted.
    Ready,
    /// Partial/uncertain programming requires recovery.
    Faulted,
}

/// Small persistent epoch owner; channel workspace is separately allocated.
#[derive(Debug)]
pub struct Regulatory {
    epoch: Epoch,
    serial: u64,
    state: State,
    environment: Environment,
    streams: u8,
    he: Option<Width>,
}

impl Regulatory {
    /// Begin with closed RF admission.
    #[must_use = "retain one regulatory owner for this device epoch"]
    pub const fn new(epoch: Epoch) -> Self {
        Self {
            epoch,
            serial: 0,
            state: State::Closed,
            environment: Environment::Any,
            streams: 0,
            he: None,
        }
    }

    /// Current state.
    #[must_use = "admit RF operations only while ready"]
    pub const fn state(&self) -> State {
        self.state
    }

    /// Close all outstanding generation-bound permissions before policy
    /// reconfiguration. The platform drains data, scans and off-channel
    /// operations before entering apply.
    pub fn close(&mut self) {
        if self.state != State::Faulted {
            self.state = State::Closed;
        }
    }

    /// Program a complete policy under exclusive radio/MCU control, after
    /// closing and fencing every transmitter and autonomous firmware scan.
    /// A failure after entering application leaves admission faulted.
    ///
    /// # Errors
    /// Invalid host inventory, epoch, board selection, firmware reply, or
    /// insufficient preallocated command storage.
    pub fn apply<L: Link>(
        &mut self,
        config: Config<'_>,
        policy: Policy<'_>,
        table: &mut Table,
        transport: &mut SessionTransport<'_, L>,
        scratch: &mut [u8],
    ) -> Result<Generation, Failure<L::Error>> {
        if self.state != State::Closed
            || config.epoch() != self.epoch
            || transport.epoch() != self.epoch
            || !transport.is_idle()
        {
            return Err(Error::State.into());
        }
        validate(policy)?;
        let selection = Selection::new(config, policy, scratch.len())?;
        let serial = self.serial.checked_add(1).ok_or(Error::State)?;
        self.serial = serial;
        self.state = State::Applying;
        table.generation = None;
        let result = selection.program(config, policy, table, transport, scratch);
        if let Err(error) = result {
            self.state = State::Faulted;
            return Err(error);
        }
        let generation = Generation {
            epoch: self.epoch,
            serial,
        };
        table.generation = Some(generation);
        self.environment = policy.environment;
        self.streams = config.capabilities.phy.nss().min(policy.streams);
        let phy = config.capabilities.phy;
        self.he = if phy.supports_he() {
            if phy.ldpc() {
                Width::from_firmware(phy.max_bw)
            } else {
                Some(Width::Mhz20)
            }
        } else {
            None
        };
        self.state = State::Ready;
        Ok(generation)
    }

    /// Replace the previous client's additional power constraints with
    /// the exact selected complete waveform plan. Preserve original
    /// per-rate board/CLC limits and the original band inventory.
    ///
    /// The caller must exclusively own the radio, have no installed peer
    /// or autonomous transmitting producer, and join old publications
    /// before entering. Every changed band is acknowledged in full; a
    /// partial/uncertain transaction faults the entire generation.
    /// # Errors
    /// Stale plan or table, unavailable original policy/transport, or
    /// rejected/uncertain firmware command.
    #[inline(never)]
    pub fn apply_client_power<L: Link>(
        &mut self,
        table: &mut Table,
        plan: &ClientPowerPlan,
        transport: &mut SessionTransport<'_, L>,
        scratch: &mut [u8],
    ) -> Result<Generation, Failure<L::Error>> {
        let old = self.generation().ok_or(Error::State)?;
        if table.generation != Some(old)
            || plan.first.generation != old
            || transport.epoch() != self.epoch
            || !transport.is_idle()
            || scratch.len() < power::MAX_BATCH
            || self.permit(table, plan.first.channel, plan.first.usage, plan.first.phy)?
                != plan.first
        {
            return Err(Error::State.into());
        }
        let country = table.country.ok_or(Error::State)?;
        let mut desired = [-127; SKU_COUNT];
        let mut changed = [false; BANDS.len()];
        for (band_index, band) in BANDS.into_iter().enumerate() {
            if !table.bands[band_index] {
                continue;
            }
            for &number in power::channels(band) {
                let slot = sku_index(Channel {
                    band,
                    number: u16::from(number),
                })
                .ok_or(Error::Geometry)?;
                desired[slot] = table.base_ceiling(slot).min(plan.caps[slot]);
                changed[band_index] |= desired[slot] != table.sku_ceiling[slot];
            }
        }
        if !changed.into_iter().any(core::convert::identity) {
            return Ok(old);
        }
        let serial = self.serial.checked_add(1).ok_or(Error::State)?;
        self.serial = serial;
        self.state = State::Applying;
        table.generation = None;
        for (band_index, band) in BANDS.into_iter().enumerate() {
            if changed[band_index]
                && let Err(error) =
                    table.program_client_band(band, country, &desired, transport, scratch)
            {
                self.state = State::Faulted;
                return Err(error);
            }
        }
        table.sku_ceiling = desired;
        let generation = Generation {
            epoch: self.epoch,
            serial,
        };
        table.generation = Some(generation);
        self.state = State::Ready;
        Ok(generation)
    }

    /// Current acknowledged regulatory generation, if admission is open.
    #[must_use = "reject staged packets after regulatory closure or replacement"]
    pub fn generation(&self) -> Option<Generation> {
        (self.state == State::Ready).then_some(Generation {
            epoch: self.epoch,
            serial: self.serial,
        })
    }

    /// Read one channel from the currently committed firmware domain and
    /// SKU. An omitted channel or a revoked/unacknowledged generation is
    /// unavailable. This is discovery metadata, never RF authorization.
    #[must_use = "publish only acknowledged native channel metadata"]
    pub fn advertisement(&self, table: &Table, channel: Channel) -> Option<ChannelAdvertisement> {
        if self.generation()? != table.generation? {
            return None;
        }
        let entry = table.lookup(channel)?;
        let conducted = table
            .power_ceiling(channel)
            .map(|limit| limit.min(entry.limit))
            .filter(|&limit| {
                limit > -127 && entry.access != Access::Listen && !entry.secondary_only
            });
        Some(ChannelAdvertisement {
            flags: entry.flags,
            conducted,
        })
    }

    /// Check a current permission without re-authorizing a stale request.
    #[must_use = "reject old regulatory generations"]
    pub fn current(&self, permit: Permit) -> bool {
        self.state == State::Ready
            && permit.generation
                == Generation {
                    epoch: self.epoch,
                    serial: self.serial,
                }
    }

    /// Resolve exact operating geometry, every occupied primary, PHY
    /// restrictions and access class against the committed policy.
    ///
    /// # Errors
    /// Stale table or unavailable/forbidden channel, modulation or width.
    pub fn permit(
        &self,
        table: &Table,
        channel: ChannelContext,
        usage: Usage,
        phy: Phy,
    ) -> Result<Permit, Error> {
        let generation = Generation {
            epoch: self.epoch,
            serial: self.serial,
        };
        if self.state != State::Ready || table.generation != Some(generation) {
            return Err(Error::State);
        }
        channel.body().map_err(|_| Error::Geometry)?;
        let width = match channel.width {
            Bandwidth::Mhz20 => 20,
            Bandwidth::Mhz40 => 40,
            Bandwidth::Mhz80 => 80,
            Bandwidth::Mhz160 => 160,
            _ => return Err(Error::Denied),
        };
        if channel.streams.iter().any(|&count| count > self.streams) || !primary(channel.control) {
            return Err(Error::Geometry);
        }
        let segment = table
            .segment(channel.center, width, self.environment)
            .ok_or(Error::Denied)?;
        let access = usage.access();
        if access != Access::Listen
            && table
                .lookup(channel.control)
                .is_none_or(|entry| entry.secondary_only)
        {
            return Err(Error::Denied);
        }
        if width == 40 && channel.control.band != Band::Ghz6 {
            let prohibited = if channel.control.number < channel.center.number {
                f::NO_HT40_PLUS
            } else {
                f::NO_HT40_MINUS
            };
            if table.lookup(channel.control).ok_or(Error::Denied)?.flags & prohibited != 0 {
                return Err(Error::Denied);
            }
        }
        let forbidden_class = match (channel.control.band, usage) {
            (Band::Ghz6, Usage::Client(Client::Legacy)) => true,
            (Band::Ghz6, Usage::Client(Client::Vlp)) => segment.flags & f::NO_VLP_CLIENT != 0,
            (Band::Ghz6, Usage::Client(Client::Afc)) => segment.flags & f::NO_AFC_CLIENT != 0,
            (Band::Ghz6, Usage::Client(Client::Lpi)) => false,
            (_, Usage::Client(client)) => client != Client::Legacy,
            _ => false,
        };
        let forbidden = match phy {
            Phy::Cck => channel.control.band != Band::Ghz2 || segment.no_cck || width != 20,
            Phy::Ofdm => {
                width > segment.ofdm_width.mhz()
                    || segment.flags & f::NO_OFDM != 0
                    || channel.control.band == Band::Ghz6
            }
            Phy::He | Phy::Eht => {
                self.he
                    .is_none_or(|max| width > max.for_he(channel.control.band).mhz())
                    || width > segment.he_width.mhz()
                    || segment.flags & (f::NO_OFDM | f::NO_HE) != 0
                    || phy == Phy::Eht && segment.flags & f::NO_EHT != 0
            }
        };
        if segment.access < access
            || access != Access::Listen
                && (forbidden || forbidden_class || !sku_contains(channel.center))
        {
            return Err(Error::Denied);
        }
        Ok(Permit {
            generation,
            channel,
            usage,
            phy,
            limit: if access == Access::Listen {
                None
            } else {
                let limit = segment
                    .limit
                    .min(table.power_ceiling(channel.center).ok_or(Error::Denied)?);
                if limit <= -127 {
                    return Err(Error::Denied);
                }
                Some(limit)
            },
        })
    }
}

fn validate(policy: Policy<'_>) -> Result<(), Error> {
    if policy.channels.len() > MAX_CHANNELS
        || policy.unii & !0x1f != 0
        || !(1..=4).contains(&policy.streams)
    {
        return Err(Error::Geometry);
    }
    let mut seen = 0_u128;
    for channel in policy.channels {
        let index = primary_index(channel.channel).ok_or(Error::Geometry)?;
        let bit = 1_u128 << index;
        if channel.limit == 127
            || channel.limit == i8::MIN
            || seen & bit != 0
            || channel.ofdm_width > channel.width
            || channel.he_width > channel.width
        {
            return Err(Error::Geometry);
        }
        seen |= bit;
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Selection<'a> {
    country: Country,
    env: Environment,
    tables: [Option<clc::PowerTable<'a>>; 2],
    signed: Option<clc::RegEntry<'a>>,
    unii: u8,
    eht: bool,
}
impl<'a> Selection<'a> {
    fn new(config: Config<'a>, policy: Policy<'_>, scratch: usize) -> Result<Self, Error> {
        if scratch < power::MAX_BATCH || scratch < 16 + MAX_CHANNELS * 8 {
            return Err(Error::Output);
        }
        Width::from_firmware(config.capabilities.phy.max_bw).ok_or(Error::Geometry)?;
        let tables = config
            .clc
            .map_or([None; 2], |clc| [clc.power, clc.extended]);
        let db = config
            .clc
            .and_then(|clc| clc.regulatory)
            .filter(|_| config.capabilities.firmware_regulatory());
        let matches = |country| -> Result<bool, Error> {
            if let Some(db) = db {
                match db.entry(country) {
                    Ok(_) => {}
                    Err(clc::Error::Country) => return Ok(false),
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(tables
                .iter()
                .flatten()
                .all(|table| table.rules(country).next().is_some()))
        };
        let country = if matches(policy.country)? {
            policy.country
        } else if policy.world_fallback
            && policy.environment == Environment::Indoor
            && matches(Country::WORLD)?
        {
            Country::WORLD
        } else {
            return Err(clc::Error::Country.into());
        };
        let env = policy.environment;
        let mut unii = policy.unii;
        for table in tables.iter().flatten() {
            for rule in table.rules(country) {
                if rule.data().len().checked_add(84).is_none_or(|len| {
                    len > scratch || len > u16::MAX as usize - crate::mcu::UNIFIED_HEADER_LEN
                }) {
                    return Err(Error::Output);
                }
                unii &= rule.channel_flags();
            }
        }
        // Without board CLC evidence do not open UNII-4 or 6 GHz.
        if tables.iter().all(Option::is_none) {
            unii = 0;
        }
        let signed = db.map(|db| db.entry(country)).transpose()?;
        if signed.is_some_and(|entry| entry.data().len() + 88 > scratch) {
            return Err(Error::Output);
        }
        let eht = policy.eht
            && config.capabilities.phy.supports_eht()
            && !config
                .clc
                .and_then(|clc| clc.eht)
                .is_some_and(|table| table.blocks_eht(country) || table.blocks_eht(policy.country));
        Ok(Self {
            country,
            env,
            tables,
            signed,
            unii,
            eht,
        })
    }

    fn program<L: Link>(
        self,
        config: Config<'_>,
        policy: Policy<'_>,
        table: &mut Table,
        transport: &mut SessionTransport<'_, L>,
        scratch: &mut [u8],
    ) -> Result<(), Failure<L::Error>> {
        table.signed_required = self.signed.is_some();
        table.rule_count = 0;
        if let Some(entry) = self.signed {
            let len = entry.encode(scratch)?;
            let Response::Data(payload) = transport
                .transact(
                    POWER_LIMIT,
                    Reply::Event(clc::VERIFIED_RULES_EVENT),
                    &scratch[..len],
                )
                .map_err(Failure::Transport)?
            else {
                return Err(Failure::Response);
            };
            table.verified(VerifiedRules::parse(payload)?);
        }
        for vendor in self.tables.into_iter().flatten() {
            for rule in vendor.rules(self.country) {
                let len = rule.encode(self.env, scratch)?;
                ack(transport, POWER_LIMIT, &scratch[..len])?;
            }
        }
        table.derive(config.capabilities, policy, self.unii, self.eht)?;
        if self.country != policy.country && !table.signed_required {
            for entry in &mut table.entries {
                if entry
                    .is_some_and(|row| row.channel.band != Band::Ghz2 || row.channel.number > 11)
                {
                    *entry = None;
                }
            }
        }
        let len = table.domain(self.country, scratch)?;
        ack(transport, DOMAIN, &scratch[..len])?;
        for (band_index, band) in BANDS.into_iter().enumerate() {
            table.bands[band_index] = config.capabilities.supports_band(band);
            if !table.bands[band_index] {
                continue;
            }
            for (index, channels) in power::channels(band).chunks(power::BATCH_SIZE).enumerate() {
                let mut records =
                    core::array::from_fn::<_, { power::BATCH_SIZE }, _>(|_| power::Record {
                        channel: 0,
                        limits: [-127; power::SKU_LEN],
                    });
                for (record, &number) in records.iter_mut().zip(channels) {
                    let channel = Channel {
                        band,
                        number: u16::from(number),
                    };
                    table.sku(policy, channel, record);
                    let ceiling = record.limits.iter().copied().max().ok_or(Error::Geometry)?;
                    let slot = sku_index(channel).ok_or(Error::Geometry)?;
                    table.sku_ceiling[slot] = ceiling;
                    table.base_sku[slot] = record.limits;
                }
                let len = power::batch(
                    self.country,
                    band,
                    index * power::BATCH_SIZE,
                    &records[..channels.len()],
                    scratch,
                )?;
                ack(transport, POWER_LIMIT, &scratch[..len])?;
            }
        }
        table.country = Some(self.country);
        Ok(())
    }
}

fn ack<L: Link>(
    transport: &mut SessionTransport<'_, L>,
    command: Command,
    payload: &[u8],
) -> Result<(), Failure<L::Error>> {
    match transport
        .transact(command, Reply::UnifiedResult, payload)
        .map_err(Failure::Transport)?
    {
        Response::Status(0) => Ok(()),
        Response::Status(status) => Err(Failure::Status(status)),
        _ => Err(Failure::Response),
    }
}
