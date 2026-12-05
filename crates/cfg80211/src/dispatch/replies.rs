// SPDX-License-Identifier: GPL-2.0-only
//! Native reply and multicast payload encoders. Transport owns outer headers,
//! destination namespace, sequence number and multipart flags.
use super::{Error, Limits, LinkTarget, Policy, Result, Socket};
use crate::{
    inventory::{InterfaceView, Namespace, ProfileSource, WiphyId, capability::Combination},
    nl80211::{Attributes, Error as WireError, Multicast, uapi as u},
    regulatory::{ChannelDef, Width},
};
use core::num::NonZeroU32;

const NEST: u16 = 1 << 15;

impl From<WireError> for Error {
    fn from(_: WireError) -> Self {
        Self::MESSAGE_SIZE
    }
}

fn message(
    output: &mut [u8],
    command: u8,
    fill: impl FnOnce(&mut Attributes<'_>) -> core::result::Result<(), WireError>,
) -> Result<usize> {
    let (header, bytes) = output
        .split_first_chunk_mut::<4>()
        .ok_or(Error::MESSAGE_SIZE)?;
    let mut attrs = Attributes::new(bytes);
    fill(&mut attrs)?;
    let length = attrs.len() + 4;
    *header = [command, 1, 0, 0];
    Ok(length)
}

fn identity(
    attrs: &mut Attributes<'_>,
    interface: InterfaceView,
    align64: bool,
) -> core::result::Result<(), WireError> {
    attrs.u32(u::NL80211_ATTR_WIPHY, interface.id.wiphy().index())?;
    if let Some(ifindex) = interface.spec.ifindex {
        attrs.u32(u::NL80211_ATTR_IFINDEX, ifindex.get())?;
    }
    attrs.u64(
        u::NL80211_ATTR_WDEV,
        interface.id.wire().get(),
        u::NL80211_ATTR_PAD,
        align64,
    )
}
fn netdev(
    attrs: &mut Attributes<'_>,
    wiphy: WiphyId,
    ifindex: NonZeroU32,
) -> core::result::Result<(), WireError> {
    attrs.u32(u::NL80211_ATTR_WIPHY, wiphy.index())?;
    attrs.u32(u::NL80211_ATTR_IFINDEX, ifindex.get())
}
fn optional(
    attrs: &mut Attributes<'_>,
    kind: u16,
    bytes: Option<&[u8]>,
) -> core::result::Result<(), WireError> {
    if let Some(bytes) = bytes {
        attrs.push(kind, bytes)?;
    }
    Ok(())
}
fn channel(attrs: &mut Attributes<'_>, def: ChannelDef) -> core::result::Result<(), WireError> {
    let frequency = def
        .primary()
        .frequency_khz()
        .ok_or(WireError::AttributeLength)?;
    attrs.u32(u::NL80211_ATTR_WIPHY_FREQ, frequency / 1000)?;
    attrs.u32(u::NL80211_ATTR_WIPHY_FREQ_OFFSET, frequency % 1000)?;
    let width = match def.width() {
        Width::Legacy20 => 0,
        Width::Mhz20 => 1,
        Width::Mhz40 => 2,
        Width::Mhz80 => 3,
        Width::Mhz80P80 => 4,
        Width::Mhz160 => 5,
        Width::Mhz320 => 13,
    };
    if width <= 2 {
        let legacy = match def.width() {
            Width::Legacy20 => 0,
            Width::Mhz20 => 1,
            Width::Mhz40 if def.center_khz() < frequency => 2,
            Width::Mhz40 => 3,
            _ => return Err(WireError::AttributeLength),
        };
        attrs.u32(u::NL80211_ATTR_WIPHY_CHANNEL_TYPE, legacy)?;
    }
    attrs.u32(u::NL80211_ATTR_CHANNEL_WIDTH, width)?;
    attrs.u32(u::NL80211_ATTR_CENTER_FREQ1, def.center_khz() / 1000)?;
    attrs.u32(u::NL80211_ATTR_CENTER_FREQ1_OFFSET, def.center_khz() % 1000)?;
    if let Some(second) = def.second_khz() {
        attrs.u32(u::NL80211_ATTR_CENTER_FREQ2, second / 1000)?;
    }
    if def.punctured() != 0 {
        attrs.u32(u::NL80211_ATTR_PUNCT_BITMAP, u32::from(def.punctured()))?;
    }
    Ok(())
}

/// Namespace-qualified notification destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Destination {
    /// Multicast in the original namespace.
    Multicast(Namespace, Multicast),
    /// Deliver only if the exact socket incarnation is still alive.
    Unicast(Socket),
}

/// Encoded event extent and routing identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Event {
    /// Committed generic netlink payload bytes.
    pub length: usize,
    /// Exact routing destination.
    pub destination: Destination,
}

/// Published per-link reply view.
#[derive(Clone, Copy, Debug)]
pub struct InterfaceLink {
    /// Explicit IEEE link ID.
    pub id: u8,
    /// Current link MAC.
    pub address: [u8; 6],
    /// Qualified current channel geometry.
    pub channel: Option<ChannelDef>,
    /// Current transmit power, mBm.
    pub power: Option<i32>,
}

/// Interface report from the actual native owners, not a second registry.
#[derive(Clone, Copy, Debug)]
pub struct Interface<'a> {
    /// Published inventory view.
    pub view: InterfaceView,
    /// Current netdev name (if a netdev exists).
    pub name: Option<&'a [u8]>,
    /// Current inventory generation for dump consistency.
    pub generation: u32,
    /// Four-address mode.
    pub four_addr: bool,
    /// Qualified radio mask.
    pub radio_mask: u32,
    /// Current SSID.
    pub ssid: Option<&'a [u8]>,
    /// Legacy channel, absent if not configured.
    pub channel: Option<ChannelDef>,
    /// Legacy transmit power, mBm.
    pub power: Option<i32>,
    /// Complete published MLD link set.
    pub links: &'a [InterfaceLink],
}

impl Interface<'_> {
    /// Encode a `NEW_INTERFACE` reply or configuration change.
    /// # Errors
    /// Unavailable name, inconsistent MLD link set, or insufficient output.
    pub fn encode(self, output: &mut [u8], align64: bool) -> Result<usize> {
        self.encode_as(u::NL80211_CMD_NEW_INTERFACE, output, align64)
    }

    /// Encode a native interface add/change/delete notification.
    /// # Errors
    /// Inconsistent interface identity or insufficient output.
    pub fn event(
        self,
        command: u8,
        namespace: Namespace,
        output: &mut [u8],
        align64: bool,
    ) -> Result<Event> {
        if !matches!(
            command,
            u::NL80211_CMD_NEW_INTERFACE
                | u::NL80211_CMD_DEL_INTERFACE
                | u::NL80211_CMD_SET_INTERFACE
        ) {
            return Err(Error::INVALID);
        }
        Ok(Event {
            length: self.encode_as(command, output, align64)?,
            destination: Destination::Multicast(namespace, Multicast::Config),
        })
    }

    fn encode_as(self, command: u8, output: &mut [u8], align64: bool) -> Result<usize> {
        let mut mask = 0u16;
        for link in self.links {
            if link.id >= 15 || mask & (1 << link.id) != 0 {
                return Err(Error::INVALID);
            }
            mask |= 1 << link.id;
        }
        if mask != self.view.valid_links || self.view.spec.ifindex.is_some() != self.name.is_some()
        {
            return Err(Error::INVALID);
        }
        message(output, command, |attrs| {
            if let Some(ifindex) = self.view.spec.ifindex {
                attrs.u32(u::NL80211_ATTR_IFINDEX, ifindex.get())?;
                attrs.string(u::NL80211_ATTR_IFNAME, self.name.unwrap_or_default())?;
            }
            attrs.u32(u::NL80211_ATTR_WIPHY, self.view.id.wiphy().index())?;
            attrs.u32(u::NL80211_ATTR_IFTYPE, u32::from(self.view.spec.role as u8))?;
            attrs.u64(
                u::NL80211_ATTR_WDEV,
                self.view.id.wire().get(),
                u::NL80211_ATTR_PAD,
                align64,
            )?;
            attrs.push(u::NL80211_ATTR_MAC, &self.view.spec.address)?;
            attrs.u32(u::NL80211_ATTR_GENERATION, self.generation)?;
            attrs.u8(u::NL80211_ATTR_4ADDR, u8::from(self.four_addr))?;
            attrs.u32(u::NL80211_ATTR_VIF_RADIO_MASK, self.radio_mask)?;
            if self.links.is_empty() {
                if let Some(def) = self.channel {
                    channel(attrs, def)?;
                }
                if let Some(power) = self.power {
                    attrs.push(u::NL80211_ATTR_WIPHY_TX_POWER_LEVEL, &power.to_ne_bytes())?;
                }
            }
            optional(attrs, u::NL80211_ATTR_SSID, self.ssid)?;
            if !self.links.is_empty() {
                attrs.nest(u::NL80211_ATTR_MLO_LINKS | NEST, |links| {
                    for link in self.links {
                        links.nest((u16::from(link.id) + 1) | NEST, |a| {
                            a.u8(u::NL80211_ATTR_MLO_LINK_ID, link.id)?;
                            a.push(u::NL80211_ATTR_MAC, &link.address)?;
                            if let Some(def) = link.channel {
                                channel(a, def)?;
                            }
                            if let Some(power) = link.power {
                                a.push(u::NL80211_ATTR_WIPHY_TX_POWER_LEVEL, &power.to_ne_bytes())?;
                            }
                            Ok(())
                        })?;
                    }
                    Ok(())
                })?;
            }
            Ok(())
        })
    }
}

/// Monotonic dump continuation. No cursor change occurs on short output.
/// An inventory generation change marks the multipart dump interrupted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Dump {
    generation: u32,
    after: Option<u64>,
    pending: Option<(u64, usize)>,
    section: usize,
}

impl Dump {
    /// Start a multipart dump against the current owner generation.
    #[must_use = "retain the original dump cursor"]
    pub const fn new(generation: u32) -> Self {
        Self {
            generation,
            after: None,
            pending: None,
            section: 0,
        }
    }
    /// Last completed non-reused object ID.
    #[must_use = "continue strictly after the last completed identity"]
    pub const fn after(self) -> Option<u64> {
        self.after
    }
    /// Original split object and section count, if a continuation is pending.
    #[must_use = "resume the exact split object"]
    pub const fn pending(self) -> Option<(u64, usize)> {
        self.pending
    }

    /// Next section of the current object.
    #[must_use = "resume a split object at the next section"]
    pub const fn section(self) -> usize {
        self.section
    }
    /// Whether the original generation changed.
    #[must_use = "mark the dump NLM_F_DUMP_INTR when inconsistent"]
    pub const fn interrupted(self, generation: u32) -> bool {
        self.generation != generation
    }
    /// Encode and commit exactly one item or section.
    /// # Errors
    /// Encoding failure or invalid cursor order.
    pub fn next(
        &mut self,
        id: u64,
        sections: usize,
        encode: impl FnOnce(usize) -> Result<usize>,
    ) -> Result<usize> {
        if self.pending.is_some_and(|p| p != (id, sections))
            || self.after.is_some_and(|after| id <= after)
            || sections == 0
            || self.section >= sections
        {
            return Err(Error::INVALID);
        }
        let length = encode(self.section)?;
        self.pending = Some((id, sections));
        self.section += 1;
        if self.section == sections {
            self.after = Some(id);
            self.pending = None;
            self.section = 0;
        }
        Ok(length)
    }
}

/// Qualified rate and channel views for wiphy capability dumps.
#[derive(Clone, Copy, Debug)]
pub struct Frequency {
    /// Center frequency kHz.
    pub khz: u32,
    /// Effective maximum TX power mBm.
    pub power: i32,
    /// Flag attribute IDs from the qualified regulatory profile.
    pub flags: &'static [u16],
    /// DFS state, if radar-controlled.
    pub dfs_state: Option<u32>,
    /// CAC time in milliseconds.
    pub cac_ms: Option<u32>,
}

/// Advertised bitrate.
#[derive(Clone, Copy, Debug)]
pub struct Rate {
    /// Rate in units of 100 kbit/s.
    pub rate: u32,
    /// Short preamble allowed.
    pub short_preamble: bool,
}

/// PHY capability bytes already qualified by the native hardware profile.
/// These are band/iftype attributes, not arbitrary top-level nl80211 messages.
#[derive(Clone, Copy, Debug)]
pub struct Capability<'a> {
    /// Attribute ID within the appropriate PHY capability namespace.
    pub kind: u16,
    /// Exact ABI bytes.
    pub bytes: &'a [u8],
}

/// Per-interface-role PHY profile.
#[derive(Clone, Copy, Debug)]
pub struct RolePhy<'a> {
    /// Role bitmask.
    pub roles: u16,
    /// Qualified HE/EHT and other per-role capabilities.
    pub capabilities: &'a [Capability<'a>],
}

/// Qualified radio band.
#[derive(Clone, Copy, Debug)]
pub struct Band<'a> {
    /// Exact nl80211 band index.
    pub index: u16,
    /// Qualified channel descriptions.
    pub frequencies: &'a [Frequency],
    /// Supported legacy rates.
    pub rates: &'a [Rate],
    /// Qualified HT/VHT capabilities.
    pub capabilities: &'a [Capability<'a>],
    /// HE/EHT per-role capabilities.
    pub roles: &'a [RolePhy<'a>],
}
fn roles(attrs: &mut Attributes<'_>, kind: u16, mask: u16) -> core::result::Result<(), WireError> {
    attrs.nest(kind, |a| {
        for bit in 1..16 {
            if mask & (1 << bit) != 0 {
                a.flag(bit)?;
            }
        }
        Ok(())
    })
}
fn combinations(
    attrs: &mut Attributes<'_>,
    list: &[Combination],
) -> core::result::Result<(), WireError> {
    attrs.nest(u::NL80211_ATTR_INTERFACE_COMBINATIONS, |all| {
        for (i, c) in list.iter().enumerate() {
            all.nest(
                u16::try_from(i + 1).map_err(|_| WireError::AttributeLength)?,
                |a| {
                    a.nest(u::NL80211_IFACE_COMB_LIMITS, |limits| {
                        for (i, l) in c.limits.as_slice().iter().enumerate() {
                            limits.nest(
                                u16::try_from(i + 1).map_err(|_| WireError::AttributeLength)?,
                                |entry| {
                                    entry.u32(u::NL80211_IFACE_LIMIT_MAX, u32::from(l.max))?;
                                    roles(entry, u::NL80211_IFACE_LIMIT_TYPES, l.roles)
                                },
                            )?;
                        }
                        Ok(())
                    })?;
                    a.u32(u::NL80211_IFACE_COMB_MAXNUM, u32::from(c.max_interfaces))?;
                    if c.beacon_infra_match {
                        a.flag(u::NL80211_IFACE_COMB_STA_AP_BI_MATCH)?;
                    }
                    a.u32(u::NL80211_IFACE_COMB_NUM_CHANNELS, c.max_channels)?;
                    if c.radar_widths != 0 {
                        a.u32(
                            u::NL80211_IFACE_COMB_RADAR_DETECT_WIDTHS,
                            u32::from(c.radar_widths),
                        )?;
                    }
                    if c.radar_regions != 0 {
                        a.u32(
                            u::NL80211_IFACE_COMB_RADAR_DETECT_REGIONS,
                            u32::from(c.radar_regions),
                        )?;
                    }
                    if c.beacon_min_gcd != 0 {
                        a.u32(u::NL80211_IFACE_COMB_BI_MIN_GCD, c.beacon_min_gcd)?;
                    }
                    Ok(())
                },
            )?;
        }
        Ok(())
    })
}
fn band(
    attrs: &mut Attributes<'_>,
    b: Band<'_>,
    frequencies: &[Frequency],
    first: bool,
) -> core::result::Result<(), WireError> {
    attrs.nest(b.index, |a| {
        if first {
            for c in b.capabilities {
                a.push(c.kind, c.bytes)?;
            }
            a.nest(u::NL80211_BAND_ATTR_RATES, |rates| {
                for (i, r) in b.rates.iter().enumerate() {
                    rates.nest(
                        u16::try_from(i).map_err(|_| WireError::AttributeLength)?,
                        |entry| {
                            entry.u32(u::NL80211_BITRATE_ATTR_RATE, r.rate)?;
                            if r.short_preamble {
                                entry.flag(u::NL80211_BITRATE_ATTR_2GHZ_SHORTPREAMBLE)?;
                            }
                            Ok(())
                        },
                    )?;
                }
                Ok(())
            })?;
            if !b.roles.is_empty() {
                a.nest(u::NL80211_BAND_ATTR_IFTYPE_DATA, |data| {
                    for (i, r) in b.roles.iter().enumerate() {
                        data.nest(
                            u16::try_from(i + 1).map_err(|_| WireError::AttributeLength)?,
                            |entry| {
                                roles(entry, u::NL80211_BAND_IFTYPE_ATTR_IFTYPES, r.roles)?;
                                for c in r.capabilities {
                                    entry.push(c.kind, c.bytes)?;
                                }
                                Ok(())
                            },
                        )?;
                    }
                    Ok(())
                })?;
            }
        }
        a.nest(u::NL80211_BAND_ATTR_FREQS, |freqs| {
            for (i, f) in frequencies.iter().enumerate() {
                freqs.nest(
                    u16::try_from(i + 1).map_err(|_| WireError::AttributeLength)?,
                    |entry| {
                        entry.u32(u::NL80211_FREQUENCY_ATTR_FREQ, f.khz / 1000)?;
                        entry.u32(u::NL80211_FREQUENCY_ATTR_OFFSET, f.khz % 1000)?;
                        for &flag in f.flags {
                            entry.flag(flag)?;
                        }
                        entry.push(
                            u::NL80211_FREQUENCY_ATTR_MAX_TX_POWER,
                            &f.power.to_ne_bytes(),
                        )?;
                        if let Some(state) = f.dfs_state {
                            entry.u32(u::NL80211_FREQUENCY_ATTR_DFS_STATE, state)?;
                        }
                        if let Some(ms) = f.cac_ms {
                            entry.u32(u::NL80211_FREQUENCY_ATTR_DFS_CAC_TIME, ms)?;
                        }
                        Ok(())
                    },
                )?;
            }
            Ok(())
        })
    })
}

/// Wiphy reply backed by the exact published profile and qualified frontend.
///
/// Split dumps emit identity on every record and one frequency per continuation,
/// so a large 6 GHz band never needs one large allocation.
#[derive(Debug)]
pub struct Wiphy<'a, P> {
    /// Wiphy identity.
    pub id: WiphyId,
    /// Published name.
    pub name: &'a [u8],
    /// Inventory generation.
    pub generation: u32,
    /// Actual published profile.
    pub profile: &'a P,
    /// Actual frontend limits.
    pub limits: Limits<'a>,
    /// Qualified bands.
    pub bands: &'a [Band<'a>],
}

impl<P: ProfileSource> Wiphy<'_, P> {
    /// Number of deterministic split records for this immutable snapshot.
    #[must_use = "retain the same section count throughout the dump"]
    pub fn sections(&self) -> usize {
        1 + self
            .bands
            .iter()
            .map(|b| b.frequencies.len().max(1))
            .sum::<usize>()
    }

    fn base(
        &self,
        attrs: &mut Attributes<'_>,
        policy: &impl Policy,
    ) -> core::result::Result<(), WireError> {
        let common = self.profile.common().ok_or(WireError::AttributeLength)?;
        attrs.u8(
            u::NL80211_ATTR_MAX_NUM_SCAN_SSIDS,
            u8::try_from(self.limits.scan_ssids).map_err(|_| WireError::AttributeLength)?,
        )?;
        attrs.u16(u::NL80211_ATTR_MAX_SCAN_IE_LEN, self.limits.scan_ie_bytes)?;
        attrs.words(u::NL80211_ATTR_CIPHER_SUITES, self.limits.ciphers)?;
        attrs.words(u::NL80211_ATTR_AKM_SUITES, self.limits.akms)?;
        roles(attrs, u::NL80211_ATTR_SUPPORTED_IFTYPES, common.roles)?;
        roles(
            attrs,
            u::NL80211_ATTR_SOFTWARE_IFTYPES,
            self.profile.software_roles(),
        )?;
        attrs.u32(u::NL80211_ATTR_FEATURE_FLAGS, common.features)?;
        let mut extended = [0u8; 32];
        for (target, word) in extended
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(common.extended)
        {
            target.copy_from_slice(&word.to_le_bytes());
        }
        attrs.push(u::NL80211_ATTR_EXT_FEATURES, &extended)?;
        if common.mlo_roles != 0 {
            attrs.flag(u::NL80211_ATTR_MLO_SUPPORT)?;
        }
        combinations(attrs, self.profile.combinations())?;
        attrs.nest(u::NL80211_ATTR_SUPPORTED_COMMANDS, |a| {
            let mut n = 1u16;
            for command in 1..=u8::MAX {
                if super::operations::implemented(command)
                    && policy.supports(Some(self.id), command)
                {
                    a.u32(n, u32::from(command))?;
                    n += 1;
                }
            }
            Ok(())
        })
    }

    /// Encode a single unsplit reply or a deterministic split section.
    /// # Errors
    /// Invalid section or insufficient output.
    pub fn encode(
        &self,
        section: Option<usize>,
        policy: &impl Policy,
        output: &mut [u8],
    ) -> Result<usize> {
        if section.is_some_and(|i| i >= self.sections()) {
            return Err(Error::INVALID);
        }
        message(output, u::NL80211_CMD_NEW_WIPHY, |attrs| {
            attrs.u32(u::NL80211_ATTR_WIPHY, self.id.index())?;
            attrs.string(u::NL80211_ATTR_WIPHY_NAME, self.name)?;
            attrs.u32(u::NL80211_ATTR_GENERATION, self.generation)?;
            if section.is_none() || section == Some(0) {
                self.base(attrs, policy)?;
            }
            match section {
                None => attrs.nest(u::NL80211_ATTR_WIPHY_BANDS, |bands| {
                    for &b in self.bands {
                        if b.index <= 1 {
                            band(bands, b, b.frequencies, true)?;
                        }
                    }
                    Ok(())
                })?,
                Some(i) if i > 0 => {
                    let mut index = i - 1;
                    for &b in self.bands {
                        let count = b.frequencies.len().max(1);
                        if index < count {
                            let frequencies =
                                b.frequencies.get(index..index + 1).unwrap_or_default();
                            attrs.nest(u::NL80211_ATTR_WIPHY_BANDS, |a| {
                                band(a, b, frequencies, index == 0)
                            })?;
                            break;
                        }
                        index -= count;
                    }
                }
                _ => (),
            }
            Ok(())
        })
    }
}

/// BSS association status supplied by the actual interface MLME/IBSS owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BssStatus {
    /// Authenticated but not associated.
    Authenticated,
    /// Associated legacy BSS or MLD link.
    Associated(Option<(u8, [u8; 6])>),
    /// Joined IBSS.
    Ibss,
}

/// One original BSS record as seen by this exact interface.
#[derive(Debug)]
pub struct ScanResult<'a> {
    /// Namespace-visible requesting interface.
    pub interface: InterfaceView,
    /// Current BSS cache generation.
    pub generation: u32,
    /// Retained advertisement frame views.
    pub bss: super::bss::View<'a>,
    /// Current monotonic time in milliseconds.
    pub now_ms: u64,
    /// Actual association status, if this interface owns the BSS.
    pub status: Option<BssStatus>,
    /// Actual allowed BSS usage bits.
    pub use_for: u32,
    /// Reasons the BSS may not be used.
    pub cannot_use: u64,
}

impl ScanResult<'_> {
    /// Encode one `GET_SCAN` multipart record.
    /// # Errors
    /// Foreign wiphy record or insufficient output.
    pub fn encode(&self, output: &mut [u8], align64: bool) -> Result<usize> {
        if self.bss.id.wiphy() != self.interface.id.wiphy() {
            return Err(Error::INVALID);
        }
        message(output, u::NL80211_CMD_NEW_SCAN_RESULTS, |a| {
            a.u32(u::NL80211_ATTR_GENERATION, self.generation)?;
            if let Some(ifindex) = self.interface.spec.ifindex {
                a.u32(u::NL80211_ATTR_IFINDEX, ifindex.get())?;
            }
            a.u64(
                u::NL80211_ATTR_WDEV,
                self.interface.id.wire().get(),
                u::NL80211_ATTR_PAD,
                align64,
            )?;
            a.nest(u::NL80211_ATTR_BSS, |b| {
                let obs = self.bss.preferred;
                let meta = self.bss.metadata;
                b.push(u::NL80211_BSS_BSSID, &obs.bssid)?;
                if self.bss.has_probe {
                    b.flag(u::NL80211_BSS_PRESP_DATA)?;
                }
                b.u64(
                    u::NL80211_BSS_TSF,
                    obs.timestamp,
                    u::NL80211_BSS_PAD,
                    align64,
                )?;
                if !obs.ies.is_empty() {
                    b.push(u::NL80211_BSS_INFORMATION_ELEMENTS, obs.ies)?;
                }
                if let Some(beacon) = self.bss.beacon {
                    b.u64(
                        u::NL80211_BSS_BEACON_TSF,
                        beacon.timestamp,
                        u::NL80211_BSS_PAD,
                        align64,
                    )?;
                    if !beacon.ies.is_empty() {
                        b.push(u::NL80211_BSS_BEACON_IES, beacon.ies)?;
                    }
                }
                if self.bss.interval_tu != 0 {
                    b.u16(u::NL80211_BSS_BEACON_INTERVAL, self.bss.interval_tu)?;
                }
                b.u16(u::NL80211_BSS_CAPABILITY, self.bss.capability)?;
                b.u32(u::NL80211_BSS_FREQUENCY, meta.frequency_khz / 1000)?;
                b.u32(u::NL80211_BSS_FREQUENCY_OFFSET, meta.frequency_khz % 1000)?;
                b.u32(
                    u::NL80211_BSS_SEEN_MS_AGO,
                    u32::try_from(self.now_ms.wrapping_sub(meta.seen_ms)).unwrap_or(u32::MAX),
                )?;
                if let Some(ns) = meta.boottime_ns {
                    b.u64(
                        u::NL80211_BSS_LAST_SEEN_BOOTTIME,
                        ns,
                        u::NL80211_BSS_PAD,
                        align64,
                    )?;
                }
                if meta.chain_dbm.iter().any(Option::is_some) {
                    b.nest(u::NL80211_BSS_CHAIN_SIGNAL, |c| {
                        for (i, dbm) in meta.chain_dbm.iter().enumerate() {
                            if let Some(dbm) = dbm {
                                c.push(
                                    u16::try_from(i).map_err(|_| WireError::AttributeLength)?,
                                    &dbm.to_ne_bytes(),
                                )?;
                            }
                        }
                        Ok(())
                    })?;
                }
                if let Some(signal) = meta.signal_mbm {
                    b.push(u::NL80211_BSS_SIGNAL_MBM, &signal.to_ne_bytes())?;
                }
                if let Some(status) = self.status {
                    let value = match status {
                        BssStatus::Authenticated => 0,
                        BssStatus::Associated(_) => 1,
                        BssStatus::Ibss => 2,
                    };
                    b.u32(u::NL80211_BSS_STATUS, value)?;
                    if let BssStatus::Associated(Some((id, mld))) = status {
                        b.u8(u::NL80211_BSS_MLO_LINK_ID, id)?;
                        b.push(u::NL80211_BSS_MLD_ADDR, &mld)?;
                    }
                }
                b.u32(u::NL80211_BSS_USE_FOR, self.use_for)?;
                if self.cannot_use != 0 {
                    b.u64(
                        u::NL80211_BSS_CANNOT_USE_REASONS,
                        self.cannot_use,
                        u::NL80211_BSS_PAD,
                        align64,
                    )?;
                }
                Ok(())
            })
        })
    }
}

/// Scan lifecycle event. Construct terminal events only from the original
/// scan owner's completion; the adapter retains the exact request metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScanEvent {
    /// Trigger accepted.
    Started,
    /// Original producer completed.
    Completed,
    /// Original producer aborted and fenced.
    Aborted,
}

/// Original accepted scan description for notifications.
#[derive(Clone, Copy, Debug)]
pub struct ScanInfo<'a> {
    /// Exact requesting interface view captured at acceptance.
    pub interface: InterfaceView,
    /// Original namespace.
    pub namespace: Namespace,
    /// Requested SSIDs.
    pub ssids: &'a [&'a [u8]],
    /// Qualified requested frequencies, kHz.
    pub frequencies: &'a [u32],
    /// Original extra IE stream.
    pub ies: &'a [u8],
    /// Scan flags.
    pub flags: u32,
}
impl ScanInfo<'_> {
    /// Encode a scan lifecycle notification.
    /// # Errors
    /// Insufficient output.
    pub fn event(self, kind: ScanEvent, output: &mut [u8], align64: bool) -> Result<Event> {
        let command = match kind {
            ScanEvent::Started => u::NL80211_CMD_TRIGGER_SCAN,
            ScanEvent::Completed => u::NL80211_CMD_NEW_SCAN_RESULTS,
            ScanEvent::Aborted => u::NL80211_CMD_SCAN_ABORTED,
        };
        let length = message(output, command, |a| {
            identity(a, self.interface, align64)?;
            if !self.ssids.is_empty() {
                a.nest(u::NL80211_ATTR_SCAN_SSIDS, |list| {
                    for (i, ssid) in self.ssids.iter().enumerate() {
                        list.push(
                            u16::try_from(i + 1).map_err(|_| WireError::AttributeLength)?,
                            ssid,
                        )?;
                    }
                    Ok(())
                })?;
            }
            if !self.frequencies.is_empty() {
                let khz = self.frequencies.iter().any(|f| f % 1000 != 0);
                let kind = if khz {
                    u::NL80211_ATTR_SCAN_FREQ_KHZ
                } else {
                    u::NL80211_ATTR_SCAN_FREQUENCIES
                };
                a.nest(kind, |list| {
                    for (i, &frequency) in self.frequencies.iter().enumerate() {
                        list.u32(
                            u16::try_from(i + 1).map_err(|_| WireError::AttributeLength)?,
                            if khz { frequency } else { frequency / 1000 },
                        )?;
                    }
                    Ok(())
                })?;
            }
            if !self.ies.is_empty() {
                a.push(u::NL80211_ATTR_IE, self.ies)?;
            }
            if self.flags != 0 {
                a.u32(u::NL80211_ATTR_SCAN_FLAGS, self.flags)?;
            }
            Ok(())
        })?;
        Ok(Event {
            length,
            destination: Destination::Multicast(self.namespace, Multicast::Scan),
        })
    }
}

/// Captured MLME interface and original namespace.
#[derive(Clone, Copy, Debug)]
pub struct Mlme {
    /// Exact published wiphy.
    pub wiphy: WiphyId,
    /// Original nonzero interface index.
    pub ifindex: NonZeroU32,
    /// Original namespace.
    pub namespace: Namespace,
}

/// Frame subtype reported to userspace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MlmeFrame {
    /// Authentication.
    Authentication,
    /// Association or reassociation.
    Association,
    /// Deauthentication.
    Deauthentication,
    /// Disassociation.
    Disassociation,
}
impl MlmeFrame {
    const fn command(self) -> u8 {
        match self {
            Self::Authentication => u::NL80211_CMD_AUTHENTICATE,
            Self::Association => u::NL80211_CMD_ASSOCIATE,
            Self::Deauthentication => u::NL80211_CMD_DEAUTHENTICATE,
            Self::Disassociation => u::NL80211_CMD_DISASSOCIATE,
        }
    }
}

/// Combined connection outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectStatus {
    /// Exact IEEE status (zero means success).
    Status(u16),
    /// Timeout with original nl80211 timeout reason.
    Timeout(u32),
}

/// Actual per-link connection result.
#[derive(Clone, Copy, Debug)]
pub struct ConnectedLink {
    /// IEEE link identifier.
    pub id: u8,
    /// Local link MAC.
    pub address: Option<[u8; 6]>,
    /// AP link BSSID.
    pub bssid: Option<[u8; 6]>,
    /// Exact per-link status.
    pub status: u16,
}

/// Combined connection notification retaining original association IEs.
#[derive(Clone, Copy, Debug)]
pub struct Connection<'a> {
    /// AP/MLD address, absent on failure without a selected peer.
    pub peer: Option<[u8; 6]>,
    /// Connection outcome.
    pub status: ConnectStatus,
    /// Request information elements.
    pub request_ies: Option<&'a [u8]>,
    /// Response information elements.
    pub response_ies: Option<&'a [u8]>,
    /// Actual per-link results for MLO.
    pub links: &'a [ConnectedLink],
    /// Firmware performed a roam rather than a new connection.
    pub roam: bool,
}

/// External auth exchange request from the original MLME owner.
#[derive(Clone, Copy, Debug)]
pub struct ExternalAuth<'a> {
    /// Original userspace socket owner.
    pub socket: Socket,
    /// Start (0) or abort (1).
    pub action: u32,
    /// Peer BSSID or AP MLD address.
    pub bssid: [u8; 6],
    /// Exact network name.
    pub ssid: &'a [u8],
    /// Qualified AKM suite.
    pub akm: u32,
}

impl Mlme {
    fn event(
        self,
        command: u8,
        output: &mut [u8],
        fill: impl FnOnce(&mut Attributes<'_>) -> core::result::Result<(), WireError>,
    ) -> Result<Event> {
        let length = message(output, command, |a| {
            netdev(a, self.wiphy, self.ifindex)?;
            fill(a)
        })?;
        Ok(Event {
            length,
            destination: Destination::Multicast(self.namespace, Multicast::Mlme),
        })
    }

    /// Report a received management frame and optional request IEs.
    /// # Errors
    /// Insufficient output.
    pub fn frame(
        self,
        kind: MlmeFrame,
        frame: &[u8],
        request_ies: Option<&[u8]>,
        output: &mut [u8],
    ) -> Result<Event> {
        self.event(kind.command(), output, |a| {
            a.push(u::NL80211_ATTR_FRAME, frame)?;
            optional(a, u::NL80211_ATTR_REQ_IE, request_ies)
        })
    }

    /// Report an exact split authentication/association timeout.
    /// # Errors
    /// Invalid timeout phase or insufficient output.
    pub fn timeout(self, kind: MlmeFrame, peer: [u8; 6], output: &mut [u8]) -> Result<Event> {
        if !matches!(kind, MlmeFrame::Authentication | MlmeFrame::Association) {
            return Err(Error::INVALID);
        }
        self.event(kind.command(), output, |a| {
            a.push(u::NL80211_ATTR_MAC, &peer)?;
            a.flag(u::NL80211_ATTR_TIMED_OUT)
        })
    }

    /// Report a combined connection result or roam.
    /// # Errors
    /// Duplicate/reserved link ID or insufficient output.
    pub fn connection(self, result: Connection<'_>, output: &mut [u8]) -> Result<Event> {
        let mut mask = 0u16;
        for l in result.links {
            if l.id >= 15 || mask & (1 << l.id) != 0 {
                return Err(Error::INVALID);
            }
            mask |= 1 << l.id;
        }
        if result.roam && (result.status != ConnectStatus::Status(0) || result.peer.is_none()) {
            return Err(Error::INVALID);
        }
        self.event(
            if result.roam {
                u::NL80211_CMD_ROAM
            } else {
                u::NL80211_CMD_CONNECT
            },
            output,
            |a| {
                if let Some(peer) = result.peer {
                    a.push(u::NL80211_ATTR_MAC, &peer)?;
                }
                if !result.roam {
                    let status = match result.status {
                        ConnectStatus::Status(code) => code,
                        ConnectStatus::Timeout(_) => 1,
                    };
                    a.u16(u::NL80211_ATTR_STATUS_CODE, status)?;
                    if let ConnectStatus::Timeout(reason) = result.status {
                        a.flag(u::NL80211_ATTR_TIMED_OUT)?;
                        a.u32(u::NL80211_ATTR_TIMEOUT_REASON, reason)?;
                    }
                }
                optional(a, u::NL80211_ATTR_REQ_IE, result.request_ies)?;
                optional(a, u::NL80211_ATTR_RESP_IE, result.response_ies)?;
                if !result.links.is_empty() {
                    a.nest(u::NL80211_ATTR_MLO_LINKS | NEST, |list| {
                        for (i, l) in result.links.iter().enumerate() {
                            list.nest(
                                u16::try_from(i + 1).map_err(|_| WireError::AttributeLength)?
                                    | NEST,
                                |a| {
                                    a.u8(u::NL80211_ATTR_MLO_LINK_ID, l.id)?;
                                    if let Some(address) = l.address {
                                        a.push(u::NL80211_ATTR_MAC, &address)?;
                                    }
                                    if let Some(bssid) = l.bssid {
                                        a.push(u::NL80211_ATTR_BSSID, &bssid)?;
                                    }
                                    a.u16(u::NL80211_ATTR_STATUS_CODE, l.status)
                                },
                            )?;
                        }
                        Ok(())
                    })?;
                }
                Ok(())
            },
        )
    }

    /// Report terminal disconnect after exact owner retirement.
    /// # Errors
    /// Insufficient output.
    pub fn disconnected(
        self,
        reason: u16,
        from_ap: bool,
        ies: Option<&[u8]>,
        output: &mut [u8],
    ) -> Result<Event> {
        self.event(u::NL80211_CMD_DISCONNECT, output, |a| {
            if reason != 0 {
                a.u16(u::NL80211_ATTR_REASON_CODE, reason)?;
            }
            if from_ap {
                a.flag(u::NL80211_ATTR_DISCONNECTED_BY_AP)?;
            }
            optional(a, u::NL80211_ATTR_IE, ies)
        })
    }

    /// Report controlled port authorization after hardware acknowledgement.
    /// # Errors
    /// Insufficient output.
    pub fn authorized(self, peer: [u8; 6], output: &mut [u8]) -> Result<Event> {
        self.event(u::NL80211_CMD_PORT_AUTHORIZED, output, |a| {
            a.push(u::NL80211_ATTR_MAC, &peer)
        })
    }

    /// Request external auth from the original live socket, never a new
    /// socket reusing the numeric port ID.
    /// # Errors
    /// Foreign namespace or insufficient output.
    pub fn external_auth(self, request: ExternalAuth<'_>, output: &mut [u8]) -> Result<Event> {
        if request.socket.namespace != self.namespace || request.action > 1 {
            return Err(Error::INVALID);
        }
        let length = message(output, u::NL80211_CMD_EXTERNAL_AUTH, |a| {
            netdev(a, self.wiphy, self.ifindex)?;
            a.u32(u::NL80211_ATTR_EXTERNAL_AUTH_ACTION, request.action)?;
            a.push(u::NL80211_ATTR_BSSID, &request.bssid)?;
            a.push(u::NL80211_ATTR_SSID, request.ssid)?;
            a.u32(u::NL80211_ATTR_AKM_SUITES, request.akm)
        })?;
        Ok(Event {
            length,
            destination: Destination::Unicast(request.socket),
        })
    }

    /// Report actual AP station creation/deletion.
    /// # Errors
    /// Insufficient output.
    pub fn peer(self, added: bool, peer: [u8; 6], output: &mut [u8]) -> Result<Event> {
        self.event(
            if added {
                u::NL80211_CMD_NEW_STATION
            } else {
                u::NL80211_CMD_DEL_STATION
            },
            output,
            |a| a.push(u::NL80211_ATTR_MAC, &peer),
        )
    }

    /// Report actual channel switch or its announcement.
    /// # Errors
    /// Invalid channel or insufficient output.
    pub fn channel_switch(
        self,
        link: LinkTarget,
        def: ChannelDef,
        count: Option<u8>,
        output: &mut [u8],
    ) -> Result<Event> {
        let command = if count.is_some() {
            u::NL80211_CMD_CH_SWITCH_STARTED_NOTIFY
        } else {
            u::NL80211_CMD_CH_SWITCH_NOTIFY
        };
        self.event(command, output, |a| {
            channel(a, def)?;
            if let Some(id) = link.number() {
                a.u8(u::NL80211_ATTR_MLO_LINK_ID, id)?;
            }
            if let Some(count) = count {
                a.u32(u::NL80211_ATTR_CH_SWITCH_COUNT, u32::from(count))?;
            }
            Ok(())
        })
    }
}

/// Regulatory notification from the regulatory owner after policy replacement.
#[derive(Clone, Copy, Debug)]
pub struct RegChange {
    /// Initiator enum value.
    pub initiator: u8,
    /// Regulatory domain type.
    pub kind: u8,
    /// Effective country.
    pub alpha2: Option<[u8; 2]>,
    /// Actual DFS region.
    pub dfs_region: u8,
    /// Wiphy index for a per-wiphy change.
    pub wiphy: Option<WiphyId>,
}

impl RegChange {
    /// Encode regulatory change notification.
    /// # Errors
    /// Insufficient output.
    pub fn event(self, namespace: Namespace, output: &mut [u8]) -> Result<Event> {
        let command = if self.wiphy.is_some() {
            u::NL80211_CMD_WIPHY_REG_CHANGE
        } else {
            u::NL80211_CMD_REG_CHANGE
        };
        let length = message(output, command, |a| {
            a.u8(u::NL80211_ATTR_REG_INITIATOR, self.initiator)?;
            a.u8(u::NL80211_ATTR_REG_TYPE, self.kind)?;
            if let Some(alpha2) = self.alpha2 {
                a.push(u::NL80211_ATTR_REG_ALPHA2, &alpha2)?;
            }
            a.u8(u::NL80211_ATTR_DFS_REGION, self.dfs_region)?;
            if let Some(wiphy) = self.wiphy {
                a.u32(u::NL80211_ATTR_WIPHY, wiphy.index())?;
            }
            Ok(())
        })?;
        Ok(Event {
            length,
            destination: Destination::Multicast(namespace, Multicast::Regulatory),
        })
    }
}

/// Snapshot returned by the real key owner. Never exposes key material.
#[derive(Clone, Copy, Debug)]
pub struct KeyState<'a> {
    /// Request target.
    pub interface: InterfaceView,
    /// Original key index.
    pub index: u8,
    /// Optional original peer selector.
    pub peer: Option<[u8; 6]>,
    /// Actual cipher or absent when unavailable.
    pub cipher: Option<u32>,
    /// Actual sequence in original suite-specific byte order.
    pub sequence: Option<&'a [u8]>,
}

impl KeyState<'_> {
    /// Encode the legacy and nested sequence/cipher reply attributes.
    /// # Errors
    /// Insufficient output.
    pub fn encode(self, output: &mut [u8], align64: bool) -> Result<usize> {
        message(output, u::NL80211_CMD_NEW_KEY, |a| {
            if let Some(ifindex) = self.interface.spec.ifindex {
                a.u32(u::NL80211_ATTR_IFINDEX, ifindex.get())?;
            }
            a.u64(
                u::NL80211_ATTR_WDEV,
                self.interface.id.wire().get(),
                u::NL80211_ATTR_PAD,
                align64,
            )?;
            a.u8(u::NL80211_ATTR_KEY_IDX, self.index)?;
            if let Some(peer) = self.peer {
                a.push(u::NL80211_ATTR_MAC, &peer)?;
            }
            optional(a, u::NL80211_ATTR_KEY_SEQ, self.sequence)?;
            if let Some(cipher) = self.cipher {
                a.u32(u::NL80211_ATTR_KEY_CIPHER, cipher)?;
            }
            a.nest(u::NL80211_ATTR_KEY, |key| {
                optional(key, u::NL80211_KEY_SEQ, self.sequence)?;
                if let Some(cipher) = self.cipher {
                    key.u32(u::NL80211_KEY_CIPHER, cipher)?;
                }
                key.u8(u::NL80211_KEY_IDX, self.index)
            })
        })
    }
}

/// Encode the native protocol capability reply (split wiphy dumps).
/// # Errors
/// Insufficient output.
pub fn protocol_features(output: &mut [u8]) -> Result<usize> {
    message(output, u::NL80211_CMD_GET_PROTOCOL_FEATURES, |a| {
        a.u32(u::NL80211_ATTR_PROTOCOL_FEATURES, 1)
    })
}

/// Effective regulatory rule, expressed in original nl80211 units and flags.
#[derive(Clone, Copy, Debug)]
pub struct RegRule {
    /// Exact qualified regulatory restrictions in Linux flag format.
    pub flags: u32,
    /// Lower occupied frequency in kHz.
    pub start_khz: u32,
    /// Upper occupied frequency in kHz.
    pub end_khz: u32,
    /// Maximum bandwidth in kHz.
    pub bandwidth_khz: u32,
    /// Maximum antenna gain in mBi.
    pub gain_mbi: u32,
    /// Maximum EIRP in mBm.
    pub eirp_mbm: u32,
    /// DFS CAC duration, in milliseconds.
    pub cac_ms: u32,
}

/// Current domain snapshot from the real regulatory authority.
#[derive(Clone, Copy, Debug)]
pub struct RegDomain<'a> {
    /// Original two-character country code.
    pub alpha2: [u8; 2],
    /// DFS region.
    pub dfs_region: u8,
    /// Qualified rules in authoritative order.
    pub rules: &'a [RegRule],
    /// Per-wiphy domain, if present.
    pub wiphy: Option<WiphyId>,
    /// Whether this radio is self-managed.
    pub self_managed: bool,
}
impl RegDomain<'_> {
    /// Encode current regulatory rules for `GET_REG`.
    /// # Errors
    /// Insufficient output or invalid rule count.
    pub fn encode(self, output: &mut [u8]) -> Result<usize> {
        message(output, u::NL80211_CMD_GET_REG, |a| {
            a.push(u::NL80211_ATTR_REG_ALPHA2, &self.alpha2)?;
            if self.dfs_region != 0 {
                a.u8(u::NL80211_ATTR_DFS_REGION, self.dfs_region)?;
            }
            if let Some(wiphy) = self.wiphy {
                a.u32(u::NL80211_ATTR_WIPHY, wiphy.index())?;
            }
            if self.self_managed {
                a.flag(u::NL80211_ATTR_WIPHY_SELF_MANAGED_REG)?;
            }
            a.nest(u::NL80211_ATTR_REG_RULES, |list| {
                for (i, rule) in self.rules.iter().enumerate() {
                    list.nest(
                        u16::try_from(i + 1).map_err(|_| WireError::AttributeLength)?,
                        |entry| {
                            entry.u32(u::NL80211_ATTR_REG_RULE_FLAGS, rule.flags)?;
                            entry.u32(u::NL80211_ATTR_FREQ_RANGE_START, rule.start_khz)?;
                            entry.u32(u::NL80211_ATTR_FREQ_RANGE_END, rule.end_khz)?;
                            entry.u32(u::NL80211_ATTR_FREQ_RANGE_MAX_BW, rule.bandwidth_khz)?;
                            entry.u32(u::NL80211_ATTR_POWER_RULE_MAX_ANT_GAIN, rule.gain_mbi)?;
                            entry.u32(u::NL80211_ATTR_POWER_RULE_MAX_EIRP, rule.eirp_mbm)?;
                            entry.u32(u::NL80211_ATTR_DFS_CAC_TIME, rule.cac_ms)
                        },
                    )?;
                }
                Ok(())
            })
        })
    }
}

/// Firmware/host-qualified station measurements. Each field is omitted if
/// the actual peer owner does not provide it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Counters {
    /// Received data octets.
    pub rx_bytes: Option<u64>,
    /// Transmitted data octets.
    pub tx_bytes: Option<u64>,
    /// Received packets.
    pub rx_packets: Option<u32>,
    /// Transmitted packets.
    pub tx_packets: Option<u32>,
    /// Transmit retries.
    pub tx_retries: Option<u32>,
    /// Failed transmissions.
    pub tx_failed: Option<u32>,
    /// Other receive drops.
    pub rx_dropped: Option<u64>,
    /// Receive airtime in microseconds.
    pub rx_duration: Option<u64>,
    /// Transmit airtime in microseconds.
    pub tx_duration: Option<u64>,
}

/// Actual current rate information from a qualified peer/link owner.
#[derive(Clone, Copy, Debug)]
pub struct LinkRate<'a> {
    /// Measured rate in 100-kbit/s units.
    pub bitrate: Option<u32>,
    /// PHY-specific UAPI rate fields.
    pub fields: &'a [Capability<'a>],
}

fn rate(
    attrs: &mut Attributes<'_>,
    kind: u16,
    rate: LinkRate<'_>,
) -> core::result::Result<(), WireError> {
    attrs.nest(kind, |a| {
        if let Some(bitrate) = rate.bitrate {
            a.u32(u::NL80211_RATE_INFO_BITRATE32, bitrate)?;
            if let Ok(short) = u16::try_from(bitrate) {
                a.u16(u::NL80211_RATE_INFO_BITRATE, short)?;
            }
        }
        for f in rate.fields {
            a.push(f.kind, f.bytes)?;
        }
        Ok(())
    })
}

fn counters(
    attrs: &mut Attributes<'_>,
    c: Counters,
    align64: bool,
) -> core::result::Result<(), WireError> {
    for (small, large, value) in [
        (
            u::NL80211_STA_INFO_RX_BYTES,
            u::NL80211_STA_INFO_RX_BYTES64,
            c.rx_bytes,
        ),
        (
            u::NL80211_STA_INFO_TX_BYTES,
            u::NL80211_STA_INFO_TX_BYTES64,
            c.tx_bytes,
        ),
    ] {
        if let Some(value) = value {
            let bytes = value.to_le_bytes();
            let low = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            attrs.u32(small, low)?;
            attrs.u64(large, value, u::NL80211_STA_INFO_PAD, align64)?;
        }
    }
    for (kind, value) in [
        (u::NL80211_STA_INFO_RX_PACKETS, c.rx_packets),
        (u::NL80211_STA_INFO_TX_PACKETS, c.tx_packets),
        (u::NL80211_STA_INFO_TX_RETRIES, c.tx_retries),
        (u::NL80211_STA_INFO_TX_FAILED, c.tx_failed),
    ] {
        if let Some(value) = value {
            attrs.u32(kind, value)?;
        }
    }
    for (kind, value) in [
        (u::NL80211_STA_INFO_RX_DROP_MISC, c.rx_dropped),
        (u::NL80211_STA_INFO_RX_DURATION, c.rx_duration),
        (u::NL80211_STA_INFO_TX_DURATION, c.tx_duration),
    ] {
        if let Some(value) = value {
            attrs.u64(kind, value, u::NL80211_STA_INFO_PAD, align64)?;
        }
    }
    Ok(())
}

/// Peer state sampled from the actual registered peer owner.
#[derive(Clone, Copy, Debug, Default)]
pub struct StationInfo<'a> {
    /// Time since last activity in milliseconds.
    pub inactive_ms: Option<u32>,
    /// Connected time in seconds.
    pub connected_seconds: Option<u32>,
    /// Signal in dBm.
    pub signal_dbm: Option<i8>,
    /// Average signal in dBm.
    pub signal_avg_dbm: Option<i8>,
    /// Actual valid flag mask and set values.
    pub flags: Option<(u32, u32)>,
    /// Counters with explicit validity.
    pub counters: Counters,
    /// Last TX rate, when available.
    pub tx_rate: Option<LinkRate<'a>>,
    /// Last RX rate, when available.
    pub rx_rate: Option<LinkRate<'a>>,
}

impl StationInfo<'_> {
    fn write(self, a: &mut Attributes<'_>, align64: bool) -> core::result::Result<(), WireError> {
        for (kind, value) in [
            (u::NL80211_STA_INFO_INACTIVE_TIME, self.inactive_ms),
            (u::NL80211_STA_INFO_CONNECTED_TIME, self.connected_seconds),
        ] {
            if let Some(value) = value {
                a.u32(kind, value)?;
            }
        }
        for (kind, value) in [
            (u::NL80211_STA_INFO_SIGNAL, self.signal_dbm),
            (u::NL80211_STA_INFO_SIGNAL_AVG, self.signal_avg_dbm),
        ] {
            if let Some(value) = value {
                a.push(kind, &value.to_ne_bytes())?;
            }
        }
        if let Some((mask, set)) = self.flags {
            let mut bytes = [0; 8];
            bytes[..4].copy_from_slice(&mask.to_ne_bytes());
            bytes[4..].copy_from_slice(&(set & mask).to_ne_bytes());
            a.push(u::NL80211_STA_INFO_STA_FLAGS, &bytes)?;
        }
        counters(a, self.counters, align64)?;
        if let Some(tx) = self.tx_rate {
            rate(a, u::NL80211_STA_INFO_TX_BITRATE, tx)?;
        }
        if let Some(rx) = self.rx_rate {
            rate(a, u::NL80211_STA_INFO_RX_BITRATE, rx)?;
        }
        Ok(())
    }
}

/// One station reply and optional station-added/removed event.
#[derive(Clone, Copy, Debug)]
pub struct Station<'a> {
    /// Actual netdev interface.
    pub interface: InterfaceView,
    /// Original peer MAC address.
    pub peer: [u8; 6],
    /// Station-list generation.
    pub generation: u32,
    /// Peer measurements.
    pub info: StationInfo<'a>,
}
impl Station<'_> {
    /// Encode a station record or a station deletion.
    /// # Errors
    /// Insufficient output.
    pub fn encode(self, deleted: bool, output: &mut [u8], align64: bool) -> Result<usize> {
        message(
            output,
            if deleted {
                u::NL80211_CMD_DEL_STATION
            } else {
                u::NL80211_CMD_NEW_STATION
            },
            |a| {
                if let Some(ifindex) = self.interface.spec.ifindex {
                    a.u32(u::NL80211_ATTR_IFINDEX, ifindex.get())?;
                }
                a.u64(
                    u::NL80211_ATTR_WDEV,
                    self.interface.id.wire().get(),
                    u::NL80211_ATTR_PAD,
                    align64,
                )?;
                a.push(u::NL80211_ATTR_MAC, &self.peer)?;
                a.u32(u::NL80211_ATTR_GENERATION, self.generation)?;
                a.nest(u::NL80211_ATTR_STA_INFO, |a| self.info.write(a, align64))
            },
        )
    }
}

/// Actual power-save setting, not a requested but unacknowledged state.
/// # Errors
/// Missing netdev or insufficient output.
pub fn power_save(interface: InterfaceView, enabled: bool, output: &mut [u8]) -> Result<usize> {
    interface.spec.ifindex.ok_or(Error::NO_DEVICE)?;
    message(output, u::NL80211_CMD_GET_POWER_SAVE, |a| {
        a.u32(u::NL80211_ATTR_PS_STATE, u32::from(enabled))
    })
}
