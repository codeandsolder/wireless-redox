// SPDX-License-Identifier: GPL-2.0-only
//! Native reply and multicast payload encoders. Transport owns outer headers,
//! destination namespace, sequence number and multipart flags.
use super::{Error, Limits, Policy, Result, Socket};
use crate::{
    inventory::{InterfaceView, Namespace, ProfileSource, WiphyId},
    nl80211::{Attributes, Error as WireError, Multicast, uapi as u},
    regulatory::{ChannelDef, ChannelStatus, DfsState, PowerClass, Restrictions, Width},
};
use core::num::NonZeroU32;

mod control_port;
pub use control_port::{ControlRx, ControlStatus};

mod dfs;
pub use dfs::{RadarEvent, RadarNotice};

mod management;
pub use management::{
    BeaconRx, ManagementRx, ManagementStatus, UnexpectedFrame, UnexpectedKind, frame_cookie,
};

mod mlme;
pub use mlme::{
    ConnectStatus, ConnectedLink, Connection, ConnectionOutcome, ExternalAuth, Fils, FrameEvent,
    Mlme, MlmeFrame,
};

mod station_rate;
pub use station_rate::{with_he_mcs_gi, with_observed_rate};

mod regulatory;
pub use regulatory::{
    RegBandwidth, RegChange, RegChangeCommand, RegDevice, RegDomain, RegInitiator, RegReply,
    RegRule, RegScope,
};

const NEST: u16 = 1 << 15;

impl From<WireError> for Error {
    fn from(error: WireError) -> Self {
        match error {
            WireError::Payload => Self::PROTOCOL,
            WireError::ShortOutput | WireError::AttributeLength => Self::MESSAGE_SIZE,
        }
    }
}

/// Typed output buffer and absolute outer netlink record position.
///
/// The transport supplies the start of the outer netlink header in the
/// actual skb (zero for a standalone reply), not the start of its scratch
/// buffer. Align64 follows the target's netlink alignment requirement.
pub struct Encoding<'a> {
    output: &'a mut [u8],
    message_start: usize,
    align64: bool,
}

impl core::fmt::Debug for Encoding<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Encoding")
            .field("capacity", &self.output.len())
            .field("message_start", &self.message_start)
            .field("align64", &self.align64)
            .finish()
    }
}

impl<'a> Encoding<'a> {
    /// Bind one private reply buffer to its actual destination position.
    #[must_use = "use the actual transport-relative encoding location"]
    pub const fn new(output: &'a mut [u8], message_start: usize, align64: bool) -> Self {
        Self {
            output,
            message_start,
            align64,
        }
    }

    const fn reborrow(&mut self) -> Encoding<'_> {
        Encoding::new(self.output, self.message_start, self.align64)
    }
}

fn message(
    output: Encoding<'_>,
    command: u8,
    fill: impl FnOnce(&mut Attributes<'_>) -> core::result::Result<(), WireError>,
) -> Result<usize> {
    let Encoding {
        output,
        message_start,
        ..
    } = output;
    if message_start % 4 != 0 {
        return Err(Error::INVALID);
    }
    let base = message_start.checked_add(20).ok_or(Error::MESSAGE_SIZE)?;
    let (header, bytes) = output
        .split_first_chunk_mut::<4>()
        .ok_or(Error::MESSAGE_SIZE)?;
    base.checked_add(bytes.len()).ok_or(Error::MESSAGE_SIZE)?;
    let mut attrs = Attributes::at(bytes, base);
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
    let offset = def.center_khz() % 1000;
    if offset != 0 {
        attrs.u32(u::NL80211_ATTR_CENTER_FREQ1_OFFSET, offset)?;
    }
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
    /// Regulatory multicast to every network namespace, as the original
    /// nl80211 all-netns change notification.
    AllNamespaces(Multicast),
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
    pub fn encode(self, output: Encoding<'_>) -> Result<usize> {
        self.encode_as(u::NL80211_CMD_NEW_INTERFACE, output)
    }

    /// Encode a native interface add/change/delete notification.
    /// # Errors
    /// Inconsistent interface identity or insufficient output.
    pub fn event(self, command: u8, namespace: Namespace, output: Encoding<'_>) -> Result<Event> {
        if !matches!(
            command,
            u::NL80211_CMD_NEW_INTERFACE
                | u::NL80211_CMD_DEL_INTERFACE
                | u::NL80211_CMD_SET_INTERFACE
        ) {
            return Err(Error::INVALID);
        }
        Ok(Event {
            length: self.encode_as(command, output)?,
            destination: Destination::Multicast(namespace, Multicast::Config),
        })
    }

    fn encode_as(self, command: u8, output: Encoding<'_>) -> Result<usize> {
        let align64 = output.align64;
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
    /// Encode and append exactly one record, then advance the cursor.
    /// The transport append must commit all bytes or none. A failed
    /// encoder or outer skb append leaves the original cursor unchanged.
    ///
    /// # Errors
    /// Invalid continuation, encoding failure, invalid extent, or append
    /// failure. The private scratch bytes may be overwritten.
    pub fn next(
        &mut self,
        id: u64,
        sections: usize,
        mut output: Encoding<'_>,
        encode: impl FnOnce(usize, Encoding<'_>) -> Result<usize>,
        append: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<usize> {
        if self.pending.is_some_and(|p| p != (id, sections))
            || self.after.is_some_and(|after| id <= after)
            || sections == 0
            || self.section >= sections
        {
            return Err(Error::INVALID);
        }
        let length = encode(self.section, output.reborrow())?;
        if length < 4 || length % 4 != 0 {
            return Err(Error::MESSAGE_SIZE);
        }
        append(output.output.get(..length).ok_or(Error::MESSAGE_SIZE)?)?;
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

/// Inline set of flag-valued frequency attributes.
///
/// Value-bearing
/// attributes cannot enter this set; they have typed fields in Frequency.
/// This permits a real per-channel regulatory view without leaking a
/// static allocation or storing a reference into its own owner.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FrequencyFlags(u64);

impl FrequencyFlags {
    /// Channel is disabled.
    pub const DISABLED: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_DISABLED);
    /// Initiating radiation is prohibited.
    pub const NO_IR: Self = Self((1 << u::NL80211_FREQUENCY_ATTR_NO_IR) | (1 << 4));
    /// Radar detection is required.
    pub const RADAR: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_RADAR);
    /// No lower HT40 extension.
    pub const NO_HT40_MINUS: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_NO_HT40_MINUS);
    /// No upper HT40 extension.
    pub const NO_HT40_PLUS: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_NO_HT40_PLUS);
    /// No 80 MHz operation.
    pub const NO_80: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_NO_80MHZ);
    /// No 160 MHz operation.
    pub const NO_160: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_NO_160MHZ);
    /// Indoor operation only.
    pub const INDOOR_ONLY: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_INDOOR_ONLY);
    /// Concurrent initiating radiation permitted.
    pub const IR_CONCURRENT: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_IR_CONCURRENT);
    /// No 20 MHz operation.
    pub const NO_20: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_NO_20MHZ);
    /// No 10 MHz operation.
    pub const NO_10: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_NO_10MHZ);
    /// HE prohibited.
    pub const NO_HE: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_NO_HE);
    /// Supported S1G widths.
    pub const MHZ1: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_1MHZ);
    /// Supported S1G widths.
    pub const MHZ2: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_2MHZ);
    /// Supported S1G widths.
    pub const MHZ4: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_4MHZ);
    /// Supported S1G widths.
    pub const MHZ8: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_8MHZ);
    /// Supported S1G widths.
    pub const MHZ16: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_16MHZ);
    /// No 320 MHz operation.
    pub const NO_320: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_NO_320MHZ);
    /// EHT prohibited.
    pub const NO_EHT: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_NO_EHT);
    /// Concurrent DFS operation.
    pub const DFS_CONCURRENT: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_DFS_CONCURRENT);
    /// VLP client prohibited.
    pub const NO_VLP_CLIENT: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_NO_6GHZ_VLP_CLIENT);
    /// AFC client prohibited.
    pub const NO_AFC_CLIENT: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_NO_6GHZ_AFC_CLIENT);
    /// Monitor operation permitted.
    pub const CAN_MONITOR: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_CAN_MONITOR);
    /// VLP AP operation permitted.
    pub const ALLOW_VLP_AP: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_ALLOW_6GHZ_VLP_AP);
    /// 20 MHz activity permitted.
    pub const ALLOW_20_ACTIVITY: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_ALLOW_20MHZ_ACTIVITY);
    /// No 4 MHz operation.
    pub const NO_4: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_NO_4MHZ);
    /// No 8 MHz operation.
    pub const NO_8: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_NO_8MHZ);
    /// No 16 MHz operation.
    pub const NO_16: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_NO_16MHZ);
    /// No S1G primary.
    pub const S1G_NO_PRIMARY: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_S1G_NO_PRIMARY);
    /// UHR prohibited.
    pub const NO_UHR: Self = Self(1 << u::NL80211_FREQUENCY_ATTR_NO_UHR);

    /// Empty flag set.
    pub const EMPTY: Self = Self(0);

    /// Combine independently qualified restrictions and capabilities.
    #[must_use = "retain the combined frequency flags"]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Iterate over the exact flag attribute identifiers in wire order.
    pub fn attributes(self) -> impl Iterator<Item = u16> {
        (1..=u::NL80211_FREQUENCY_ATTR_MAX).filter(move |&i| self.0 & (1 << i) != 0)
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
    pub flags: FrequencyFlags,
    /// Qualified maximum EIRP density in dBm/MHz, if available.
    pub psd_dbm_mhz: Option<i8>,
    /// DFS state, if radar-controlled.
    pub dfs_state: Option<u32>,
    /// CAC time in milliseconds.
    pub cac_ms: Option<u32>,
}

impl Frequency {
    /// Project the original installed primary constraints and the driver's
    /// actually programmed conducted ceiling into the immutable PHY row.
    /// No grant, waveform or wider tuning is inferred from this report.
    ///
    /// # Errors
    /// Foreign channel or density outside the signed nl80211 ABI.
    pub fn with_status(self, status: ChannelStatus, programmed_mbm: i32) -> Result<Self> {
        if status.channel.frequency_khz() != Some(self.khz) {
            return Err(Error::STALE);
        }
        let mut flags = FrequencyFlags(self.flags.0 & !FrequencyFlags::DISABLED.0);
        for (restriction, flag) in [
            (Restrictions::NO_IR, FrequencyFlags::NO_IR),
            (Restrictions::DFS, FrequencyFlags::RADAR),
            (Restrictions::INDOOR, FrequencyFlags::INDOOR_ONLY),
            (Restrictions::NO_HT40_MINUS, FrequencyFlags::NO_HT40_MINUS),
            (Restrictions::NO_HT40_PLUS, FrequencyFlags::NO_HT40_PLUS),
            (Restrictions::NO_80, FrequencyFlags::NO_80),
            (Restrictions::NO_160, FrequencyFlags::NO_160),
            (Restrictions::NO_320, FrequencyFlags::NO_320),
            (Restrictions::NO_20, FrequencyFlags::NO_20),
            (Restrictions::NO_HE, FrequencyFlags::NO_HE),
            (Restrictions::NO_EHT, FrequencyFlags::NO_EHT),
        ] {
            if status.restrictions.intersects(restriction) {
                flags = flags.union(flag);
            }
        }
        if status.restrictions.intersects(Restrictions::NO_CLIENT) {
            flags = flags.union(match status.class {
                PowerClass::Vlp => FrequencyFlags::NO_VLP_CLIENT,
                PowerClass::Standard => FrequencyFlags::NO_AFC_CLIENT,
                _ => FrequencyFlags::EMPTY,
            });
        }
        // A retained NOP applies even when the replacement domain
        // does not require radar on this channel.
        let dfs_state = status.dfs.map(|state| match state {
            DfsState::Usable => 0,
            DfsState::NonOccupancy { .. } => 1,
            DfsState::Monitoring
            | DfsState::Available { .. }
            | DfsState::AvailableIndefinitely { .. } => 2,
        });
        if dfs_state.is_some() {
            flags = flags.union(FrequencyFlags::RADAR);
        }
        let psd_dbm_mhz = status
            .limits
            .psd_mbm_mhz
            .map(|value| i8::try_from(value.div_euclid(100)).map_err(|_| Error::INVALID))
            .transpose()?;
        Ok(Self {
            khz: self.khz,
            power: status
                .limits
                .conducted_mbm
                .map_or(programmed_mbm, |limit| limit.min(programmed_mbm)),
            flags,
            psd_dbm_mhz,
            dfs_state,
            cac_ms: status.cac_ms,
        })
    }

    /// A live regulatory report must preserve the immutable channel identity
    /// and all physical restrictions. The closed inventory's DISABLED bit
    /// denotes lack of an active policy, not a physical restriction.
    /// Power, PSD and DFS state are supplied by the actual policy owner.
    #[must_use = "reject reports that widen the physical inventory"]
    pub const fn preserves_physical(&self, closed: &Self) -> bool {
        let required = closed.flags.0 & !FrequencyFlags::DISABLED.0;
        self.khz == closed.khz && self.flags.0 & required == required
    }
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
mod radio;
use radio::combinations;
pub use radio::{AntennaMasks, RadioDetails, append_radio_topology};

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
                        if let Some(psd) = f.psd_dbm_mhz {
                            entry.push(u::NL80211_FREQUENCY_ATTR_PSD, &psd.to_ne_bytes())?;
                        }
                        for flag in f.flags.attributes() {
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
        self.band_sections() + usize::from(self.profile.radios().count() > 1)
    }

    fn band_sections(&self) -> usize {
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
        split: bool,
    ) -> core::result::Result<(), WireError> {
        let common = self.profile.common().ok_or(WireError::AttributeLength)?;
        attrs.u8(
            u::NL80211_ATTR_MAX_NUM_SCAN_SSIDS,
            u8::try_from(self.limits.scan_ssids).map_err(|_| WireError::AttributeLength)?,
        )?;
        attrs.u16(u::NL80211_ATTR_MAX_SCAN_IE_LEN, self.limits.scan_ie_bytes)?;
        attrs.words(u::NL80211_ATTR_CIPHER_SUITES, self.limits.ciphers)?;
        attrs.words(u::NL80211_ATTR_AKM_SUITES, self.limits.akms)?;
        if policy.self_managed_regulatory(self.id) {
            attrs.flag(u::NL80211_ATTR_WIPHY_SELF_MANAGED_REG)?;
        }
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
        management::write_types(attrs, policy, self.id, common.roles)?;
        if common.mlo_roles != 0 {
            attrs.flag(u::NL80211_ATTR_MLO_SUPPORT)?;
        }
        if let Some(masks) = policy.antenna_masks(self.id) {
            attrs.u32(u::NL80211_ATTR_WIPHY_ANTENNA_AVAIL_TX, masks.tx)?;
            attrs.u32(u::NL80211_ATTR_WIPHY_ANTENNA_AVAIL_RX, masks.rx)?;
        }
        // Original C legacy IFACE_COMBINATIONS describes the first radio
        // when there is explicit radio topology, not the aggregate.
        let legacy = if self.profile.radios().count() > 1 {
            self.profile
                .radios()
                .next()
                .ok_or(WireError::AttributeLength)?
                .combinations
        } else {
            self.profile.combinations()
        };
        combinations(
            attrs,
            u::NL80211_ATTR_INTERFACE_COMBINATIONS,
            legacy,
            split,
            0,
        )?;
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
        output: Encoding<'_>,
    ) -> Result<usize> {
        if section.is_some_and(|i| i >= self.sections()) {
            return Err(Error::INVALID);
        }
        message(output, u::NL80211_CMD_NEW_WIPHY, |attrs| {
            attrs.u32(u::NL80211_ATTR_WIPHY, self.id.index())?;
            attrs.string(u::NL80211_ATTR_WIPHY_NAME, self.name)?;
            attrs.u32(u::NL80211_ATTR_GENERATION, self.generation)?;
            if section.is_none() || section == Some(0) {
                self.base(attrs, policy, section.is_some())?;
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
                Some(i) if i == self.band_sections() => {
                    append_radio_topology(attrs, self.profile, |physical| {
                        policy.radio_details(self.id, physical)
                    })?;
                }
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
    pub fn encode(&self, output: Encoding<'_>) -> Result<usize> {
        let align64 = output.align64;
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
    pub fn event(self, kind: ScanEvent, output: Encoding<'_>) -> Result<Event> {
        let align64 = output.align64;
        let command = match kind {
            ScanEvent::Started => u::NL80211_CMD_TRIGGER_SCAN,
            ScanEvent::Completed => u::NL80211_CMD_NEW_SCAN_RESULTS,
            ScanEvent::Aborted => u::NL80211_CMD_SCAN_ABORTED,
        };
        let length = message(output, command, |a| {
            identity(a, self.interface, align64)?;
            // The Linux nl80211_add_scan_req ABI uses zero-based child
            // attributes and emits the SSID nest even for passive scans.
            a.nest(u::NL80211_ATTR_SCAN_SSIDS, |list| {
                for (i, ssid) in self.ssids.iter().enumerate() {
                    list.push(
                        u16::try_from(i).map_err(|_| WireError::AttributeLength)?,
                        ssid,
                    )?;
                }
                Ok(())
            })?;
            // FREQ_KHZ is a request flag, not an inference from channel
            // geometry. The modern kHz nest alone sets NLA_F_NESTED.
            let khz = self.flags & (1 << 13) != 0;
            let kind = if khz {
                u::NL80211_ATTR_SCAN_FREQ_KHZ | NEST
            } else {
                u::NL80211_ATTR_SCAN_FREQUENCIES
            };
            a.nest(kind, |list| {
                for (i, &frequency) in self.frequencies.iter().enumerate() {
                    list.u32(
                        u16::try_from(i).map_err(|_| WireError::AttributeLength)?,
                        if khz { frequency } else { frequency / 1000 },
                    )?;
                }
                Ok(())
            })?;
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

/// Snapshot returned by the real key owner. Never exposes key material.
#[derive(Clone, Copy, Debug)]
pub struct KeyState<'a> {
    /// Request target.
    pub interface: InterfaceView,
    /// Original key index.
    pub index: u8,
    /// Optional original peer selector.
    pub peer: Option<[u8; 6]>,
    /// Exact explicit MLD link, absent for legacy and pairwise keys.
    pub link: Option<u8>,
    /// Actual cipher or absent when unavailable.
    pub cipher: Option<u32>,
    /// Actual sequence in original suite-specific byte order.
    pub sequence: Option<&'a [u8]>,
}

impl KeyState<'_> {
    /// Encode the legacy and nested sequence/cipher reply attributes.
    /// # Errors
    /// Insufficient output.
    pub fn encode(self, output: Encoding<'_>) -> Result<usize> {
        let align64 = output.align64;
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
            if let Some(link) = self.link {
                a.u8(u::NL80211_ATTR_MLO_LINK_ID, link)?;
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
pub fn protocol_features(output: Encoding<'_>) -> Result<usize> {
    message(output, u::NL80211_CMD_GET_PROTOCOL_FEATURES, |a| {
        a.u32(u::NL80211_ATTR_PROTOCOL_FEATURES, 1)
    })
}

/// Actual counter width supplied by the station owner. Linux emits the
/// low 32 bits for either validity bit, and the 64-bit field only when
/// the original owner qualifies the full-width counter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ByteCount {
    /// Original 32-bit measurement.
    Narrow(u32),
    /// Original 64-bit measurement.
    Wide(u64),
}
impl ByteCount {
    const fn low(self) -> u32 {
        match self {
            Self::Narrow(value) => value,
            Self::Wide(value) => {
                let [a, b, c, d, _, _, _, _] = value.to_le_bytes();
                u32::from_le_bytes([a, b, c, d])
            }
        }
    }
}

/// Firmware/host-qualified station measurements. Each field is omitted if
/// the actual peer owner does not provide it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Counters {
    /// Received data octets.
    pub rx_bytes: Option<ByteCount>,
    /// Transmitted data octets.
    pub tx_bytes: Option<ByteCount>,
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
        if let Some(bitrate) = rate.bitrate.filter(|&value| value != 0) {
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

fn byte_counts(
    a: &mut Attributes<'_>,
    c: Counters,
    align64: bool,
) -> core::result::Result<(), WireError> {
    for (kind, value) in [
        (u::NL80211_STA_INFO_RX_BYTES, c.rx_bytes),
        (u::NL80211_STA_INFO_TX_BYTES, c.tx_bytes),
    ] {
        if let Some(value) = value {
            a.u32(kind, value.low())?;
        }
    }
    for (kind, value) in [
        (u::NL80211_STA_INFO_RX_BYTES64, c.rx_bytes),
        (u::NL80211_STA_INFO_TX_BYTES64, c.tx_bytes),
    ] {
        if let Some(ByteCount::Wide(value)) = value {
            a.u64(kind, value, u::NL80211_STA_INFO_PAD, align64)?;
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
    /// Association timestamp in boot-time nanoseconds, if qualified.
    pub assoc_at: Option<u64>,
    /// Signal in dBm.
    pub signal_dbm: Option<i8>,
    /// Average signal in dBm.
    pub signal_avg_dbm: Option<i8>,
    /// Expected throughput in kbit/s, if measured/estimated by the original owner.
    pub expected_throughput: Option<u32>,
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
            (u::NL80211_STA_INFO_CONNECTED_TIME, self.connected_seconds),
            (u::NL80211_STA_INFO_INACTIVE_TIME, self.inactive_ms),
        ] {
            if let Some(value) = value {
                a.u32(kind, value)?;
            }
        }
        if let Some(value) = self.assoc_at {
            a.u64(
                u::NL80211_STA_INFO_ASSOC_AT_BOOTTIME,
                value,
                u::NL80211_STA_INFO_PAD,
                align64,
            )?;
        }
        byte_counts(a, self.counters, align64)?;
        for (kind, value) in [
            (u::NL80211_STA_INFO_RX_DURATION, self.counters.rx_duration),
            (u::NL80211_STA_INFO_TX_DURATION, self.counters.tx_duration),
        ] {
            if let Some(value) = value {
                a.u64(kind, value, u::NL80211_STA_INFO_PAD, align64)?;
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
        if let Some(tx) = self.tx_rate {
            rate(a, u::NL80211_STA_INFO_TX_BITRATE, tx)?;
        }
        if let Some(rx) = self.rx_rate {
            rate(a, u::NL80211_STA_INFO_RX_BITRATE, rx)?;
        }
        for (kind, value) in [
            (u::NL80211_STA_INFO_RX_PACKETS, self.counters.rx_packets),
            (u::NL80211_STA_INFO_TX_PACKETS, self.counters.tx_packets),
            (u::NL80211_STA_INFO_TX_RETRIES, self.counters.tx_retries),
            (u::NL80211_STA_INFO_TX_FAILED, self.counters.tx_failed),
            (
                u::NL80211_STA_INFO_EXPECTED_THROUGHPUT,
                self.expected_throughput,
            ),
        ] {
            if let Some(value) = value {
                a.u32(kind, value)?;
            }
        }
        if let Some((mask, set)) = self.flags {
            let mut bytes = [0; 8];
            bytes[..4].copy_from_slice(&mask.to_ne_bytes());
            bytes[4..].copy_from_slice(&set.to_ne_bytes());
            a.push(u::NL80211_STA_INFO_STA_FLAGS, &bytes)?;
        }
        if let Some(value) = self.counters.rx_dropped {
            a.u64(
                u::NL80211_STA_INFO_RX_DROP_MISC,
                value,
                u::NL80211_STA_INFO_PAD,
                align64,
            )?;
        }
        Ok(())
    }
}

/// Independent measurements of one original negotiated peer link.
/// Station-wide flags and association timestamps are deliberately absent.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinkStationInfo {
    /// Time since this link's last activity.
    pub inactive_ms: Option<u32>,
    /// Independently qualified received signal.
    pub signal_dbm: Option<i8>,
    /// Independently qualified average received signal.
    pub signal_avg_dbm: Option<i8>,
    /// Expected throughput, when qualified for this link alone.
    pub expected_throughput: Option<u32>,
    /// Link-local counters, not station-wide totals.
    pub counters: Counters,
    /// Last original observed TX rate.
    pub tx_rate: Option<wireless_mac80211::rate_quality::Rate>,
    /// Last original observed RX rate.
    pub rx_rate: Option<wireless_mac80211::rate_quality::Rate>,
}

impl LinkStationInfo {
    fn write(
        &self,
        attrs: &mut Attributes<'_>,
        align64: bool,
    ) -> core::result::Result<(), WireError> {
        with_observed_rate(self.tx_rate, |tx_rate| {
            with_observed_rate(self.rx_rate, |rx_rate| {
                StationInfo {
                    inactive_ms: self.inactive_ms,
                    signal_dbm: self.signal_dbm,
                    signal_avg_dbm: self.signal_avg_dbm,
                    expected_throughput: self.expected_throughput,
                    counters: self.counters,
                    tx_rate,
                    rx_rate,
                    ..StationInfo::default()
                }
                .write(attrs, align64)
            })
        })
    }
}

/// A peer link address and its measurements from the original owner.
#[derive(Clone, Copy, Debug)]
pub struct StationLink {
    /// Actual peer link MAC, not the logical MLD or local interface MAC.
    pub address: wireless_mac80211::mlme::topology::Address,
    /// Qualified independent measurements.
    pub info: LinkStationInfo,
}

/// Borrow the original link owner for a serialized station snapshot.
/// Do not construct a second link inventory or retain the result.
pub trait StationLinks {
    /// Read the negotiated peer link at this IEEE link number.
    fn link(&self, id: u8) -> Option<StationLink>;
}

/// Original MLD association identity with a bounded borrowed link source.
#[derive(Clone, Copy)]
pub struct StationMlo<'a> {
    /// Original association link, which need not remain active.
    pub association_link: u8,
    /// Actual currently published negotiated peer links.
    pub valid_links: u16,
    /// Original link source, serialized with the peer report.
    pub links: &'a dyn StationLinks,
}

impl core::fmt::Debug for StationMlo<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StationMlo")
            .field("association_link", &self.association_link)
            .field("valid_links", &self.valid_links)
            .finish_non_exhaustive()
    }
}

impl StationMlo<'_> {
    fn write(
        &self,
        attrs: &mut Attributes<'_>,
        peer: [u8; 6],
        link_stats: bool,
        align64: bool,
    ) -> core::result::Result<(), WireError> {
        attrs.u8(u::NL80211_ATTR_MLO_LINK_ID, self.association_link)?;
        attrs.push(u::NL80211_ATTR_MLD_ADDR, &peer)?;
        if link_stats && self.valid_links != 0 {
            attrs.nest(u::NL80211_ATTR_MLO_LINKS | NEST, |links| {
                for id in 0..15_u8 {
                    if self.valid_links & (1 << id) == 0 {
                        continue;
                    }
                    let link = self.links.link(id).ok_or(WireError::Payload)?;
                    links.nest((u16::from(id) + 1) | NEST, |a| {
                        a.u8(u::NL80211_ATTR_MLO_LINK_ID, id)?;
                        a.push(u::NL80211_ATTR_MAC, &link.address.bytes())?;
                        // The pinned ABI sets NEST on the list/entry but
                        // uses a legacy unflagged STA_INFO within the link.
                        a.nest(u::NL80211_ATTR_STA_INFO, |info| {
                            link.info.write(info, align64)
                        })
                    })?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }
}

/// One station reply and optional station-added/removed event.
#[derive(Clone, Copy, Debug)]
pub struct Station<'a> {
    /// Actual station or NAN wdev interface.
    pub interface: InterfaceView,
    /// Original peer MAC address.
    pub peer: [u8; 6],
    /// Station-list generation.
    pub generation: u32,
    /// Peer measurements.
    pub info: StationInfo<'a>,
    /// Original MLD identity and negotiated link source, if applicable.
    pub mlo: Option<StationMlo<'a>>,
}
impl Station<'_> {
    /// Encode a station record or a station deletion.
    /// # Errors
    /// Insufficient output.
    pub fn encode(self, deleted: bool, link_stats: bool, output: Encoding<'_>) -> Result<usize> {
        let align64 = output.align64;
        if self.interface.spec.ifindex.is_none()
            && self.interface.spec.role != crate::inventory::capability::Role::Nan
        {
            return Err(Error::INVALID);
        }
        if let Some(mlo) = self.mlo
            && (mlo.association_link >= 15
                || mlo.valid_links & !self.interface.valid_links != 0
                || mlo.valid_links & 0x8000 != 0
                || wireless_mac80211::mlme::topology::Address::new(self.peer).is_none())
        {
            return Err(Error::INVALID);
        }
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
                a.nest(u::NL80211_ATTR_STA_INFO | NEST, |a| {
                    self.info.write(a, align64)
                })?;
                if let Some(mlo) = self.mlo {
                    mlo.write(a, self.peer, link_stats, align64)?;
                }
                Ok(())
            },
        )
    }
}

/// Actual power-save setting, not a requested but unacknowledged state.
/// # Errors
/// Missing netdev or insufficient output.
pub fn power_save(interface: InterfaceView, enabled: bool, output: Encoding<'_>) -> Result<usize> {
    interface.spec.ifindex.ok_or(Error::NO_DEVICE)?;
    message(output, u::NL80211_CMD_GET_POWER_SAVE, |a| {
        a.u32(u::NL80211_ATTR_PS_STATE, u32::from(enabled))
    })
}
