// SPDX-License-Identifier: GPL-2.0-only
//! Original nl80211 regulatory change and domain reply encodings.

use super::{Destination, Encoding, Error, Event, Result, message};
use crate::{
    inventory::WiphyId,
    nl80211::{Attributes, Error as WireError, Multicast, uapi as u},
    regulatory::{DfsRegion, PowerClass, Restrictions, Source},
};
use core::num::NonZeroU32;

const PSD: u32 = 1 << 20;
const CELL_BASE: u32 = 1;

/// Original regulatory event initiator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum RegInitiator {
    /// Core/world domain.
    Core = 0,
    /// Userspace regulatory hint.
    User = 1,
    /// Driver hint.
    Driver = 2,
    /// Country information element.
    CountryIe = 3,
}

/// Original event command, independent of whether the wiphy is still live.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegChangeCommand {
    /// Global regulatory change.
    Global,
    /// Wiphy regulatory change.
    Wiphy,
}

/// Exact live device's qualified regulatory ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegDevice {
    /// Actual published wiphy.
    pub wiphy: WiphyId,
    /// Whether this wiphy is self-managed.
    pub self_managed: bool,
}

/// Effective regulatory request from the original owner.
#[derive(Clone, Copy, Debug)]
pub struct RegChange {
    /// Original command.
    pub command: RegChangeCommand,
    /// Original initiator.
    pub initiator: RegInitiator,
    /// Original alpha2, including world/custom/intersection special values.
    pub alpha2: [u8; 2],
    /// Original request intersection flag.
    pub intersect: bool,
    /// Qualified live wiphy, absent if none or the original one retired.
    pub device: Option<RegDevice>,
}

fn valid_alpha2(alpha2: [u8; 2]) -> Result<()> {
    if alpha2.contains(&0) {
        Err(Error::INVALID)
    } else {
        Ok(())
    }
}

impl RegChange {
    /// Encode the original all-netns regulatory change event.
    ///
    /// # Errors
    /// Invalid alpha2 or insufficient output.
    pub fn event(self, output: Encoding<'_>) -> Result<Event> {
        valid_alpha2(self.alpha2)?;
        let command = match self.command {
            RegChangeCommand::Global => u::NL80211_CMD_REG_CHANGE,
            RegChangeCommand::Wiphy => u::NL80211_CMD_WIPHY_REG_CHANGE,
        };
        let kind = match &self.alpha2 {
            b"00" => 1,
            b"99" => 2,
            b"98" => 3,
            _ if self.intersect => 3,
            _ => 0,
        };
        let length = message(output, command, |a| {
            a.u8(u::NL80211_ATTR_REG_INITIATOR, self.initiator as u8)?;
            a.u8(u::NL80211_ATTR_REG_TYPE, kind)?;
            if kind == 0 {
                a.string(u::NL80211_ATTR_REG_ALPHA2, &self.alpha2)?;
            }
            if let Some(device) = self.device {
                a.u32(u::NL80211_ATTR_WIPHY, device.wiphy.index())?;
                if device.self_managed {
                    a.flag(u::NL80211_ATTR_WIPHY_SELF_MANAGED_REG)?;
                }
            }
            Ok(())
        })?;
        Ok(Event {
            length,
            destination: Destination::AllNamespaces(Multicast::Regulatory),
        })
    }
}

/// Bandwidth field of one original regulatory rule.
///
/// Linux reports the explicit source bandwidth when nonzero, even with
/// `AUTO_BW` set. Only zero invokes the source domain's effective bandwidth.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegBandwidth {
    /// Original nonzero bandwidth.
    Explicit(NonZeroU32),
    /// Original zero resolved by the authoritative source.
    Resolved(NonZeroU32),
}

impl RegBandwidth {
    /// Resolve the reported field from the actual source and selected class.
    ///
    /// # Errors
    /// Missing, invalid or unqualified rule/bandwidth.
    pub fn from_source(source: Source<'_>, index: usize, class: PowerClass) -> Result<Self> {
        let rule = source.rules.get(index).ok_or(Error::INVALID)?;
        if !rule.valid()
            || rule.max_bw_khz > rule.end_khz - rule.start_khz
            || !rule.classes.contains(class)
        {
            return Err(Error::INVALID);
        }
        if let Some(raw) = NonZeroU32::new(rule.max_bw_khz) {
            Ok(Self::Explicit(raw))
        } else {
            let effective = source
                .effective_bandwidth(index, class)
                .ok_or(Error::INVALID)?;
            NonZeroU32::new(effective)
                .map(Self::Resolved)
                .ok_or(Error::INVALID)
        }
    }

    /// Exact reported kHz value.
    #[must_use = "report the original or qualified effective bandwidth"]
    pub const fn khz(self) -> u32 {
        match self {
            Self::Explicit(value) | Self::Resolved(value) => value.get(),
        }
    }
}

/// Effective regulatory rule in original nl80211 units and source order.
#[derive(Clone, Copy, Debug)]
pub struct RegRule {
    /// Exact qualified regulatory restrictions in Linux flag format.
    pub flags: u32,
    /// Lower occupied frequency in kHz.
    pub start_khz: u32,
    /// Upper occupied frequency in kHz.
    pub end_khz: u32,
    /// Original explicit or resolved automatic bandwidth.
    pub bandwidth: RegBandwidth,
    /// Maximum antenna gain in mBi.
    pub gain_mbi: u32,
    /// Maximum EIRP in mBm.
    pub eirp_mbm: u32,
    /// DFS CAC duration, in milliseconds.
    pub cac_ms: u32,
    /// Signed dBm/MHz when the original PSD flag is present.
    pub psd_dbm_mhz: Option<i8>,
}

impl RegRule {
    /// Project one selected, normalized source rule into the regulatory
    /// domain ABI. Disabled source rows have no Linux rule representation;
    /// the caller must retain their effect in the actual channel policy.
    /// This reports a source, not a radio grant: power categories, `NO_20`,
    /// client admission and conducted ceilings remain independent policy.
    ///
    /// # Errors
    /// Foreign or invalid rule, unresolved bandwidth, missing power or
    /// a ceiling outside the representable netlink units.
    pub fn from_source(
        source: Source<'_>,
        index: usize,
        class: PowerClass,
    ) -> Result<Option<Self>> {
        let rule = source.rules.get(index).ok_or(Error::INVALID)?;
        if !rule.valid() || !rule.classes.contains(class) {
            return Err(Error::INVALID);
        }
        if !rule.auto_bw && rule.max_bw_khz == 0 {
            return Ok(None);
        }
        let mut flags = if rule.auto_bw { 1 << 11 } else { 0 };
        for (restriction, bit) in [
            (Restrictions::NO_OFDM, 0),
            (Restrictions::NO_INDOOR, 2),
            (Restrictions::NO_OUTDOOR, 3),
            (Restrictions::DFS, 4),
            (Restrictions::NO_IR, 7),
            (Restrictions::NO_HT40_MINUS, 13),
            (Restrictions::NO_HT40_PLUS, 14),
            (Restrictions::NO_80, 15),
            (Restrictions::NO_160, 16),
            (Restrictions::NO_HE, 17),
            (Restrictions::NO_320, 18),
            (Restrictions::NO_EHT, 19),
        ] {
            if rule.restrictions.intersects(restriction) {
                flags |= 1 << bit;
            }
        }
        let psd_dbm_mhz = rule
            .limits
            .psd_mbm_mhz
            .map(|power| i8::try_from(power.div_euclid(100)).map_err(|_| Error::INVALID))
            .transpose()?;
        if psd_dbm_mhz.is_some() {
            flags |= PSD;
        }
        Ok(Some(Self {
            flags,
            start_khz: rule.start_khz,
            end_khz: rule.end_khz,
            bandwidth: RegBandwidth::from_source(source, index, class)?,
            gain_mbi: u32::try_from(rule.limits.antenna_gain_mbi.unwrap_or(0))
                .map_err(|_| Error::INVALID)?,
            eirp_mbm: u32::try_from(rule.limits.eirp_mbm.ok_or(Error::INVALID)?)
                .map_err(|_| Error::INVALID)?,
            cac_ms: rule.cac_ms,
            psd_dbm_mhz,
        }))
    }

    const fn valid(self) -> bool {
        self.start_khz > 0
            && self.end_khz > self.start_khz
            && (self.flags & PSD != 0) == self.psd_dbm_mhz.is_some()
    }

    fn write(self, entry: &mut Attributes<'_>) -> core::result::Result<(), WireError> {
        entry.u32(u::NL80211_ATTR_REG_RULE_FLAGS, self.flags)?;
        entry.u32(u::NL80211_ATTR_FREQ_RANGE_START, self.start_khz)?;
        entry.u32(u::NL80211_ATTR_FREQ_RANGE_END, self.end_khz)?;
        entry.u32(u::NL80211_ATTR_FREQ_RANGE_MAX_BW, self.bandwidth.khz())?;
        entry.u32(u::NL80211_ATTR_POWER_RULE_MAX_ANT_GAIN, self.gain_mbi)?;
        entry.u32(u::NL80211_ATTR_POWER_RULE_MAX_EIRP, self.eirp_mbm)?;
        entry.u32(u::NL80211_ATTR_DFS_CAC_TIME, self.cac_ms)?;
        if let Some(psd) = self.psd_dbm_mhz {
            entry.push(u::NL80211_ATTR_POWER_RULE_PSD, &psd.to_ne_bytes())?;
        }
        Ok(())
    }
}

/// Original query scope and actual owner-derived domain source.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegScope {
    /// Global regdom, with actual cellular-base hint provenance.
    Global {
        /// Whether the last global request was a cellular-base hint.
        cell_hint: bool,
    },
    /// A specific non-self-managed wiphy inherits the global regdom.
    /// Single reply omits both wiphy and cellular-hint fields.
    Inherited(WiphyId),
    /// Actual private wiphy domain.
    Private(RegDevice),
}

/// Original reply path, whose attribute order differs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegReply {
    /// `GET_REG` doit.
    Single,
    /// `GET_REG` dumpit record.
    Dump,
}

/// Actual regulatory owner snapshot, not an independently inferred domain.
#[derive(Clone, Copy, Debug)]
pub struct RegDomain<'a> {
    /// Original two-character country code.
    pub alpha2: [u8; 2],
    /// Qualified DFS region.
    pub dfs_region: DfsRegion,
    /// Qualified rules in authoritative order.
    pub rules: &'a [RegRule],
    /// Original query scope and resolved source.
    pub scope: RegScope,
}

impl RegDomain<'_> {
    fn write_body(self, a: &mut Attributes<'_>) -> core::result::Result<(), WireError> {
        a.string(u::NL80211_ATTR_REG_ALPHA2, &self.alpha2)?;
        let dfs_region = match self.dfs_region {
            DfsRegion::Unset => 0,
            DfsRegion::Fcc => 1,
            DfsRegion::Etsi => 2,
            DfsRegion::Jp => 3,
        };
        if dfs_region != 0 {
            a.u8(u::NL80211_ATTR_DFS_REGION, dfs_region)?;
        }
        a.nest(u::NL80211_ATTR_REG_RULES, |list| {
            for (i, &rule) in self.rules.iter().enumerate() {
                let kind = u16::try_from(i).map_err(|_| WireError::AttributeLength)?;
                list.nest(kind, |entry| rule.write(entry))?;
            }
            Ok(())
        })
    }

    fn write_scope(
        self,
        a: &mut Attributes<'_>,
        mode: RegReply,
    ) -> core::result::Result<(), WireError> {
        match self.scope {
            RegScope::Global { cell_hint: true } => {
                a.u32(u::NL80211_ATTR_USER_REG_HINT_TYPE, CELL_BASE)?;
            }
            RegScope::Private(device) => {
                a.u32(u::NL80211_ATTR_WIPHY, device.wiphy.index())?;
                if mode == RegReply::Dump && device.self_managed {
                    a.flag(u::NL80211_ATTR_WIPHY_SELF_MANAGED_REG)?;
                }
            }
            _ => (),
        }
        Ok(())
    }

    /// Encode a single or multipart `GET_REG` reply in original attribute order.
    ///
    /// # Errors
    /// Invalid owner/rule combination, unsupported inherited dump, or
    /// insufficient output.
    pub fn encode(self, mode: RegReply, output: Encoding<'_>) -> Result<usize> {
        valid_alpha2(self.alpha2)?;
        if mode == RegReply::Dump && matches!(self.scope, RegScope::Inherited(_))
            || self.rules.iter().any(|rule| !rule.valid())
        {
            return Err(Error::INVALID);
        }
        message(output, u::NL80211_CMD_GET_REG, |a| {
            if mode == RegReply::Single {
                self.write_scope(a, mode)?;
            }
            self.write_body(a)?;
            if mode == RegReply::Dump {
                self.write_scope(a, mode)?;
            }
            Ok(())
        })
    }
}
