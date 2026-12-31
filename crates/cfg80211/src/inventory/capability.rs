// SPDX-License-Identifier: GPL-2.0-only
//! Qualified, immutable capability descriptions and interface-combination
//! checks.
//!
//! Derived from backports 7.2 net/wireless/util.c and core.c
//! (Johannes Berg and Intel copyright holders; see docs/reference.md).
//! Hardware and frontend qualification precede construction of these views.

/// Number of nl80211 interface types, including UNSPECIFIED.
pub const ROLE_COUNT: usize = 15;

/// Supported nl80211 interface types (UNSPECIFIED and obsolete WDS excluded).
pub const ROLE_MASK: u16 = 0x7fde;

/// Interface type with its exact nl80211 numeric value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Role {
    /// IBSS.
    Adhoc = 1,
    /// Infrastructure station.
    Station = 2,
    /// Access point.
    Ap = 3,
    /// AP VLAN.
    ApVlan = 4,
    /// Monitor.
    Monitor = 6,
    /// Mesh point.
    Mesh = 7,
    /// P2P client.
    P2pClient = 8,
    /// P2P group owner.
    P2pGo = 9,
    /// P2P management device.
    P2pDevice = 10,
    /// Outside context of BSS.
    Ocb = 11,
    /// NAN management device.
    Nan = 12,
    /// NAN data interface.
    NanData = 13,
    /// Proximity discovery.
    Pd = 14,
}

impl Role {
    /// Decode a supported interface type from its exact nl80211 value.
    #[must_use = "check the decoded interface role"]
    pub const fn from_uapi(value: u32) -> Option<Self> {
        match value {
            1 => Some(Self::Adhoc),
            2 => Some(Self::Station),
            3 => Some(Self::Ap),
            4 => Some(Self::ApVlan),
            6 => Some(Self::Monitor),
            7 => Some(Self::Mesh),
            8 => Some(Self::P2pClient),
            9 => Some(Self::P2pGo),
            10 => Some(Self::P2pDevice),
            11 => Some(Self::Ocb),
            12 => Some(Self::Nan),
            13 => Some(Self::NanData),
            14 => Some(Self::Pd),
            _ => None,
        }
    }

    /// Exact nl80211 interface type bit.
    #[must_use = "use the role capability bit"]
    pub const fn bit(self) -> u16 {
        1 << (self as u8)
    }

    /// Whether this type owns a Linux network interface.
    #[must_use = "check whether the role owns a netdev"]
    pub const fn has_netdev(self) -> bool {
        !matches!(self, Self::P2pDevice | Self::Nan | Self::Pd)
    }

    /// Interface types for which the shared frontend supports MLD links.
    #[must_use = "check whether the role supports MLD semantics"]
    pub const fn mld(self) -> bool {
        matches!(
            self,
            Self::Station | Self::Ap | Self::P2pClient | Self::P2pGo
        )
    }
}

/// Capability bits and numeric ceilings qualified by hardware AND frontend.
///
/// Extended feature words use nl80211's bit numbering. Per-radio bands,
/// channel geometry and rate/cipher descriptions remain separate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Common {
    /// Supported interface modes.
    pub roles: u16,
    /// Native nl80211 feature flags.
    pub features: u32,
    /// Native nl80211 extended feature bitmap.
    pub extended: [u64; 4],
    /// Interface modes with independently qualified MLO support.
    pub mlo_roles: u16,
    /// Maximum simultaneous MLD links, one for non-MLO hardware.
    pub max_links: u8,
    /// Whole-wiphy network namespace migration supported.
    pub netns: bool,
}

impl Common {
    /// Intersection of capability bits and limits, never a union.
    #[must_use = "advertise only capabilities common to both members"]
    pub const fn intersect(self, other: Self) -> Self {
        Self {
            roles: self.roles & other.roles,
            features: self.features & other.features,
            extended: [
                self.extended[0] & other.extended[0],
                self.extended[1] & other.extended[1],
                self.extended[2] & other.extended[2],
                self.extended[3] & other.extended[3],
            ],
            mlo_roles: self.mlo_roles & other.mlo_roles,
            max_links: if self.max_links < other.max_links {
                self.max_links
            } else {
                other.max_links
            },
            netns: self.netns && other.netns,
        }
    }

    /// Validate basic shape independently of hardware qualification.
    #[must_use = "check validity before admitting capabilities"]
    pub const fn valid(self) -> bool {
        // A physically qualified wiphy can provide discovery before
        // any interface role is implemented. An empty intersection
        // can also arise from independently qualified member radios.
        self.roles & !ROLE_MASK == 0
            && self.mlo_roles & !self.roles == 0
            && self.mlo_roles
                & !(Role::Station.bit()
                    | Role::Ap.bit()
                    | Role::P2pClient.bit()
                    | Role::P2pGo.bit())
                == 0
            && self.max_links > 0
            && self.max_links <= 15
    }
}

/// A shared budget for all interface types in a mask.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Limit {
    /// Interface type mask.
    pub roles: u16,
    /// Combined maximum.
    pub max: u16,
}

/// Bounded, owned role budgets. A disjoint set has at most one limit
/// per nl80211 interface type, so no heap allocation is needed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    entries: [Limit; ROLE_COUNT],
    len: usize,
}

impl Limits {
    /// Copy the qualified limits into owned fixed-capacity storage.
    #[must_use = "check and retain the validated limits"]
    pub fn new(limits: &[Limit]) -> Option<Self> {
        let mut entries = [Limit::default(); ROLE_COUNT];
        entries.get_mut(..limits.len())?.copy_from_slice(limits);
        Some(Self {
            entries,
            len: limits.len(),
        })
    }

    /// Borrow the original disjoint budgets.
    #[must_use = "use the validated limit entries"]
    pub fn as_slice(&self) -> &[Limit] {
        &self.entries[..self.len]
    }
}

/// One alternative allowed concurrent interface configuration.
#[derive(Clone, Copy, Debug)]
pub struct Combination {
    /// Disjoint role budgets.
    pub limits: Limits,
    /// Total concurrent interface ceiling, including software types.
    pub max_interfaces: u16,
    /// Maximum distinct channel contexts.
    pub max_channels: u32,
    /// Accepted radar-detection channel-width mask.
    pub radar_widths: u8,
    /// Accepted DFS-region mask (zero means any region).
    pub radar_regions: u8,
    /// Minimum GCD of beacon intervals, zero requires equal intervals.
    pub beacon_min_gcd: u32,
    /// Infrastructure and AP intervals must also agree.
    pub beacon_infra_match: bool,
}

/// Aggregate of a prospective configuration, including outstanding
/// reservations. The regulatory authority supplies radar and channel data.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Usage {
    /// Number of interfaces by exact nl80211 type.
    pub counts: [u16; ROLE_COUNT],
    /// Number of distinct operating channel contexts.
    pub channels: u32,
    /// Requested radar channel-width mask.
    pub radar_widths: u8,
    /// One bit identifying the DFS region, or zero when not applicable.
    pub radar_region: u8,
    /// GCD of known beacon intervals, zero if none.
    pub beacon_gcd: u32,
    /// At least two beacon intervals differ.
    pub beacon_different: bool,
    /// Infrastructure and AP intervals differ.
    pub infra_different: bool,
}

impl Combination {
    /// Validate the advertised alternative's role masks and budgets.
    #[must_use = "check validity before admitting capabilities"]
    pub fn valid(self, roles: u16, software: u16, combined_radio: bool) -> bool {
        if self.max_interfaces == 0
            || (self.max_interfaces < 2 && self.radar_widths == 0)
            || self.max_channels == 0
            || (!combined_radio && self.radar_widths != 0 && self.max_channels > 1)
            || self.limits.as_slice().is_empty()
        {
            return false;
        }
        let mut seen = 0;
        let mut total = 0u32;
        for limit in self.limits.as_slice() {
            if limit.max == 0
                || limit.roles == 0
                || limit.roles & (!roles | software | seen) != 0
                || (!combined_radio && limit.roles & Role::P2pDevice.bit() != 0 && limit.max > 1)
                || (limit.roles & Role::Nan.bit() != 0 && limit.max > 1)
                || (limit.roles & Role::Adhoc.bit() != 0 && self.beacon_min_gcd != 0)
            {
                return false;
            }
            seen |= limit.roles;
            total += u32::from(limit.max);
        }
        total >= u32::from(self.max_interfaces)
    }

    /// Check a configuration against this alternative without copying or
    /// mutating the advertised budgets.
    #[must_use = "check interface combination admission"]
    pub fn allows(self, usage: &Usage, software: u16) -> bool {
        let total: u32 = usage.counts.iter().map(|&n| u32::from(n)).sum();
        if total > u32::from(self.max_interfaces)
            || usage.channels > self.max_channels
            || usage.radar_widths & !self.radar_widths != 0
            || (usage.radar_widths != 0
                && self.radar_regions != 0
                && usage.radar_region & self.radar_regions == 0)
            || (usage.beacon_gcd != 0
                && self.beacon_min_gcd != 0
                && usage.beacon_gcd < self.beacon_min_gcd)
            || (usage.beacon_different && self.beacon_min_gcd == 0)
            || (self.beacon_infra_match && usage.infra_different)
        {
            return false;
        }
        let mut covered = software;
        for limit in self.limits.as_slice() {
            let count: u32 = usage
                .counts
                .iter()
                .enumerate()
                .filter(|(i, _)| limit.roles & (1 << i) != 0)
                .map(|(_, &n)| u32::from(n))
                .sum();
            if count > u32::from(limit.max) {
                return false;
            }
            covered |= limit.roles;
        }
        usage
            .counts
            .iter()
            .enumerate()
            .all(|(i, &n)| n == 0 || covered & (1 << i) != 0)
    }
}

/// Check an entire qualified interface-combination set. A lone hardware
/// interface needs no advertised concurrency alternative; software-only
/// types do not consume per-role hardware limits.
#[must_use = "check interface combination admission"]
pub fn allows(roles: u16, software: u16, combinations: &[Combination], usage: &Usage) -> bool {
    if usage
        .counts
        .iter()
        .enumerate()
        .any(|(i, &n)| n != 0 && roles & (1 << i) == 0)
    {
        return false;
    }
    let hardware: u32 = usage
        .counts
        .iter()
        .enumerate()
        .filter(|(i, _)| software & (1 << i) == 0)
        .map(|(_, &n)| u32::from(n))
        .sum();
    (hardware <= 1 && usage.channels <= 1 && usage.radar_widths == 0)
        || combinations.iter().any(|c| c.allows(usage, software))
}
