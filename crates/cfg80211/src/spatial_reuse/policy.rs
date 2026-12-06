// SPDX-License-Identifier: GPL-2.0-only
//! Apply HE threshold/power coupling only within the original RF authority.
use super::{Error, Parameters};
use crate::regulatory::{Context, Operation, Owner, Phy, PolicyProvider, Ticket};
use core::num::{NonZeroU8, NonZeroU64};
use wireless_mac80211::telemetry::{Scope, Stamp};

/// Offset from the 20 MHz reference -82 dBm, in whole dB.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Offset(u8);

impl Offset {
    /// Baseline threshold, not an instruction to ignore a PPDU.
    pub const BASE: Self = Self(0);
    /// Largest HE-defined offset.
    pub const MAX: Self = Self(20);

    /// Validate the HE offset domain.
    /// # Errors
    /// Offset exceeds 20 dB.
    pub const fn new(value: u8) -> Result<Self, Error> {
        if value > 20 {
            Err(Error::Invalid)
        } else {
            Ok(Self(value))
        }
    }

    /// Whole-dB offset from the 20 MHz reference.
    #[must_use = "preserve the exact threshold offset"]
    pub const fn db(self) -> u8 {
        self.0
    }

    /// 20 MHz reference threshold in hundredths of a dBm.
    /// The actual wider-PPDU detection normalization is a hardware qualification.
    #[must_use = "use the 20 MHz reference threshold, not a raw RSSI register"]
    pub const fn threshold_mbm(self) -> i32 {
        -8200 + self.0 as i32 * 100
    }
}

/// Inclusive independently qualified threshold range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Range {
    min: Offset,
    max: Offset,
}

impl Range {
    /// Create an inclusive range.
    /// # Errors
    /// Inverted endpoints.
    pub const fn new(min: Offset, max: Offset) -> Result<Self, Error> {
        if min.db() > max.db() {
            Err(Error::Invalid)
        } else {
            Ok(Self { min, max })
        }
    }
    /// Minimum threshold.
    #[must_use = "respect the qualified minimum"]
    pub const fn min(self) -> Offset {
        self.min
    }
    /// Maximum threshold.
    #[must_use = "respect the qualified maximum"]
    pub const fn max(self) -> Offset {
        self.max
    }
    /// Whether the offset is inside the range.
    #[must_use = "enforce the qualified offset range"]
    pub const fn contains(self, offset: Offset) -> bool {
        offset.db() >= self.min.db() && offset.db() <= self.max.db()
    }
}

/// Exact supported threshold set. Hardware may implement discrete settings,
/// so a min/max range alone is not sufficient hardware evidence.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Thresholds(u32);

impl Thresholds {
    /// No qualified settings.
    pub const NONE: Self = Self(0);
    /// All 21 standard offsets, including baseline.
    pub const ALL: Self = Self((1 << 21) - 1);

    /// Decode the hardware adapter's exact supported offset mask.
    /// # Errors
    /// Bits outside the HE offset domain.
    pub const fn from_bits(bits: u32) -> Result<Self, Error> {
        if bits & !Self::ALL.0 != 0 {
            Err(Error::Invalid)
        } else {
            Ok(Self(bits))
        }
    }

    /// Convert a contiguous standard range to its exact set.
    #[must_use = "use the actual supported offset set"]
    pub const fn from_range(range: Range) -> Self {
        Self(((1 << (range.max.db() + 1)) - 1) & !((1 << range.min.db()) - 1))
    }

    /// Whether a particular threshold is qualified.
    #[must_use = "do not program an unsupported quantized threshold"]
    pub const fn contains(self, offset: Offset) -> bool {
        self.0 & (1 << offset.db()) != 0
    }

    const fn restrict(self, range: Option<Range>) -> Self {
        match range {
            Some(range) => Self(self.0 & Self::from_range(range).0),
            None => Self::NONE,
        }
    }

    /// Iterate all qualified values in increasing threshold order.
    pub fn iter(self) -> impl Iterator<Item = Offset> {
        (0..=20)
            .map(Offset)
            .filter(move |&offset| self.contains(offset))
    }
}

/// HE spatial reuse group, not a peer identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Group {
    /// Inter-BSS non-SRG PPDU.
    NonSrg,
    /// Inter-BSS intra-SRG PPDU.
    Srg,
}

/// Actual frame classifier evidence. The MAC/PHY owner decides inter-BSS
/// versus intra-BSS using the standard's full classification rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Membership {
    /// Qualified, nonzero BSS color from the actual PPDU.
    Color(NonZeroU8),
    /// Qualified six-bit partial BSSID from the actual PPDU.
    PartialBssid(u8),
}

/// Independent BSS classification, not inferred merely from a bitmap.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Bss {
    /// Own BSS (including same MLD/association as appropriate).
    Own,
    /// No reliable classification, or color collision/ambiguous reception.
    Unknown,
    /// Qualified inter-BSS PPDU, with no known color collision.
    Foreign {
        /// Group identification field actually available for this PPDU.
        membership: Option<Membership>,
    },
}

fn classify(parameters: Option<Parameters>, bss: Bss) -> Result<Option<Group>, Error> {
    let Bss::Foreign { membership } = bss else {
        return Ok(None);
    };
    if matches!(membership, Some(Membership::Color(color)) if color.get() >= 64)
        || matches!(membership, Some(Membership::PartialBssid(partial)) if partial >= 64)
    {
        return Err(Error::Invalid);
    }
    let Some(srg) = parameters.and_then(Parameters::srg) else {
        return Ok(Some(Group::NonSrg));
    };
    let matched = match membership {
        Some(Membership::Color(color)) => srg.colors & (1u64 << color.get()) != 0,
        Some(Membership::PartialBssid(partial)) => srg.partial_bssids & (1u64 << partial) != 0,
        None if srg.colors == 0 && srg.partial_bssids == 0 => false,
        None => return Ok(None),
    };
    Ok(Some(if matched { Group::Srg } else { Group::NonSrg }))
}

impl Parameters {
    /// Classify only an independently qualified foreign PPDU. Unknown
    /// membership with a nonempty SRG cannot be treated as non-SRG.
    /// # Errors
    /// Invalid or reserved advertisement or out-of-range membership field.
    pub fn classify(self, bss: Bss) -> Result<Option<Group>, Error> {
        classify(Some(self.qualify()?), bss)
    }
}

/// Exact link, physical tuning, policy and hardware capability incarnation.
/// Epochs are assigned by the existing owners, never recycled numeric slots.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity {
    /// Original link scope, not peer-specific telemetry.
    pub scope: Scope,
    /// Live RF grant ticket.
    pub ticket: Ticket,
    /// Current exact physical context (including bandwidth and puncturing).
    pub context: Context,
    /// Beacon/control/association policy revision.
    pub policy: NonZeroU64,
    /// Hardware capabilities and power calibration revision.
    pub capability: NonZeroU64,
}

/// Original source of the advertised policy, separate from applied settings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    /// Locally owned AP beacon/control policy.
    LocalAp,
    /// Qualified associated AP's original link BSSID.
    Peer([u8; 6]),
}

/// Most recent qualified policy observation. Absent IE in a complete beacon
/// is distinct from missing or stale observation of that beacon.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Advertisement {
    /// Original exact link/policy coordinates.
    pub identity: Identity,
    /// Original AP source.
    pub origin: Origin,
    /// Observation time (or actual local policy publication time).
    pub seen: Stamp,
    /// Decoded IE, or confirmed absence of the element.
    pub parameters: Option<Parameters>,
}

/// Standard reference power selected by the qualified device capability
/// adapter. Do not infer this from an unverified advertised NSS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReferencePower {
    /// 21 dBm reference.
    Dbm21,
    /// 25 dBm reference, only when specifically qualified.
    Dbm25,
}

impl ReferencePower {
    const fn mbm(self) -> i32 {
        match self {
            Self::Dbm21 => 2100,
            Self::Dbm25 => 2500,
        }
    }
}

/// Actual capability and power-convention qualification.
///
/// Covers the exact link/waveform, detector normalization to 20 MHz and
/// enforceable TXOP power restrictions. Missing qualification supplies no hardware range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Hardware {
    /// Exact capability revision, matching the link identity.
    pub revision: NonZeroU64,
    /// Exact supported non-SRG thresholds. Empty when unqualified.
    pub non_srg: Thresholds,
    /// Exact supported SRG thresholds. Empty when unqualified.
    pub srg: Thresholds,
    /// Applicable standard reference power.
    pub reference: ReferencePower,
    /// Upper bound from programmed conducted power to actual antenna
    /// connector power (mB), including the exact multi-chain convention.
    pub connector_gain_mbi: i32,
    /// Lowest power setting usable by this waveform/service contract.
    pub min_programmed_mbm: i32,
}

/// Locally applied threshold settings. None disables the corresponding
/// spatial reuse class; this is not a request to disable ordinary reception.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Setting {
    /// Non-SRG threshold, if enabled.
    pub non_srg: Option<Offset>,
    /// SRG threshold, if enabled.
    pub srg: Option<Offset>,
}

impl Setting {
    /// No OBSS-PD spatial reuse.
    pub const OFF: Self = Self {
        non_srg: None,
        srg: None,
    };
    /// Whether any elevated class is selected.
    #[must_use = "distinguish an active SR setting from ordinary reception"]
    pub const fn active(self) -> bool {
        self.non_srg.is_some() || self.srg.is_some()
    }
    /// Selected threshold for one class.
    #[must_use = "use the exact applied class threshold"]
    pub const fn get(self, group: Group) -> Option<Offset> {
        match group {
            Group::NonSrg => self.non_srg,
            Group::Srg => self.srg,
        }
    }
    /// Replace one class, retaining the other.
    #[must_use = "use the revised combined setting"]
    pub const fn with(self, group: Group, value: Option<Offset>) -> Self {
        match group {
            Group::NonSrg => Self {
                non_srg: value,
                ..self
            },
            Group::Srg => Self { srg: value, ..self },
        }
    }
}

/// Threshold and power constraints produced by a live authority check.
///
/// These are advice only: before publishing, reconstruct against the
/// current grant, policy and capability generations. Retain the applicable
/// bound for the full resulting TXOP, including all its PPDUs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Plan {
    /// Original exact scope and generations.
    pub identity: Identity,
    /// Original local setting.
    pub setting: Setting,
    /// Time of this exact RF/policy evaluation.
    pub evaluated_at: Stamp,
    /// Original regulatory grant expiry in its monotonic ms domain.
    pub expires_ms: u64,
    /// Minimum usable programmed power for the qualified waveform/service.
    pub minimum_mbm: i32,
    /// Ordinary TX regulatory ceiling (does not include SR coupling).
    pub ordinary_mbm: i32,
    /// Maximum programmed power for non-SRG reuse TXOPs.
    pub non_srg_mbm: Option<i32>,
    /// Maximum programmed power for SRG reuse TXOPs.
    pub srg_mbm: Option<i32>,
    /// Tightest cap if hardware uses a single power limit for both classes.
    pub common_mbm: i32,
}

/// Candidate to ignore a qualified inter-BSS PPDU below the selected
/// threshold.
///
/// This does not override NAV, energy detection, CCA, service
/// scheduling, coexistence or any other existing TX admission constraint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Opportunity {
    /// Original freshly evaluated plan.
    pub plan: Plan,
    /// Actual classified group of the observed PPDU.
    pub group: Group,
    /// Selected 20 MHz reference threshold.
    pub threshold: Offset,
    /// Maximum programmed power to retain through the entire resulting TXOP.
    pub cap_mbm: i32,
}

/// Immutable preview of the current original regulatory and peer policy.
/// Distinct from the advertised parameters and physical applied state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Budget {
    identity: Identity,
    non_srg: Thresholds,
    srg: Thresholds,
    parameters: Option<Parameters>,
    evaluated_at: Stamp,
    expires_ms: u64,
    non_srg_min: Offset,
    srg_min: Offset,
    regulatory_mbm: i32,
    hardware: Hardware,
}

impl Budget {
    /// Resolve advertised limits and hardware intersection against the exact
    /// current RF transmit grant, with no new grant or duplicate owner.
    /// # Errors
    /// Stale/foreign advertisement, invalid control, unsupported PHY,
    /// expired or denied RF authority, or infeasible power.
    pub fn new<P: PolicyProvider>(
        authority: &mut Owner<'_, P>,
        identity: Identity,
        advertisement: Advertisement,
        hardware: Hardware,
        now: Stamp,
        rf_now_ms: u64,
        max_age_ns: NonZeroU64,
    ) -> Result<Self, Error> {
        let grant = authority
            .validate(identity.ticket, true, rf_now_ms)
            .map_err(Error::Authority)?;
        if advertisement.identity != identity
            || identity.scope.radio != grant.context.id.radio()
            || identity.scope.interface.is_none()
            || identity.scope.link.is_none()
            || identity.scope.peer.is_some()
            || identity.context != grant.context
            || grant.request.channel != grant.context.channel
            || hardware.revision != identity.capability
            || now
                .elapsed_ns(advertisement.seen)
                .is_none_or(|age| age > max_age_ns.get())
        {
            return Err(Error::Stale);
        }
        let source_matches = match (advertisement.origin, grant.request.operation) {
            (Origin::LocalAp, Operation::Initiate(_)) => true,
            (Origin::Peer(bssid), Operation::Client(network)) => bssid == network.evidence().bssid,
            _ => false,
        };
        if !source_matches || !matches!(grant.request.phy, Phy::He | Phy::Eht) {
            return Err(Error::Unsupported);
        }
        let regulatory_mbm = grant.admission.conducted_mbm.ok_or(Error::Power)?;
        if regulatory_mbm < hardware.min_programmed_mbm {
            return Err(Error::Power);
        }
        let parameters = advertisement
            .parameters
            .map(Parameters::qualify)
            .transpose()?;
        let non_srg = if parameters.is_some_and(|p| p.control().non_srg_disallowed()) {
            None
        } else {
            Some(Range::new(
                Offset::BASE,
                Offset::new(parameters.and_then(Parameters::non_srg).unwrap_or(20))?,
            )?)
        };
        let srg = parameters
            .and_then(Parameters::srg)
            .map(|p| Range::new(Offset::new(p.min_offset)?, Offset::new(p.max_offset)?))
            .transpose()?;
        Ok(Self {
            identity,
            non_srg: hardware.non_srg.restrict(non_srg),
            srg: hardware.srg.restrict(srg),
            parameters,
            evaluated_at: now,
            expires_ms: grant.admission.expires_ms,
            non_srg_min: Offset::BASE,
            srg_min: srg.map_or(Offset::BASE, Range::min),
            regulatory_mbm,
            hardware,
        })
    }

    /// Original immutable identity.
    #[must_use = "bind advice to the same RF and policy generations"]
    pub const fn identity(self) -> Identity {
        self.identity
    }

    /// Thresholds from advertised and actual hardware eligibility.
    #[must_use = "select within the qualified class bounds"]
    pub const fn thresholds(self, group: Group) -> Thresholds {
        match group {
            Group::NonSrg => self.non_srg,
            Group::Srg => self.srg,
        }
    }

    /// Timestamp of the live RF/policy evaluation.
    #[must_use = "reject stale budgets when deciding on a new snapshot"]
    pub const fn evaluated_at(self) -> Stamp {
        self.evaluated_at
    }

    /// Classify with the same actual policy used for the power budget.
    /// A known absent IE has no SRG, not an unknown policy generation.
    /// # Errors
    /// Invalid membership evidence.
    pub fn classify(self, bss: Bss) -> Result<Option<Group>, Error> {
        classify(self.parameters, bss)
    }

    /// Check one actual qualified PPDU against a locally selected threshold.
    /// The caller supplies normalized 20 MHz detector evidence, not raw
    /// wideband RSSI. An equal threshold does not create an opportunity.
    /// # Errors
    /// Invalid classification or invalid setting/power constraints.
    pub fn opportunity(
        self,
        setting: Setting,
        bss: Bss,
        level_mbm: i32,
    ) -> Result<Option<Opportunity>, Error> {
        let plan = self.plan(setting)?;
        let Some(group) = self.classify(bss)? else {
            return Ok(None);
        };
        let Some(threshold) = setting.get(group) else {
            return Ok(None);
        };
        if level_mbm >= threshold.threshold_mbm() {
            return Ok(None);
        }
        let cap_mbm = match group {
            Group::NonSrg => plan.non_srg_mbm,
            Group::Srg => plan.srg_mbm,
        }
        .ok_or(Error::Power)?;
        Ok(Some(Opportunity {
            plan,
            group,
            threshold,
            cap_mbm,
        }))
    }

    fn power(self, group: Group, offset: Option<Offset>) -> Result<Option<i32>, Error> {
        let Some(offset) = offset else {
            return Ok(None);
        };
        if offset == Offset::BASE || !self.thresholds(group).contains(offset) {
            return Err(Error::Unsupported);
        }
        // IEEE 802.11ax OBSS-PD coupling uses the applicable group's
        // advertised minimum, not the hardware-intersection minimum.
        let min = match group {
            Group::NonSrg => self.non_srg_min,
            Group::Srg => self.srg_min,
        };
        let reduction = i32::from(offset.db() - min.db()) * 100;
        let ceiling = if reduction == 0 {
            self.regulatory_mbm
        } else {
            let coupled = self
                .hardware
                .reference
                .mbm()
                .checked_sub(reduction)
                .and_then(|cap| cap.checked_sub(self.hardware.connector_gain_mbi))
                .ok_or(Error::Power)?;
            self.regulatory_mbm.min(coupled)
        };
        if ceiling < self.hardware.min_programmed_mbm {
            return Err(Error::Power);
        }
        Ok(Some(ceiling))
    }

    /// Bound both class thresholds and the corresponding power restrictions.
    /// The returned plan is not a TX grant, firmware acknowledgement or
    /// permission to ignore an own/unknown BSS PPDU.
    /// # Errors
    /// Unsupported/out-of-range class, infeasible or overflowing power.
    pub fn plan(self, setting: Setting) -> Result<Plan, Error> {
        let non_srg_mbm = self.power(Group::NonSrg, setting.non_srg)?;
        let srg_mbm = self.power(Group::Srg, setting.srg)?;
        Ok(Plan {
            identity: self.identity,
            setting,
            evaluated_at: self.evaluated_at,
            expires_ms: self.expires_ms,
            minimum_mbm: self.hardware.min_programmed_mbm,
            ordinary_mbm: self.regulatory_mbm,
            non_srg_mbm,
            srg_mbm,
            common_mbm: self
                .regulatory_mbm
                .min(non_srg_mbm.unwrap_or(self.regulatory_mbm))
                .min(srg_mbm.unwrap_or(self.regulatory_mbm)),
        })
    }
}
