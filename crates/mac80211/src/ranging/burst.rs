// SPDX-License-Identifier: GPL-2.0-only
//! Runtime burst statistics over already-qualified exchanges.
//!
//! Observed envelopes are not confidence intervals or guarantees of direct
//! path propagation. No independence assumption or division of systematic
//! error by sample count is made. The session owner supplies the exact burst,
//! expected paths, and an independently qualified cross-path selection model.

use core::num::{NonZeroU64, NonZeroUsize};

use super::{
    Applied, Bounds, DistanceMm, Error, ExchangeId, FineCorrection, FineEvidence, Measurement,
    Result, Timestamp, distance_mm, peer,
    robust::{central, median_mad, sort_by_key},
};
use crate::telemetry::Scope;

/// Original session and channel incarnation. The exact burst additionally
/// supplies its admitted measurement receipts in [Plan].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity {
    /// Exact device, radio, interface, link and peer incarnations.
    pub scope: Scope,
    /// Exact channel-context incarnation.
    pub channel_generation: NonZeroU64,
    /// Session incarnation from the original owner.
    pub session: NonZeroU64,
}

impl From<ExchangeId> for Identity {
    fn from(id: ExchangeId) -> Self {
        Self {
            scope: id.scope,
            channel_generation: id.channel_generation,
            session: id.session,
        }
    }
}

/// Evidence classes must not be silently promoted or mixed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Provenance {
    /// Independently calibrated timestamp quartet, including remote radio.
    Calibrated,
    /// Finite conditional bounds from peer timestamp claims and rate evidence.
    PeerBounded,
    /// Nominal peer reporting units, with unknown physical uncertainty.
    PeerNominal,
}

/// A borrowed, already-qualified measurement. No raw RTT constructor.
#[derive(Clone, Copy, Debug)]
pub enum Evidence<'a> {
    /// Qualified calibrated exchange.
    Calibrated(&'a Measurement<'a>),
    /// Original correlated classic FTM peer feedback and qualified local pair.
    Peer(&'a peer::Measurement<'a>),
}

impl Evidence<'_> {
    /// Original exchange identity, including its non-reused measurement ID.
    #[must_use = "retain the original exchange identity"]
    pub const fn id(self) -> ExchangeId {
        match self {
            Self::Calibrated(measured) => measured.exchange().id(),
            Self::Peer(measured) => measured.burst_context().0.id,
        }
    }

    /// The qualification class of the available RTT interval.
    #[must_use = "preserve conditional or unknown uncertainty"]
    pub const fn provenance(self) -> Provenance {
        match self {
            Self::Calibrated(_) => Provenance::Calibrated,
            Self::Peer(measured) => {
                if measured.bounded_rtt_ps().is_some() {
                    Provenance::PeerBounded
                } else {
                    Provenance::PeerNominal
                }
            }
        }
    }

    fn bounds(self) -> Bounds {
        match self {
            Self::Calibrated(measured) => measured.rtt_ps(),
            Self::Peer(measured) => measured
                .bounded_rtt_ps()
                .unwrap_or_else(|| measured.nominal_rtt_ps()),
        }
    }
}

// Fine coefficient values and uncertainties may vary per measurement; their
// independently qualified conversion incarnation must not change unnoticed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FineSource {
    Qualcomm,
    Qualified(NonZeroU64),
}

const fn fine_source(evidence: FineEvidence) -> FineSource {
    match evidence {
        FineEvidence::Qualcomm { .. } => FineSource::Qualcomm,
        FineEvidence::Qualified { source, .. } => FineSource::Qualified(source),
    }
}

fn same_fine(a: FineCorrection, b: FineCorrection) -> bool {
    match (a, b) {
        (FineCorrection::NotRequired, FineCorrection::NotRequired)
        | (FineCorrection::AlreadyApplied(None), FineCorrection::AlreadyApplied(None)) => true,
        (FineCorrection::Apply(a), FineCorrection::Apply(b)) => fine_source(a) == fine_source(b),
        (FineCorrection::AlreadyApplied(Some(a)), FineCorrection::AlreadyApplied(Some(b))) => {
            fine_source(a.evidence) == fine_source(b.evidence)
        }
        _ => false,
    }
}

// The rate error is an observation bound, not a clock incarnation. Keep
// its actual propagated interval per sample; allow the bound to improve.
fn same_clock(a: &Timestamp<'_>, b: &Timestamp<'_>) -> bool {
    let a = a.observation().counter;
    let b = b.observation().counter;
    a.domain() == b.domain() && a.bits() == b.bits()
}

fn same_generation(a: &Timestamp<'_>, b: &Timestamp<'_>) -> bool {
    let ka = a.key();
    let kb = b.key();
    ka.radio == kb.radio
        && ka.board == kb.board
        && ka.generation == kb.generation
        && ka.mode == kb.mode
        && same_clock(a, b)
}

// Host calibration contributions are a set of uniquely validated stages,
// not an ordered wire sequence. Different storage order is not a new path.
fn same_applied(a: Applied<'_>, b: Applied<'_>) -> bool {
    match (a, b) {
        (Applied::Firmware, Applied::Firmware) => true,
        (Applied::Host(a), Applied::Host(b)) => {
            if core::ptr::eq(a, b) {
                return true;
            }
            let a = a.contributions();
            let b = b.contributions();
            a == b || (a.len() == b.len() && a.iter().all(|stage| b.contains(stage)))
        }
        _ => false,
    }
}

fn same_timestamps<const N: usize>(a: &[Timestamp<'_>; N], b: &[Timestamp<'_>; N]) -> bool {
    a.iter().zip(b).all(|(a, b)| {
        a.key() == b.key()
            && same_clock(a, b)
            && same_applied(a.applied(), b.applied())
            && same_fine(a.observation().fine, b.observation().fine)
    })
}

const fn rate_source(rate: peer::PeerRate) -> Option<NonZeroU64> {
    match rate {
        peer::PeerRate::Unknown => None,
        peer::PeerRate::Bounded { source, .. } => Some(source),
    }
}

/// Expected exact path, represented by borrowed qualified context.
///
/// A representative supplies only identity/calibration, never a sample count.
/// It may come from another burst with the same live peer/channel context.
#[derive(Clone, Copy, Debug)]
pub struct Path<'a>(Evidence<'a>);

impl<'a> Path<'a> {
    /// Derive the path context from real qualified evidence.
    #[must_use = "retain the qualified antenna path context"]
    pub const fn new(evidence: Evidence<'a>) -> Self {
        Self(evidence)
    }

    /// Original representative, for provenance and diagnostics.
    #[must_use = "retain exact physical calibration evidence"]
    pub const fn representative(self) -> Evidence<'a> {
        self.0
    }

    fn matches(self, evidence: Evidence<'_>) -> bool {
        if self.0.provenance() != evidence.provenance() {
            return false;
        }
        let a = self.0.id();
        let b = evidence.id();
        if a.scope != b.scope || a.channel_generation != b.channel_generation {
            return false;
        }
        match (self.0, evidence) {
            (Evidence::Calibrated(a), Evidence::Calibrated(b)) => {
                a.exchange().peer_radio() == b.exchange().peer_radio()
                    && same_timestamps(a.exchange().timestamps(), b.exchange().timestamps())
            }
            (Evidence::Peer(a), Evidence::Peer(b)) => {
                let (a, local_a, rate_a) = a.burst_context();
                let (b, local_b, rate_b) = b.burst_context();
                a.local == b.local
                    && a.peer == b.peer
                    && a.bssid == b.bssid
                    && rate_source(rate_a) == rate_source(rate_b)
                    && same_timestamps(local_a, local_b)
            }
            _ => false,
        }
    }

    // Different calibrated paths may have different chain masks, PHYs and
    // calibration coefficients, but not a different remote physical radio or
    // a different local/remote role. Cross-path equivalence is still an
    // explicit caller qualification, not inferred from matching fields.
    fn compatible(self, other: Self) -> bool {
        if self.0.provenance() != other.0.provenance() {
            return false;
        }
        match (self.0, other.0) {
            (Evidence::Calibrated(a), Evidence::Calibrated(b)) => {
                a.exchange().peer_radio() == b.exchange().peer_radio()
                    && a.exchange()
                        .timestamps()
                        .iter()
                        .zip(b.exchange().timestamps())
                        .all(|(a, b)| same_generation(a, b))
            }
            (Evidence::Peer(a), Evidence::Peer(b)) => {
                let (a, local_a, rate_a) = a.burst_context();
                let (b, local_b, rate_b) = b.burst_context();
                a.local == b.local
                    && a.peer == b.peer
                    && a.bssid == b.bssid
                    && rate_source(rate_a) == rate_source(rate_b)
                    && local_a
                        .iter()
                        .zip(local_b)
                        .all(|(a, b)| same_generation(a, b))
            }
            _ => false,
        }
    }
}

/// Point statistic after robust per-path gating and exchange grouping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PoolCenter {
    /// Median of the per-exchange medians; resistant to heavy-tailed error.
    Median,
    /// Arithmetic mean of the per-exchange medians, rounded toward zero.
    /// The caller qualifies this model for the remaining inlier distribution.
    Mean,
}

/// Explicit cross-path qualification, never a stock vendor heuristic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Selection {
    /// Robust pooled exchange statistic, provided independently qualified paths agree.
    /// Multiple antenna observations of one exchange share one weight.
    Pooled {
        /// Incarnation of the external path compatibility evidence.
        qualification: NonZeroU64,
        /// Explicit pooled center statistic after the per-path gates.
        center: PoolCenter,
        /// Largest permitted separation between usable path medians.
        max_center_separation_ps: u64,
    },
    /// Select the earliest robust path under a qualified multipath model.
    Earliest {
        /// Incarnation of the external earliest-path qualification.
        qualification: NonZeroU64,
        /// Additive signed selection-bias/error interval from that model.
        /// Not inferred from the minimum or the number of paths.
        selection_adjustment_ps: Bounds,
    },
}

/// Explicit burst coverage and robust gate configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Minimum unique inliers in each usable path, in addition to a strict majority.
    pub minimum_inliers: NonZeroUsize,
    /// Minimum usable path contexts; set to expected count to require all.
    /// This does not imply disjoint antennas or statistical independence.
    pub minimum_paths: NonZeroUsize,
    /// Minimum distinct exchange identities contributing to the aggregate.
    pub minimum_exchanges: NonZeroUsize,
    /// Optional maximum absolute midpoint deviation from each path median.
    /// No implicit bandwidth-dependent vendor threshold.
    pub max_deviation_ps: Option<u64>,
    /// Additional shared signed systematic correction/error, applied once.
    /// Already propagated timestamp/calibration bounds are not subtracted.
    pub systematic_ps: Bounds,
    /// Explicit cross-path estimator model.
    pub selection: Selection,
}

/// One exact observation receipt admitted by the original ranging owner.
///
/// Distinct antenna observations may legitimately share an exchange ID.
/// They must have different expected path indices and are correlated, not
/// additional independent exchanges. Order by measurement then path.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Receipt {
    /// Original non-reused exchange identity within the session.
    pub measurement: NonZeroU64,
    /// Index into this plan's exact path declarations.
    pub path: usize,
}

/// Exact burst admission, borrowed from the original session owner.
///
/// A session can contain several bursts. An explicit sorted set of original
/// admitted exchange receipts prevents delayed feedback from an earlier burst
/// in the same session from being accepted. IDs need not be consecutive.
#[derive(Clone, Copy, Debug)]
pub struct Plan<'a> {
    /// Live session/channel context.
    pub identity: Identity,
    /// Strictly increasing original exchange/path receipts admitted to this burst.
    pub receipts: &'a [Receipt],
    /// Expected, independently qualified antenna paths.
    pub paths: &'a [Path<'a>],
    /// Coverage, uncertainty and selection requirements.
    pub policy: &'a Policy,
}

/// Per-input disposition, in the same order as the original input.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Disposition {
    /// Qualified inlier (its path may still lack sufficient coverage).
    Inlier,
    /// Outside the exact burst/peer/channel lifetime.
    Foreign,
    /// Exact session matches, but the original receipt was not admitted to this burst.
    Unadmitted,
    /// No declared path matches the complete calibration context.
    UnknownPath,
    /// Reused exact exchange/path receipt: all copies rejected.
    Duplicate,
    /// Midpoint outside the explicit per-path gate.
    Outlier,
}

/// Caller-owned scratch/output record, initialized with EMPTY.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sample {
    index: usize,
    path: usize,
    measurement: NonZeroU64,
    bounds: Bounds,
    deviation: u64,
    pooled_center: Option<i64>,
    disposition: Disposition,
}

impl Sample {
    /// Initial storage value; overwritten by each evaluation.
    pub const EMPTY: Self = Self {
        index: 0,
        path: usize::MAX,
        measurement: NonZeroU64::MIN,
        bounds: Bounds::point(0),
        deviation: 0,
        pooled_center: None,
        disposition: Disposition::Foreign,
    };

    /// Original input index after evaluation.
    #[must_use = "match the report to its original evidence"]
    pub const fn index(self) -> usize {
        self.index
    }

    /// Matching expected path index, if qualified.
    #[must_use = "retain the exact path classification"]
    pub const fn path(self) -> Option<usize> {
        if self.path == usize::MAX {
            None
        } else {
            Some(self.path)
        }
    }

    /// Raw signed interval from the original evidence, including rejected
    /// observations. Peer-nominal intervals remain diagnostic only.
    #[must_use = "retain the original evidence qualification when interpreting this interval"]
    pub const fn diagnostic_rtt_ps(&self) -> Bounds {
        self.bounds
    }

    /// Classification or rejection reason.
    #[must_use = "handle the actual sample disposition"]
    pub const fn disposition(self) -> Disposition {
        self.disposition
    }
}

/// Per-path coverage and empirical dispersion, even for an unusable path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PathReport {
    /// Number of matching inputs, including duplicates.
    pub received: usize,
    /// Number of unique eligible observations before gating.
    pub unique: usize,
    /// Number passing the gate.
    pub inliers: usize,
    /// Median of all unique eligible midpoints.
    pub median_ps: Option<i64>,
    /// Median absolute deviation of the same population.
    pub mad_ps: Option<u64>,
    /// Median of inlier midpoints.
    pub center_ps: Option<i64>,
    /// Envelope of all inlier intervals, before additional systematic error.
    /// For a peer-nominal path this remains a diagnostic envelope only.
    pub observed_ps: Option<Bounds>,
    /// Whether count and strict-majority requirements are met.
    pub usable: bool,
}

impl PathReport {
    /// Initial storage, also the exact report for a missing path.
    pub const EMPTY: Self = Self {
        received: 0,
        unique: 0,
        inliers: 0,
        median_ps: None,
        mad_ps: None,
        center_ps: None,
        observed_ps: None,
        usable: false,
    };
}

/// Why no aggregate estimate is justified; per-path results remain available.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unavailable {
    /// Insufficient declared paths met the coverage requirement.
    Coverage,
    /// Usable paths differ in peer/radio/evidence provenance.
    Incompatible,
    /// Pooled path medians exceed the qualified separation bound.
    Disagreement,
}

/// Successful empirical aggregate. The uncertainty envelope is conditional
/// on the original evidence and supplied systematic/selection model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Estimate {
    // Keep the evidence qualification inseparable from the interval.
    provenance: Provenance,
    /// Raw robust point estimate (signed ps).
    pub center_ps: i64,
    /// Empirical envelope before additional corrections.
    pub observed_ps: Bounds,
    /// Additional shared correction/error.
    pub systematic_ps: Bounds,
    /// Additional selection correction/error, zero for pooling.
    pub selection_adjustment_ps: Bounds,
    // Empirical interval; kept private to prevent treating nominal-only
    // peer diagnostics as a physical uncertainty bound.
    interval_ps: Bounds,
    /// Count of paths meeting coverage requirements.
    pub usable_paths: usize,
    /// Count of original inliers contributing to this estimate.
    pub samples: usize,
    /// Distinct original exchanges contributing to the estimate. Multiple
    /// admitted paths of the same exchange do not increase this count.
    pub exchanges: usize,
    /// Selected path for earliest mode; None for pooled mode.
    pub selected_path: Option<usize>,
    /// Original qualification and model.
    pub selection: Selection,
}

impl Estimate {
    /// Qualification class of all contributing intervals.
    #[must_use = "preserve conditional or unknown uncertainty"]
    pub const fn provenance(&self) -> Provenance {
        self.provenance
    }

    /// Signed empirical RTT interval for calibrated or bounded peer evidence.
    /// Peer bounds remain conditional claims, as indicated by provenance.
    /// None means no finite physical uncertainty has been established.
    #[must_use = "do not replace unknown uncertainty with nominal diagnostics"]
    pub const fn bounded_rtt_ps(&self) -> Option<Bounds> {
        match self.provenance {
            Provenance::Calibrated | Provenance::PeerBounded => Some(self.interval_ps),
            Provenance::PeerNominal => None,
        }
    }

    /// Signed diagnostic interval, even if the peer's uncertainty is unknown.
    #[must_use = "retain the qualification class alongside nominal diagnostics"]
    pub const fn diagnostic_rtt_ps(&self) -> Bounds {
        self.interval_ps
    }

    /// Signed free-space conversion of finite qualified/conditional bounds.
    /// # Errors
    /// Unrepresentable distance.
    pub fn bounded_distance_mm(&self) -> Result<Option<DistanceMm>> {
        self.bounded_rtt_ps().map(distance_mm).transpose()
    }

    /// Signed free-space conversion of the diagnostic interval. For nominal
    /// peer evidence this is not a physical uncertainty bound.
    /// # Errors
    /// Unrepresentable distance.
    pub fn diagnostic_distance_mm(&self) -> Result<DistanceMm> {
        distance_mm(self.interval_ps)
    }
}

/// Aggregate result. Rejections are not silently converted to zero range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Qualified empirical estimate.
    Estimate(Estimate),
    /// Not enough compatible evidence to estimate.
    Unavailable(Unavailable),
}

fn classify(plan: &Plan<'_>, evidence: Evidence<'_>, index: usize) -> Sample {
    let id = evidence.id();
    let mut record = Sample {
        index,
        measurement: id.measurement,
        bounds: evidence.bounds(),
        ..Sample::EMPTY
    };
    if Identity::from(id) == plan.identity {
        let start = plan
            .receipts
            .partition_point(|r| r.measurement < id.measurement);
        let receipts = &plan.receipts[start..];
        let count = receipts.partition_point(|r| r.measurement == id.measurement);
        if count == 0 {
            record.disposition = Disposition::Unadmitted;
        } else if let Some(receipt) = receipts[..count]
            .iter()
            .find(|r| plan.paths[r.path].matches(evidence))
        {
            record.path = receipt.path;
            record.disposition = Disposition::Inlier;
        } else if let Some(path) = plan.paths.iter().position(|path| path.matches(evidence)) {
            record.path = path;
            record.disposition = Disposition::Unadmitted;
        } else {
            record.disposition = Disposition::UnknownPath;
        }
    }
    record
}

fn reject_duplicates(work: &mut [Sample]) {
    // All qualified samples sort first. Do not let foreign/unknown-path
    // packets invalidate an otherwise valid receipt.
    sort_by_key(work, |item| (item.disposition, item.measurement, item.path));
    let qualified = work.partition_point(|item| item.disposition == Disposition::Inlier);
    let mut rest = &mut work[..qualified];
    while let Some(first) = rest.first() {
        let id = (first.measurement, first.path);
        let count = rest.partition_point(|item| (item.measurement, item.path) == id);
        let (group, tail) = rest.split_at_mut(count);
        if count > 1 {
            for item in group {
                item.disposition = Disposition::Duplicate;
            }
        }
        rest = tail;
    }
}

fn envelope(work: &[Sample]) -> Result<Bounds> {
    let lo = work
        .iter()
        .map(|item| item.bounds.lower())
        .min()
        .ok_or(Error::InsufficientEvidence)?;
    let hi = work
        .iter()
        .map(|item| item.bounds.upper())
        .max()
        .ok_or(Error::InsufficientEvidence)?;
    Bounds::new(lo, hi)
}

const fn center(item: &Sample) -> i64 {
    item.bounds.midpoint()
}

fn summarize(work: &mut [Sample], policy: &Policy) -> Result<PathReport> {
    let unique = work.partition_point(|item| item.disposition == Disposition::Inlier);
    let mut report = PathReport {
        received: work.len(),
        unique,
        ..PathReport::EMPTY
    };
    if unique == 0 {
        return Ok(report);
    }
    let eligible = &mut work[..unique];
    let (median, mad) = median_mad(
        eligible,
        center,
        |item| item.deviation,
        |item, d| item.deviation = d,
    )?;
    report.median_ps = Some(median);
    report.mad_ps = Some(mad);
    let count = eligible.partition_point(|item| {
        policy
            .max_deviation_ps
            .is_none_or(|max| item.deviation <= max)
    });
    let (inliers, outliers) = eligible.split_at_mut(count);
    for item in outliers {
        item.disposition = Disposition::Outlier;
    }
    report.inliers = count;
    if count != 0 {
        sort_by_key(inliers, center);
        report.center_ps = Some(central(inliers, center, i64::midpoint)?);
        report.observed_ps = Some(envelope(inliers)?);
    }
    report.usable = count >= policy.minimum_inliers.get() && count > unique / 2;
    Ok(report)
}

fn paths_report(work: &mut [Sample], reports: &mut [PathReport], policy: &Policy) -> Result<()> {
    sort_by_key(work, |item| (item.path, item.disposition));
    let mut rest = work;
    for (index, report) in reports.iter_mut().enumerate() {
        let count = rest.partition_point(|item| item.path == index);
        let (group, tail) = rest.split_at_mut(count);
        *report = summarize(group, policy)?;
        rest = tail;
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Aggregate {
    center: i64,
    observed: Bounds,
    samples: usize,
    exchanges: usize,
    selected: Option<usize>,
    adjustment: Bounds,
}

// One robust midpoint per original exchange: multiple inlier antenna
// observations are correlated. No extra storage or independent-noise
// assumption; the envelope still includes every contributing interval.
fn pooled(work: &mut [Sample], reports: &[PathReport], method: PoolCenter) -> Result<Aggregate> {
    let eligible = |item: &Sample| {
        item.disposition == Disposition::Inlier && reports.get(item.path).is_some_and(|p| p.usable)
    };
    sort_by_key(work, |item| {
        (!eligible(item), item.measurement, center(item))
    });
    let count = work.partition_point(eligible);
    let accepted = &mut work[..count];
    let observed = envelope(accepted)?;
    let mut rest = &mut *accepted;
    let mut exchanges = 0;
    let mut sum = 0_i128;
    while let Some(first) = rest.first() {
        let id = first.measurement;
        let group_size = rest.partition_point(|item| item.measurement == id);
        let (group, tail) = rest.split_at_mut(group_size);
        let group_center = central(group, center, i64::midpoint)?;
        match method {
            PoolCenter::Median => group[0].pooled_center = Some(group_center),
            PoolCenter::Mean => {
                sum = sum
                    .checked_add(i128::from(group_center))
                    .ok_or(Error::Overflow)?;
            }
        }
        exchanges += 1;
        rest = tail;
    }
    let center = match method {
        PoolCenter::Median => {
            sort_by_key(accepted, |item| {
                (item.pooled_center.is_none(), item.pooled_center)
            });
            central(
                &accepted[..exchanges],
                |item| item.pooled_center,
                |lo, hi| lo.zip(hi).map(|(lo, hi)| i64::midpoint(lo, hi)),
            )?
            .ok_or(Error::InsufficientEvidence)?
        }
        PoolCenter::Mean => {
            let count = i128::try_from(exchanges).map_err(|_| Error::Overflow)?;
            let mean = crate::wide_math::signed_div(sum, count, sum < 0)
                .ok_or(Error::InsufficientEvidence)?;
            i64::try_from(mean).map_err(|_| Error::Overflow)?
        }
    };
    Ok(Aggregate {
        center,
        observed,
        samples: count,
        exchanges,
        selected: None,
        adjustment: Bounds::point(0),
    })
}

fn select(
    work: &mut [Sample],
    reports: &[PathReport],
    earliest: usize,
    selection: Selection,
) -> Result<Aggregate> {
    match selection {
        Selection::Earliest {
            selection_adjustment_ps,
            ..
        } => {
            let report = &reports[earliest];
            Ok(Aggregate {
                center: report.center_ps.ok_or(Error::InsufficientEvidence)?,
                observed: report.observed_ps.ok_or(Error::InsufficientEvidence)?,
                samples: report.inliers,
                exchanges: report.inliers,
                selected: Some(earliest),
                adjustment: selection_adjustment_ps,
            })
        }
        Selection::Pooled { center, .. } => pooled(work, reports, center),
    }
}

fn aggregate(
    paths: &[Path<'_>],
    work: &mut [Sample],
    reports: &[PathReport],
    policy: &Policy,
) -> Result<Outcome> {
    let usable = reports.iter().enumerate().filter(|(_, r)| r.usable);
    let count = usable.clone().count();
    if count < policy.minimum_paths.get() {
        return Ok(Outcome::Unavailable(Unavailable::Coverage));
    }
    let (first, _) = usable.clone().next().ok_or(Error::InsufficientEvidence)?;
    if usable
        .clone()
        .any(|(i, _)| !paths[first].compatible(paths[i]))
    {
        return Ok(Outcome::Unavailable(Unavailable::Incompatible));
    }
    let (earliest, low) = usable
        .clone()
        .filter_map(|(i, r)| r.center_ps.map(|v| (i, v)))
        .min_by_key(|&(i, v)| (v, i))
        .ok_or(Error::InsufficientEvidence)?;
    let high = usable
        .filter_map(|(_, r)| r.center_ps)
        .max()
        .ok_or(Error::InsufficientEvidence)?;
    if let Selection::Pooled {
        max_center_separation_ps,
        ..
    } = policy.selection
        && high.abs_diff(low) > max_center_separation_ps
    {
        return Ok(Outcome::Unavailable(Unavailable::Disagreement));
    }
    let result = select(work, reports, earliest, policy.selection)?;
    if result.exchanges < policy.minimum_exchanges.get() {
        return Ok(Outcome::Unavailable(Unavailable::Coverage));
    }
    let systematic = policy.systematic_ps;
    // Add each shared correction only once, using wide intermediates so a
    // compensating signed correction cannot cause false intermediate overflow.
    let interval_ps = Bounds::from_wide(
        i128::from(result.observed.lower())
            + i128::from(systematic.lower())
            + i128::from(result.adjustment.lower()),
        i128::from(result.observed.upper())
            + i128::from(systematic.upper())
            + i128::from(result.adjustment.upper()),
    )?;
    Ok(Outcome::Estimate(Estimate {
        provenance: paths[first].0.provenance(),
        center_ps: result.center,
        observed_ps: result.observed,
        systematic_ps: systematic,
        selection_adjustment_ps: result.adjustment,
        interval_ps,
        usable_paths: count,
        samples: result.samples,
        exchanges: result.exchanges,
        selected_path: result.selected,
        selection: policy.selection,
    }))
}

/// Evaluate one burst into caller-owned sample and path reports.
///
/// Each admitted exchange/path receipt may contribute only once. Distinct
/// qualified antenna observations of one exchange may contribute to their
/// respective path reports, but share one weight in the pooled statistic.
/// Missing paths remain explicit. Path declarations are compared by exact
/// qualified context, not a chain number or a vendor default. Pooling
/// rejects disagreement rather than silently choosing the smallest RTT.
/// The caller chooses a robust median or a mean of gated exchange medians.
///
/// The earliest policy requires an externally qualified additive selection
/// error model. Neither policy reduces correlated uncertainty with count.
///
/// # Errors
/// Incomplete identity, invalid/duplicate path declarations, insufficient
/// caller storage, impossible coverage configuration or arithmetic overflow.
/// On successful evaluation, sample reports are restored to input order.
pub fn estimate(
    plan: &Plan<'_>,
    evidence: &[Evidence<'_>],
    scratch: &mut [Sample],
    path_reports: &mut [PathReport],
) -> Result<Outcome> {
    let Plan {
        identity,
        paths,
        receipts,
        policy,
    } = *plan;
    if identity.scope.interface.is_none()
        || identity.scope.link.is_none()
        || identity.scope.peer.is_none()
        || policy.minimum_paths.get() > paths.len()
        || receipts.iter().any(|receipt| receipt.path >= paths.len())
        || receipts
            .windows(2)
            .any(|pair| matches!(pair, [a,b] if a >= b))
    {
        return Err(Error::Invalid);
    }
    for (index, path) in paths.iter().enumerate() {
        let id = path.0.id();
        if id.scope != identity.scope
            || id.channel_generation != identity.channel_generation
            || paths[..index].iter().any(|other| other.matches(path.0))
        {
            return Err(Error::Identity);
        }
    }
    let work = scratch
        .get_mut(..evidence.len())
        .ok_or(Error::InsufficientEvidence)?;
    let reports = path_reports
        .get_mut(..paths.len())
        .ok_or(Error::InsufficientEvidence)?;
    for (index, (item, &sample)) in work.iter_mut().zip(evidence).enumerate() {
        *item = classify(plan, sample, index);
    }
    reject_duplicates(work);
    paths_report(work, reports, policy)?;
    let result = aggregate(paths, work, reports, policy);
    for item in work.iter_mut() {
        item.pooled_center = None;
    }
    sort_by_key(work, |item| item.index);
    result
}
