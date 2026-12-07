// SPDX-License-Identifier: GPL-2.0-only
//! Per-link operating-mode ownership. The caller serializes MLME, shared RF,
//! sleep/service constraints, physical chain control and original TX status.
use core::num::NonZeroU64;

use crate::telemetry::Scope;

mod local;
mod peer;
/// Optional measured power and service tradeoff advice.
pub mod power;
mod wire;

pub use local::{
    Authority, Chains, Constraints, Hardware, Operation, Outcome, Request, Snapshot, Work,
};
pub use peer::{HeLimit, Peer, PeerReport, TxLimit};
pub use wire::{He, Signal, Smps, Streams, Vht, Width};

/// A nonreused link or peer operating-mode owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity {
    /// Qualified device/radio/interface/link/peer incarnation.
    pub scope: Scope,
    /// Owner incarnation.
    pub epoch: NonZeroU64,
}

impl Identity {
    const fn valid(self, peer: bool) -> bool {
        self.scope.interface.is_some()
            && self.scope.link.is_some()
            && self.scope.peer.is_some() == peer
    }
}

/// Rejected request or evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Malformed or unsupported mode/capability combination.
    Unsupported,
    /// Stale owner, work, or report.
    Stale,
    /// A physical operation is already outstanding.
    Busy,
    /// Current RF, residency, sleep or service constraints prohibit work.
    Blocked,
    /// Invalid or expired clock evidence.
    Time,
    /// Owner is closed; join original producers before retiring.
    Closed,
    /// Nonreused serial space exhausted.
    Exhausted,
}

/// Qualified negotiated stream capacities, indexed by PPDU width.
///
/// Wide maps translate each encoded 1..=8 count to its actual wide-width
/// capacity under the negotiated MCS/NSS maps and extended NSS signalling.
/// Zero denotes unsupported. The driver also enforces per-MCS limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capacity {
    /// Maximum ordinary count for 20/40/80/160 or 80+80 MHz.
    pub max: [u8; 4],
    /// Actual wide-width count for each encoded NSS/NSTS.
    pub wide: [u8; 8],
}

impl Capacity {
    fn valid(self) -> bool {
        self.max[0] != 0
            && self.max.iter().all(|n| *n <= 8)
            && self
                .wide
                .iter()
                .enumerate()
                .all(|(i, n)| *n <= self.max[3] && (*n == 0 || i < usize::from(self.max[2])))
    }

    fn resolve(self, width: Width, encoded: Streams) -> Option<Streams> {
        let n = encoded.get();
        if width == Width::Wide {
            Streams::new(self.wide[usize::from(n - 1)])
        } else if n <= self.max[width.index()] {
            Some(encoded)
        } else {
            None
        }
    }
}

/// Individually negotiated signalling capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Feature {
    /// HT SMPS signalling.
    Smps,
    /// HT channel-width notification.
    HtWidth,
    /// VHT operating-mode notification.
    Vht,
    /// Extended VHT no-LDPC indication.
    VhtExtended,
    /// HE OM Control.
    He,
    /// HE independent UL MU data-disable indication.
    UlMuDataDisable,
    /// HE extended-range SU disable indication.
    ErSuDisable,
    /// HE resounding recommendation.
    Resound,
}

/// Set of independently qualified signalling capabilities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Features(u8);

impl Features {
    /// Empty capability set.
    pub const NONE: Self = Self(0);

    /// Add one negotiated capability.
    #[must_use = "retain the resulting negotiated feature set"]
    pub const fn with(self, feature: Feature) -> Self {
        Self(self.0 | (1 << feature as u8))
    }

    /// Remove one negotiated capability.
    #[must_use = "retain the resulting negotiated feature set"]
    pub const fn without(self, feature: Feature) -> Self {
        Self(self.0 & !(1 << feature as u8))
    }

    /// Test whether a capability was negotiated.
    #[must_use = "enforce the negotiated capability"]
    pub const fn contains(self, feature: Feature) -> bool {
        self.0 & (1 << feature as u8) != 0
    }
}

/// Negotiated signalling support and qualified RX/TX capacities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capabilities {
    /// Individually negotiated signalling capabilities.
    pub features: Features,
    /// Receive spatial-stream capacities.
    pub rx: Capacity,
    /// Transmit space-time-stream capacities.
    pub tx_nsts: Capacity,
}

/// Persistent operating mode; a sounding recommendation is an event only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mode {
    /// Spatial multiplexing power-save state.
    pub smps: Smps,
    /// Advertised receive width.
    pub width: Width,
    /// Encoded receive NSS.
    pub rx: Streams,
    /// VHT no-LDPC indication.
    pub no_ldpc: bool,
    /// HE transmit and UL MU state, when applicable.
    pub he: Option<HeTx>,
}

/// Persistent HE operating-mode control fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeTx {
    /// Encoded transmit NSTS.
    pub nsts: Streams,
    /// Disable all UL MU operation.
    pub ul_mu_disable: bool,
    /// Disable UL MU data.
    pub ul_mu_data_disable: bool,
    /// Disable extended-range SU.
    pub er_su_disable: bool,
}

impl Capabilities {
    /// Check a persistent mode against negotiated support.
    #[must_use = "use the qualified result rather than the unvalidated input"]
    pub fn supports(self, mode: Mode) -> bool {
        self.rx.valid()
            && self.tx_nsts.valid()
            && (mode.smps == Smps::Off || self.features.contains(Feature::Smps))
            && (!mode.no_ldpc || self.features.contains(Feature::VhtExtended))
            && self.rx.resolve(mode.width, mode.rx).is_some()
            && mode.he.is_none_or(|he| {
                self.features.contains(Feature::He)
                    && self.tx_nsts.resolve(mode.width, he.nsts).is_some()
                    && (!he.ul_mu_data_disable || self.features.contains(Feature::UlMuDataDisable))
                    && (!he.er_su_disable || self.features.contains(Feature::ErSuDisable))
            })
    }

    /// Resolve advertised receive NSS at the specified PPDU width.
    #[must_use = "use the qualified result rather than the unvalidated input"]
    pub fn receive(self, mode: Mode, width: Width) -> Option<Streams> {
        if width > mode.width {
            return None;
        }
        let count = if width < mode.width {
            Streams::new(mode.rx.get().min(self.rx.max[width.index()]))?
        } else {
            self.rx.resolve(width, mode.rx)?
        };
        if mode.smps == Smps::Static {
            Streams::new(1)
        } else {
            Some(count)
        }
    }

    /// Resolve HE transmit NSTS at the specified PPDU width.
    #[must_use = "use the qualified result rather than the unvalidated input"]
    pub fn transmit(self, mode: Mode, width: Width) -> Option<Streams> {
        if width > mode.width {
            return None;
        }
        let nsts = mode.he?.nsts;
        if width < mode.width {
            Streams::new(nsts.get().min(self.tx_nsts.max[width.index()]))
        } else {
            self.tx_nsts.resolve(width, nsts)
        }
    }

    /// Apply exactly one qualified notification to persistent state.
    ///
    /// # Errors
    /// Unsupported signalling, beamforming NSS type, or negotiated limits.
    pub fn update(self, mode: Mode, signal: Signal) -> Result<Mode, Error> {
        let next = match signal {
            Signal::Smps(smps) if self.features.contains(Feature::Smps) => Mode { smps, ..mode },
            Signal::HtWidth(wide) if self.features.contains(Feature::HtWidth) => Mode {
                width: if wide { Width::W40 } else { Width::W20 },
                ..mode
            },
            Signal::Vht(vht) if self.features.contains(Feature::Vht) && !vht.beamforming => Mode {
                width: vht.width,
                rx: vht.rx,
                no_ldpc: vht.no_ldpc,
                ..mode
            },
            Signal::He(he)
                if self.features.contains(Feature::He)
                    && (!he.resound || self.features.contains(Feature::Resound)) =>
            {
                Mode {
                    width: he.width,
                    rx: he.rx,
                    he: Some(he.tx),
                    ..mode
                }
            }
            _ => return Err(Error::Unsupported),
        };
        if self.supports(next) {
            Ok(next)
        } else {
            Err(Error::Unsupported)
        }
    }
}
