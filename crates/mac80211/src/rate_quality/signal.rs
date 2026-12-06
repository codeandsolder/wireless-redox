// SPDX-License-Identifier: GPL-2.0-only
//! Signal provenance, without vendor calibration coefficients or fixed NF.

use crate::telemetry::{Scope, Stamp};
use core::num::{NonZeroU32, NonZeroU64};

/// Geometry of an original observation. A per-chain reading must not be
/// silently substituted for a combined reading.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Geometry {
    /// Exact one-chain reading.
    Chain {
        /// Hardware chain index.
        chain: u8,
        /// Actual active subband mask.
        subbands: NonZeroU32,
    },
    /// Combined reading from the indicated chains.
    Combined {
        /// Actual chain mask.
        chains: NonZeroU32,
        /// Actual active subband mask.
        subbands: NonZeroU32,
    },
    /// Geometry is not qualified.
    Unknown,
}

/// Independent calibration and RF context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Context {
    /// Radio/link measurement identity without a peer.
    pub scope: Scope,
    /// Channel configuration incarnation.
    pub channel: NonZeroU64,
    /// Active chain configuration incarnation.
    pub chains: NonZeroU64,
    /// Actual measurement geometry.
    pub geometry: Geometry,
    /// Calibration configuration generation, if qualified.
    pub calibration: Option<NonZeroU64>,
    /// Independent temperature/configuration receipt.
    pub temperature_receipt: Option<NonZeroU64>,
}

/// Raw and normalized signal values in distinct units.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Value {
    /// Original unqualified units.
    Raw(i32),
    /// Relative quarter-dB without an absolute reference.
    RelativeQdb(i16),
    /// Qualified signed absolute quarter-dBm.
    DbmQdb(i16),
    /// Signal relative to a separately observed noise floor, in quarter-dB.
    AboveNoiseQdb(i16),
}

/// One signal observation, retaining the original scope and units.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sample {
    /// Exact RF/calibration context.
    pub context: Context,
    /// Original peer identity, absent for peer-independent observation.
    pub peer: Option<NonZeroU64>,
    /// Original sample time.
    pub at: Stamp,
    /// Value in original qualified units.
    pub value: Value,
    /// Absolute uncertainty in quarter-dB, when qualified.
    pub uncertainty_qdb: Option<u16>,
}

/// Independently measured noise floor. Never substitute a constant NF.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Noise {
    /// Exact RF/calibration context.
    pub context: Context,
    /// Original noise sample time.
    pub at: Stamp,
    /// Qualified signed quarter-dBm.
    pub qdbm: i16,
    /// Absolute uncertainty in quarter-dB, when qualified.
    pub uncertainty_qdb: Option<u16>,
}

/// Fresh, explicitly qualified absolute measurement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Absolute {
    /// Signed quarter-dBm.
    pub qdbm: i16,
    /// Worst-case summed error bound in quarter-dB.
    pub uncertainty_qdb: u16,
    /// Original signal sample time.
    pub at: Stamp,
    /// Original noise sample time, only when conversion used it.
    pub noise_at: Option<Stamp>,
}

fn fresh(now: Stamp, at: Stamp, age: NonZeroU64) -> bool {
    now.elapsed_ns(at).is_some_and(|n| n <= age.get())
}

impl Sample {
    /// Qualify an absolute reading against the current context and peer.
    /// Relative readings are converted only using a compatible, fresh noise
    /// observation. Unknown geometry or uncertainty never yields precision.
    #[must_use = "retain the qualified rate-quality result"]
    pub fn absolute(
        self,
        expected: Context,
        peer: Option<NonZeroU64>,
        noise: Option<Noise>,
        now: Stamp,
        max_age: NonZeroU64,
    ) -> Option<Absolute> {
        if self.context != expected
            || self.peer != peer
            || expected.scope.peer.is_some()
            || expected.geometry == Geometry::Unknown
            || !fresh(now, self.at, max_age)
        {
            return None;
        }
        let uncertainty_qdb = self.uncertainty_qdb?;
        let (qdbm, uncertainty_qdb, noise_at) = match self.value {
            Value::DbmQdb(qdbm) => (qdbm, uncertainty_qdb, None),
            Value::AboveNoiseQdb(relative) => {
                let noise = noise?;
                if noise.context != expected || !fresh(now, noise.at, max_age) {
                    return None;
                }
                (
                    noise.qdbm.checked_add(relative)?,
                    uncertainty_qdb.checked_add(noise.uncertainty_qdb?)?,
                    Some(noise.at),
                )
            }
            Value::Raw(_) | Value::RelativeQdb(_) => return None,
        };
        Some(Absolute {
            qdbm,
            uncertainty_qdb,
            at: self.at,
            noise_at,
        })
    }
}
