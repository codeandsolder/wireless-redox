// SPDX-License-Identifier: GPL-2.0-only
// Derived from Linux backports 7.2 net/mac80211/{tx,sta_info,wme}.c.
// Copyright 2002-2005, Instant802 Networks, Inc.
// Copyright 2005-2006, Devicescape Software, Inc.
// Copyright 2006-2007 Jiri Benc
// Copyright 2007 Johannes Berg
// Copyright 2013-2014 Intel Mobile Communications GmbH
// Copyright 2015-2017 Intel Deutschland GmbH
// Copyright 2018-2026 Intel Corporation
//! Shared WMM classification and airtime admission policy.

use core::num::NonZeroU16;
use wireless_ieee80211::qos::Tid;

/// Access category, in Linux queue-number order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Ac {
    /// Voice.
    Voice = 0,
    /// Video.
    Video = 1,
    /// Best effort.
    BestEffort = 2,
    /// Background.
    Background = 3,
}

impl Ac {
    /// All four access categories.
    pub const ALL: [Self; 4] = [Self::Voice, Self::Video, Self::BestEffort, Self::Background];

    /// Queue/array index used by Linux.
    #[must_use = "use the access-category array index"]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Map a TID via its low three priority bits.
    #[must_use = "use the classified access category"]
    pub const fn from_tid(tid: Tid) -> Self {
        match tid.get() & 7 {
            1 | 2 => Self::Background,
            4 | 5 => Self::Video,
            6 | 7 => Self::Voice,
            _ => Self::BestEffort,
        }
    }
}

/// Classified 802.1D priority after admission-control downgrade.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Priority {
    /// Priority in the ordinary 0–7 range.
    pub tid: Tid,
    /// Selected hardware access category.
    pub ac: Ac,
}

/// WMM admission-control state.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Wmm {
    /// Bit mask of priorities requiring admission.
    pub admission_required: u8,
    /// Admitted TSPEC priority for each access category.
    pub admitted: [Option<Tid>; 4],
    /// Reserved priority (if any), which normal traffic must avoid.
    pub reserved: Option<Tid>,
}

impl Wmm {
    /// Classify data using the kernel's already-resolved 802.1D priority.
    /// The non-QoS and control-port paths match mac80211's queue selection.
    #[must_use = "apply the classified priority and access category"]
    pub fn classify(self, priority: Tid, qos: bool, control_port: bool) -> Priority {
        let mut up = if !qos {
            0
        } else if control_port {
            7
        } else {
            priority.get() & 7
        };
        if qos {
            while self.admission_required & (1 << up) != 0 {
                let classified = priority_value(up, priority);
                if self.admitted[classified.ac.index()] == Some(classified.tid) {
                    return classified;
                }
                up = match up {
                    6 | 7 => 5,
                    4 | 5 => 3,
                    0 | 3 => 2,
                    _ => break,
                };
            }
            if self.reserved.is_some_and(|tid| tid.get() == up) {
                up = match up {
                    0..=3 => up ^ 3,
                    _ => up ^ 1,
                };
            }
        }
        priority_value(up, priority)
    }
}

fn priority_value(up: u8, fallback: Tid) -> Priority {
    // All callers constrain the priority to three bits.
    let tid = Tid::new(up).unwrap_or(fallback);
    Priority {
        tid,
        ac: Ac::from_tid(tid),
    }
}

/// Low/high per-peer, per-AC AQL limits, in microseconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    low: u32,
    high: u32,
}

impl Limits {
    /// Construct ordered limits.
    #[must_use = "check and retain the validated limits"]
    pub const fn new(low: u32, high: u32) -> Option<Self> {
        if low <= high {
            Some(Self { low, high })
        } else {
            None
        }
    }

    /// Whether a peer may dequeue another packet.
    #[must_use = "check admission before dequeue"]
    pub const fn allows(self, pending: u64, total: u64, threshold: u32) -> bool {
        pending < self.low as u64 || (total < threshold as u64 && pending < self.high as u64)
    }

    /// AC-wide limit as a function of active TXQ count.
    #[must_use = "use the calculated aggregate airtime limit"]
    pub const fn ac_limit(self, active: usize) -> u64 {
        // An empty active list must not underflow as in unsigned C arithmetic.
        let count = active.saturating_sub(1) as u64;
        (count / 2)
            .saturating_mul(self.low as u64)
            .saturating_add((count % 2) * self.low as u64 / 2)
            .saturating_add(self.high as u64)
    }
}

/// Scheduling and accounting features qualified by the physical driver.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Enable AQL on hardware with qualified airtime estimation.
    pub aql: bool,
    /// Charge measured TX airtime to fairness deficits.
    pub tx_airtime: bool,
    /// Charge measured RX airtime to fairness deficits.
    pub rx_airtime: bool,
    /// Global AQL threshold in microseconds.
    pub threshold: u32,
    /// Default per-peer and aggregate AC limits.
    pub limits: [Limits; 4],
    /// Station scheduling quantum in microseconds.
    pub weight: NonZeroU16,
    /// Active interval in microseconds (Linux: 100 ms).
    pub active_us: u64,
}

impl Policy {
    /// Round-robin service where the physical hardware has no qualified
    /// per-packet airtime estimate or measurement source.
    pub const UNMETERED: Self = Self {
        aql: false,
        tx_airtime: false,
        rx_airtime: false,
        threshold: 0,
        limits: [Limits { low: 0, high: 0 }; 4],
        weight: NonZeroU16::MIN.saturating_add(255),
        active_us: 100_000,
    };
}

/// Quantize the expected duration exactly like Linux's 10-bit TX estimate.
/// The recorded estimate, not the measured airtime, is returned to AQL.
#[must_use = "charge the quantized estimate, not the raw duration"]
pub const fn estimate_us(raw: u32) -> u16 {
    let clamped = if raw > 4095 { 4095 } else { raw };
    let bytes = clamped.to_le_bytes();
    u16::from_le_bytes([bytes[0], bytes[1]]) & !3
}

/// Effective deficit after subtracting outstanding estimated airtime.
#[must_use = "use the deficit after pending airtime"]
pub fn effective_deficit(deficit: i64, pending: u64) -> i64 {
    deficit.saturating_sub(i64::try_from(pending).unwrap_or(i64::MAX))
}
