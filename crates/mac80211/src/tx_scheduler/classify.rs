// SPDX-License-Identifier: GPL-2.0-only
// Derived from Linux backports 7.2 net/wireless/util.c cfg80211_classify8021d.
// Copyright 2007-2009 Johannes Berg
// Copyright 2013-2014 Intel Mobile Communications GmbH
//! Original packet classification facts retained through skb preparation.
//!
//! The platform captures metadata and a bounded network header before
//! accelerated VLAN insertion. Classification policy stays in Rust.

use wireless_ieee80211::{qos::Tid, scatter::Span};

/// Original classification input before any VLAN/packet rewrite.
/// DSCP remains independent of the current association's optional `QoS` map.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PriorityInput {
    /// No explicit class or supported network header.
    #[default]
    Default,
    /// Explicit 802.1D class, VLAN PCP, MPLS TC or 802.21 control.
    Direct(Tid),
    /// DSCP from the original IP header, with ECN removed.
    Dscp(u8),
}

/// Borrowed `QoS` map set (DSCP exceptions followed by eight ranges).
#[derive(Clone, Copy, Debug)]
pub struct QosMap<'a> {
    exceptions: &'a [u8],
    ranges: &'a [u8; 16],
}

impl<'a> QosMap<'a> {
    /// Validate the reference nl80211 representation. Unused ranges
    /// (255,255) and nonmatching ranges cannot affect a six-bit DSCP.
    /// Exceptions and ranges retain their reference first-match order.
    #[must_use = "retain a validated association `QoS` map"]
    pub fn new(bytes: &'a [u8]) -> Option<Self> {
        let n = bytes.len().checked_sub(16)?;
        if n > 42 || !n.is_multiple_of(2) {
            return None;
        }
        let (exceptions, ranges) = bytes.split_at(n);
        if exceptions.as_chunks::<2>().0.iter().any(|pair| pair[1] > 7) {
            return None;
        }
        Some(Self {
            exceptions,
            ranges: ranges.try_into().ok()?,
        })
    }

    fn lookup(self, dscp: u8) -> Option<u8> {
        self.exceptions
            .as_chunks::<2>()
            .0
            .iter()
            .find(|pair| pair[0] == dscp)
            .map(|pair| pair[1])
            .or_else(|| {
                self.ranges
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .position(|pair| (pair[0]..=pair[1]).contains(&dscp))
                    .and_then(|up| u8::try_from(up).ok())
            })
    }
}

impl PriorityInput {
    /// Capture reference skb classification facts. Protocol is the
    /// original skb protocol, not an independently decapsulated ethertype.
    /// Header starts at Ethernet offset 14, exactly like the reference.
    #[must_use = "retain the original packet classification through preparation"]
    pub fn capture(priority: u32, vlan_pcp: Option<u8>, protocol: u16, header: Span<'_>) -> Self {
        if let Some(tid) = priority
            .checked_sub(256)
            .filter(|value| *value <= 7)
            .and_then(|value| u8::try_from(value).ok())
            .and_then(Tid::new)
        {
            return Self::Direct(tid);
        }
        if let Some(tid) = vlan_pcp
            .filter(|pcp| (1..=7).contains(pcp))
            .and_then(Tid::new)
        {
            return Self::Direct(tid);
        }
        match protocol {
            0x0800 => header
                .read::<20>(0)
                .map_or(Self::Default, |ip| Self::Dscp(ip[1] >> 2)),
            0x86dd => header.read::<40>(0).map_or(Self::Default, |ip| {
                Self::Dscp(((ip[0] & 15) << 2) | (ip[1] >> 6))
            }),
            0x8847 | 0x8848 => header
                .read::<4>(0)
                .ok()
                .and_then(|label| Tid::new((label[2] >> 1) & 7))
                .map_or(Self::Default, Self::Direct),
            0x8917 => Self::Direct(Tid::NETWORK_CONTROL),
            _ => Self::Default,
        }
    }

    /// Apply current association `QoS` map, then the reference RFC8325
    /// default. WMM admission downgrade is a separate subsequent step.
    #[must_use = "use the qualified 802.1D class"]
    pub fn classify(self, map: Option<QosMap<'_>>) -> Tid {
        let up = match self {
            Self::Default => 0,
            Self::Direct(tid) => tid.get() & 7,
            Self::Dscp(raw) => {
                let dscp = raw & 63;
                map.and_then(|m| m.lookup(dscp)).unwrap_or(match dscp {
                    10 | 12 | 14 | 16 => 0,
                    18 | 20 | 22 => 3,
                    24 | 26 | 28 | 30 => 4,
                    44 | 46 => 6,
                    48 => 7,
                    _ => dscp >> 3,
                })
            }
        };
        Tid::new(up).unwrap_or(Tid::ZERO)
    }
}
