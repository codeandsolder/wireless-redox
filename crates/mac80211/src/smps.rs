// SPDX-License-Identifier: GPL-2.0-only
//! Per-link operating-mode negotiation.
//!
//! The actual MLME, RF, service and
//! packet owners retain serialization; this module owns only the qualified
//! operating-mode revision, never an independent inventory or RF grant.

mod authority;
pub mod power;
pub mod wire;

pub use authority::{
    Addresses, Admission, Authority, Binding, Change, Completion, Context, Effect, Initial,
    Managed, PeerUpdate, Phase, Selection, Step, Ticket, Versioned, View,
};
use core::num::NonZeroU8;

/// Invalid or stale operating-mode operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid wire field or capability geometry.
    Invalid,
    /// Feature or combination not qualified for this link.
    Unsupported,
    /// Wrong association, link, channel or completion incarnation.
    Stale,
    /// An original operation is still owned.
    Busy,
    /// Current RF, residency, sleep or service policy forbids publication.
    Blocked,
    /// Missing or ambiguous clock evidence.
    Clock,
    /// Operation deadline elapsed; fence original work.
    Timeout,
    /// Counter exhausted; retire the original owner.
    Exhausted,
    /// Admission closed or actual state uncertain.
    Closed,
}

/// Checked operation.
pub type Result<T> = core::result::Result<T, Error>;

/// HT spatial multiplexing power-save mode (not a TX chain count).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Smps {
    /// All required RX chains remain enabled.
    Off,
    /// One receive spatial stream.
    Static,
    /// One idle RX chain; multiple streams after qualified RTS.
    Dynamic,
}

impl Smps {
    /// Exact nl80211 SMPS attribute enum value.
    #[must_use = "preserve the nl80211 SMPS enumeration"]
    pub const fn uapi(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Static => 1,
            Self::Dynamic => 2,
        }
    }

    /// Parse a concrete nl80211 SMPS value; automatic is local policy only.
    /// # Errors
    /// Unknown UAPI value.
    pub const fn from_uapi(value: u8) -> Result<Self> {
        match value {
            0 => Ok(Self::Off),
            1 => Ok(Self::Static),
            2 => Ok(Self::Dynamic),
            _ => Err(Error::Invalid),
        }
    }
}

/// Requested local policy, distinct from advertised mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request {
    /// Use the explicit negotiated mode.
    Fixed(Smps),
    /// Dynamic while power save is enabled and no authorized TDLS peer
    /// requires the full receive capability, otherwise off.
    Automatic,
}

impl Request {
    /// Resolve Linux managed-station automatic SMPS policy.
    #[must_use = "resolve automatic policy before advertising a concrete mode"]
    pub const fn resolve(self, power_save: bool, tdls: bool) -> Smps {
        match self {
            Self::Fixed(mode) => mode,
            Self::Automatic if power_save && !tdls => Smps::Dynamic,
            Self::Automatic => Smps::Off,
        }
    }
}

/// Operating bandwidth limit. 160 includes negotiated 80+80 geometry;
/// actual channel shape, puncturing and RF permission belong to cfg80211.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Width {
    /// 20 MHz.
    Mhz20,
    /// 40 MHz.
    Mhz40,
    /// 80 MHz.
    Mhz80,
    /// 160 MHz or 80+80.
    Mhz160,
    /// 320 MHz (requires separately qualified EHT signaling to change).
    Mhz320,
}

/// Valid stream count, one through eight; no zero-as-unknown.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Streams(NonZeroU8);

impl Streams {
    /// One stream.
    pub const ONE: Self = Self(NonZeroU8::MIN);

    /// Qualify a count.
    #[must_use = "reject invalid stream counts before negotiation"]
    pub const fn new(value: u8) -> Option<Self> {
        match NonZeroU8::new(value) {
            Some(n) if value <= 8 => Some(Self(n)),
            _ => None,
        }
    }

    /// Exact number of streams.
    #[must_use = "use the negotiated stream count"]
    pub const fn get(self) -> u8 {
        self.0.get()
    }
}

/// HE uplink MU eligibility, not permission to transmit a trigger response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Uplink {
    /// Both trigger-based data and nondata remain eligible.
    Enabled,
    /// Trigger-based data disabled; nondata may still be eligible.
    NonDataOnly,
    /// All trigger-based UL MU disabled.
    Disabled,
}

/// Negotiated mode for one side of the link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mode {
    /// Advertised receive NSS before the independent SMPS restriction.
    pub rx: Streams,
    /// Advertised transmit space-time streams, not necessarily TX NSS.
    pub tx: Streams,
    /// Operating width limit.
    pub width: Width,
    /// Independent HT receive SMPS mode.
    pub smps: Smps,
    /// HE uplink trigger eligibility of this side.
    pub uplink: Uplink,
    /// Extended-range SU reception disabled.
    pub er_su_disabled: bool,
}

/// Independently qualified protocol capabilities.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Features(u8);

impl Features {
    /// No qualified signaling.
    pub const NONE: Self = Self(0);
    /// HT SMPS.
    pub const HT_SMPS: Self = Self(1);
    /// VHT operating-mode notification.
    pub const VHT: Self = Self(2);
    /// HE operating-mode control.
    pub const HE: Self = Self(4);
    /// Receiver supports partial UL MU data-disable control.
    pub const UL_DATA_DISABLE_RX: Self = Self(8);

    /// Combine independently qualified capabilities.
    #[must_use = "retain both qualified features"]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Check exact feature qualification.
    #[must_use = "do not signal an unqualified protocol"]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

/// Local or peer negotiated feature envelope. These are qualified values
/// from the original association and adapter, not raw firmware strings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capabilities {
    /// Negotiated maximum RX NSS.
    pub rx: Streams,
    /// Negotiated maximum TX NSTS.
    pub tx: Streams,
    /// Negotiated maximum operating bandwidth.
    pub width: Width,
    /// Independently qualified signaling features.
    pub features: Features,
}

impl Capabilities {
    const fn supports(self, mode: Mode) -> bool {
        mode.rx.get() <= self.rx.get()
            && mode.tx.get() <= self.tx.get()
            && mode.width as u8 <= self.width as u8
            && (self.features.contains(Features::HT_SMPS) || matches!(mode.smps, Smps::Off))
            && (self.features.contains(Features::HE)
                || (matches!(mode.uplink, Uplink::Enabled) && !mode.er_su_disabled))
    }
}

/// Physical chain geometry for one operating-width class.
///
/// A chain count
/// is not NSS: hardware may require multiple receive or transmit chains
/// for one stream (e.g. diversity). The existing PHY owner qualifies this
/// table; it is not guessed from HE/VHT capabilities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChainProfile {
    rx: [NonZeroU8; 8],
    tx: [NonZeroU8; 8],
}

impl ChainProfile {
    /// One physical chain per stream, only for hardware where qualified.
    pub const DIRECT: Self = Self {
        rx: Self::direct(),
        tx: Self::direct(),
    };

    const fn direct() -> [NonZeroU8; 8] {
        let mut result = [NonZeroU8::MIN; 8];
        let mut i = 1;
        while i < result.len() {
            result[i] = result[i - 1].saturating_add(1);
            i += 1;
        }
        result
    }

    /// Qualify nondecreasing chain requirements, indexed by streams minus
    /// one. Counts must cover the number of streams.
    /// # Errors
    /// Nonmonotonic or insufficient chain count.
    pub fn new(rx: [NonZeroU8; 8], tx: [NonZeroU8; 8]) -> Result<Self> {
        fn valid(values: [NonZeroU8; 8]) -> bool {
            values
                .iter()
                .zip(1..=8)
                .all(|(value, count)| value.get() >= count)
                && values.windows(2).all(|pair| pair[0] <= pair[1])
        }
        if !valid(rx) || !valid(tx) {
            return Err(Error::Invalid);
        }
        Ok(Self { rx, tx })
    }
}

/// Qualified receive/transmit chain geometry per operating width.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChainProfiles {
    /// Width-indexed geometry: 20/40/80/160/320 MHz.
    pub widths: [ChainProfile; 5],
}

impl ChainProfiles {
    /// Calculate the exact demand for a mode.
    #[must_use = "retain both static and dynamic physical-chain requirements"]
    pub fn demand(&self, mode: Mode) -> Demand {
        let profile = self.widths[mode.width as usize];
        let one = profile.rx[0];
        let rx = profile.rx[usize::from(mode.rx.get() - 1)];
        let (static_rx, dynamic_rx) = match mode.smps {
            Smps::Off => (rx, rx),
            Smps::Static => (one, one),
            Smps::Dynamic => (one, rx),
        };
        Demand {
            static_rx,
            dynamic_rx,
            tx: profile.tx[usize::from(mode.tx.get() - 1)],
            width: mode.width,
        }
    }
}

/// Receive/transmit resource requirement contributed by this link.
/// Physical chain counts and shared radio ownership remain with the adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Demand {
    /// Receive chains that must always be available.
    pub static_rx: NonZeroU8,
    /// Receive chains that must be available after the dynamic wake trigger.
    pub dynamic_rx: NonZeroU8,
    /// Required physical transmit chains.
    pub tx: NonZeroU8,
    /// Required operating bandwidth (not channel authorization).
    pub width: Width,
}

impl Demand {
    /// A valid static/dynamic chain envelope.
    #[must_use = "reject impossible physical-chain geometry"]
    pub const fn valid(self) -> bool {
        self.static_rx.get() <= self.dynamic_rx.get()
    }

    /// Join demands sharing one RF context; never power down a sibling's
    /// required chains. Simultaneous disjoint-resource feasibility is a
    /// separate adapter admission decision, not a componentwise maximum.
    #[must_use = "preserve the union of all live receive/transmit demands"]
    pub fn join(self, other: Self) -> Self {
        Self {
            static_rx: self.static_rx.max(other.static_rx),
            dynamic_rx: self.dynamic_rx.max(other.dynamic_rx),
            tx: self.tx.max(other.tx),
            width: self.width.max(other.width),
        }
    }

    /// Whether this qualified envelope covers a requested demand.
    #[must_use = "verify actual chain programming covers the requested demand"]
    pub fn covers(self, other: Self) -> bool {
        self.join(other) == self
    }
}

/// Local role for direction-sensitive control fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// Associated non-AP station.
    Station,
    /// Access point with an associated peer.
    Ap,
}

/// Effective TX constraints for the selected peer, not an RF or BA permit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxLimit {
    /// Maximum spatial streams for a unicast PPDU.
    pub streams: Streams,
    /// Maximum operating width, separately subject to channel geometry.
    pub width: Width,
    /// Dynamic SMPS requires an appropriate RTS exchange for multiple streams.
    pub rts_for_multiple: bool,
    /// Peer-advertised transmit NSTS (for receiving/scheduling UL).
    pub peer_tx_nsts: Streams,
    /// Trigger-based UL MU eligibility of the non-AP side.
    pub uplink: Uplink,
    /// Whether peer has disabled extended-range SU reception.
    pub er_su_disabled: bool,
}
