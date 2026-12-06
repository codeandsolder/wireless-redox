// SPDX-License-Identifier: GPL-2.0-only
//! Typed HT, VHT and HE operating-mode signalling.

use super::HeTx;

/// Resolved spatial multiplexing power-save mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Smps {
    /// All negotiated spatial streams may be received without a wake exchange.
    Off,
    /// Only one spatial stream may be received.
    Static,
    /// Multiple streams require the qualified dynamic wake exchange.
    Dynamic,
}

impl Smps {
    /// Decode the nl80211 SMPS mode (not the HT action encoding).
    #[must_use = "use the qualified result rather than the unvalidated input"]
    pub const fn from_nl80211(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Off),
            1 => Some(Self::Static),
            2 => Some(Self::Dynamic),
            _ => None,
        }
    }

    /// Encode the nl80211 SMPS mode.
    #[must_use = "use the qualified result rather than the unvalidated input"]
    pub const fn nl80211(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Static => 1,
            Self::Dynamic => 2,
        }
    }

    /// Decode the HT SMPS action control octet.
    #[must_use = "use the qualified result rather than the unvalidated input"]
    pub const fn from_action(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Off),
            1 => Some(Self::Static),
            3 => Some(Self::Dynamic),
            _ => None,
        }
    }

    /// Encode the HT SMPS action control octet.
    #[must_use = "use the qualified result rather than the unvalidated input"]
    pub const fn action(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Static => 1,
            Self::Dynamic => 3,
        }
    }

    /// Decode the two-bit HT/HE 6 GHz capability field.
    #[must_use = "use the qualified result rather than the unvalidated input"]
    pub const fn from_capability(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Static),
            1 => Some(Self::Dynamic),
            3 => Some(Self::Off),
            _ => None,
        }
    }
}

/// Width of a PPDU, not an RF channel definition.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Width {
    /// 20 MHz.
    W20,
    /// 40 MHz.
    W40,
    /// 80 MHz.
    W80,
    /// 160 MHz or 80+80 MHz; geometry is qualified separately.
    Wide,
}

impl Width {
    const fn decode(value: u8) -> Self {
        match value & 3 {
            0 => Self::W20,
            1 => Self::W40,
            2 => Self::W80,
            _ => Self::Wide,
        }
    }

    pub(super) const fn index(self) -> usize {
        self as usize
    }
}

/// HE/VHT spatial-stream or space-time-stream count, in 1..=8.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Streams(u8);

impl Streams {
    /// Construct a representable nonzero stream count.
    #[must_use = "use the qualified result rather than the unvalidated input"]
    pub const fn new(value: u8) -> Option<Self> {
        if value >= 1 && value <= 8 {
            Some(Self(value))
        } else {
            None
        }
    }

    /// Return the actual count.
    #[must_use = "use the qualified result rather than the unvalidated input"]
    pub const fn get(self) -> u8 {
        self.0
    }

    const fn from_bits(value: u8) -> Self {
        Self((value & 7) + 1)
    }
}

/// VHT Operating Mode Notification field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Vht {
    /// PPDU width.
    pub width: Width,
    /// Encoded receive NSS, interpreted using negotiated wide-NSS mapping.
    pub rx: Streams,
    /// Extended operating-mode no-LDPC indication.
    pub no_ldpc: bool,
    /// Beamforming NSS type, not ordinary receive NSS.
    pub beamforming: bool,
}

impl Vht {
    /// Decode an operating-mode octet. Reject inconsistent wide-width encodings.
    #[must_use = "use the qualified result rather than the unvalidated input"]
    pub const fn decode(value: u8) -> Option<Self> {
        let width = match value & 7 {
            0 => Width::W20,
            1 => Width::W40,
            2 => Width::W80,
            3 | 6 => Width::Wide,
            _ => return None,
        };
        Some(Self {
            width,
            rx: Streams::from_bits(value >> 4),
            no_ldpc: value & 8 != 0,
            beamforming: value & 128 != 0,
        })
    }

    /// Encode with the current wide indication (or legacy width code when requested).
    #[must_use = "use the qualified result rather than the unvalidated input"]
    pub const fn encode(self, legacy_wide: bool) -> u8 {
        let width = match self.width {
            Width::Wide if !legacy_wide => 6,
            _ => self.width as u8,
        };
        width
            | ((self.rx.get() - 1) << 4)
            | ((self.no_ldpc as u8) << 3)
            | ((self.beamforming as u8) << 7)
    }
}

/// HE OM Control information, excluding the A-Control ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct He {
    /// PPDU width.
    pub width: Width,
    /// Encoded receive NSS.
    pub rx: Streams,
    /// Persistent transmit NSTS and HE operation flags.
    pub tx: HeTx,
    /// Recommend a new DL MU-MIMO sounding sequence.
    pub resound: bool,
}

impl He {
    /// Decode the 12-bit HE control information without EHT extensions.
    #[must_use = "use the qualified result rather than the unvalidated input"]
    pub const fn decode(value: u16) -> Option<Self> {
        if value > 0xfff {
            return None;
        }
        let [lo, hi] = value.to_le_bytes();
        Some(Self {
            rx: Streams::from_bits(lo),
            width: Width::decode(lo >> 3),
            tx: HeTx {
                ul_mu_disable: lo & 32 != 0,
                nsts: Streams::from_bits((lo >> 6) | (hi << 2)),
                er_su_disable: hi & 2 != 0,
                ul_mu_data_disable: hi & 8 != 0,
            },
            resound: hi & 4 != 0,
        })
    }

    /// Encode the 12-bit HE control information.
    #[must_use = "use the qualified result rather than the unvalidated input"]
    pub const fn encode(self) -> u16 {
        let lo = (self.rx.get() - 1)
            | ((self.width as u8) << 3)
            | ((self.tx.ul_mu_disable as u8) << 5)
            | ((self.tx.nsts.get() - 1) << 6);
        let hi = ((self.tx.nsts.get() - 1) >> 2)
            | ((self.tx.er_su_disable as u8) << 1)
            | ((self.resound as u8) << 2)
            | ((self.tx.ul_mu_data_disable as u8) << 3);
        u16::from_le_bytes([lo, hi])
    }
}

/// One operating-mode notification; frame admission belongs to MLME.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Signal {
    /// HT SMPS action.
    Smps(Smps),
    /// HT Notify Channel Width action.
    HtWidth(bool),
    /// VHT Operating Mode Notification.
    Vht(Vht),
    /// HE OM Control.
    He(He),
}

impl Signal {
    /// Decode an exact HT or VHT action body, including category and action.
    #[must_use = "use the qualified result rather than the unvalidated input"]
    pub const fn action_body(body: &[u8]) -> Option<Self> {
        match body {
            [7, 0, 0] => Some(Self::HtWidth(false)),
            [7, 0, 1] => Some(Self::HtWidth(true)),
            [7, 1, value] => match Smps::from_action(*value) {
                Some(mode) => Some(Self::Smps(mode)),
                None => None,
            },
            [21, 2, value] => match Vht::decode(*value) {
                Some(mode) => Some(Self::Vht(mode)),
                None => None,
            },
            _ => None,
        }
    }

    /// Encode an exact action body. HE uses A-Control instead.
    #[must_use = "use the qualified result rather than the unvalidated input"]
    pub const fn encode_action(self) -> Option<[u8; 3]> {
        match self {
            Self::Smps(mode) => Some([7, 1, mode.action()]),
            Self::HtWidth(wide) => Some([7, 0, wide as u8]),
            Self::Vht(mode) => Some([21, 2, mode.encode(false)]),
            Self::He(_) => None,
        }
    }
}
