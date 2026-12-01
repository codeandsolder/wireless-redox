// SPDX-License-Identifier: GPL-2.0-only
// Action classification follows include/linux/ieee80211.h.
use crate::frame::{Addresses, Frame, FrameControl, FrameType};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Frame,
    Truncated,
    InvalidBeacon,
}

/// The header has been validated independently of the body, which may
/// still be encrypted. No action category is read before decryption.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    pub control: FrameControl,
    pub addresses: Addresses,
}

impl Header {
    /// # Errors
    /// Requires an unfragmented management header with valid address roles.
    pub fn parse(frame: Frame<'_>) -> Result<Self, Error> {
        let control = frame.control();
        if control.frame_type() != FrameType::Management
            || control.is_to_ds()
            || control.is_from_ds()
            || control.more_fragments()
            || frame
                .sequence_control()
                .is_none_or(|seq| seq.fragment() != 0)
        {
            return Err(Error::Frame);
        }
        let addresses = frame.addresses().ok_or(Error::Frame)?;
        if control.subtype() == 8 && addresses.receiver != [255; 6] {
            return Err(Error::InvalidBeacon);
        }
        Ok(Self { control, addresses })
    }

    #[must_use = "select pairwise or group management protection"]
    pub const fn group(self) -> bool {
        self.addresses.receiver[0] & 1 != 0
    }

    /// Classify the clear or already authenticated plaintext body.
    /// # Errors
    /// Rejects truncated fixed management bodies.
    pub fn kind(self, body: &[u8]) -> Result<Kind, Error> {
        let (kind, minimum) = match self.control.subtype() {
            0 => (Kind::Association, 4),
            1 | 3 => (Kind::Association, 6),
            2 => (Kind::Association, 10),
            5 => (Kind::Other, 12),
            8 => (Kind::Beacon, 12),
            10 | 12 => (Kind::Disconnect, 2),
            11 => (Kind::Other, 6),
            13 => {
                let [category, code] = *body.first_chunk::<2>().ok_or(Error::Truncated)?;
                (Kind::Action(Action { category, code }), 2)
            }
            14 => (Kind::Other, 2),
            _ => (Kind::Other, 0),
        };
        if body.len() < minimum {
            return Err(Error::Truncated);
        }
        Ok(kind)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Action {
    pub category: u8,
    pub code: u8,
}

impl Action {
    #[must_use = "classify the authenticated action category"]
    pub const fn robust(self) -> bool {
        !matches!(self.category, 4 | 7 | 11 | 15 | 20 | 21 | 22 | 127)
    }

    #[must_use = "group mesh and multihop actions use privacy encryption"]
    pub const fn group_privacy(self) -> bool {
        matches!(self.category, 13 | 14)
    }

    #[must_use = "the protected dual category requires authentication"]
    pub const fn protected_dual(self) -> bool {
        self.category == 9
    }

    #[must_use = "a PMF peer must use the protected dual for these public actions"]
    pub const fn public_has_protected_dual(self) -> bool {
        self.category == 4 && !matches!(self.code, 0 | 3 | 7 | 9 | 14 | 15 | 32 | 33 | 34)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Association,
    Beacon,
    Disconnect,
    Action(Action),
    Other,
}

impl Kind {
    #[must_use = "robust frames require negotiated management protection"]
    pub const fn robust(self) -> bool {
        match self {
            Self::Disconnect => true,
            Self::Action(action) => action.robust(),
            _ => false,
        }
    }

    #[must_use = "distinguish BIP from group privacy encryption"]
    pub const fn group_privacy(self) -> bool {
        matches!(self, Self::Action(action) if action.group_privacy())
    }
}

/// Terminal MMIE candidates following the fixed plaintext body.
/// Key class, exact MIC width, and tag must still be validated by BIP.
pub fn mmie_candidates(kind: Kind, body: &[u8]) -> impl Iterator<Item = u16> + '_ {
    let minimum = match kind {
        Kind::Beacon => 12,
        Kind::Disconnect | Kind::Action(_) => 2,
        _ => body.len(),
    };
    let elements = body.get(minimum..).unwrap_or_default();
    [18, 26].into_iter().filter_map(move |length| {
        let tail = elements.get(elements.len().checked_sub(length)?..)?;
        (tail[0] == 76 && usize::from(tail[1]) == length - 2)
            .then(|| u16::from_le_bytes([tail[2], tail[3]]))
    })
}

/// Whether the plaintext body has a terminal MMIE candidate.
#[must_use = "route MMIE candidates to cryptographic admission"]
pub fn has_mmie(kind: Kind, body: &[u8]) -> bool {
    mmie_candidates(kind, body).next().is_some()
}
