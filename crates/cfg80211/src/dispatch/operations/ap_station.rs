// SPDX-License-Identifier: GPL-2.0-only
//! Retained, single-link AP station request.
//!
//! Authentication and association intentions may arrive in different nl80211
//! messages. The committed MAC port, key table and driver association remain
//! separate authorities.

use super::{Peer, StationWme, unicast};
use crate::{
    dispatch::{Error, Result},
    nl80211::uapi as u,
};
use wireless_mac80211::ap::Aid;

const AUTH: u32 = 1 << u::NL80211_STA_FLAG_AUTHENTICATED;
const ASSOC: u32 = 1 << u::NL80211_STA_FLAG_ASSOCIATED;
const AUTHORIZED: u32 = 1 << u::NL80211_STA_FLAG_AUTHORIZED;
const TDLS: u32 = 1 << u::NL80211_STA_FLAG_TDLS_PEER;
const SPP: u32 = 1 << u::NL80211_STA_FLAG_SPP_AMSDU;
const CAPABILITIES: u32 = (1 << u::NL80211_STA_FLAG_SHORT_PREAMBLE)
    | (1 << u::NL80211_STA_FLAG_WME)
    | (1 << u::NL80211_STA_FLAG_MFP);
const SUPPORTED: u32 = AUTH | ASSOC | AUTHORIZED | CAPABILITIES;

#[derive(Clone, Debug)]
struct Bytes<const N: usize> {
    storage: [u8; N],
    length: Option<u8>,
}

impl<const N: usize> Bytes<N> {
    const fn new() -> Self {
        Self {
            storage: [0; N],
            length: None,
        }
    }

    fn set(&mut self, value: Option<&[u8]>) -> Result<()> {
        if let Some(value) = value {
            let length = u8::try_from(value.len()).map_err(|_| Error::INVALID)?;
            let dst = self.storage.get_mut(..value.len()).ok_or(Error::INVALID)?;
            dst.copy_from_slice(value);
            self.length = Some(length);
        }
        Ok(())
    }

    fn get(&self) -> Option<&[u8]> {
        self.length.map(|n| &self.storage[..usize::from(n)])
    }
}

/// Requested state before the physical association transaction completes.
/// No authorization bit is retained: that belongs to the actual MAC port.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// Station reserved, authentication not yet requested.
    Reserved,
    /// Authentication accepted by AP MLME.
    Authenticated,
    /// Association requested; physical admission still needs terminal evidence.
    Associated,
}

/// Required action at the original AP owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Change {
    /// Only retained preassociation request fields changed.
    Retain,
    /// Prepare a new firmware association.
    Associate,
    /// Already associated; an optional explicit port update may follow.
    Associated,
    /// Close and retire the original association before committing the request.
    Disassociate,
}

/// Owned station parameters, independent of any netlink buffer. Bounds come
/// from the pinned nl80211 UAPI and the maximum information-element payload.
#[derive(Clone, Debug)]
pub struct Intent {
    address: [u8; 6],
    flags: (u32, u32),
    aid: Option<u16>,
    listen_interval: Option<u16>,
    capability: Option<u16>,
    rates: Bytes<32>,
    extended: Bytes<255>,
    ht: Bytes<26>,
    vht: Bytes<12>,
    he: Bytes<54>,
    eht: Bytes<51>,
    he_6ghz: Option<u16>,
    operating_mode: Option<u8>,
    wme: Option<StationWme>,
}

/// Transactional candidate. Commit the intent only after its requested action
/// succeeds; authorization is an operation, never a second cached port state.
#[derive(Debug)]
pub struct Mutation {
    /// Retained replacement intent.
    pub intent: Intent,
    /// Action required before committing.
    pub change: Change,
    /// Explicit authorized flag, when present in this message.
    pub authorize: Option<bool>,
}

impl Intent {
    /// Start with the exact reserved unicast peer address.
    ///
    /// # Errors
    /// Invalid station address.
    pub fn new(address: [u8; 6]) -> Result<Self> {
        if !unicast(address) {
            return Err(Error::INVALID);
        }
        Ok(Self {
            address,
            flags: (0, 0),
            aid: None,
            listen_interval: None,
            capability: None,
            rates: Bytes::new(),
            extended: Bytes::new(),
            ht: Bytes::new(),
            vht: Bytes::new(),
            he: Bytes::new(),
            eht: Bytes::new(),
            he_6ghz: None,
            operating_mode: None,
            wme: None,
        })
    }

    /// Requested station state; this does not authorize hardware access.
    #[must_use = "respect the original station phase"]
    pub const fn phase(&self) -> Phase {
        if self.flags.1 & ASSOC != 0 {
            Phase::Associated
        } else if self.flags.1 & AUTH != 0 {
            Phase::Authenticated
        } else {
            Phase::Reserved
        }
    }

    /// Borrow complete retained parameters for the original association.
    #[must_use = "encode the original retained parameters"]
    pub fn parameters(&self) -> Peer<'_> {
        Peer {
            address: Some(self.address),
            flags: Some(self.flags),
            aid: self.aid,
            listen_interval: self.listen_interval,
            capability: self.capability,
            rates: self.rates.get(),
            extended: self.extended.get(),
            ht: self.ht.get(),
            vht: self.vht.get(),
            he: self.he.get(),
            eht: self.eht.get(),
            he_6ghz: self.he_6ghz,
            operating_mode: self.operating_mode,
            wme: self.wme,
            ..Peer::default()
        }
    }

    /// Construct a replacement from the fields actually supplied. Absence
    /// preserves retained values; an explicitly empty byte field is not absent.
    ///
    /// # Errors
    /// Foreign station/link, invalid transition or capability, or an update
    /// that cannot be applied to an already associated station.
    pub fn merge(&self, request: Peer<'_>) -> Result<Mutation> {
        if request.address != Some(self.address)
            || request.mld_address.is_some()
            || request.link.is_some()
            || request.vlan.is_some()
            || request.reason.is_some()
        {
            return Err(Error::INVALID);
        }
        let (mask, set) = request.flags.unwrap_or_default();
        let set = set & mask;
        if mask & !(SUPPORTED | TDLS | SPP) != 0 || set & (TDLS | SPP) != 0 {
            return Err(Error::UNSUPPORTED);
        }
        let authorize = request.flag(u::NL80211_STA_FLAG_AUTHORIZED);
        let mut next = self.clone();
        let mask = mask & (SUPPORTED & !AUTHORIZED);
        let set = set & mask;
        next.flags = (self.flags.0 | mask, (self.flags.1 & !mask) | set);
        let old_phase = self.phase();
        let phase = next.phase();
        if (phase == Phase::Associated && next.flags.1 & AUTH == 0)
            || (authorize == Some(true) && phase != Phase::Associated)
        {
            return Err(Error::INVALID);
        }
        if old_phase == Phase::Associated {
            // cfg80211_check_station_change rejects replacing the original
            // station capabilities while associated. An actual changed
            // WME/PMF/preamble bit requires a new firmware configuration.
            if request.aid.is_some()
                || request.listen_interval.is_some()
                || request.capability.is_some()
                || request.rates.is_some()
                || request.extended.is_some()
                || request.ht.is_some()
                || request.vht.is_some()
                || request.he.is_some()
                || request.eht.is_some()
                || request.he_6ghz.is_some()
                || request.wme.is_some()
                || (self.flags.1 ^ next.flags.1) & CAPABILITIES != 0
            {
                return Err(Error::INVALID);
            }
            // The pinned ABI ignores operating-mode notifications for already
            // associated stations; the original operational configuration stays.
        } else {
            if let Some(aid) = request.aid {
                Aid::new(aid).map_err(|_| Error::INVALID)?;
                next.aid = Some(aid);
            }
            if request.ht.is_some_and(|v| v.len() != 26)
                || request.vht.is_some_and(|v| v.len() != 12)
            {
                return Err(Error::INVALID);
            }
            next.rates.set(request.rates)?;
            next.extended.set(request.extended)?;
            next.ht.set(request.ht)?;
            next.vht.set(request.vht)?;
            next.he.set(request.he)?;
            next.eht.set(request.eht)?;
            next.listen_interval = request.listen_interval.or(self.listen_interval);
            next.capability = request.capability.or(self.capability);
            next.he_6ghz = request.he_6ghz.or(self.he_6ghz);
            next.operating_mode = request.operating_mode.or(self.operating_mode);
            next.wme = request.wme.or(self.wme);
        }
        let change = match (old_phase, phase) {
            (Phase::Associated, Phase::Associated) => Change::Associated,
            (Phase::Associated, _) => Change::Disassociate,
            (_, Phase::Associated) => {
                if next.aid.is_none()
                    || next.listen_interval.is_none()
                    || next.rates.get().is_none()
                {
                    return Err(Error::INVALID);
                }
                Change::Associate
            }
            _ => Change::Retain,
        };
        Ok(Mutation {
            intent: next,
            change,
            authorize,
        })
    }
}
