// SPDX-License-Identifier: GPL-2.0-only
//! Station commands and features exposed by the physical Wyse adapter.

use wireless_cfg80211::{
    dispatch::{Limits, Qualified},
    inventory::capability::{Common, Role},
    nl80211::uapi as u,
};

use super::{Board, PowerRange};

/// Capabilities selected from the verified installation at radio publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Frontend {
    station: bool,
}

impl<R: AsRef<[PowerRange]>> Board<R> {
    /// Select a station only when both the firmware and its stock reference match.
    #[must_use = "publish the capabilities of the verified board"]
    pub const fn frontend(&self) -> Frontend {
        Frontend {
            station: self.stock_client(),
        }
    }
}

impl Frontend {
    /// Discovery and passive scanning are available without a transmit profile.
    pub const PASSIVE: Self = Self { station: false };

    /// Advertise userspace SAE and control port events on a single link.
    #[must_use = "keep station features in sync with command admission"]
    pub const fn capabilities(self) -> Common {
        const SAE: u32 = 1 << 5;
        const CONTROL_PORT_OVER_NL80211: u64 = 1 << 26;
        const CONTROL_PORT_NO_PREAUTH: u64 = 1 << 42;
        let extended = if self.station {
            CONTROL_PORT_OVER_NL80211 | CONTROL_PORT_NO_PREAUTH
        } else {
            0
        };
        Common {
            roles: Role::Station.bit(),
            features: if self.station { SAE } else { 0 },
            extended: [extended, 0, 0, 0],
            mlo_roles: 0,
            max_links: 1,
            netns: false,
        }
    }

    /// Keep scans passive. Only split authentication and association are available.
    #[must_use = "apply these limits before accepting a request"]
    pub fn limits(self) -> Limits<'static> {
        if !self.station {
            return Limits::default();
        }
        Limits {
            ciphers: &[0x000f_ac04, 0x000f_ac06], // CCMP-128 and BIP-CMAC-128
            akms: &[0x000f_ac08],                 // SAE
            features: Qualified::CONTROL_PORT_NL,
            // SAE exchanges and Open System for cached SAE associations.
            auth_mask: 1 | (1 << 4),
            ..Limits::default()
        }
    }

    /// Use the same command set for wiphy reports and live dispatch.
    #[must_use = "intersect the frontend and live device command sets"]
    pub const fn supports(self, command: u8) -> bool {
        match command {
            u::NL80211_CMD_GET_WIPHY
            | u::NL80211_CMD_GET_INTERFACE
            | u::NL80211_CMD_NEW_INTERFACE
            | u::NL80211_CMD_TRIGGER_SCAN
            | u::NL80211_CMD_ABORT_SCAN
            | u::NL80211_CMD_GET_SCAN
            | u::NL80211_CMD_GET_STATION => true,
            u::NL80211_CMD_AUTHENTICATE
            | u::NL80211_CMD_ASSOCIATE
            | u::NL80211_CMD_DEAUTHENTICATE
            | u::NL80211_CMD_DISASSOCIATE
            | u::NL80211_CMD_GET_KEY
            | u::NL80211_CMD_NEW_KEY
            | u::NL80211_CMD_DEL_KEY
            | u::NL80211_CMD_SET_STATION
            | u::NL80211_CMD_CONTROL_PORT_FRAME => self.station,
            _ => false,
        }
    }
}
