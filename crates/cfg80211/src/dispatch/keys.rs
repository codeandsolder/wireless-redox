// SPDX-License-Identifier: GPL-2.0-only
//! Key command parsing; material remains in the transport's secret owner.

use super::{
    Error, InterfaceState, Limits, LinkTarget, Result, Secret, Target,
    attributes::{Get, Nested, required, unicast},
    existing_link,
};
use crate::{
    inventory::{ProfileSource, Registry, capability::Role},
    nl80211::{decoder::Request, uapi as u},
};

/// Key selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    /// Per-peer key; MLD keys do not select an individual link.
    Pairwise([u8; 6]),
    /// Group key, scoped to the selected link.
    Group(LinkTarget),
}

/// Default key use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DefaultKey {
    /// Data traffic.
    Data {
        /// Unicast traffic.
        unicast: bool,
        /// Multicast traffic.
        multicast: bool,
    },
    /// Management traffic.
    Management,
    /// Beacon protection.
    Beacon,
}

/// Key installation parameters.
#[derive(Clone, Copy, Debug)]
pub struct Install<'a> {
    /// Exact suite selector.
    pub cipher: u32,
    /// Original key data, never printed in debug output.
    pub material: Secret<'a>,
    /// Optional initial receive sequence.
    pub sequence: Option<&'a [u8]>,
    /// Install receive-only extended key.
    pub receive_only: bool,
}

/// Key operation.
#[derive(Clone, Copy, Debug)]
pub enum Action<'a> {
    /// Retrieve key sequence/state.
    Get,
    /// Install or replace key.
    Install(Install<'a>),
    /// Delete key.
    Delete,
    /// Select default key.
    Default(DefaultKey),
    /// Enable transmit for an installed extended key.
    EnableTx,
}

/// Complete validated key command.
#[derive(Clone, Copy, Debug)]
pub struct Key<'a> {
    /// Target interface incarnation.
    pub target: Target,
    /// Exact peer or group scope.
    pub scope: Scope,
    /// Key index.
    pub index: u8,
    /// Requested operation.
    pub action: Action<'a>,
}

#[derive(Clone, Copy)]
struct Fields {
    data: u16,
    index: u16,
    cipher: u16,
    seq: u16,
    kind: u16,
    default: u16,
    management: u16,
    beacon: Option<u16>,
    types: u16,
    mode: Option<u16>,
}
const LEGACY: Fields = Fields {
    data: u::NL80211_ATTR_KEY_DATA,
    index: u::NL80211_ATTR_KEY_IDX,
    cipher: u::NL80211_ATTR_KEY_CIPHER,
    seq: u::NL80211_ATTR_KEY_SEQ,
    kind: u::NL80211_ATTR_KEY_TYPE,
    default: u::NL80211_ATTR_KEY_DEFAULT,
    management: u::NL80211_ATTR_KEY_DEFAULT_MGMT,
    beacon: None,
    types: u::NL80211_ATTR_KEY_DEFAULT_TYPES,
    mode: None,
};
const NESTED: Fields = Fields {
    data: u::NL80211_KEY_DATA,
    index: u::NL80211_KEY_IDX,
    cipher: u::NL80211_KEY_CIPHER,
    seq: u::NL80211_KEY_SEQ,
    kind: u::NL80211_KEY_TYPE,
    default: u::NL80211_KEY_DEFAULT,
    management: u::NL80211_KEY_DEFAULT_MGMT,
    beacon: Some(u::NL80211_KEY_DEFAULT_BEACON),
    types: u::NL80211_KEY_DEFAULT_TYPES,
    mode: Some(u::NL80211_KEY_MODE),
};

struct Parsed<'a> {
    index: u8,
    pairwise: bool,
    default: Option<DefaultKey>,
    mode: u8,
    cipher: Option<u32>,
    material: Option<Secret<'a>>,
    seq: Option<&'a [u8]>,
}

fn fields<'a>(attrs: &impl Get<'a>, f: Fields, mac: Option<[u8; 6]>) -> Result<Parsed<'a>> {
    let index = required(attrs.u8(f.index)?)?;
    let data_default = attrs.flag(f.default);
    let management = attrs.flag(f.management);
    let beacon = f.beacon.is_some_and(|id| attrs.flag(id));
    if u8::from(data_default) + u8::from(management) + u8::from(beacon) > 1 {
        return Err(Error::INVALID);
    }
    let (uni, multi) =
        attrs
            .attr(f.types)
            .map_or((data_default, data_default || management || beacon), |a| {
                let types = Nested(a);
                (
                    types.flag(u::NL80211_KEY_DEFAULT_TYPE_UNICAST),
                    types.flag(u::NL80211_KEY_DEFAULT_TYPE_MULTICAST),
                )
            });
    let default = if data_default {
        if index > 3 || (!uni && !multi) {
            return Err(Error::INVALID);
        }
        Some(DefaultKey::Data {
            unicast: uni,
            multicast: multi,
        })
    } else if management {
        if uni || !multi || !(4..=5).contains(&index) {
            return Err(Error::INVALID);
        }
        Some(DefaultKey::Management)
    } else if beacon {
        if uni || !multi || !(6..=7).contains(&index) {
            return Err(Error::INVALID);
        }
        Some(DefaultKey::Beacon)
    } else {
        None
    };
    let pairwise = match attrs.u32(f.kind)? {
        None => mac.is_some(),
        Some(0) => false,
        Some(1) => true,
        _ => return Err(Error::INVALID),
    };
    let mode = f
        .mode
        .map(|id| attrs.u8(id))
        .transpose()?
        .flatten()
        .unwrap_or(0);
    if mode > 2 {
        return Err(Error::INVALID);
    }
    Ok(Parsed {
        index,
        pairwise,
        default,
        mode,
        cipher: attrs.u32(f.cipher)?,
        material: attrs.secret(f.data),
        seq: attrs.bytes(f.seq),
    })
}

fn key_allowed(role: Role, state: InterfaceState, limits: Limits<'_>) -> Result<()> {
    match role {
        Role::Ap | Role::ApVlan | Role::P2pGo | Role::Mesh => Ok(()),
        Role::Station | Role::P2pClient if state.connected || limits.assoc_frame_encryption => {
            Ok(())
        }
        Role::Adhoc if state.ibss_joined => Ok(()),
        Role::Station | Role::P2pClient | Role::Adhoc => Err(Error::NO_LINK),
        _ => Err(Error::INVALID),
    }
}

// IEEE cipher selectors, represented as native-endian u32 by nl80211.
const fn cipher_length(cipher: u32) -> Option<(usize, usize, bool)> {
    match cipher {
        0x000f_ac01 => Some((5, 0, false)),
        0x000f_ac05 => Some((13, 0, false)),
        0x000f_ac02 => Some((32, 6, false)),
        0x000f_ac04 | 0x000f_ac08 => Some((16, 6, false)),
        0x000f_ac09 | 0x000f_ac0a => Some((32, 6, false)),
        0x000f_ac06 | 0x000f_ac0b => Some((16, 6, true)),
        0x000f_ac0c | 0x000f_ac0d => Some((32, 6, true)),
        _ => None,
    }
}

pub(super) fn parse<'a, P: ProfileSource>(
    registry: &Registry<'_, P>,
    attrs: &Request<'a, '_>,
    target: Target,
    limits: Limits<'_>,
    state: InterfaceState,
) -> Result<Key<'a>> {
    let command = attrs.header().command();
    let mac = attrs.mac(u::NL80211_ATTR_MAC)?;
    let parsed = if command == u::NL80211_CMD_GET_KEY {
        fields(attrs, LEGACY, mac)?
    } else if let Some(key) = attrs.attr(u::NL80211_ATTR_KEY) {
        fields(&Nested(key), NESTED, mac)?
    } else {
        fields(attrs, LEGACY, mac)?
    };
    let is_default = command == u::NL80211_CMD_SET_KEY && parsed.default.is_some();
    let pairwise = !is_default && parsed.pairwise;
    let scope = if pairwise {
        if attrs.flag(u::NL80211_ATTR_MLO_LINK_ID) {
            return Err(Error::INVALID);
        }
        Scope::Pairwise(mac.filter(|m| unicast(*m)).ok_or(Error::INVALID)?)
    } else {
        if mac.is_some() && !is_default && target.interface.spec.role != Role::Adhoc {
            return Err(Error::INVALID);
        }
        Scope::Group(existing_link(registry, target, attrs)?)
    };
    let index = parsed.index;
    if index > 7
        || (pairwise && index > u8::from(limits.extended_key_id))
        || (index >= 6 && !limits.beacon_protection)
    {
        return Err(Error::INVALID);
    }
    key_allowed(target.interface.spec.role, state, limits)?;
    let action = match command {
        u::NL80211_CMD_GET_KEY => Action::Get,
        u::NL80211_CMD_DEL_KEY => Action::Delete,
        u::NL80211_CMD_SET_KEY => {
            if let Some(default) = parsed.default {
                Action::Default(default)
            } else if parsed.mode == 2 && pairwise && limits.extended_key_id {
                Action::EnableTx
            } else {
                return Err(Error::INVALID);
            }
        }
        u::NL80211_CMD_NEW_KEY => {
            let cipher = required(parsed.cipher)?;
            let material = required(parsed.material)?;
            let (len, seq_len, management) = cipher_length(cipher).ok_or(Error::INVALID)?;
            if !limits.ciphers.contains(&cipher)
                || material.bytes().len() != len
                || parsed.seq.is_some_and(|s| s.len() != seq_len)
                || management != (index >= 4)
                || (management && pairwise)
                || parsed.mode == 2
                || (parsed.mode == 1 && (!pairwise || !limits.extended_key_id))
            {
                return Err(Error::INVALID);
            }
            Action::Install(Install {
                cipher,
                material,
                sequence: parsed.seq,
                receive_only: parsed.mode == 1,
            })
        }
        _ => return Err(Error::UNSUPPORTED),
    };
    Ok(Key {
        target,
        scope,
        index,
        action,
    })
}
