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
    Group {
        /// Selected link.
        link: LinkTarget,
        /// Optional IBSS peer.
        peer: Option<[u8; 6]>,
    },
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
    /// Optional group VLAN ID.
    pub vlan: Option<u16>,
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
        if index > 3 {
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

const fn key_allowed(role: Role, state: InterfaceState, limits: Limits<'_>) -> Result<()> {
    match role {
        Role::Ap | Role::ApVlan | Role::P2pGo | Role::Mesh => Ok(()),
        Role::Station | Role::P2pClient
            if state.connected
                || limits
                    .features
                    .contains(super::Qualified::ASSOC_FRAME_ENCRYPTION) =>
        {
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
        0x000f_ac02 | 0x000f_ac09 | 0x000f_ac0a => Some((32, 6, false)),
        0x000f_ac04 | 0x000f_ac08 => Some((16, 6, false)),
        0x000f_ac06 | 0x000f_ac0b => Some((16, 6, true)),
        0x000f_ac0c | 0x000f_ac0d => Some((32, 6, true)),
        _ => None,
    }
}

fn valid_index(index: u8, pairwise: bool, limits: Limits<'_>) -> Result<()> {
    let max = if pairwise {
        3
    } else if limits
        .features
        .contains(super::Qualified::BEACON_PROTECTION)
    {
        7
    } else if limits
        .ciphers
        .iter()
        .any(|c| cipher_length(*c).is_some_and(|(_, _, management)| management))
    {
        5
    } else {
        3
    };
    if index > max {
        return Err(Error::INVALID);
    }
    Ok(())
}

fn pairwise_type<'a>(attrs: &impl Get<'a>, mac: Option<[u8; 6]>) -> Result<bool> {
    match attrs.u32(u::NL80211_ATTR_KEY_TYPE)? {
        None => Ok(mac.is_some()),
        Some(0) => Ok(false),
        Some(1) => Ok(true),
        _ => Err(Error::INVALID),
    }
}

/// Validate the cipher-dependent key geometry before reserving a key owner.
///
/// # Errors
/// Invalid index, material length, sequence length, unsupported cipher or
/// incompatible installation mode.
pub fn validate_install(
    cipher: u32,
    index: u8,
    pairwise: bool,
    mode: u8,
    material_len: usize,
    sequence_len: Option<usize>,
    limits: Limits<'_>,
) -> Result<()> {
    valid_index(index, pairwise, limits)?;
    let (len, seq_len, management) = cipher_length(cipher).ok_or(Error::INVALID)?;
    if !limits.ciphers.contains(&cipher)
        || material_len != len
        || sequence_len.is_some_and(|s| seq_len == 0 || s != seq_len)
        || (management && (pairwise || index < 4))
        || (seq_len == 0 && index > 3)
        || (cipher == 0x000f_ac02 && ((pairwise && index != 0) || mode != 0))
        || (matches!(
            cipher,
            0x000f_ac04 | 0x000f_ac08 | 0x000f_ac09 | 0x000f_ac0a
        ) && ((mode == 1 && !pairwise)
            || mode == 2
            || (pairwise
                && index > u8::from(limits.features.contains(super::Qualified::EXTENDED_KEY_ID)))))
    {
        return Err(Error::INVALID);
    }
    Ok(())
}

fn action<'a>(
    attrs: &Request<'a, '_>,
    parsed: &Parsed<'a>,
    target: Target,
    limits: Limits<'_>,
    state: InterfaceState,
    mac: Option<[u8; 6]>,
) -> Result<Action<'a>> {
    match attrs.header().command() {
        u::NL80211_CMD_DEL_KEY => {
            valid_index(parsed.index, parsed.pairwise, limits)?;
            key_allowed(target.interface.spec.role, state, limits)?;
            Ok(Action::Delete)
        }
        u::NL80211_CMD_SET_KEY => {
            if let Some(default) = parsed.default {
                if matches!(default, DefaultKey::Beacon)
                    && !limits
                        .features
                        .contains(super::Qualified::BEACON_PROTECTION)
                {
                    return Err(Error::INVALID);
                }
                if matches!(default, DefaultKey::Data { .. })
                    && target.interface.spec.ifindex.is_none()
                {
                    return Err(Error::INVALID);
                }
                key_allowed(target.interface.spec.role, state, limits)?;
                Ok(Action::Default(default))
            } else if parsed.mode == 2
                && mac.is_some()
                && parsed.index <= 1
                && limits.features.contains(super::Qualified::EXTENDED_KEY_ID)
            {
                Ok(Action::EnableTx)
            } else {
                Err(Error::INVALID)
            }
        }
        u::NL80211_CMD_NEW_KEY => {
            let cipher = required(parsed.cipher)?;
            let material = required(parsed.material)?;
            if parsed.pairwise && mac.is_none() {
                return Err(Error::INVALID);
            }
            if !parsed.pairwise
                && mac.is_some()
                && !limits.features.contains(super::Qualified::IBSS_RSN)
            {
                return Err(Error::INVALID);
            }
            validate_install(
                cipher,
                parsed.index,
                parsed.pairwise,
                parsed.mode,
                material.bytes().len(),
                parsed.seq.map(<[u8]>::len),
                limits,
            )?;
            key_allowed(target.interface.spec.role, state, limits)?;
            Ok(Action::Install(Install {
                cipher,
                material,
                sequence: parsed.seq,
                receive_only: parsed.mode == 1,
                vlan: if parsed.pairwise {
                    None
                } else {
                    attrs.u16(u::NL80211_ATTR_VLAN_ID)?
                },
            }))
        }
        _ => Err(Error::UNSUPPORTED),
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
    let (index, pairwise, action) = if command == u::NL80211_CMD_GET_KEY {
        let index = attrs.u8(u::NL80211_ATTR_KEY_IDX)?.unwrap_or(0);
        if (6..=7).contains(&index)
            && !limits
                .features
                .contains(super::Qualified::BEACON_PROTECTION)
        {
            return Err(Error::INVALID);
        }
        (index, pairwise_type(attrs, mac)?, Action::Get)
    } else {
        let parsed = if let Some(key) = attrs.attr(u::NL80211_ATTR_KEY) {
            let nested = Nested(key);
            if nested.flag(u::NL80211_KEY_LTF_SEED) {
                return Err(Error::UNSUPPORTED);
            }
            fields(&nested, NESTED, mac)?
        } else {
            fields(attrs, LEGACY, mac)?
        };
        if parsed.index > 7 {
            return Err(Error::INVALID);
        }
        let action = action(attrs, &parsed, target, limits, state, mac)?;
        let pairwise = match action {
            Action::Default(_) => false,
            Action::EnableTx => true,
            _ => parsed.pairwise,
        };
        (parsed.index, pairwise, action)
    };
    let scope = if pairwise {
        if attrs.flag(u::NL80211_ATTR_MLO_LINK_ID) {
            return Err(Error::INVALID);
        }
        Scope::Pairwise(mac.filter(|m| unicast(*m)).ok_or(Error::INVALID)?)
    } else {
        let peer = if matches!(action, Action::Default(_)) {
            None
        } else {
            mac
        };
        if peer.is_some() && !limits.features.contains(super::Qualified::IBSS_RSN) {
            return Err(Error::NO_ENTRY);
        }
        Scope::Group {
            link: existing_link(registry, target, attrs)?,
            peer,
        }
    };
    Ok(Key {
        target,
        scope,
        index,
        action,
    })
}

/// Native cryptographic owner selected by an IEEE suite selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cipher {
    /// Data replay and temporal-key owner.
    Data(wireless_mac80211::rx_security::Algorithm),
    /// Management integrity-key owner.
    Management(wireless_mac80211::rx_security::BipAlgorithm),
}

impl Cipher {
    /// IEEE suite selector for this actual native algorithm.
    #[must_use = "encode the original cipher selector"]
    pub const fn uapi(self) -> u32 {
        use wireless_mac80211::rx_security::{Algorithm as A, BipAlgorithm as B};
        match self {
            Self::Data(A::Tkip) => 0x000f_ac02,
            Self::Data(A::Ccmp128) => 0x000f_ac04,
            Self::Data(A::Gcmp128) => 0x000f_ac08,
            Self::Data(A::Gcmp256) => 0x000f_ac09,
            Self::Data(A::Ccmp256) => 0x000f_ac0a,
            Self::Management(B::Cmac128) => 0x000f_ac06,
            Self::Management(B::Gmac128) => 0x000f_ac0b,
            Self::Management(B::Gmac256) => 0x000f_ac0c,
            Self::Management(B::Cmac256) => 0x000f_ac0d,
        }
    }

    /// Map only implemented native suites, not every number in the UAPI.
    #[must_use = "route to the exact shared key owner"]
    pub const fn from_uapi(value: u32) -> Option<Self> {
        use wireless_mac80211::rx_security::{Algorithm as A, BipAlgorithm as B};
        Some(match value {
            0x000f_ac02 => Self::Data(A::Tkip),
            0x000f_ac04 => Self::Data(A::Ccmp128),
            0x000f_ac08 => Self::Data(A::Gcmp128),
            0x000f_ac09 => Self::Data(A::Gcmp256),
            0x000f_ac0a => Self::Data(A::Ccmp256),
            0x000f_ac06 => Self::Management(B::Cmac128),
            0x000f_ac0b => Self::Management(B::Gmac128),
            0x000f_ac0c => Self::Management(B::Gmac256),
            0x000f_ac0d => Self::Management(B::Cmac256),
            _ => return None,
        })
    }
}

/// Initial replay counter in suite-independent, native packet-number order.
/// # Errors
/// Malformed sequence or packet-number overflow.
pub fn initial_sequence(
    seq: Option<&[u8]>,
) -> Result<Option<wireless_mac80211::rx_fragments::PacketNumber>> {
    seq.map(|s| {
        let &[pn0, pn1, pn2, pn3, pn4, pn5] = s else {
            return Err(Error::INVALID);
        };
        wireless_mac80211::rx_fragments::PacketNumber::new(u64::from_le_bytes([
            pn0, pn1, pn2, pn3, pn4, pn5, 0, 0,
        ]))
        .ok_or(Error::INVALID)
    })
    .transpose()
}
