// SPDX-License-Identifier: GPL-2.0-only
//! Management subscription requests and the qualified subtype inventory.

use super::{
    Error, Result, Target,
    attributes::{Get, required},
};
use crate::{
    inventory::capability::Role,
    nl80211::{decoder::Request, uapi as u},
};
use wireless_ieee80211::frame::{Frame, FrameType};

/// A checked 802.11 management subtype.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Subtype(u8);

impl Subtype {
    /// Management Action, the default `REGISTER_FRAME` subtype.
    pub const ACTION: Self = Self(13);
    /// Authentication.
    pub const AUTHENTICATION: Self = Self(11);

    /// Decode the management subtype selector, excluding flags and version.
    /// # Errors
    /// Non-management type, version or frame control flags.
    pub const fn from_uapi(value: u16) -> Result<Self> {
        if value & !0x00f0 != 0 {
            return Err(Error::INVALID);
        }
        Ok(Self(value.to_le_bytes()[0] >> 4))
    }

    /// Extract the subtype of an already checked frame header.
    #[must_use = "validate the management subtype before routing the frame"]
    pub const fn from_frame(frame: Frame<'_>) -> Option<Self> {
        let control = frame.control();
        if matches!(control.frame_type(), FrameType::Management) {
            Some(Self(control.subtype()))
        } else {
            None
        }
    }

    /// Test membership in a management subtype bitmap.
    #[must_use = "reject subtypes outside the advertised mask"]
    pub const fn in_mask(self, supported: u16) -> bool {
        supported & (1 << self.0) != 0
    }
}

/// Qualified 16-bit masks indexed by the IEEE management subtype.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Types {
    /// Management TX subtypes implemented for the role.
    pub tx: u16,
    /// Management RX subtypes implemented for the role.
    pub rx: u16,
}

/// A management RX subscription. The prefix begins after the MAC header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Registration<B> {
    /// Exact requested subtype.
    pub subtype: Subtype,
    /// Body prefix. An empty prefix matches every frame of this subtype.
    pub prefix: B,
}

impl<'a> Registration<&'a [u8]> {
    pub(super) fn parse(attrs: &Request<'a, '_>, role: Role, supported: Types) -> Result<Self> {
        // The driver must provide a hardware multicast filter before this
        // additional receive mode can be exposed.
        if attrs.flag(u::NL80211_ATTR_RECEIVE_MULTICAST) {
            return Err(Error::UNSUPPORTED);
        }
        let subtype = attrs
            .u16(u::NL80211_ATTR_FRAME_TYPE)?
            .map_or(Ok(Subtype::ACTION), Subtype::from_uapi)?;
        let prefix = required(attrs.bytes(u::NL80211_ATTR_FRAME_MATCH))?;
        if !subtype.in_mask(supported.rx)
            || role == Role::Station && subtype == Subtype::AUTHENTICATION && prefix.len() < 2
        {
            return Err(Error::INVALID);
        }
        Ok(Self { subtype, prefix })
    }
}

pub(super) const fn check_unexpected(target: Target) -> Result<()> {
    if target.interface.spec.ifindex.is_none()
        || !matches!(
            target.interface.spec.role,
            Role::Ap | Role::P2pGo | Role::NanData
        )
    {
        return Err(Error::INVALID);
    }
    Ok(())
}
