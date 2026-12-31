// SPDX-License-Identifier: GPL-2.0-only
//! Host MLME events after producer admission. Backports 7.2 nl80211.c:
//! `nl80211_send_mgmt`, `nl80211_frame_tx_status` and `__nl80211_unexpected_frame`.

use super::{Destination, Encoding, Event, identity, message, netdev};
use crate::{
    dispatch::{
        Error, Policy, Result, Socket,
        attributes::unicast,
        management::{Subtype, Types},
    },
    inventory::{
        InterfaceView, Namespace, WiphyId,
        capability::{ROLE_COUNT, Role},
    },
    nl80211::{Attributes, Error as WireError, Multicast, uapi as u},
};
use core::num::NonZeroU64;
use wireless_ieee80211::{frame::Frame, scatter::Span};

/// Original received overlapping-BSS beacon reported to wiphy listeners.
#[derive(Clone, Copy, Debug)]
pub struct BeaconRx<'a> {
    /// Physical wiphy where the beacon was received.
    pub wiphy: WiphyId,
    /// Actual receive frequency in kHz, if available.
    pub frequency_khz: Option<u32>,
    /// Actual signal, if available, in dBm.
    pub signal_dbm: Option<i32>,
    /// Original beacon MPDU.
    pub frame: &'a [u8],
}

impl BeaconRx<'_> {
    /// Encode the payload shared by the wiphy's exact unicast recipients.
    /// # Errors
    /// Invalid beacon/frequency, or insufficient output space.
    pub fn encode(self, output: Encoding<'_>) -> Result<usize> {
        use wireless_ieee80211::discovery::{Kind, Observation};

        if self.frequency_khz.is_some_and(|frequency| frequency < 1000)
            || !Observation::parse(self.frame).is_ok_and(|observation| {
                observation.kind == Kind::Beacon && observation.receiver == [255; 6]
            })
        {
            return Err(Error::INVALID);
        }
        message(output, u::NL80211_CMD_FRAME, |attrs| {
            attrs.u32(u::NL80211_ATTR_WIPHY, self.wiphy.index())?;
            if let Some(frequency) = self.frequency_khz {
                attrs.u32(u::NL80211_ATTR_WIPHY_FREQ, frequency / 1000)?;
                attrs.u32(u::NL80211_ATTR_WIPHY_FREQ_OFFSET, frequency % 1000)?;
            }
            if let Some(signal) = self.signal_dbm.filter(|&signal| signal != 0) {
                attrs.push(u::NL80211_ATTR_RX_SIGNAL_DBM, &signal.to_ne_bytes())?;
            }
            attrs.push(u::NL80211_ATTR_FRAME, self.frame)
        })
    }
}

/// A successful management TX request that reserved a status cookie.
/// # Errors
/// The reply buffer is too small.
pub fn frame_cookie(cookie: NonZeroU64, output: Encoding<'_>) -> Result<usize> {
    let align = output.align64;
    message(output, u::NL80211_CMD_FRAME, |attrs| {
        attrs.u64(
            u::NL80211_ATTR_COOKIE,
            cookie.get(),
            u::NL80211_ATTR_PAD,
            align,
        )
    })
}

fn validate_link(interface: InterfaceView, link: Option<u8>) -> Result<()> {
    if link.is_some_and(|id| id >= 15 || interface.valid_links & (1 << id) == 0) {
        return Err(Error::INVALID);
    }
    Ok(())
}

/// An admitted management frame and its real receive metadata.
#[derive(Clone, Copy, Debug)]
pub struct ManagementRx<'a> {
    /// Original interface incarnation.
    pub interface: InterfaceView,
    /// Original stored registration selected by subtype and body prefix.
    pub socket: Socket,
    /// Actual receive frequency in kHz.
    pub frequency_khz: u32,
    /// Actual signal, if available, in dBm.
    pub signal_dbm: Option<i32>,
    /// Qualified nl80211 RX management flags.
    pub flags: u32,
    /// Original IEEE link ID when the physical RX qualifies an MLD link.
    pub link: Option<u8>,
    /// Actual admitted management MPDU.
    pub frame: &'a [u8],
}

impl ManagementRx<'_> {
    /// Encode unicast to the socket incarnation that owns the subscription.
    /// # Errors
    /// Invalid frame/link/frequency or insufficient output.
    pub fn event(self, output: Encoding<'_>) -> Result<Event> {
        validate_link(self.interface, self.link)?;
        if self.frequency_khz < 1000
            || Frame::parse(self.frame)
                .ok()
                .and_then(Subtype::from_frame)
                .is_none()
        {
            return Err(Error::INVALID);
        }
        let align = output.align64;
        let length = message(output, u::NL80211_CMD_FRAME, |attrs| {
            identity(attrs, self.interface, align)?;
            if let Some(id) = self.link {
                attrs.u8(u::NL80211_ATTR_MLO_LINK_ID, id)?;
            }
            attrs.u32(u::NL80211_ATTR_WIPHY_FREQ, self.frequency_khz / 1000)?;
            attrs.u32(u::NL80211_ATTR_WIPHY_FREQ_OFFSET, self.frequency_khz % 1000)?;
            if let Some(signal) = self.signal_dbm.filter(|&signal| signal != 0) {
                attrs.push(u::NL80211_ATTR_RX_SIGNAL_DBM, &signal.to_ne_bytes())?;
            }
            attrs.push(u::NL80211_ATTR_FRAME, self.frame)?;
            if self.flags != 0 {
                attrs.u32(u::NL80211_ATTR_RXMGMT_FLAGS, self.flags)?;
            }
            Ok(())
        })?;
        Ok(Event {
            length,
            destination: Destination::Unicast(self.socket),
        })
    }
}

/// Actual terminal status for an original management packet.
#[derive(Clone, Copy, Debug)]
pub struct ManagementStatus<'a> {
    /// Exact interface incarnation retained by the original TX owner.
    pub interface: InterfaceView,
    /// Namespace that owns the interface and the MLME multicast group.
    pub namespace: Namespace,
    /// Non-reusable accepted TX cookie.
    pub cookie: NonZeroU64,
    /// Status bytes retained by the original physical TX owner.
    pub frame: Span<'a>,
    /// Actual qualified on-air acknowledgment.
    pub acked: bool,
}

impl ManagementStatus<'_> {
    /// Encode the management status notification.
    /// # Errors
    /// Insufficient output or unreadable retained packet bytes.
    pub fn event(self, output: Encoding<'_>) -> Result<Event> {
        frame_status(
            u::NL80211_CMD_FRAME_TX_STATUS,
            self.interface,
            self.namespace,
            self.cookie,
            self.frame,
            self.acked,
            output,
        )
    }
}

pub(super) fn frame_status(
    command: u8,
    interface: InterfaceView,
    namespace: Namespace,
    cookie: NonZeroU64,
    frame: Span<'_>,
    acked: bool,
    output: Encoding<'_>,
) -> Result<Event> {
    let align = output.align64;
    let length = message(output, command, |attrs| {
        identity(attrs, interface, align)?;
        attrs.push_span(u::NL80211_ATTR_FRAME, frame)?;
        attrs.u64(
            u::NL80211_ATTR_COOKIE,
            cookie.get(),
            u::NL80211_ATTR_PAD,
            align,
        )?;
        if acked {
            attrs.flag(u::NL80211_ATTR_ACK)?;
        }
        Ok(())
    })?;
    Ok(Event {
        length,
        destination: Destination::Multicast(namespace, Multicast::Mlme),
    })
}

/// Reason the original RX classifier rejected a received frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnexpectedKind {
    /// Class-3 frame from a peer lacking admission.
    ClassThree,
    /// Four-address frame from a peer lacking four-address admission.
    FourAddress,
}

/// A physically classified unexpected frame notification.
#[derive(Clone, Copy, Debug)]
pub struct UnexpectedFrame {
    /// Exact interface on which the frame was received.
    pub interface: InterfaceView,
    /// Original registered receiver of unexpected frame notifications.
    pub socket: Socket,
    /// Classification from the original link/peer owner.
    pub kind: UnexpectedKind,
    /// Actual source MAC.
    pub source: [u8; 6],
    /// Qualified IEEE link ID on an MLD interface.
    pub link: Option<u8>,
}

impl UnexpectedFrame {
    /// Encode a notification to the original socket incarnation.
    /// # Errors
    /// Invalid role, netdev, link, or source address, or insufficient output.
    pub fn event(self, output: Encoding<'_>) -> Result<Event> {
        validate_link(self.interface, self.link)?;
        let ifindex = self.interface.spec.ifindex.ok_or(Error::INVALID)?;
        let role = self.interface.spec.role;
        let command = match self.kind {
            UnexpectedKind::ClassThree
                if matches!(role, Role::Ap | Role::P2pGo | Role::NanData) =>
            {
                u::NL80211_CMD_UNEXPECTED_FRAME
            }
            UnexpectedKind::FourAddress
                if matches!(role, Role::Ap | Role::P2pGo | Role::ApVlan) =>
            {
                u::NL80211_CMD_UNEXPECTED_4ADDR_FRAME
            }
            _ => return Err(Error::INVALID),
        };
        if !unicast(self.source) {
            return Err(Error::INVALID);
        }
        let length = message(output, command, |attrs| {
            netdev(attrs, self.interface.id.wiphy(), ifindex)?;
            attrs.push(u::NL80211_ATTR_MAC, &self.source)?;
            if let Some(id) = self.link {
                attrs.u8(u::NL80211_ATTR_MLO_LINK_ID, id)?;
            }
            Ok(())
        })?;
        Ok(Event {
            length,
            destination: Destination::Unicast(self.socket),
        })
    }
}

pub(super) fn write_types(
    attrs: &mut Attributes<'_>,
    policy: &impl Policy,
    id: WiphyId,
    roles: u16,
) -> core::result::Result<(), WireError> {
    fn write(
        attrs: &mut Attributes<'_>,
        kind: u16,
        role_masks: impl Iterator<Item = (Role, u16)> + Clone,
    ) -> core::result::Result<(), WireError> {
        if role_masks.clone().next().is_none() {
            return Ok(());
        }
        attrs.nest(kind, |attrs| {
            for (role, mask) in role_masks {
                attrs.nest(u16::from(role as u8), |attrs| {
                    for subtype in (0u16..16).filter(|subtype| mask & (1 << subtype) != 0) {
                        attrs.u16(u::NL80211_ATTR_FRAME_TYPE, subtype << 4)?;
                    }
                    Ok(())
                })?;
            }
            Ok(())
        })
    }
    let implemented = |kind: fn(Types) -> u16| {
        (1..u32::try_from(ROLE_COUNT).unwrap_or_default())
            .filter_map(Role::from_uapi)
            .filter(move |role| role.bit() & roles != 0)
            .filter_map(move |role| {
                policy
                    .management_types(id, role)
                    .map(|types| (role, kind(types)))
            })
    };
    let tx: fn(Types) -> u16 = |types| types.tx;
    let rx: fn(Types) -> u16 = |types| types.rx;
    write(attrs, u::NL80211_ATTR_TX_FRAME_TYPES, implemented(tx))?;
    write(attrs, u::NL80211_ATTR_RX_FRAME_TYPES, implemented(rx))
}
