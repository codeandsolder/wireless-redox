// SPDX-License-Identifier: GPL-2.0-only
//! Native control-port RX and TX status ABI. Linux nl80211.c:
//! `__nl80211_rx_control_port` and `nl80211_frame_tx_status`.

use super::{Destination, Encoding, Error, Event, Multicast, Result, Socket, identity, message};
use crate::{
    inventory::{InterfaceView, Namespace},
    nl80211::{Error as WireError, uapi as u},
};
use core::num::NonZeroU64;
use wireless_ieee80211::{msdu::EthernetHeader, scatter::Span};

/// RX notification using the actual decapsulated Ethernet payload.
#[derive(Clone, Copy, Debug)]
pub struct ControlRx {
    /// Live original netdev identity.
    pub interface: InterfaceView,
    /// Exact socket incarnation owning control-port delivery.
    pub socket: Socket,
    /// Actual receive link, absent on a legacy association.
    pub link: Option<u8>,
    /// Authenticated/normalized original Ethernet header.
    pub header: EthernetHeader,
    /// Actual unencrypted reception, not a requested TX policy.
    pub unencrypted: bool,
}

impl ControlRx {
    /// Encode the payload without an intermediate packet copy.
    ///
    /// # Errors
    /// Invalid netdev/link, insufficient output or payload read failure.
    pub fn event(
        &self,
        output: Encoding<'_>,
        payload_len: usize,
        fill: impl FnOnce(&mut [u8]) -> core::result::Result<(), WireError>,
    ) -> Result<Event> {
        if self.interface.spec.ifindex.is_none() || self.link.is_some_and(|id| id >= 15) {
            return Err(Error::INVALID);
        }
        let align = output.align64;
        let length = message(output, u::NL80211_CMD_CONTROL_PORT_FRAME, |a| {
            identity(a, self.interface, align)?;
            a.push(u::NL80211_ATTR_MAC, &self.header.source)?;
            a.u16(u::NL80211_ATTR_CONTROL_PORT_ETHERTYPE, self.header.protocol)?;
            if let Some(id) = self.link {
                a.u8(u::NL80211_ATTR_MLO_LINK_ID, id)?;
            }
            if self.unencrypted {
                a.flag(u::NL80211_ATTR_CONTROL_PORT_NO_ENCRYPT)?;
            }
            a.push_filled(u::NL80211_ATTR_FRAME, payload_len, fill)
        })?;
        Ok(Event {
            length,
            destination: Destination::Unicast(self.socket),
        })
    }
}

/// Actual terminal TX status of the original control-port frame.
#[derive(Clone, Copy, Debug)]
pub struct ControlStatus<'a> {
    /// Original netdev/interface incarnation.
    pub interface: InterfaceView,
    /// Original namespace.
    pub namespace: Namespace,
    /// Non-reusable accepted TX cookie.
    pub cookie: NonZeroU64,
    /// Original status frame bytes, including the header retained by the
    /// physical status owner (not a reconstructed nl80211 payload).
    pub frame: Span<'a>,
    /// Actual qualified on-air acknowledgment.
    pub acked: bool,
}

impl ControlStatus<'_> {
    /// Encode the reference multicast status ABI.
    ///
    /// # Errors
    /// Insufficient output.
    pub fn event(&self, output: Encoding<'_>) -> Result<Event> {
        let align = output.align64;
        let length = message(output, u::NL80211_CMD_CONTROL_PORT_FRAME_TX_STATUS, |a| {
            identity(a, self.interface, align)?;
            a.push_span(u::NL80211_ATTR_FRAME, self.frame)?;
            a.u64(
                u::NL80211_ATTR_COOKIE,
                self.cookie.get(),
                u::NL80211_ATTR_PAD,
                align,
            )?;
            if self.acked {
                a.flag(u::NL80211_ATTR_ACK)?;
            }
            Ok(())
        })?;
        Ok(Event {
            length,
            destination: Destination::Multicast(self.namespace, Multicast::Mlme),
        })
    }
}
