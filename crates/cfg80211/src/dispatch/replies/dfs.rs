// SPDX-License-Identifier: GPL-2.0-only
//! Original nl80211 radar/CAC multicast. Event facts must come from the RF
//! owner, never from a successful command submission or a request attribute.

use super::{Destination, Encoding, Event, channel, identity, message};
use crate::{
    dispatch::{Error, Result},
    inventory::{InterfaceView, Namespace, WiphyId},
    nl80211::{Multicast, uapi as u},
    regulatory::ChannelDef,
};

/// Values of the pinned Linux enum `nl80211_radar_event`.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RadarEvent {
    /// Actual radar detection.
    Detected = 0,
    /// Qualified observation completed.
    CacFinished = 1,
    /// Observation aborted or interrupted.
    CacAborted = 2,
    /// Channel non-occupancy period expired.
    NopFinished = 3,
    /// Timed pre-CAC credit expired in an applicable region.
    PreCacExpired = 4,
    /// Actual CAC observation started.
    CacStarted = 5,
}

/// Original physical channel event and its namespace.
///
/// Foreground CAC includes the original netdev identity; radio-wide and background events
/// may omit it, as in the pinned `nl80211_radar_notify` implementation.
#[derive(Clone, Copy, Debug)]
pub struct RadarNotice {
    /// Original published wiphy.
    pub wiphy: WiphyId,
    /// Namespace of that wiphy.
    pub namespace: Namespace,
    /// Original interface view if the event is associated with a netdev.
    pub interface: Option<InterfaceView>,
    /// Actual owner event.
    pub event: RadarEvent,
    /// Original qualified channel definition.
    pub channel: ChannelDef,
}

impl RadarNotice {
    /// Encode the pinned nl80211 radar multicast without fabricating a link
    /// attribute (the original kernel ABI carries the chandef and WDEV).
    /// # Errors
    /// Inconsistent interface identity or insufficient output capacity.
    pub fn encode(self, output: Encoding<'_>) -> Result<Event> {
        if self
            .interface
            .is_some_and(|view| view.id.wiphy() != self.wiphy || view.spec.ifindex.is_none())
        {
            return Err(Error::INVALID);
        }
        let align64 = output.align64;
        let length = message(output, u::NL80211_CMD_RADAR_DETECT, |attrs| {
            if let Some(view) = self.interface {
                identity(attrs, view, align64)?;
            } else {
                attrs.u32(u::NL80211_ATTR_WIPHY, self.wiphy.index())?;
            }
            attrs.u32(u::NL80211_ATTR_RADAR_EVENT, self.event as u32)?;
            channel(attrs, self.channel)
        })?;
        Ok(Event {
            length,
            destination: Destination::Multicast(self.namespace, Multicast::Mlme),
        })
    }
}
