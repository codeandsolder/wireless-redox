// SPDX-License-Identifier: GPL-2.0-only
//! Ordered native management RX -> original shared station -> effect owner.
//!
//! The native delivery gate precedes Core, and Core precedes the short
//! replay-state borrow. No native mutex remains held during subsequent
//! effect execution, notice publication or a firmware command.

use kernel::prelude::*;
use wireless_cfg80211::{
    dispatch,
    inventory::{InterfaceId, ProfileSource, WiphyId},
    regulatory::PolicyProvider,
};
use wireless_mac80211::mlme::{self, topology::Scratch};
use wireless_mt7925::management_rx;

use crate::{
    mt7925_association::{Association, Delivery},
    mt7925_rx::ManagementPacket,
    mt7925_status,
    production_core::Core,
    production_station::Datapath,
};

#[derive(Debug)]
pub(crate) enum Rejection {
    Route(dispatch::Error),
    Admission {
        interface: InterfaceId,
        error: management_rx::Error,
    },
    Packet(Error),
}

impl From<wireless_cfg80211::inventory::Error> for Rejection {
    fn from(error: wireless_cfg80211::inventory::Error) -> Self {
        Self::Route(error.into())
    }
}

impl From<dispatch::Error> for Rejection {
    fn from(error: dispatch::Error) -> Self {
        Self::Route(error)
    }
}

/// Exact transition obtained with both shared and native owners locked.
/// The original packet, not an allocated duplicate body, is retained.
pub(crate) struct AcceptedManagement {
    pub(crate) interface: InterfaceId,
    pub(crate) effect: mlme::Effect,
    pub(crate) header_len: usize,
    pub(crate) body_len: usize,
}

/// Joined receive and its original frame owner. A retry of the effect
/// never authenticates the packet or commits replay a second time.
#[must_use = "execute or retain the original effect and frame"]
pub(crate) struct Routed {
    accepted: AcceptedManagement,
    packet: ManagementPacket,
}

impl Routed {
    pub(crate) const fn interface(&self) -> InterfaceId {
        self.accepted.interface
    }

    pub(crate) const fn effect(&self) -> mlme::Effect {
        self.accepted.effect
    }

    /// Borrow the admitted wire header and body, excluding the MMIE.
    /// A scatter frame is linearized only in sleepable context.
    pub(crate) fn with_frame<R>(&self, consume: impl FnOnce(&[u8], &[u8]) -> R) -> Result<R> {
        self.packet.with_bytes(|bytes| {
            let (header, rest) = bytes
                .split_at_checked(self.accepted.header_len)
                .ok_or(EINVAL)?;
            let body = rest.get(..self.accepted.body_len).ok_or(EINVAL)?;
            Ok(consume(header, body))
        })?
    }
}

/// A rejected original packet, retained for exact PMF rejection notices
/// or accounting. Never retry admission after an authenticated transition.
pub(crate) struct Rejected {
    pub(crate) error: Rejection,
    pub(crate) packet: ManagementPacket,
}

/// Borrow the single module-owned family; no second frontend or queue.
pub(crate) struct Ingress<'a, I, F, G, R> {
    pub(crate) core: &'a Core<I, F, G>,
    pub(crate) wiphy: WiphyId,
    pub(crate) project: fn(&mut F) -> dispatch::Result<&mut Datapath<R>>,
}

impl<I: ProfileSource, F, G, R: PolicyProvider> Ingress<'_, I, F, G, R> {
    #[inline(never)]
    pub(crate) fn route<T: Send + 'static, C: mt7925_status::Delivery<T>, D: Delivery>(
        &self,
        association: &Association<T, C, D>,
        packet: ManagementPacket,
        scratch: &mut Scratch<'_>,
        now: u64,
    ) -> core::result::Result<Routed, Rejected> {
        let capture = packet.capture();
        let result = packet.with_bytes(|bytes| {
            association.with_management(capture, |admission| {
                self.core
                    .live(self.wiphy, |frontend, registry| {
                        let data = (self.project)(frontend)?;
                        data.receive_management(
                            registry,
                            capture,
                            |policy, channel| admission.admit(bytes, policy, channel),
                            scratch,
                            now,
                        )
                    })
                    .map_err(Rejection::Route)?
            })
        });
        match result {
            Ok(Ok(accepted)) => Ok(Routed { accepted, packet }),
            Ok(Err(error)) => Err(Rejected { error, packet }),
            Err(error) => Err(Rejected {
                error: Rejection::Packet(error),
                packet,
            }),
        }
    }
}
