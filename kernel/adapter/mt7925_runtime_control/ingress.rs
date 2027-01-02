// SPDX-License-Identifier: GPL-2.0-only
//! Ordered native management RX -> original shared station -> effect owner.
//!
//! The native delivery gate precedes Core, and Core precedes the short
//! replay-state borrow. No native mutex remains held during subsequent
//! effect execution, notice publication or a firmware command.

use kernel::prelude::*;
use wireless_cfg80211::{
    dispatch::{self, replies},
    inventory::{InterfaceId, ProfileSource, WiphyId},
    regulatory::PolicyProvider,
    runtime::production::{EventPhase, EventWork},
};
use wireless_ieee80211::management::Header;
use wireless_mac80211::{
    mlme::{self, topology::Scratch},
    pmf,
    rx_security::Proof,
};
use wireless_mt7925::management_rx;

use crate::{
    genl::Publisher,
    mt7925_association::{Association, Delivery},
    mt7925_rx::PreparedManagementPacket,
    mt7925_status,
    production_core::Core,
    production_station::Datapath,
};

#[derive(Clone, Copy, Debug)]
pub(crate) enum Rejection {
    Route(dispatch::Error),
    Admission {
        route: NoticeRoute,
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

/// Exact original connection/link owner of a reportable rejection.
/// A replaced station or connection cannot inherit this receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct NoticeRoute {
    pub(crate) interface: InterfaceId,
    pub(crate) binding: management_rx::Binding,
}

/// A delivery already attempted on the original event, awaiting Core join.
struct PendingNotice {
    work: Option<EventWork<NoticeRoute>>,
    delivered: dispatch::Result<()>,
}

/// The one management worker owns this alongside its deferred RX inbox.
/// Seal the inbox, then join this publisher before physical retirement.
pub(crate) struct Notices {
    publisher: Publisher,
    pending: Option<PendingNotice>,
}

impl Notices {
    pub(crate) const fn new(publisher: Publisher) -> Self {
        Self {
            publisher,
            pending: None,
        }
    }
}

/// Exact transition obtained with both shared and native owners locked.
/// The original packet, not an allocated duplicate body, is retained.
pub(crate) struct AcceptedManagement {
    pub(crate) route: NoticeRoute,
    pub(crate) effect: mlme::Effect,
    pub(crate) header: Header,
    pub(crate) proof: Option<Proof>,
    pub(crate) header_len: usize,
    pub(crate) body_len: usize,
}

/// Joined receive and its original frame owner. A retry of the effect
/// never authenticates the packet or commits replay a second time.
#[must_use = "execute or retain the original effect and frame"]
pub(crate) struct Routed {
    accepted: AcceptedManagement,
    packet: PreparedManagementPacket,
}

impl Routed {
    pub(crate) fn beacon(&self) -> bool {
        self.accepted.header.control.subtype() == 8
    }

    pub(crate) fn reception(&self) -> (&wireless_mt7925::mac_rx::Metadata, u64, u64) {
        let (metadata, boot_ns) = self.packet.reception();
        (metadata, self.packet.seen_ms(), boot_ns)
    }

    pub(crate) const fn interface(&self) -> InterfaceId {
        self.accepted.route.interface
    }

    pub(crate) const fn effect(&self) -> mlme::Effect {
        self.accepted.effect
    }

    pub(crate) const fn route(&self) -> NoticeRoute {
        self.accepted.route
    }

    /// Consume the original admitted management frame exactly once.
    /// Action handlers receive its real replay proof, not a reconstruction
    /// from a protected bit or a later key lookup. No new replay commit.
    #[inline(never)]
    pub(crate) fn into_admitted<R>(
        self,
        consume: impl FnOnce(NoticeRoute, mlme::Effect, pmf::Admitted<'_>) -> R,
    ) -> Result<R> {
        let Self { accepted, packet } = self;
        let bytes = packet.bytes()?;
        let (wire_header, rest) = bytes.split_at_checked(accepted.header_len).ok_or(EINVAL)?;
        let body = rest.get(..accepted.body_len).ok_or(EINVAL)?;
        Ok(consume(
            accepted.route,
            accepted.effect,
            pmf::Admitted {
                header: accepted.header,
                wire_header,
                body,
                proof: accepted.proof,
            },
        ))
    }

    /// Borrow the exact admitted contiguous frame, excluding the MMIE
    /// already consumed by management protection. No reconstructed header
    /// or body is accepted by the notification owner.
    pub(crate) fn frame(&self) -> Result<&[u8]> {
        self.packet
            .bytes()?
            .get(
                ..self
                    .accepted
                    .header_len
                    .checked_add(self.accepted.body_len)
                    .ok_or(EINVAL)?,
            )
            .ok_or(EINVAL)
    }

    /// Borrow the admitted wire header and body, excluding the MMIE.
    /// Reuse the view prepared before replay/MLME admission.
    pub(crate) fn with_frame<R>(&self, consume: impl FnOnce(&[u8], &[u8]) -> R) -> Result<R> {
        let bytes = self.packet.bytes()?;
        let (header, rest) = bytes
            .split_at_checked(self.accepted.header_len)
            .ok_or(EINVAL)?;
        let body = rest.get(..self.accepted.body_len).ok_or(EINVAL)?;
        Ok(consume(header, body))
    }
}

/// A rejected original packet, retained for exact PMF rejection notices
/// or accounting. Never retry admission after an authenticated transition.
pub(crate) struct Rejected {
    pub(crate) error: Rejection,
    pub(crate) packet: PreparedManagementPacket,
}

/// Borrow the single module-owned family; no second frontend or queue.
pub(crate) struct Ingress<'a, I, F, G, R> {
    pub(crate) core: &'a Core<I, F, G>,
    pub(crate) wiphy: WiphyId,
    pub(crate) project: fn(&mut F) -> dispatch::Result<&mut Datapath<R>>,
}

impl<I: ProfileSource, F, G, R: PolicyProvider> Ingress<'_, I, F, G, R> {
    /// Join the original notification without resending it. The station
    /// and frontend remain retained until this exact receipt is released.
    pub(crate) fn join_notices(&self, notices: &mut Notices) -> dispatch::Result<()> {
        if let Some(pending) = &mut notices.pending {
            let joined = self.core.finish_notification(
                &mut pending.work,
                pending.delivered,
                |frontend, _, route, _| (self.project)(frontend)?.finish_pmf_notice(route),
            )?;
            notices.pending = None;
            joined?;
        }
        Ok(())
    }

    /// Report a real PMF rejection once. No replay or MLME operation is
    /// retried. A stale rejection or a rate-limited beacon is not an event.
    /// The original packet is consumed even when multicast fails.
    #[inline(never)]
    pub(crate) fn report_rejection(
        &self,
        notices: &mut Notices,
        rejected: Rejected,
        now: u64,
    ) -> dispatch::Result<bool> {
        self.join_notices(notices)?;
        let Rejection::Admission {
            route,
            error: management_rx::Error::Pmf(error),
        } = rejected.error
        else {
            return Ok(false);
        };
        let bytes = rejected
            .packet
            .bytes()
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        let Some(notice) = pmf::Notice::from_rejection(bytes, error) else {
            return Ok(false);
        };
        self.publish_notice(notices, route, notice, now)
    }

    #[inline(never)]
    fn publish_notice(
        &self,
        notices: &mut Notices,
        route: NoticeRoute,
        notice: pmf::Notice<'_>,
        now: u64,
    ) -> dispatch::Result<bool> {
        let net = match self.core.live(self.wiphy, |frontend, registry| {
            (self.project)(frontend)?.pmf_notice_net(registry, route)
        }) {
            Ok(Ok(net)) => net,
            Ok(Err(dispatch::Error::STALE | dispatch::Error::NOT_CONNECTED))
            | Err(dispatch::Error::STALE | dispatch::Error::NO_DEVICE) => return Ok(false),
            Ok(Err(error)) | Err(error) => return Err(error),
        };
        let capacity = notice
            .bytes()
            .len()
            .checked_add(128)
            .ok_or(dispatch::Error::MESSAGE_SIZE)?;
        let mut suppressed = false;
        let result = self.core.notify(
            self.wiphy,
            EventPhase::Live,
            notices.publisher,
            Some(&net),
            capacity,
            |frontend, registry, output: replies::Encoding<'_>| {
                let data = (self.project)(frontend)?;
                let Some(event) =
                    data.prepare_pmf_notice(registry, route, &net, notice, now, output)?
                else {
                    suppressed = true;
                    return Err(dispatch::Error::ALREADY);
                };
                Ok((event, route))
            },
            |frontend, _, receipt, delivered| {
                (self.project)(frontend)?.finish_pmf_notice(receipt)?;
                delivered
            },
        );
        match result {
            Ok(delivered) => delivered.map(|()| true),
            Err(_) if suppressed => Ok(false),
            Err(error) => {
                if error.retained.is_some() {
                    notices.pending = Some(PendingNotice {
                        work: error.retained,
                        delivered: error.delivery.ok_or(dispatch::Error::PROTOCOL)?,
                    });
                }
                if error.error == dispatch::Error::STALE && notices.pending.is_none() {
                    Ok(false)
                } else {
                    Err(error.error)
                }
            }
        }
    }

    #[inline(never)]
    pub(crate) fn route<T: Send + 'static, C: mt7925_status::Delivery<T>, D: Delivery>(
        &self,
        association: &Association<T, C, D>,
        packet: PreparedManagementPacket,
        scratch: &mut Scratch<'_>,
    ) -> core::result::Result<Routed, Rejected> {
        let capture = packet.capture();
        let seen_ms = packet.seen_ms();
        let result = match packet.bytes() {
            Ok(bytes) => association.with_management(capture, |admission| {
                self.core
                    .live(self.wiphy, |frontend, registry| {
                        let data = (self.project)(frontend)?;
                        data.receive_management(
                            registry,
                            capture,
                            |policy, channel| admission.admit(bytes, policy, channel),
                            scratch,
                            seen_ms,
                            crate::mt7925::monotonic_ms(),
                        )
                    })
                    .map_err(Rejection::Route)?
            }),
            Err(error) => Err(Rejection::Packet(error)),
        };
        match result {
            Ok(accepted) => Ok(Routed { accepted, packet }),
            Err(error) => Err(Rejected { error, packet }),
        }
    }
}
