// SPDX-License-Identifier: GPL-2.0-only
//! Native Block Ack control on the original authenticated
//! management frame, shared station and actual firmware/reorder owner.
//! Response preparation is separate from the physical action TX owner;
//! a success response exists only after the actual MCU setup joined.

use core::num::NonZeroU64;
use kernel::prelude::*;
use wireless_cfg80211::{dispatch, inventory::ProfileSource, regulatory::PolicyProvider};
use wireless_ieee80211::{
    block_ack::{Action, AddRequest, AddResponse, Delete, DeleteParameters, Parameters},
    qos::Tid,
};
use wireless_mac80211::{
    mlme::{self, topology::LINK_COUNT},
    pmf,
    runtime::tx::ba::Work,
    rx_ba::{self, Agreement, Capabilities, Decision},
    tx_ba::{Effect, SessionId},
};
use wireless_mt7925::{control::BaLink, rx_dispatch::peer::LaneTicket};

use crate::{
    mt7925_association::Association,
    mt7925_driver::{Frontend, Live, Port},
};

use super::ingress::{Ingress, NoticeRoute, Routed};

type DResult<T> = dispatch::Result<T>;

/// The real response body and original connection/link. The action TX
/// owner must revalidate this receipt, use the actual negotiated PMF
/// protection, and retain the original TX completion until it joins.
#[must_use = "send or retire this exact BA response"]
pub(crate) struct ActionTx {
    pub(crate) route: NoticeRoute,
    pub(crate) protected: bool,
    bytes: [u8; 16],
    len: usize,
    guard: Guard,
}

impl ActionTx {
    pub(crate) fn originator(route: NoticeRoute, protected: bool, work: Work) -> DResult<Self> {
        let mut bytes = [0; 16];
        let (body, guard) = match work {
            Work::Native(Effect::SendRequest(id, request)) => {
                (request.write_body(&mut bytes), Guard::Request(id))
            }
            Work::SendDelba(id, delete) => (delete.write_body(&mut bytes), Guard::Delete(id)),
            _ => return Err(dispatch::Error::PROTOCOL),
        };
        let len = body.map_err(|_| dispatch::Error::PROTOCOL)?.len();
        Ok(Self {
            route,
            protected,
            bytes,
            len,
            guard,
        })
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    pub(crate) const fn guard(&self) -> Guard {
        self.guard
    }

    /// The firmware inserts the IV and computes the tag for the selected
    /// live pairwise key. The CPU frame contains the actual link addresses
    /// and plaintext action body, marked protected when required.
    pub(crate) fn write_frame(&self, output: &mut [u8]) -> DResult<()> {
        let link = self.route.binding.source().link();
        let length = 24 + self.len;
        if output.len() != length {
            return Err(dispatch::Error::MESSAGE_SIZE);
        }
        mlme::wire::write_header(output, 13, link.addresses.local, link.addresses.peer)
            .map_err(|_| dispatch::Error::INVALID)?;
        output[1] |= u8::from(self.protected) << 6;
        output[24..].copy_from_slice(self.bytes());
        Ok(())
    }
}

/// An original acknowledged BA setup or teardown. A replacement with
/// identical protocol parameters never qualifies the prior action.
#[derive(Clone, Copy)]
pub(crate) enum Guard {
    None,
    Active(LaneTicket),
    Retired(LaneTicket),
    Request(SessionId),
    Delete(SessionId),
}

/// Original timer event from the native reorder owner. A serial exhaustion
/// cannot be represented as a successful teardown.
#[derive(Clone, Copy)]
pub(crate) struct Inactive {
    pub(crate) peer: NonZeroU64,
    pub(crate) agreement: Agreement,
    pub(crate) ticket: core::result::Result<LaneTicket, wireless_mt7925::rx_dispatch::peer::Error>,
}

#[must_use = "execute the response or account for the original action"]
pub(crate) enum Outcome {
    Reply(ActionTx),
    Originator,
    Deleted,
    Ignored,
}

fn errno(error: Error) -> dispatch::Error {
    dispatch::Error::platform(error.to_errno())
}

fn response(
    route: NoticeRoute,
    protected: bool,
    request: AddRequest<'_>,
    result: core::result::Result<(LaneTicket, Agreement), u16>,
) -> DResult<Outcome> {
    let mut bytes = [0; 16];
    let len = match result {
        Ok((_, agreement)) => agreement.write_response(&mut bytes),
        Err(status) => {
            let parameters = Parameters::new(
                request.parameters.tid(),
                request.parameters.policy(),
                false,
                0,
            )
            .ok_or(dispatch::Error::INVALID)?;
            Action::AddResponse(AddResponse {
                encoding: request.encoding,
                dialog_token: request.dialog_token,
                status,
                parameters,
                timeout_tu: request.timeout_tu,
                elements: &[],
            })
            .write_body(&mut bytes)
        }
    }
    .map_err(|_| dispatch::Error::PROTOCOL)?
    .len();
    Ok(Outcome::Reply(ActionTx {
        route,
        protected,
        bytes,
        len,
        guard: result
            .ok()
            .map_or(Guard::None, |(ticket, _)| Guard::Active(ticket)),
    }))
}

struct Target {
    peer: NonZeroU64,
    protected: bool,
    current: Option<(LaneTicket, Agreement)>,
    caps: Capabilities,
    links: KVVec<BaLink>,
}

impl<I: ProfileSource, F, G, R: PolicyProvider> Ingress<'_, I, F, G, R> {
    /// Process the exact inactivity event after its native timer has closed
    /// the reorder lane. Firmware disable precedes the retained DELBA.
    #[inline(never)]
    pub(crate) fn expire_rx_ba<P: Frontend>(
        &self,
        port: &Port<P>,
        event: Inactive,
    ) -> DResult<Option<ActionTx>> {
        port.with_live(|live| {
            let ticket = match event.ticket {
                Ok(ticket) => ticket,
                Err(_) => {
                    live.netdev_fault();
                    return Err(dispatch::Error::PROTOCOL);
                }
            };
            if ticket.peer() != event.peer || ticket.tid() != event.agreement.tid() {
                live.netdev_fault();
                return Err(dispatch::Error::PROTOCOL);
            }
            if live.association.pending_ba(event.peer, ticket.tid()) != Some(ticket) {
                return Ok(None);
            }
            let mut links = KVVec::with_capacity(LINK_COUNT, GFP_KERNEL)
                .map_err(|error| errno(error.into()))?;
            let (route, protected) = live.association.with_producer(|producer| {
                let (route, protected) = self.core.live(self.wiphy, |frontend, registry| {
                    let data = (self.project)(frontend)?;
                    let route = data.ba_route(event.peer)?;
                    let (_, protected, _) = data.ba_target(registry, route, &mut links)?;
                    Ok::<_, dispatch::Error>((route, protected))
                })??;
                producer
                    .check_action(route.binding.source(), None)
                    .map_err(errno)?;
                Ok::<_, dispatch::Error>((route, protected))
            })?;
            if let Err(error) = live.stop_rx_ba(ticket, event.agreement, &links) {
                pr_err!(
                    "wireless-redox MT7925 RX BA expiry cleanup failed: {:?}\n",
                    error
                );
                live.netdev_fault();
                return Err(dispatch::Error::PROTOCOL);
            }
            let mut bytes = [0; 16];
            // WLAN_REASON_QSTA_TIMEOUT (39), recipient-originated DELBA.
            let len = Action::Delete(Delete {
                encoding: event.agreement.encoding(),
                parameters: DeleteParameters::new(ticket.tid(), false),
                reason: 39,
                remainder: &[],
            })
            .write_body(&mut bytes)
            .map_err(|_| dispatch::Error::PROTOCOL)?
            .len();
            Ok(Some(ActionTx {
                route,
                protected,
                bytes,
                len,
                guard: Guard::Retired(ticket),
            }))
        })
        .map_err(errno)?
    }

    /// Consume the original admitted unicast BA action once. Resolve the
    /// actual local/peer intersection from the acknowledged association
    /// under the original Port/producer/Core ordering.
    #[inline(never)]
    pub(crate) fn receive_ba<P: Frontend>(
        &self,
        port: &Port<P>,
        routed: Routed,
    ) -> DResult<Outcome> {
        routed
            .into_admitted(|route, effect, frame| {
                if effect != mlme::Effect::NONE
                    || frame.header.control.subtype() != 13
                    || frame.header.group()
                {
                    return Err(dispatch::Error::INVALID);
                }
                let action =
                    Action::parse_body(frame.body).map_err(|_| dispatch::Error::PROTOCOL)?;
                let links = KVVec::with_capacity(LINK_COUNT, GFP_KERNEL)
                    .map_err(|error| errno(error.into()))?;
                port.with_live(|live| {
                    let tid = match action {
                        Action::AddRequest(request) => request.parameters.tid(),
                        Action::Delete(delete) if delete.parameters.initiator() => {
                            delete.parameters.tid()
                        }
                        Action::AddResponse(_) | Action::Delete(_) => {
                            return self.originator::<P>(&live, route, &frame, links);
                        }
                    };
                    let target = self.ba_target::<P>(&live, route, &frame, tid, links)?;
                    match action {
                        Action::AddRequest(request) => self.add::<P>(&live, route, request, target),
                        Action::Delete(_) => self.delete::<P>(&live, tid, target),
                        _ => Err(dispatch::Error::UNSUPPORTED),
                    }
                })
                .map_err(errno)?
            })
            .map_err(errno)?
    }

    #[inline(never)]
    fn originator<P: Frontend>(
        &self,
        live: &Live<'_, P>,
        route: NoticeRoute,
        frame: &pmf::Admitted<'_>,
        mut links: KVVec<BaLink>,
    ) -> DResult<Outcome> {
        live.association.with_producer(|producer| {
            producer
                .check_action(route.binding.source(), frame.proof.as_ref())
                .map_err(errno)?;
            self.core.live(self.wiphy, |frontend, registry| {
                let data = (self.project)(frontend)?;
                let (_, protected, _) = data.ba_target(registry, route, &mut links)?;
                if protected && frame.proof.is_none() {
                    return Err(dispatch::Error::PERMISSION);
                }
                data.receive_tx_ba(route, frame, crate::mt7925::monotonic_ms())?;
                Ok(Outcome::Originator)
            })?
        })
    }

    #[inline(never)]
    fn ba_target<P: Frontend>(
        &self,
        live: &Live<'_, P>,
        route: NoticeRoute,
        frame: &pmf::Admitted<'_>,
        tid: Tid,
        mut links: KVVec<BaLink>,
    ) -> DResult<Target> {
        let (peer, protected, current, caps) = live.association.with_producer(|producer| {
            let (peer, protected, caps) = self.core.live(self.wiphy, |frontend, registry| {
                (self.project)(frontend)?.ba_target(registry, route, &mut links)
            })??;
            if protected && frame.proof.is_none() {
                return Err(dispatch::Error::PERMISSION);
            }
            producer
                .check_action(route.binding.source(), frame.proof.as_ref())
                .map_err(errno)?;
            if live.association.pending_ba(peer, tid).is_some() {
                return Err(dispatch::Error::BUSY);
            }
            Ok((peer, protected, live.association.active_ba(peer, tid), caps))
        })?;
        Ok(Target {
            peer,
            protected,
            current,
            caps,
            links,
        })
    }

    #[inline(never)]
    fn add<P: Frontend>(
        &self,
        live: &Live<'_, P>,
        route: NoticeRoute,
        request: AddRequest<'_>,
        mut target: Target,
    ) -> DResult<Outcome> {
        let decision = match rx_ba::negotiate(
            request,
            target.caps,
            target.current.map(|(_, agreement)| agreement),
        ) {
            Ok(decision) => decision,
            Err(error) => return response(route, target.protected, request, Err(error.status())),
        };
        let (ticket, agreement) = match decision {
            Decision::Repeat(agreement) => {
                (target.current.ok_or(dispatch::Error::STALE)?.0, agreement)
            }
            Decision::Install(agreement) | Decision::Replace(agreement) => {
                // Allocation failure cannot destroy an existing working
                // agreement. Only then close and drain the original lane.
                let lane = match Association::<P::Account, P::Status, P::Receive>::prepare_ba(
                    target.peer,
                    agreement,
                ) {
                    Ok(lane) => lane,
                    Err(_) => return response(route, target.protected, request, Err(37)),
                };
                if !live.context.rf_allowed() {
                    return response(route, target.protected, request, Err(37));
                }
                let ticket = live
                    .association
                    .close_ba(
                        target.peer,
                        agreement.tid(),
                        target.current.map(|(ticket, _)| ticket),
                    )
                    .map_err(|_| dispatch::Error::BUSY)?;
                if let Err(error) = live.setup_rx_ba(
                    ticket,
                    lane,
                    target.current.map(|(_, agreement)| agreement),
                    &target.links,
                ) {
                    // A partial/failed setup must not reopen direct RX.
                    // Try definitive disable across the same complete
                    // inventory; an unresolved command remains closed
                    // and requests physical recovery.
                    pr_err!("wireless-redox MT7925 RX BA setup failed: {:?}\n", error);
                    if let Err(error) = live.stop_rx_ba(ticket, agreement, &target.links) {
                        pr_err!("wireless-redox MT7925 RX BA cleanup failed: {:?}\n", error);
                        live.netdev_fault();
                        return Err(dispatch::Error::PROTOCOL);
                    }
                    return response(route, target.protected, request, Err(37));
                }
                (ticket, agreement)
            }
        };
        // A logical close can race a sleepable hardware operation. Join
        // the exact original shared owner again before exposing a success
        // response; the actual native lane remains owned for teardown.
        live.association.with_producer(|producer| {
            let (peer, protected, caps) = self.core.live(self.wiphy, |frontend, registry| {
                (self.project)(frontend)?.ba_target(registry, route, &mut target.links)
            })??;
            producer
                .check_action(route.binding.source(), None)
                .map_err(errno)?;
            if peer != target.peer
                || protected != target.protected
                || caps != target.caps
                || live.association.active_ba(peer, agreement.tid()) != Some((ticket, agreement))
            {
                return Err(dispatch::Error::STALE);
            }
            response(route, protected, request, Ok((ticket, agreement)))
        })
    }

    fn delete<P: Frontend>(
        &self,
        live: &Live<'_, P>,
        tid: Tid,
        target: Target,
    ) -> DResult<Outcome> {
        let Some((active, agreement)) = target.current else {
            return Ok(Outcome::Ignored);
        };
        let ticket = live
            .association
            .close_ba(target.peer, tid, Some(active))
            .map_err(|_| dispatch::Error::BUSY)?;
        if let Err(error) = live.stop_rx_ba(ticket, agreement, &target.links) {
            pr_err!("wireless-redox MT7925 RX BA delete failed: {:?}\n", error);
            live.netdev_fault();
            return Err(dispatch::Error::PROTOCOL);
        }
        Ok(Outcome::Deleted)
    }
}
