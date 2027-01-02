// SPDX-License-Identifier: GPL-2.0-only
//! Live MLME notification receipts. The original admitted frame remains
//! owned by the management worker through the exact transport attempt.

use super::ingress::Routed;
use wireless_cfg80211::{
    dispatch::{self, replies, station::Mode},
    inventory::InterfaceId,
    runtime::production::EventWork,
};
use wireless_mac80211::mlme::{self, ConnectionId, Notice, RequestKind, Ticket, wire};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Kind {
    Live(Notice),
    External(Ticket),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Receipt {
    pub(crate) interface: InterfaceId,
    pub(crate) kind: Kind,
}

pub(crate) use wireless_cfg80211::runtime::connection::Terminal;

impl Receipt {
    pub(crate) fn connection(self) -> ConnectionId {
        match self.kind {
            Kind::External(ticket) => ticket.connection(),
            Kind::Live(
                Notice::Authenticated(id)
                | Notice::Comeback(id, _)
                | Notice::Associated(id, _)
                | Notice::Roamed(_, id, _)
                | Notice::Port(id, _)
                | Notice::Disconnected(id, _),
            ) => id,
        }
    }

    pub(crate) fn terminal(self) -> Option<Notice> {
        match self.kind {
            Kind::Live(notice @ Notice::Disconnected(..)) => Some(notice),
            _ => None,
        }
    }

    pub(crate) fn current(self, station: &mlme::Station) -> bool {
        match self.kind {
            Kind::Live(notice) => station.accepts_notice(notice),
            Kind::External(ticket) => station.split_exchange(ticket.connection()) == Some(ticket),
        }
    }

    /// Once the authentication frame is encoded, userspace can reply
    /// before multicast returns. Its delivery receipt still owns the
    /// frame, but finishing that receipt does not advance the MLME.
    pub(crate) fn accepts_response(self, station: &mlme::Station, mode: Mode) -> bool {
        matches!(
            (self.kind, mode),
            (Kind::External(_), Mode::Authenticate | Mode::Associate)
                | (Kind::Live(Notice::Authenticated(_)), Mode::Associate)
        ) && self.current(station)
    }

    pub(crate) fn encode(
        self,
        mlme: replies::Mlme,
        station: &mlme::Station,
        routed: Option<&Routed>,
        request_ies: Option<&[u8]>,
        output: replies::Encoding<'_>,
    ) -> dispatch::Result<replies::Event> {
        let request = station
            .request(self.connection())
            .ok_or(dispatch::Error::STALE)?;
        let peer = request.target.peer().bytes();
        let frame = || {
            let routed = routed.ok_or(dispatch::Error::STALE)?;
            routed
                .frame()
                .map_err(|error| dispatch::Error::platform(error.to_errno()))
        };
        match self.kind {
            Kind::External(_) | Kind::Live(Notice::Authenticated(_)) => {
                if request.kind != RequestKind::Authenticate {
                    return Err(dispatch::Error::UNSUPPORTED);
                }
                let bytes = frame()?;
                if bytes.first().is_none_or(|fc| fc & 0xfc != 0xb0) {
                    return Err(dispatch::Error::PROTOCOL);
                }
                mlme.frame(replies::FrameEvent::Authentication(bytes), output)
            }
            Kind::Live(Notice::Comeback(_, tu)) => mlme.comeback(peer, tu, output),
            Kind::Live(Notice::Port(_, true)) => mlme.authorized(peer, None, output),
            Kind::Live(Notice::Associated(_, association)) => {
                if request.target.mld() || association.links != 1 {
                    return Err(dispatch::Error::UNSUPPORTED);
                }
                let bytes = frame()?;
                if bytes
                    .first()
                    .is_none_or(|fc| !matches!(fc & 0xfc, 0x10 | 0x30))
                {
                    return Err(dispatch::Error::PROTOCOL);
                }
                let ies = request_ies.ok_or(dispatch::Error::STALE)?;
                if request.kind == RequestKind::Authenticate {
                    mlme.frame(
                        replies::FrameEvent::Association {
                            frame: bytes,
                            request_ies: Some(ies),
                            uapsd_queues: None,
                        },
                        output,
                    )
                } else {
                    let routed = routed.ok_or(dispatch::Error::STALE)?;
                    routed
                        .with_frame(|_, body| {
                            let response = wire::AssocResponse::parse(body)
                                .map_err(|_| dispatch::Error::PROTOCOL)?;
                            if response.status != 0 {
                                return Err(dispatch::Error::PROTOCOL);
                            }
                            mlme.connection(
                                replies::Connection {
                                    peer: Some(peer),
                                    outcome: replies::ConnectionOutcome::Connect {
                                        status: replies::ConnectStatus::Status(response.status),
                                        assoc_encrypted: false,
                                    },
                                    request_ies: Some(ies),
                                    response_ies: Some(response.ies),
                                    links: &[],
                                    fils: replies::Fils::default(),
                                },
                                output,
                            )
                        })
                        .map_err(|error| dispatch::Error::platform(error.to_errno()))?
                }
            }
            _ => Err(dispatch::Error::UNSUPPORTED),
        }
    }
}

/// Transport was already attempted; retry only the exact Core join.
pub(crate) struct Pending {
    pub(crate) work: Option<EventWork<Receipt>>,
    pub(crate) delivered: dispatch::Result<()>,
}
