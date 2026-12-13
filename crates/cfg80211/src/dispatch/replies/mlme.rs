// SPDX-License-Identifier: GPL-2.0-only
//! MLME events as emitted by the original cfg80211 nl80211 transport.

use super::{Destination, Encoding, Event, NEST, channel, message, netdev, optional};
use crate::{
    dispatch::{Error, LinkTarget, Result, Socket},
    inventory::{Namespace, WiphyId},
    nl80211::{Attributes, Error as WireError, Multicast, uapi as u},
    regulatory::ChannelDef,
};
use core::{fmt, num::NonZeroU32};
use wireless_mac80211::pmf::{Notice, NoticeGate, NoticeKind};

/// Captured MLME interface and original namespace.
#[derive(Clone, Copy, Debug)]
pub struct Mlme {
    /// Exact published wiphy.
    pub wiphy: WiphyId,
    /// Original nonzero interface index.
    pub ifindex: NonZeroU32,
    /// Original namespace.
    pub namespace: Namespace,
}

/// Frame subtype reported to userspace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MlmeFrame {
    /// Authentication.
    Authentication,
    /// Association or reassociation.
    Association,
    /// Deauthentication.
    Deauthentication,
    /// Disassociation.
    Disassociation,
}
impl MlmeFrame {
    const fn command(self) -> u8 {
        match self {
            Self::Authentication => u::NL80211_CMD_AUTHENTICATE,
            Self::Association => u::NL80211_CMD_ASSOCIATE,
            Self::Deauthentication => u::NL80211_CMD_DEAUTHENTICATE,
            Self::Disassociation => u::NL80211_CMD_DISASSOCIATE,
        }
    }
}

/// Original MLME frame and the fields specific to its notification subtype.
#[derive(Clone, Copy, Debug)]
pub enum FrameEvent<'a> {
    /// Received authentication frame, including userspace split SME exchanges.
    Authentication(&'a [u8]),
    /// Original association response and request-side information.
    Association {
        /// Full admitted association or reassociation response.
        frame: &'a [u8],
        /// Original association request IEs, if retained by the owner.
        request_ies: Option<&'a [u8]>,
        /// Negotiated U-APSD queues; zero differs from unknown.
        uapsd_queues: Option<u8>,
    },
    /// Received or transmitted deauthentication.
    Deauthentication {
        /// Original frame.
        frame: &'a [u8],
        /// Reconnection requested by the actual owner.
        reconnect: bool,
    },
    /// Received or transmitted disassociation.
    Disassociation {
        /// Original frame.
        frame: &'a [u8],
        /// Reconnection requested by the actual owner.
        reconnect: bool,
    },
}

/// Qualified connection result material retained by the security owner.
/// KEK and PMK are borrowed, not copied into another persistent owner.
/// Debug never prints any material, including the PMK identifier.
#[derive(Clone, Copy, Default)]
pub struct Fils<'a> {
    /// ERP sequence to update, even on a failed connection.
    pub erp_next_seq_num: Option<u16>,
    /// Original negotiated key-encryption key.
    pub kek: Option<&'a [u8]>,
    /// Original negotiated pairwise master key.
    pub pmk: Option<&'a [u8]>,
    /// Original PMK identifier.
    pub pmkid: Option<&'a [u8; 16]>,
}

impl fmt::Debug for Fils<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Fils")
            .field("erp_next_seq_num", &self.erp_next_seq_num)
            .field("kek_len", &self.kek.map(<[u8]>::len))
            .field("pmk_len", &self.pmk.map(<[u8]>::len))
            .field("has_pmkid", &self.pmkid.is_some())
            .finish()
    }
}

/// Whether this is a connection outcome or a successfully installed roam.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionOutcome {
    /// Combined or split SME connection result.
    Connect {
        /// Actual result status or timeout.
        status: ConnectStatus,
        /// Association used authenticated encryption.
        assoc_encrypted: bool,
    },
    /// Successfully installed roam; only valid links may be supplied.
    Roam,
}

/// Combined connection outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectStatus {
    /// Exact IEEE status (zero means success).
    Status(u16),
    /// Timeout with original nl80211 timeout reason.
    Timeout(u32),
}

/// Actual per-link connection result.
#[derive(Clone, Copy, Debug)]
pub struct ConnectedLink {
    /// IEEE link identifier.
    pub id: u8,
    /// Local link MAC.
    pub address: Option<[u8; 6]>,
    /// AP link BSSID.
    pub bssid: Option<[u8; 6]>,
    /// Exact per-link status.
    pub status: u16,
}

/// Combined connection notification retaining original association IEs.
#[derive(Clone, Copy, Debug)]
pub struct Connection<'a> {
    /// AP/MLD address, absent on failure without a selected peer.
    pub peer: Option<[u8; 6]>,
    /// Connection outcome.
    pub outcome: ConnectionOutcome,
    /// Request information elements.
    pub request_ies: Option<&'a [u8]>,
    /// Response information elements.
    pub response_ies: Option<&'a [u8]>,
    /// Actual per-link results for MLO.
    pub links: &'a [ConnectedLink],
    /// Actual FILS material; absent unless qualified by the security owner.
    pub fils: Fils<'a>,
}

/// External auth exchange request from the original MLME owner.
#[derive(Clone, Copy, Debug)]
pub struct ExternalAuth<'a> {
    /// Original userspace socket owner.
    pub socket: Socket,
    /// Start (0) or abort (1).
    pub action: u32,
    /// Peer BSSID.
    pub bssid: [u8; 6],
    /// AP MLD address, when supplied by the actual exchange owner.
    pub mld_addr: Option<[u8; 6]>,
    /// Exact network name.
    pub ssid: &'a [u8],
    /// Qualified AKM suite.
    pub akm: u32,
}

impl Mlme {
    fn event(
        self,
        command: u8,
        output: Encoding<'_>,
        fill: impl FnOnce(&mut Attributes<'_>) -> core::result::Result<(), WireError>,
    ) -> Result<Event> {
        let length = message(output, command, |a| {
            netdev(a, self.wiphy, self.ifindex)?;
            fill(a)
        })?;
        Ok(Event {
            length,
            destination: Destination::Multicast(self.namespace, Multicast::Mlme),
        })
    }

    /// Report an original admitted MLME frame by namespace multicast.
    /// The split SME socket identity qualifies the operation, not the route.
    /// # Errors
    /// Insufficient output.
    pub fn frame(self, report: FrameEvent<'_>, output: Encoding<'_>) -> Result<Event> {
        let (kind, frame, request_ies, uapsd_queues, reconnect) = match report {
            FrameEvent::Authentication(frame) => {
                (MlmeFrame::Authentication, frame, None, None, false)
            }
            FrameEvent::Association {
                frame,
                request_ies,
                uapsd_queues,
            } => (
                MlmeFrame::Association,
                frame,
                request_ies,
                uapsd_queues,
                false,
            ),
            FrameEvent::Deauthentication { frame, reconnect } => {
                (MlmeFrame::Deauthentication, frame, None, None, reconnect)
            }
            FrameEvent::Disassociation { frame, reconnect } => {
                (MlmeFrame::Disassociation, frame, None, None, reconnect)
            }
        };
        self.event(kind.command(), output, |a| {
            a.push(u::NL80211_ATTR_FRAME, frame)?;
            optional(a, u::NL80211_ATTR_REQ_IE, request_ies)?;
            if reconnect {
                a.flag(u::NL80211_ATTR_RECONNECT_REQUESTED)?;
            }
            if let Some(queues) = uapsd_queues {
                // Original cfg80211 uses nla_nest_start_noflag here.
                a.nest(u::NL80211_ATTR_STA_WME, |wme| {
                    wme.u8(u::NL80211_STA_WME_UAPSD_QUEUES, queues)
                })?;
            }
            Ok(())
        })
    }

    /// Report an exact split authentication/association timeout.
    /// # Errors
    /// Invalid timeout phase or insufficient output.
    pub fn timeout(self, kind: MlmeFrame, peer: [u8; 6], output: Encoding<'_>) -> Result<Event> {
        if !matches!(kind, MlmeFrame::Authentication | MlmeFrame::Association) {
            return Err(Error::INVALID);
        }
        self.event(kind.command(), output, |a| {
            a.flag(u::NL80211_ATTR_TIMED_OUT)?;
            a.push(u::NL80211_ATTR_MAC, &peer)
        })
    }

    /// Report a temporary association refusal with the original AP's
    /// comeback interval in time units, not converted milliseconds.
    /// # Errors
    /// Insufficient output.
    pub fn comeback(self, peer: [u8; 6], interval_tu: u32, output: Encoding<'_>) -> Result<Event> {
        self.event(u::NL80211_CMD_ASSOC_COMEBACK, output, |a| {
            a.push(u::NL80211_ATTR_MAC, &peer)?;
            a.u32(u::NL80211_ATTR_TIMEOUT, interval_tu)
        })
    }

    /// Report a protection rejection without treating it as admitted MLME.
    /// The caller retains one gate for the entire interface lifetime and
    /// resets it on the actual connect-result/roam transition. Like cfg80211,
    /// rate limiting counts an eligible attempt even if encoding fails.
    /// # Errors
    /// Insufficient output.
    pub fn unprotected(
        self,
        gate: &mut NoticeGate,
        notice: Notice<'_>,
        now_ms: u64,
        output: Encoding<'_>,
    ) -> Result<Option<Event>> {
        if !gate.admit(notice, now_ms) {
            return Ok(None);
        }
        let command = match notice.kind() {
            NoticeKind::Deauthentication => u::NL80211_CMD_UNPROT_DEAUTHENTICATE,
            NoticeKind::Disassociation => u::NL80211_CMD_UNPROT_DISASSOCIATE,
            NoticeKind::Beacon => u::NL80211_CMD_UNPROT_BEACON,
        };
        self.event(command, output, |a| {
            a.push(u::NL80211_ATTR_FRAME, notice.bytes())
        })
        .map(Some)
    }

    /// Report an actual connection result or successfully installed roam.
    /// Link records are emitted in ascending IEEE link order, not caller order.
    /// Only successful connections and roams expose FILS key material.
    /// The output remains owned by the caller, which must erase secret-bearing
    /// scratch after submission (including failure).
    /// # Errors
    /// Duplicate/reserved link ID, invalid roam result or insufficient output.
    pub fn connection(self, result: Connection<'_>, output: Encoding<'_>) -> Result<Event> {
        let roam = result.outcome == ConnectionOutcome::Roam;
        let mut ordered = [None; 15];
        for link in result.links {
            let slot = ordered
                .get_mut(usize::from(link.id))
                .ok_or(Error::INVALID)?;
            if slot.is_some() || (roam && link.status != 0) {
                return Err(Error::INVALID);
            }
            *slot = Some(link);
        }
        if (roam || !result.links.is_empty()) && result.peer.is_none() {
            return Err(Error::INVALID);
        }
        self.event(
            if roam {
                u::NL80211_CMD_ROAM
            } else {
                u::NL80211_CMD_CONNECT
            },
            output,
            |a| {
                optional(
                    a,
                    u::NL80211_ATTR_MAC,
                    result.peer.as_ref().map(<[u8; 6]>::as_slice),
                )?;
                if let ConnectionOutcome::Connect { status, .. } = result.outcome {
                    let code = match status {
                        ConnectStatus::Status(code) => code,
                        ConnectStatus::Timeout(_) => 1,
                    };
                    a.u16(u::NL80211_ATTR_STATUS_CODE, code)?;
                    if let ConnectStatus::Timeout(reason) = status {
                        a.flag(u::NL80211_ATTR_TIMED_OUT)?;
                        a.u32(u::NL80211_ATTR_TIMEOUT_REASON, reason)?;
                    }
                }
                optional(a, u::NL80211_ATTR_REQ_IE, result.request_ies)?;
                optional(a, u::NL80211_ATTR_RESP_IE, result.response_ies)?;
                if let Some(sequence) = result.fils.erp_next_seq_num {
                    a.u16(u::NL80211_ATTR_FILS_ERP_NEXT_SEQ_NUM, sequence)?;
                }
                if roam
                    || matches!(
                        result.outcome,
                        ConnectionOutcome::Connect {
                            status: ConnectStatus::Status(0),
                            ..
                        }
                    )
                {
                    optional(a, u::NL80211_ATTR_FILS_KEK, result.fils.kek)?;
                    optional(a, u::NL80211_ATTR_PMK, result.fils.pmk)?;
                    optional(
                        a,
                        u::NL80211_ATTR_PMKID,
                        result.fils.pmkid.map(<[u8; 16]>::as_slice),
                    )?;
                }
                if matches!(
                    result.outcome,
                    ConnectionOutcome::Connect {
                        assoc_encrypted: true,
                        ..
                    }
                ) {
                    a.flag(u::NL80211_ATTR_ASSOC_ENCRYPTED)?;
                }
                if !result.links.is_empty() {
                    a.nest(u::NL80211_ATTR_MLO_LINKS | NEST, |list| {
                        for (i, link) in ordered.into_iter().flatten().enumerate() {
                            list.nest(
                                u16::try_from(i + 1).map_err(|_| WireError::AttributeLength)?
                                    | NEST,
                                |a| {
                                    a.u8(u::NL80211_ATTR_MLO_LINK_ID, link.id)?;
                                    optional(
                                        a,
                                        u::NL80211_ATTR_BSSID,
                                        link.bssid.as_ref().map(<[u8; 6]>::as_slice),
                                    )?;
                                    optional(
                                        a,
                                        u::NL80211_ATTR_MAC,
                                        link.address.as_ref().map(<[u8; 6]>::as_slice),
                                    )?;
                                    if !roam {
                                        a.u16(u::NL80211_ATTR_STATUS_CODE, link.status)?;
                                    }
                                    Ok(())
                                },
                            )?;
                        }
                        Ok(())
                    })?;
                }
                Ok(())
            },
        )
    }

    /// Report terminal disconnect after exact owner retirement.
    /// # Errors
    /// Insufficient output.
    pub fn disconnected(
        self,
        reason: u16,
        from_ap: bool,
        ies: Option<&[u8]>,
        output: Encoding<'_>,
    ) -> Result<Event> {
        self.event(u::NL80211_CMD_DISCONNECT, output, |a| {
            if reason != 0 {
                a.u16(u::NL80211_ATTR_REASON_CODE, reason)?;
            }
            if from_ap {
                a.flag(u::NL80211_ATTR_DISCONNECTED_BY_AP)?;
            }
            optional(a, u::NL80211_ATTR_IE, ies)
        })
    }

    /// Report controlled port authorization after hardware acknowledgement.
    /// # Errors
    /// Invalid transition-disable bitmap length or insufficient output.
    pub fn authorized(
        self,
        peer: [u8; 6],
        td_bitmap: Option<&[u8]>,
        output: Encoding<'_>,
    ) -> Result<Event> {
        if td_bitmap.is_some_and(|bitmap| bitmap.len() > usize::from(u8::MAX)) {
            return Err(Error::INVALID);
        }
        self.event(u::NL80211_CMD_PORT_AUTHORIZED, output, |a| {
            a.push(u::NL80211_ATTR_MAC, &peer)?;
            optional(
                a,
                u::NL80211_ATTR_TD_BITMAP,
                td_bitmap.filter(|bitmap| !bitmap.is_empty()),
            )
        })
    }

    /// Request external auth from the original live socket, never a new
    /// socket reusing the numeric port ID.
    /// # Errors
    /// Foreign namespace, invalid action or insufficient output.
    pub fn external_auth(self, request: ExternalAuth<'_>, output: Encoding<'_>) -> Result<Event> {
        if request.socket.namespace != self.namespace || request.action > 1 {
            return Err(Error::INVALID);
        }
        let length = message(output, u::NL80211_CMD_EXTERNAL_AUTH, |a| {
            // Exact Linux wire encoding: SAE selector is big-endian,
            // all other selectors native-endian, and AKM precedes identity.
            if request.akm == 0x000f_ac08 {
                a.push(u::NL80211_ATTR_AKM_SUITES, &request.akm.to_be_bytes())?;
            } else {
                a.u32(u::NL80211_ATTR_AKM_SUITES, request.akm)?;
            }
            netdev(a, self.wiphy, self.ifindex)?;
            a.u32(u::NL80211_ATTR_EXTERNAL_AUTH_ACTION, request.action)?;
            a.push(u::NL80211_ATTR_BSSID, &request.bssid)?;
            a.push(u::NL80211_ATTR_SSID, request.ssid)?;
            optional(
                a,
                u::NL80211_ATTR_MLD_ADDR,
                request
                    .mld_addr
                    .as_ref()
                    .filter(|address| **address != [0; 6])
                    .map(<[u8; 6]>::as_slice),
            )
        })?;
        Ok(Event {
            length,
            destination: Destination::Unicast(request.socket),
        })
    }

    /// Report actual AP station creation/deletion.
    /// # Errors
    /// Insufficient output.
    pub fn peer(self, added: bool, peer: [u8; 6], output: Encoding<'_>) -> Result<Event> {
        self.event(
            if added {
                u::NL80211_CMD_NEW_STATION
            } else {
                u::NL80211_CMD_DEL_STATION
            },
            output,
            |a| a.push(u::NL80211_ATTR_MAC, &peer),
        )
    }

    /// Report actual channel switch or its announcement.
    /// # Errors
    /// Invalid channel or insufficient output.
    pub fn channel_switch(
        self,
        link: LinkTarget,
        def: ChannelDef,
        count: Option<u8>,
        output: Encoding<'_>,
    ) -> Result<Event> {
        let command = if count.is_some() {
            u::NL80211_CMD_CH_SWITCH_STARTED_NOTIFY
        } else {
            u::NL80211_CMD_CH_SWITCH_NOTIFY
        };
        self.event(command, output, |a| {
            channel(a, def)?;
            if let Some(id) = link.number() {
                a.u8(u::NL80211_ATTR_MLO_LINK_ID, id)?;
            }
            if let Some(count) = count {
                a.u32(u::NL80211_ATTR_CH_SWITCH_COUNT, u32::from(count))?;
            }
            Ok(())
        })
    }
}
