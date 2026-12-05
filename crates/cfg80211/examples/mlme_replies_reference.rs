// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU32, NonZeroU64};
use std::io::{self, Write};
use wireless_cfg80211::{
    dispatch::{
        Result as DispatchResult, Socket,
        replies::{
            ConnectStatus, ConnectedLink, Connection, ConnectionOutcome, Destination, Encoding,
            Event, ExternalAuth, Fils, FrameEvent, Mlme, MlmeFrame,
        },
    },
    inventory::{
        Authority, FrequencyRange, Generations, Interface, Link, Profile, Radio, Wiphy,
        capability::{Common, Role},
    },
    nl80211::Multicast,
};
use wireless_mac80211::pmf::{Error, Notice, NoticeGate, Unprotected};

type TestResult<T = ()> = Result<T, String>;
const NS: NonZeroU64 = NonZeroU64::MIN;
const PEER: [u8; 6] = [2, 1, 2, 3, 4, 5];
const ADDRESS: [u8; 6] = [2, 6, 7, 8, 9, 10];
const BSSID: [u8; 6] = [2, 11, 12, 13, 14, 15];
const DATA: [u8; 3] = [1, 1, 42];
const RESPONSE: [u8; 3] = [2, 1, 99];
const KEK: [u8; 3] = [0x51, 0x52, 0x53];
const PMK: [u8; 4] = [0xa1, 0xa2, 0xa3, 0xa4];
const PMKID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
fn checked<T, E: core::fmt::Debug>(r: Result<T, E>) -> TestResult<T> {
    r.map_err(|e| format!("{e:?}"))
}
struct Oracle<W> {
    mlme: Mlme,
    output: W,
    bytes: [u8; 4096],
}
impl<W: Write> Oracle<W> {
    fn emit(&mut self, event: Event) -> TestResult {
        let route = match event.destination {
            Destination::Multicast(ns, Multicast::Mlme) if ns == NS => 'M',
            Destination::Unicast(socket) if socket.namespace == NS && socket.port.get() == 7 => 'U',
            other => return Err(format!("wrong route: {other:?}")),
        };
        checked(write!(self.output, "{route} "))?;
        for b in &self.bytes[..event.length] {
            checked(write!(self.output, "{b:02x}"))?;
        }
        checked(writeln!(self.output))
    }
    fn event(
        &mut self,
        encode: impl FnOnce(Mlme, Encoding<'_>) -> DispatchResult<Event>,
    ) -> TestResult {
        let event = checked(encode(self.mlme, Encoding::new(&mut self.bytes, 0, false)))?;
        self.emit(event)
    }
    fn notice(&mut self, gate: &mut NoticeGate, notice: Notice<'_>, now: u64) -> TestResult {
        if let Some(event) = checked(self.mlme.unprotected(
            gate,
            notice,
            now,
            Encoding::new(&mut self.bytes, 0, false),
        ))? {
            self.emit(event)?;
        }
        Ok(())
    }
}
const fn ie_option(which: usize) -> Option<&'static [u8]> {
    match which {
        0 => None,
        1 => Some(&[]),
        _ => Some(&DATA),
    }
}
fn frames(oracle: &mut Oracle<impl Write>) -> TestResult {
    let mut frame = [0; 36];
    frame[0] = 0xb0;
    oracle.event(|m, out| m.frame(FrameEvent::Authentication(&frame[..30]), out))?;
    frame[0] = 0x10;
    for ie in 0..3 {
        for queues in -1..16 {
            oracle.event(|m, out| {
                m.frame(
                    FrameEvent::Association {
                        frame: &frame[..30],
                        request_ies: ie_option(ie),
                        uapsd_queues: u8::try_from(queues).ok(),
                    },
                    out,
                )
            })?;
        }
    }
    for reconnect in [false, true] {
        frame[0] = 0xc0;
        oracle.event(|m, out| {
            m.frame(
                FrameEvent::Deauthentication {
                    frame: &frame[..26],
                    reconnect,
                },
                out,
            )
        })?;
        frame[0] = 0xa0;
        oracle.event(|m, out| {
            m.frame(
                FrameEvent::Disassociation {
                    frame: &frame[..26],
                    reconnect,
                },
                out,
            )
        })?;
    }
    for kind in [MlmeFrame::Authentication, MlmeFrame::Association] {
        oracle.event(|m, out| m.timeout(kind, PEER, out))?;
    }
    let mut gate = NoticeGate::new();
    for subtype in [0xc0, 0xa0] {
        frame[0] = subtype;
        let notice =
            Notice::from_rejection(&frame[..26], Error::Unprotected(Unprotected::Disconnect))
                .ok_or("disconnect notice")?;
        oracle.notice(&mut gate, notice, 0)?;
        oracle.notice(&mut gate, notice, 0)?;
    }
    frame[0] = 0x80;
    frame[4..10].fill(255);
    let notice = Notice::from_rejection(&frame, Error::Unprotected(Unprotected::Beacon))
        .ok_or("beacon notice")?;
    for time in [1, 2, 10_000, 10_001, 10_002, 20_001] {
        oracle.notice(&mut gate, notice, time)?;
    }
    gate.reset();
    oracle.notice(&mut gate, notice, 20_001)?;
    for reason in [0, 3] {
        for from_ap in [false, true] {
            for ie in 0..3 {
                oracle.event(|m, out| m.disconnected(reason, from_ap, ie_option(ie), out))?;
            }
        }
    }
    for bitmap in 0..3 {
        oracle.event(|m, out| m.authorized(PEER, ie_option(bitmap), out))?;
    }
    Ok(())
}
fn connections(oracle: &mut Oracle<impl Write>) -> TestResult {
    for kind in 0..4 {
        for mode in 0..3 {
            for opts in 0..128 {
                let has = |bit| opts & bit != 0;
                let outcome = if kind == 3 {
                    ConnectionOutcome::Roam
                } else {
                    ConnectionOutcome::Connect {
                        status: match kind {
                            1 => ConnectStatus::Status(17),
                            2 => ConnectStatus::Timeout(2),
                            _ => ConnectStatus::Status(0),
                        },
                        assoc_encrypted: has(64),
                    }
                };
                let fils = Fils {
                    erp_next_seq_num: has(4).then_some(0xabcd),
                    kek: has(8).then_some(KEK.as_slice()),
                    pmk: has(16).then_some(PMK.as_slice()),
                    pmkid: has(32).then_some(&PMKID),
                };
                let links = [
                    ConnectedLink {
                        id: 14,
                        address: Some(ADDRESS),
                        bssid: Some(BSSID),
                        status: 0,
                    },
                    ConnectedLink {
                        id: 4,
                        address: has(1).then_some(ADDRESS),
                        bssid: has(2).then_some(PEER),
                        status: if kind == 3 { 0 } else { 17 },
                    },
                    ConnectedLink {
                        id: 0,
                        address: Some(ADDRESS),
                        bssid: Some(PEER),
                        status: 0,
                    },
                ];
                // Deliberately reverse input order to qualify ascending link order.
                let links = match mode {
                    0 => &links[3..],
                    1 => &links[2..],
                    _ => &links[..],
                };
                let peer = (!(mode == 0 && kind == 2 && !has(1))).then_some(PEER);
                oracle.event(|m, out| {
                    m.connection(
                        Connection {
                            peer,
                            outcome,
                            request_ies: has(1).then_some(DATA.as_slice()),
                            response_ies: has(2).then_some(RESPONSE.as_slice()),
                            links,
                            fils,
                        },
                        out,
                    )
                })?;
            }
        }
    }
    Ok(())
}
fn external(oracle: &mut Oracle<impl Write>) -> TestResult {
    let socket = Socket {
        namespace: NS,
        incarnation: NS,
        port: NonZeroU32::new(7).ok_or("port")?,
    };
    for akm in [0x000f_ac08, 0x000f_ac02, 0x000f_ac09] {
        for action in 0..2 {
            for mld_addr in [None, Some(ADDRESS)] {
                oracle.event(|m, out| {
                    m.external_auth(
                        ExternalAuth {
                            socket,
                            action,
                            bssid: PEER,
                            mld_addr,
                            ssid: b"net",
                            akm,
                        },
                        out,
                    )
                })?;
            }
        }
    }
    Ok(())
}
fn main() -> TestResult {
    let profile = Profile {
        radios: &[Radio {
            id: NS,
            common: Common {
                roles: Role::Station.bit(),
                features: 0,
                extended: [0; 4],
                mlo_roles: 0,
                max_links: 1,
                netns: true,
            },
            frequencies: &[FrequencyRange {
                low: 2_400_000,
                high: 2_500_000,
            }],
            combinations: &[],
        }],
        software_roles: 0,
        combinations: &[],
    };
    let mut authority = checked(Authority::new(
        Generations::default(),
        [None::<Wiphy<Profile<'_>>>; 1],
        [None::<Interface>; 1],
        [None::<Link>; 1],
    ))?;
    let mut registry = authority.registry();
    let wiphy = checked(registry.reserve_wiphy(NS, profile))?;
    checked(registry.publish_wiphy(wiphy))?;
    let mut oracle = Oracle {
        mlme: Mlme {
            wiphy,
            ifindex: NonZeroU32::MIN,
            namespace: NS,
        },
        output: io::BufWriter::new(io::stdout().lock()),
        bytes: [0; 4096],
    };
    frames(&mut oracle)?;
    connections(&mut oracle)?;
    external(&mut oracle)?;
    checked(oracle.output.flush())
}
