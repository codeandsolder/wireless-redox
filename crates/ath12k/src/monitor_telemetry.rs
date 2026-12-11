// SPDX-License-Identifier: GPL-2.0-only
//! Checked Wave 7 PPDU telemetry, retaining independent hardware users.
//!
//! The descriptor PPDU identity is wider than the PHY identity. Neither a
//! peer identifier nor raw RSSI, bandwidth or RU code implies a host mapping.

use crate::{
    monitor_eht,
    monitor_he::{SignalB, SignalB1},
    monitor_status::{self, Event, Tlv},
};

/// Number of representable six-bit HAL user indices.
pub const USERS: usize = 64;

/// RX PPDU start.
pub const START: u16 = 192;
/// RX PPDU end user statistics.
pub const USER_STATS: u16 = 279;
/// Extended FCS bitmap.
pub const USER_STATS_EXT: u16 = 280;
/// Combined RSSI metadata.
pub const RSSI: u16 = 100;
/// Common PHY user information.
pub const COMMON_PHY: u16 = 126;
/// Per-user PHY information.
pub const USER_PHY: u16 = 310;
/// Legacy OFDM signal.
pub const LSIG_A: u16 = 107;
/// Legacy CCK signal.
pub const LSIG_B: u16 = 108;
/// HE single-user or trigger signal.
pub const HE_SIG_A_SU: u16 = 119;
/// HE downlink multi-user signal.
pub const HE_SIG_A_MU: u16 = 120;
/// HE uplink trigger-based signal.
pub const HE_SIG_A_TB: u16 = 121;
/// HE common SIG-B allocation.
pub const HE_SIG_B1: u16 = 122;
/// HE MU-MIMO per-user SIG-B.
pub const HE_SIG_B2_MU: u16 = 123;
/// HE OFDMA per-user SIG-B.
pub const HE_SIG_B2_OFDMA: u16 = 124;
/// EHT universal signal.
pub const USIG: u16 = 470;
/// RXPCU PPDU end timing.
pub const TIMING: u16 = 313;

/// Invalid telemetry, independent of DMA ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Recognized tag has insufficient bytes for its original structure.
    Length(u16),
    /// A user index is outside the HAL header domain.
    User(u8),
    /// Conflicting records in one PPDU.
    Conflict(u16),
    /// An EHT-SIG aggregate exceeded its bound or selected a truncated layout.
    Eht(monitor_eht::Error),
    /// A status event did not belong to the active descriptor PPDU.
    Identity,
}

fn words<const N: usize>(tlv: Tlv<'_>) -> Result<[u32; N], Error> {
    let (chunks, _) = tlv.value.as_chunks::<4>();
    let original = chunks.first_chunk::<N>().ok_or(Error::Length(tlv.tag))?;
    Ok(original.map(u32::from_le_bytes))
}

/// PHY start metadata (not the full descriptor PPDU ID).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Start {
    /// Sixteen-bit PHY PPDU ID.
    pub phy_id: u32,
    /// Original channel number.
    pub channel: u32,
    /// Original channel frequency field.
    pub frequency: u32,
    /// Original PHY-captured PPDU start timestamp, not necessarily TSF.
    pub timestamp: u64,
    /// Original MAC timer value when PHY asserted `rx_frame`, independent
    /// of the PHY start clock and any host time.
    pub rxframe_assert_timestamp: u32,
}

/// Original combined RSSI metadata; no dBm conversion is assumed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rssi {
    /// Reception type code.
    pub reception: u32,
    /// Bandwidth code.
    pub bandwidth: u32,
    /// Combined PPDU RSSI code, potentially inaccurate for MU.
    pub combined: u32,
}

/// RXPCU timing metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timing {
    /// WLAN/BT timestamp (WB), one-microsecond resolution on the
    /// QCA5332/QCN6432 descriptor. It is not the beacon-adjusted TSF;
    /// the exact capture boundary is not established by this TLV.
    pub wb_timestamp: u64,
    /// Original 24-bit receive duration.
    pub duration: u32,
}

/// Common PHY cyclic prefix and training field information.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommonPhy {
    /// Cyclic prefix setting.
    pub cp: u32,
    /// LTF size code.
    pub ltf: u32,
}

/// Raw RU allocation within one of the four 80 MHz segments.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ru {
    /// Original RU type code.
    pub kind: u32,
    /// Original start index in this segment.
    pub start: u32,
}

/// PHY coding and space-time encoding flags.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Coding {
    /// STBC indication.
    pub stbc: bool,
    /// Dual carrier modulation indication.
    pub dcm: bool,
    /// LDPC indication.
    pub ldpc: bool,
}

/// Per-user PHY metadata without collapsing RU combinations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserPhy {
    /// Sixteen-bit PHY PPDU ID.
    pub phy_id: u32,
    /// Original per-user RSSI code.
    pub rssi: u32,
    /// Packet type code.
    pub packet_type: u32,
    /// Original reception type.
    pub reception: u32,
    /// MCS code.
    pub mcs: u32,
    /// Guard interval code.
    pub gi: u32,
    /// HE ranging NDP.
    pub ranging: bool,
    /// MIMO stream bitmap.
    pub stream_bitmap: u32,
    /// Bandwidth code.
    pub bandwidth: u32,
    /// Downlink OFDMA user index.
    pub dl_user: u32,
    /// Downlink OFDMA content channel.
    pub content_channel: bool,
    /// Number of spatial streams.
    pub nss: u32,
    /// Spatial stream offset.
    pub stream_offset: u32,
    /// Physical-layer coding flags.
    pub coding: Coding,
    /// Four independent 80 MHz RU allocations.
    pub ru: [Ru; 4],
    /// Original frequency-domain RSSI words.
    pub fd_rssi: [u32; 4],
}

/// Per-user terminal counters and validity-qualified header metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserStats {
    /// Hardware peer identifier (not a resolved host peer).
    pub peer: u32,
    /// Hardware device identifier.
    pub device: u32,
    /// MPDUs with good FCS.
    pub fcs_ok: u32,
    /// MPDUs with bad FCS.
    pub fcs_error: u32,
    /// Packet type code.
    pub packet_type: u32,
    /// Original AST index.
    pub ast: u32,
    /// Frame control when firmware marked it valid.
    pub frame_control: Option<u32>,
    /// `QoS` control when firmware marked it valid.
    pub qos_control: Option<u32>,
    /// HT control when firmware marked it valid.
    pub ht_control: Option<u32>,
    /// FCS bitmap words zero and one.
    pub bitmap: [u32; 2],
    /// UDP MSDU count.
    pub udp: u32,
    /// TCP MSDU count.
    pub tcp: u32,
    /// Other MSDU count.
    pub other: u32,
    /// TCP ACK MSDU count.
    pub tcp_ack: u32,
    /// Original user response reference and extension.
    pub response: [u32; 2],
    /// TID presence bitmap.
    pub tid: u32,
    /// TID EOSP bitmap.
    pub eosp: u32,
    /// Good MPDU byte count.
    pub good_bytes: u32,
    /// Erroneous MPDU byte count.
    pub bad_bytes: u32,
}

fn decode_phy(tlv: Tlv<'_>) -> Result<UserPhy, Error> {
    let [a, b, c, d, r0, r1, r2, r3] = words(tlv)?;
    Ok(UserPhy {
        phy_id: a & 0xffff,
        rssi: (a >> 16) & 0xff,
        packet_type: (a >> 24) & 0xf,
        reception: a >> 29,
        mcs: b & 0xf,
        gi: (b >> 4) & 3,
        ranging: b & (1 << 6) != 0,
        stream_bitmap: (b >> 8) & 0xff,
        bandwidth: (b >> 16) & 7,
        dl_user: b >> 24,
        content_channel: c & 1 != 0,
        nss: ((c >> 8) & 7) + 1,
        stream_offset: (c >> 11) & 7,
        coding: Coding {
            stbc: a & (1 << 28) != 0,
            dcm: c & (1 << 14) != 0,
            ldpc: c & (1 << 15) != 0,
        },
        ru: [0, 1, 2, 3].map(|i| Ru {
            kind: (c >> (16 + i * 4)) & 0xf,
            start: (d >> (i * 8)) & 0x3f,
        }),
        fd_rssi: [r0, r1, r2, r3],
    })
}

fn decode_stats(tlv: Tlv<'_>) -> Result<UserStats, Error> {
    let [
        _,
        _,
        peer_word,
        validity,
        ast_word,
        qos_word,
        ht,
        m0,
        m1,
        transport_counts,
        other_counts,
        resp,
        tid_word,
        _,
        _,
        _,
        _,
        good_count,
        _,
        bad_count,
        _,
        _,
        ext,
        _,
    ] = words(tlv)?;
    Ok(UserStats {
        peer: peer_word & 0x3fff,
        device: (peer_word >> 14) & 3,
        fcs_error: (peer_word >> 16) & 0x7ff,
        fcs_ok: validity & 0x7ff,
        packet_type: (validity >> 21) & 0xf,
        ast: ast_word & 0xffff,
        frame_control: (validity & (1 << 11) != 0).then_some(ast_word >> 16),
        qos_control: (validity & (1 << 12) != 0).then_some(qos_word >> 16),
        ht_control: (validity & (1 << 13) != 0).then_some(ht),
        bitmap: [m0, m1],
        udp: transport_counts & 0xffff,
        tcp: transport_counts >> 16,
        other: other_counts & 0xffff,
        tcp_ack: other_counts >> 16,
        response: [resp, ext],
        tid: tid_word & 0xffff,
        eosp: tid_word >> 16,
        good_bytes: good_count & 0x01ff_ffff,
        bad_bytes: bad_count & 0x01ff_ffff,
    })
}

/// Original PHY signal words, kept separately from user statistics.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Signals {
    /// Legacy OFDM signal.
    pub lsig_a: Option<u32>,
    /// Legacy CCK signal.
    pub lsig_b: Option<u32>,
    /// HE SU/trigger signal.
    pub he_su: Option<[u32; 2]>,
    /// HE MU signal.
    pub he_mu: Option<[u32; 2]>,
    /// Original HE uplink SIG-A.
    pub he_tb: Option<[u32; 2]>,
    /// Agreed 20 MHz SIG-B allocation, resolved once at PPDU completion.
    pub he_b1_20mhz: Option<u8>,
    /// EHT U-SIG common and non-common words.
    pub usig: Option<[u32; 2]>,
    /// EHT common fields shared by all observed aggregates.
    pub eht: Option<monitor_eht::Common>,
}

/// Decoded telemetry fields for one recognized original TLV.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Sample {
    /// PPDU start.
    Start(Start),
    /// Combined RSSI.
    Rssi(Rssi),
    /// End timing.
    Timing(Timing),
    /// Common PHY.
    CommonPhy(CommonPhy),
    /// Original legacy OFDM signal word.
    LsigA(u32),
    /// Original legacy CCK signal word.
    LsigB(u32),
    /// Original HE SU signal words.
    HeSu([u32; 2]),
    /// Original HE MU signal words.
    HeMu([u32; 2]),
    /// Original HE trigger-based signal words.
    HeTb([u32; 2]),
    /// Original common allocation observation.
    HeB1(u8, u32),
    /// Original MU-MIMO user signal.
    HeB2Mu(u8, SignalB),
    /// Original OFDMA user signal.
    HeB2Ofdma(u8, SignalB),
    /// Original EHT U-SIG words.
    Usig([u32; 2]),
    /// User-specific PHY.
    UserPhy(u8, UserPhy),
    /// User-specific terminal statistics.
    UserStats(u8, UserStats),
    /// User-specific bitmap words two through seven.
    Bitmap(u8, [u32; 6]),
}

/// Decode one original telemetry TLV, leaving unknown tags uninterpreted.
///
/// # Errors
/// A recognized structure is truncated or its user index invalid.
pub fn decode(tlv: Tlv<'_>) -> Result<Option<Sample>, Error> {
    let sample = match tlv.tag {
        START => {
            let [id, channel, lo, hi, rxframe, _] = words(tlv)?;
            Sample::Start(Start {
                phy_id: id & 0xffff,
                channel: channel & 0xffff,
                frequency: channel >> 16,
                timestamp: u64::from(lo) | (u64::from(hi) << 32),
                rxframe_assert_timestamp: rxframe,
            })
        }
        RSSI => {
            let [a, .., b] = words::<42>(tlv)?;
            Sample::Rssi(Rssi {
                reception: a & 0xf,
                bandwidth: (a >> 5) & 7,
                combined: b & 0xff,
            })
        }
        TIMING => {
            let [lo, hi, _, _, _, _, _, _, _, d, ..] = words::<28>(tlv)?;
            Sample::Timing(Timing {
                wb_timestamp: u64::from(lo) | (u64::from(hi) << 32),
                duration: d & 0x00ff_ffff,
            })
        }
        COMMON_PHY => {
            let [_, _, a, _] = words(tlv)?;
            Sample::CommonPhy(CommonPhy {
                cp: (a >> 16) & 3,
                ltf: (a >> 18) & 3,
            })
        }
        LSIG_A => {
            let [word] = words(tlv)?;
            Sample::LsigA(word)
        }
        LSIG_B => {
            let [word] = words(tlv)?;
            Sample::LsigB(word)
        }
        HE_SIG_A_SU => Sample::HeSu(words(tlv)?),
        HE_SIG_A_MU => Sample::HeMu(words(tlv)?),
        HE_SIG_A_TB => Sample::HeTb(words(tlv)?),
        HE_SIG_B1 => {
            let [raw] = words(tlv)?;
            Sample::HeB1(tlv.user, raw)
        }
        HE_SIG_B2_MU | HE_SIG_B2_OFDMA => {
            let [raw] = words(tlv)?;
            let extension = if tlv.value.len() == 4 {
                None
            } else {
                let [_, v] = words::<2>(tlv)?;
                Some(v)
            };
            let record = SignalB { raw, extension };
            if tlv.tag == HE_SIG_B2_MU {
                Sample::HeB2Mu(tlv.user, record)
            } else {
                Sample::HeB2Ofdma(tlv.user, record)
            }
        }
        USIG => Sample::Usig(words(tlv)?),
        USER_PHY => Sample::UserPhy(tlv.user, decode_phy(tlv)?),
        USER_STATS => Sample::UserStats(tlv.user, decode_stats(tlv)?),
        USER_STATS_EXT => {
            let [_, w2, w3, w4, w5, w6, w7, _] = words(tlv)?;
            Sample::Bitmap(tlv.user, [w2, w3, w4, w5, w6, w7])
        }
        _ => return Ok(None),
    };
    if usize::from(tlv.user) >= USERS {
        return Err(Error::User(tlv.user));
    }
    Ok(Some(sample))
}

/// Common PPDU fields; absent records never become synthetic zeros.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Common {
    /// Start metadata.
    pub start: Option<Start>,
    /// RSSI metadata.
    pub rssi: Option<Rssi>,
    /// End timing.
    pub timing: Option<Timing>,
    /// Common PHY metadata.
    pub phy: Option<CommonPhy>,
    /// Original common signal words.
    pub signals: Signals,
}

/// Independent storage for one hardware user, in arbitrary TLV order.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct User {
    /// PHY information.
    pub phy: Option<UserPhy>,
    /// Terminal counters and first bitmap words.
    pub stats: Option<UserStats>,
    /// Extended bitmap words, even if they arrived before base statistics.
    pub bitmap_ext: Option<[u32; 6]>,
    /// Original EHT-SIG run associated with this HAL TLV user index.
    /// This does not by itself establish the captured station identity.
    pub eht_sig: Option<monitor_eht::Record>,
    /// Original HE allocation observations.
    pub he_b1: SignalB1,
    /// Original HE MU-MIMO user record.
    pub he_b2_mu: Option<SignalB>,
    /// Original HE OFDMA user record.
    pub he_b2_ofdma: Option<SignalB>,
}

/// Completed descriptor PPDU report; borrows common and preallocated user storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report<'a> {
    /// Full descriptor identity.
    pub ppdu: u32,
    /// Common metadata.
    pub common: &'a Common,
    /// Users indexed by their original six-bit index.
    pub users: &'a [User; USERS],
}

/// Terminal telemetry outcome, separate from capture ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Completed<'a> {
    /// Valid completed metadata.
    Report(Report<'a>),
    /// Malformed or conflicting metadata; no partial report is published.
    Invalid {
        /// Full descriptor identity.
        ppdu: u32,
        /// First telemetry error in this PPDU.
        reason: Error,
    },
}

/// Per-ring accumulator. The caller supplies preallocated user storage.
#[derive(Debug, Default)]
pub struct State {
    active: Option<u32>,
    common: Common,
    invalid: Option<Error>,
    eht_pending: Option<u8>,
    eht_aggregate: monitor_eht::Aggregate,
}

fn install<T: Eq>(slot: &mut Option<T>, value: T, tag: u16) -> Result<(), Error> {
    if slot.as_ref().is_some_and(|old| *old != value) {
        return Err(Error::Conflict(tag));
    }
    *slot = Some(value);
    Ok(())
}

impl State {
    fn finish_eht(&mut self, users: &mut [User; USERS]) -> Result<(), Error> {
        if let Some(user) = self.eht_pending.take() {
            let raw = core::mem::take(&mut self.eht_aggregate);
            install(
                &mut users
                    .get_mut(usize::from(user))
                    .ok_or(Error::User(user))?
                    .eht_sig,
                monitor_eht::Record { raw, signal: None },
                monitor_eht::TAG,
            )?;
        }
        Ok(())
    }

    fn decode_eht(&mut self, users: &mut [User; USERS]) -> Result<(), Error> {
        self.finish_eht(users)?;
        let Some(usig) = self.common.signals.usig else {
            return Ok(());
        };
        let mut common = None;
        for user in users {
            if let Some(record) = &mut user.eht_sig {
                record.signal = record.raw.decode(usig).map_err(Error::Eht)?;
                if let Some(signal) = record.signal {
                    common = Some(common.map_or(signal.common, |old: monitor_eht::Common| {
                        old.intersection(signal.common)
                    }));
                }
            }
        }
        self.common.signals.eht = common;
        Ok(())
    }

    fn sample(&mut self, users: &mut [User; USERS], tlv: Tlv<'_>) -> Result<(), Error> {
        // The DUMMY marker ends a physical DMA buffer, not the logical
        // aggregate. All other tags (and a new HAL user) delimit a run.
        if tlv.tag == monitor_status::DUMMY {
            return Ok(());
        }
        if tlv.tag == monitor_eht::TAG {
            if usize::from(tlv.user) >= USERS {
                return Err(Error::User(tlv.user));
            }
            if self.eht_pending != Some(tlv.user) {
                self.finish_eht(users)?;
                self.eht_pending = Some(tlv.user);
            }
            return self.eht_aggregate.append(tlv.value).map_err(Error::Eht);
        }
        self.finish_eht(users)?;
        match decode(tlv)? {
            Some(Sample::Start(v)) => install(&mut self.common.start, v, tlv.tag),
            Some(Sample::Rssi(v)) => install(&mut self.common.rssi, v, tlv.tag),
            Some(Sample::Timing(v)) => install(&mut self.common.timing, v, tlv.tag),
            Some(Sample::CommonPhy(v)) => install(&mut self.common.phy, v, tlv.tag),
            Some(Sample::LsigA(v)) => install(&mut self.common.signals.lsig_a, v, tlv.tag),
            Some(Sample::LsigB(v)) => install(&mut self.common.signals.lsig_b, v, tlv.tag),
            Some(Sample::HeSu(v)) => install(&mut self.common.signals.he_su, v, tlv.tag),
            Some(Sample::HeMu(v)) => install(&mut self.common.signals.he_mu, v, tlv.tag),
            Some(Sample::HeTb(v)) => install(&mut self.common.signals.he_tb, v, tlv.tag),
            Some(Sample::HeB1(i, v)) => {
                users
                    .get_mut(usize::from(i))
                    .ok_or(Error::User(i))?
                    .he_b1
                    .push(v);
                Ok(())
            }
            Some(Sample::HeB2Mu(i, v)) => install(
                &mut users
                    .get_mut(usize::from(i))
                    .ok_or(Error::User(i))?
                    .he_b2_mu,
                v,
                tlv.tag,
            ),
            Some(Sample::HeB2Ofdma(i, v)) => install(
                &mut users
                    .get_mut(usize::from(i))
                    .ok_or(Error::User(i))?
                    .he_b2_ofdma,
                v,
                tlv.tag,
            ),
            Some(Sample::Usig(v)) => install(&mut self.common.signals.usig, v, tlv.tag),
            Some(Sample::UserPhy(i, v)) => install(
                &mut users.get_mut(usize::from(i)).ok_or(Error::User(i))?.phy,
                v,
                tlv.tag,
            ),
            Some(Sample::UserStats(i, v)) => install(
                &mut users.get_mut(usize::from(i)).ok_or(Error::User(i))?.stats,
                v,
                tlv.tag,
            ),
            Some(Sample::Bitmap(i, v)) => install(
                &mut users
                    .get_mut(usize::from(i))
                    .ok_or(Error::User(i))?
                    .bitmap_ext,
                v,
                tlv.tag,
            ),
            None => Ok(()),
        }
    }

    /// Observe cursor events, publishing only a complete PPDU. Bad telemetry
    /// does not stop capture-cookie retirement: it invalidates only this report.
    #[must_use = "deliver the terminal telemetry outcome"]
    pub fn observe<'a>(
        &'a mut self,
        users: &'a mut [User; USERS],
        event: Event<'_>,
    ) -> Option<Completed<'a>> {
        match event {
            Event::Begin(ppdu) => {
                self.active = Some(ppdu);
                self.common = Common::default();
                self.invalid = None;
                self.eht_pending = None;
                self.eht_aggregate = monitor_eht::Aggregate::default();
                users.fill(User::default());
            }
            Event::Tlv { ppdu, tlv } => {
                if self.invalid.is_none() {
                    self.invalid = if self.active == Some(ppdu) {
                        self.sample(users, tlv).err()
                    } else {
                        Some(Error::Identity)
                    };
                }
            }
            Event::Discard { .. } => {
                self.active = None;
                self.eht_pending = None;
                self.eht_aggregate = monitor_eht::Aggregate::default();
            }
            Event::Complete(ppdu) => {
                let active = self.active.take();
                if self.invalid.is_none() && active == Some(ppdu) {
                    self.invalid = self.decode_eht(users).err();
                    if self
                        .common
                        .signals
                        .he_mu
                        .is_some_and(|[a, b]| a & (7 << 15 | 1 << 22) == 0 && b >> 31 != 0)
                    {
                        self.common.signals.he_b1_20mhz =
                            crate::monitor_he::allocation_20mhz(users);
                    }
                }
                let reason = self
                    .invalid
                    .take()
                    .or_else(|| (active != Some(ppdu)).then_some(Error::Identity));
                return Some(match reason {
                    Some(reason) => Completed::Invalid { ppdu, reason },
                    None => Completed::Report(Report {
                        ppdu,
                        common: &self.common,
                        users,
                    }),
                });
            }
        }
        None
    }
}
