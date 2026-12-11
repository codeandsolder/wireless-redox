// SPDX-License-Identifier: GPL-2.0-only
//! Convert original monitor telemetry to radiotap without inventing fields.
//!
//! Raw captures are not parsed as ordinary network RX: corrupt MAC headers
//! and failed FCS frames are intentionally preserved. Non-raw captures
//! require independently qualified layout and complete original MAC evidence.

use wireless_ieee80211::{
    channel::{Band, Channel},
    radiotap::{self, Fields, Phy},
};

use crate::{
    monitor_capture::{self, NativeLayout, Payload},
    monitor_eht::{self, Allocation},
    monitor_he,
    monitor_mpdu::{Frame, Parts},
    monitor_telemetry::{self, Common, Signals, UserPhy},
    rx_decap::Format,
};

/// Calibrated capture signal interpretation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Signal {
    /// No established firmware RSSI unit or calibration.
    #[default]
    Unknown,
    /// Firmware advertised native signed dBm.
    Dbm,
    /// Firmware reports dB above a measured noise floor.
    AboveNoise(i16),
}

impl Signal {
    fn dbm(self, raw: u32) -> Option<i8> {
        let raw = u8::try_from(raw).ok()?;
        match self {
            Self::Unknown => None,
            Self::Dbm => Some(i8::from_ne_bytes([raw])),
            Self::AboveNoise(floor) => i8::try_from(floor.checked_add(i16::from(raw))?).ok(),
        }
    }
}

/// Capture FCS provenance, not inferred from a failed CRC flag.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Fcs {
    /// The original firmware capture extent has not been qualified.
    #[default]
    Unknown,
    /// Original trailing FCS is retained.
    Included,
    /// Original FCS is removed by hardware.
    Stripped,
}

/// Explicit radio-local capture interpretation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Policy {
    /// Original FCS convention.
    pub fcs: Fcs,
    /// RSSI conversion, if known for this radio and epoch.
    pub signal: Signal,
    /// Independently qualified native-Wi-Fi layout; absent until measured.
    pub native: Option<NativeLayout>,
}

/// Header generation failure does not invalidate the original DMA capture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Hardware-decapped bytes cannot be labeled an original 802.11 frame.
    Decapped,
    /// Original scatter or reconstruction evidence is insufficient.
    Capture(monitor_capture::Error),
    /// FCS provenance is required for an unambiguous output packet.
    UnknownFcs,
    /// An included FCS requires at least four captured bytes.
    ShortFcs,
    /// Caller-provided header storage is too short.
    Extent,
}

/// Maximum header size for the current one-user ath12k output.
pub const HEADER_BYTES: usize = 96;

const fn frequency_band(mhz: u32) -> Option<Band> {
    Some(match mhz {
        2400..=2500 => Band::Ghz2,
        4900..=5895 => Band::Ghz5,
        5925..=7125 => Band::Ghz6,
        _ => return None,
    })
}

fn channel(common: Common, packet_type: Option<u32>) -> Option<radiotap::Channel> {
    let start = common.start?;
    let band = frequency_band(start.frequency)?;
    // The reference uses the channel number and frequency-qualified band,
    // not the raw center-frequency field as the primary-channel frequency.
    let mhz = Channel {
        band,
        number: u16::try_from(start.channel).ok()?,
    }
    .frequency_khz()?
        / 1000;
    if frequency_band(mhz)? != band {
        return None;
    }
    let flags = match band {
        Band::Ghz2 => {
            0x80 | match packet_type {
                Some(0) => 0x40,
                Some(1) => 0x20,
                Some(2..=6) => 0x400,
                _ => 0,
            }
        }
        _ => 0x140,
    };
    Some(radiotap::Channel {
        mhz: u16::try_from(mhz).ok()?,
        flags,
    })
}

fn legacy(kind: u32, signals: Signals) -> Option<(u8, bool)> {
    match kind {
        0 => {
            let code = usize::try_from(signals.lsig_a? & 15).ok()?.checked_sub(8)?;
            Some((*[96, 48, 24, 12, 108, 72, 36, 18].get(code)?, false))
        }
        1 => {
            let code = usize::try_from(signals.lsig_b? & 15).ok()?.checked_sub(1)?;
            Some((*[2, 4, 11, 22, 4, 11, 22].get(code)?, code >= 4))
        }
        _ => None,
    }
}

fn ht(user: UserPhy) -> Option<Phy<'static>> {
    if user.mcs > 7 || !(1..=4).contains(&user.nss) || user.bandwidth > 1 || user.gi > 1 {
        return None;
    }
    let flags = user.bandwidth | (user.gi << 2) | (u32::from(user.coding.ldpc) << 4);
    let mcs = user.mcs + 8 * (user.nss - 1);
    Some(Phy::Ht([
        0x17,
        u8::try_from(flags).ok()?,
        u8::try_from(mcs).ok()?,
    ]))
}

fn vht(user: UserPhy) -> Option<Phy<'static>> {
    // A one-user MCS/NSS record cannot stand in for all four VHT MU users.
    if user.reception != 0 || user.mcs > 9 || !(1..=8).contains(&user.nss) || user.gi > 1 {
        return None;
    }
    Some(Phy::Vht {
        known: 0x45,
        flags: u8::from(user.coding.stbc) | (u8::try_from(user.gi).ok()? << 2),
        bandwidth: *[0, 1, 4, 11].get(usize::try_from(user.bandwidth).ok()?)?,
        mcs_nss: [u8::try_from((user.mcs << 4) | user.nss).ok()?, 0, 0, 0],
        coding: u8::from(user.coding.ldpc),
        group: 0,
        aid: 0,
    })
}

/// Translate the original two HAL U-SIG words to radiotap common/value/mask.
///
/// Preserve the observed validation/disregard bits instead of forcing them
/// to their expected on-air constants. Integrity PASS has the inverse
/// polarity of radiotap `BAD_USIG_CRC`.
#[must_use = "retain both EHT 320 MHz placements and integrity status"]
pub const fn usig([common, specific]: [u32; 2]) -> [u32; 3] {
    let bad_crc = if specific & (1 << 31) == 0 { 0x20 } else { 0 };
    let flags = 0x1f | bad_crc | ((common & 0x000f_ffff) << 12);
    if common & 7 != 0 {
        // Only PHY version zero has a documented HAL non-common layout.
        return [flags, 0, 0];
    }
    let ul = common & (1 << 6) != 0;
    let mode = specific & 3;
    if ul && mode == 0 {
        // TB B20–B25 is six bits per radiotap.org, not the five-bit
        // mask in the pinned kernel header.
        [
            flags,
            ((common >> 20) & 0x3f) | ((specific & 0x03ff_ffff) << 6),
            u32::MAX,
        ]
    } else if (!ul && mode <= 2) || (ul && mode == 1) {
        let first = ((common >> 20) & 0x1f) | (((common >> 26) & 1) << 5);
        // MU HAL reserves one extra CRC bit; tail starts at bit 21.
        let second = ((specific & 0x000f_ffff) << 6) | (((specific >> 21) & 0x3f) << 26);
        [flags, first | second, u32::MAX]
    } else {
        [flags, 0, 0]
    }
}

fn eht_user(user: UserPhy) -> Option<u32> {
    if user.mcs > 15 || !(1..=8).contains(&user.nss) {
        return None;
    }
    let mut value = 0x86 | (user.mcs << 20) | (u32::from(user.coding.ldpc) << 19);
    if matches!(user.reception, 0 | 2 | 5) {
        value |= 0x10 | ((user.nss - 1) << 24);
    }
    Some(value)
}

fn eht(
    common: Common,
    signal: Option<monitor_eht::Signal>,
    phy: Option<UserPhy>,
    users: &[u32],
) -> Phy<'_> {
    // When the common records disagree, use only the selected user's
    // original record; do not OR conflicting allocation bitfields.
    let fields = signal.map(|signal| signal.common).or(common.signals.eht);
    let mut known = fields.map_or(0, |fields| fields.known);
    let mut data = fields.map_or([0; 9], |fields| fields.data);
    if let Some(phy) = common.phy {
        if fields.is_none() && phy.cp <= 2 {
            known |= 4;
            data[0] |= phy.cp << 7;
        }
        // HAL LTF 0/1/2 = 1x/2x/4x; radiotap reserves zero for
        // unknown. Its EHT_LTF known bit refers to *number* of symbols,
        // not symbol size, and is set only by the actual SIG prefix.
        if fields.is_none() && phy.ltf <= 2 {
            data[0] |= (phy.ltf + 1) << 9;
        }
    }
    if let Some(allocation) = phy.and_then(Allocation::from_phy) {
        known |= 0x0040_0000;
        data[1] |= allocation.size;
        if let Some(index) = allocation.index {
            known |= 0x0080_0000;
            data[1] |= index << 5;
        }
    }
    Phy::Eht {
        usig: common.signals.usig.map(usig),
        eht: (known != 0 || data != [0; 9] || !users.is_empty()).then_some(radiotap::Eht {
            known,
            data,
            users,
        }),
    }
}

/// Complete qualified output. The original captured scatter remains
/// available independently, including when reconstruction is rejected.
#[derive(Clone, Copy, Debug)]
pub struct Capture<'a> {
    /// Radiotap prefix, encoded into caller storage.
    pub radiotap: &'a [u8],
    /// Checked raw or header-restored MAC view.
    pub payload: Payload<'a>,
}

/// Prepare a radiotap/MAC view without copying captured payload bodies.
///
/// # Errors
/// Unqualified native layout, irreversible body transformation, inconsistent
/// header/length evidence or insufficient prefix storage.
pub fn prepare<'a>(
    frame: Frame,
    parts: &'a dyn Parts,
    telemetry: Option<monitor_telemetry::Report<'_>>,
    policy: Policy,
    output: &'a mut [u8],
) -> Result<Capture<'a>, Error> {
    let (payload, fcs) = match frame.format {
        Some(Format::Raw) => (
            Payload::raw(frame, parts).map_err(Error::Capture)?,
            policy.fcs,
        ),
        Some(Format::NativeWifi) => {
            let layout = policy
                .native
                .ok_or(Error::Capture(monitor_capture::Error::Unqualified))?;
            (
                Payload::native(frame, parts, layout).map_err(Error::Capture)?,
                layout.fcs,
            )
        }
        _ => return Err(Error::Decapped),
    };
    let radiotap = encode_prefix(frame, telemetry, fcs, payload.len(), policy.signal, output)?;
    Ok(Capture { radiotap, payload })
}

/// Encode the radiotap prefix of a raw capture, leaving all original scatter
/// payloads untouched. Missing or conflicting PHY evidence omits fields.
///
/// # Errors
/// A decapped capture or unknown FCS convention cannot be represented as
/// an unambiguous raw frame. The output must hold the full prefix.
pub fn encode<'a>(
    frame: Frame,
    telemetry: Option<monitor_telemetry::Report<'_>>,
    policy: Policy,
    output: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    if frame.format != Some(Format::Raw) {
        return Err(Error::Decapped);
    }
    encode_prefix(
        frame,
        telemetry,
        policy.fcs,
        frame.bytes,
        policy.signal,
        output,
    )
}

fn encode_prefix<'a>(
    frame: Frame,
    telemetry: Option<monitor_telemetry::Report<'_>>,
    fcs: Fcs,
    bytes: usize,
    signal_policy: Signal,
    output: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    let mut flags = match fcs {
        Fcs::Included if bytes >= 4 => radiotap::FCS,
        Fcs::Included => return Err(Error::ShortFcs),
        Fcs::Stripped => 0,
        Fcs::Unknown => return Err(Error::UnknownFcs),
    };
    if frame.errors & (1 << 31) != 0 {
        flags |= radiotap::BAD_FCS;
    }
    let report = telemetry.filter(|report| report.ppdu == frame.ppdu);
    let common = report.map_or_else(Common::default, |report| *report.common);
    let user = report.and_then(|report| report.users.get(usize::from(frame.start.user)));
    let phy = user
        .and_then(|user| user.phy)
        .filter(|phy| phy.phy_id == frame.start.phy_ppdu);
    let stats = user
        .and_then(|user| user.stats)
        .filter(|stats| stats.peer == frame.start.peer && stats.device == frame.start.device);
    let kind = match (phy, stats) {
        (Some(phy), Some(stats)) if phy.packet_type != stats.packet_type => None,
        (Some(phy), _) => Some(phy.packet_type),
        (_, Some(stats)) => Some(stats.packet_type),
        _ => None,
    };
    let sig = user
        .and_then(|user| user.eht_sig)
        .and_then(|record| record.signal);
    // Generic PHY TLV user index alone is not enough to label a SIG word
    // as captured data. Corroborate the exact user with independent PHY
    // fields. All unassociated original SIG words remain in telemetry.
    let matched = sig
        .zip(phy)
        .and_then(|(signal, phy)| signal.user_for_phy(phy).map(|user| (signal, user)));
    let sig = matched.map(|(signal, _)| signal);
    let eht_user = matched
        .map(|(_, user)| user.radiotap() | 0x80)
        .or_else(|| phy.and_then(eht_user));
    let encoding = match kind {
        Some(0 | 1) => kind
            .and_then(|kind| legacy(kind, common.signals))
            .map(|(rate, short)| {
                if short {
                    flags |= radiotap::SHORT_PREAMBLE;
                }
                Phy::Legacy(rate)
            }),
        Some(2) => phy.and_then(ht),
        Some(3) => phy.and_then(vht),
        Some(4) => phy
            .zip(user)
            .and_then(|(phy, user)| monitor_he::metadata(phy, common, user)),
        Some(6) => Some(eht(common, sig, phy, eht_user.as_slice())),
        _ if common.signals.usig.is_some() => Some(eht(common, None, None, &[])),
        _ => None,
    }
    .unwrap_or_default();
    let signal = phy.and_then(|phy| signal_policy.dbm(phy.rssi)).or_else(|| {
        // Combined RSSI is not reliable for MU receptions.
        phy.filter(|phy| phy.reception == 0)?;
        signal_policy.dbm(common.rssi?.combined)
    });
    let ampdu = stats
        .filter(|stats| stats.fcs_ok.saturating_add(stats.fcs_error) > 1)
        .map(|_| radiotap::Ampdu {
            reference: frame.ppdu,
            flags: 0,
            crc: 0,
        });
    Fields {
        // RXPCU_PPDU_END_INFO carries the independent WLAN/BT timer,
        // not MAC TSF at the start of this MPDU. PHY PPDU start is also
        // not a qualified per-MPDU TSF. Do not label either as TSFT.
        tsft: None,
        flags: Some(flags),
        channel: channel(common, kind),
        signal_dbm: signal,
        ampdu,
        phy: encoding,
    }
    .encode(output)
    .map_err(|_| Error::Extent)
}
