// SPDX-License-Identifier: GPL-2.0-only
//! Bind the single-link firmware request to the actual hostapd template.

use super::Error;
use crate::radio_profile::BandProfile;
use wireless_cfg80211::regulatory as rf;
use wireless_ieee80211::{
    channel::Band,
    element::{ElementId, Elements},
    phy::capability::Vht,
    qos::Tid,
    sequence::Sequence,
};
use wireless_mac80211::{
    ap::BeaconTemplate,
    runtime::tx::SequenceSource,
    tx_scheduler::{Traffic, Wmm},
};

/// Sequence domain reserved for host-built clear EAPOL on a `QoS` AP peer.
pub const CLEAR_CONTROL_TID: Tid = Tid::NETWORK_CONTROL;

/// Assign the AP peer's exclusive producers before any packet is queued.
#[must_use = "register all sequence authorities with the original AP peer"]
pub const fn peer_sequences() -> [SequenceSource; 16] {
    let mut sequences = [SequenceSource::Device; 16];
    sequences[CLEAR_CONTROL_TID.get() as usize] = SequenceSource::Host(Sequence::new(0));
    sequences
}

/// Keep clear EAPOL on its original network-control priority and map
/// device-owned traffic away from that TID through normal WMM classification.
#[must_use = "classify the packet before selecting the original AP queue"]
pub const fn tx_wmm(mut wmm: Wmm, clear_control: bool) -> Wmm {
    if !clear_control {
        wmm.reserved = Some(CLEAR_CONTROL_TID);
    }
    wmm
}

/// Verify that the exact original queue belongs to the correct producer.
#[must_use = "reject an AP queue from the other sequence domain"]
pub const fn tx_class(traffic: Traffic, clear_control: bool) -> bool {
    match traffic {
        Traffic::ControlPort(Some(tid)) => (tid.get() == CLEAR_CONTROL_TID.get()) == clear_control,
        Traffic::Data(tid) => !clear_control && tid.get() != CLEAR_CONTROL_TID.get(),
        _ => false,
    }
}

/// Keep authentication traffic schedulable on its dedicated sequence domain.
///
/// # Errors
/// The advertised admission policy would move clear EAPOL to a device TID.
pub fn control_wmm(wmm: Wmm) -> Result<(), Error> {
    let tid = wmm.classify(Tid::ZERO, true, true).tid;
    if !tx_class(Traffic::ControlPort(Some(tid)), true) {
        return Err(Error::Unsupported);
    }
    Ok(())
}

/// Native frontend capabilities for one original physical radio.
/// Hardware support alone never selects the host AP.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Frontend {
    /// Physical inventory only, without any interface or transmit role.
    Discovery,
    /// Single-link WPA3-Personal with userspace MLME and control port.
    HostAp,
}

impl Frontend {
    /// Host implementation at initial wiphy publication. Channel availability
    /// and command admission still require the live country transaction.
    #[must_use = "publish only the selected host implementation"]
    pub const fn capabilities(self) -> wireless_cfg80211::inventory::capability::Common {
        use wireless_cfg80211::inventory::capability::{Common, Role};
        // Linux nl80211_ext_feature_index, not command or attribute IDs.
        const CONTROL_PORT_OVER_NL80211: u64 = 1 << 26;
        const CONTROL_PORT_NO_PREAUTH: u64 = 1 << 42;
        const CONTROL_PORT_OVER_NL80211_TX_STATUS: u64 = 1 << 48;
        let (roles, ext) = match self {
            Self::Discovery => (0, 0),
            Self::HostAp => (
                Role::Ap.bit(),
                CONTROL_PORT_OVER_NL80211
                    | CONTROL_PORT_NO_PREAUTH
                    | CONTROL_PORT_OVER_NL80211_TX_STATUS,
            ),
        };
        Common {
            roles,
            features: 0,
            extended: [ext, 0, 0, 0],
            mlo_roles: 0,
            max_links: 1,
            netns: false,
        }
    }

    /// The same allowlist drives both wiphy reporting and command dispatch.
    /// Global country requests and wiphy naming have separate core owners.
    #[must_use = "admit only implemented frontend operations"]
    pub const fn supports(self, command: u8) -> bool {
        use wireless_cfg80211::nl80211::uapi as u;
        match command {
            u::NL80211_CMD_GET_WIPHY | u::NL80211_CMD_GET_INTERFACE => true,
            u::NL80211_CMD_NEW_INTERFACE
            | u::NL80211_CMD_DEL_INTERFACE
            | u::NL80211_CMD_SET_WIPHY
            | u::NL80211_CMD_SET_CHANNEL
            | u::NL80211_CMD_START_AP
            | u::NL80211_CMD_SET_BEACON
            | u::NL80211_CMD_STOP_AP
            | u::NL80211_CMD_REGISTER_FRAME
            | u::NL80211_CMD_REGISTER_BEACONS
            | u::NL80211_CMD_UNEXPECTED_FRAME
            | u::NL80211_CMD_FRAME
            | u::NL80211_CMD_CONTROL_PORT_FRAME
            | u::NL80211_CMD_GET_STATION
            | u::NL80211_CMD_NEW_STATION
            | u::NL80211_CMD_SET_STATION
            | u::NL80211_CMD_DEL_STATION
            | u::NL80211_CMD_GET_KEY
            | u::NL80211_CMD_NEW_KEY
            | u::NL80211_CMD_SET_KEY
            | u::NL80211_CMD_DEL_KEY => matches!(self, Self::HostAp),
            _ => false,
        }
    }
}

const DS: u8 = 1;
const HT_CAP: u8 = 2;
const HT_OP: u8 = 4;
const HE_CAP: u8 = 8;
const HE_OP: u8 = 16;
const VHT_CAP: u8 = 32;
const VHT_OP: u8 = 64;

/// Preserve the original name for callers using only the HE20 profile.
pub use companion_vht as companion_vht20;

/// VHT projection for the companion's native HE AP role.
///
/// The native AP does not program the stock TXBF VDEV parameter. Suppress
/// VHT beamforming and preserve the original remaining radio capabilities.
#[must_use = "publish the actual supported native AP capabilities"]
pub fn companion_vht(profile: &BandProfile) -> Option<Vht> {
    let mut vht = profile.vht?;
    if profile.band() != Band::Ghz5 || profile.he.is_none() {
        return None;
    }

    // SU/MU beamformers and beamformees, their dimensions and STS.
    vht.cap &= !(0x3ff << 11);
    for (offset, antennas) in [(0, profile.antennas[1]), (4, profile.antennas[0])] {
        // Stock shifts the physical mask down to its first antenna and
        // reports MCS 0-9 only at the enabled rate-mask positions.
        let rates = antennas.checked_shr(antennas.trailing_zeros())?;
        let map = (0..antennas.count_ones().min(8)).fold(u16::MAX, |map, nss| {
            if rates & (1 << nss) != 0 {
                map & !(1 << (2 * nss))
            } else {
                map
            }
        });
        vht.mcs[offset..offset + 2].copy_from_slice(&map.to_le_bytes());
    }
    Some(vht)
}

/// Waveform and optional 20 MHz VHT compatibility advertised in the original
/// beacon. This records the parsed IE contract and grants no RF authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Waveform {
    phy: rf::Phy,
    vht: Option<Vht>,
}

impl Waveform {
    /// Modulation selected for the actual AP request.
    #[must_use = "admit the modulation advertised by the original beacon"]
    pub const fn phy(self) -> rf::Phy {
        self.phy
    }

    /// Exact VHT subset negotiated with peers on this AP.
    #[must_use = "keep peer negotiation within the advertised capabilities"]
    pub const fn vht(self) -> Option<Vht> {
        self.vht
    }

    /// Bound the beacon by the same boot-derived VHT capabilities reported
    /// in `GET_WIPHY`. Pinned wpad copies the full eight MCS bytes from there.
    ///
    /// # Errors
    /// The beacon asks for unavailable VHT or exceeds the reported subset.
    pub fn validate_vht(self, local: Option<Vht>) -> Result<(), Error> {
        // These are encoded scalar limits, so a lower value can have a
        // different bit pattern from the reported value.
        const SCALARS: [u32; 5] = [3, 7 << 8, 7 << 23, 3 << 26, 3 << 30];
        let Some(vht) = self.vht else { return Ok(()) };
        let local = local.ok_or(Error::Unsupported)?;
        let flags = !(3 | (7 << 8) | (7 << 23) | (3 << 26) | (3 << 30));
        if vht.mcs != local.mcs
            || vht.cap & flags & !local.cap != 0
            || SCALARS
                .iter()
                .any(|&mask| vht.cap & mask > local.cap & mask)
        {
            return Err(Error::Unsupported);
        }
        Ok(())
    }
}

// Six MAC and eleven PHY octets, followed by one MCS map pair per supported
// bandwidth group, then the optional packed (NSS, RU) PPE threshold array.
fn he_capabilities(bytes: &[u8]) -> bool {
    if bytes.len() < 21 {
        return false;
    }
    let base = 21 + 4 * (bytes[6] & 0x18).count_ones() as usize;
    if bytes[12] & 0x80 == 0 {
        return bytes.len() == base;
    }
    let Some(&first) = bytes.get(base) else {
        return false;
    };
    let streams = usize::from(first & 7) + 1;
    let rus = (first & 0x78).count_ones() as usize;
    rus != 0 && bytes.len() == base + (7 + 6 * streams * rus).div_ceil(8)
}

fn he_operation(bytes: &[u8]) -> Result<(), Error> {
    let Some([_, flags, high, ..]) = bytes.get(..6) else {
        return Err(Error::Template);
    };
    // VHT Operation Information and the 6 GHz Operation subfield would
    // require additional channel and power validation.
    if flags & 0x40 != 0 || high & 2 != 0 {
        return Err(Error::Unsupported);
    }
    if bytes.len() != 6 + usize::from(flags & 0x80 != 0) {
        return Err(Error::Template);
    }
    Ok(())
}

/// Select HT20, HE20 or HE80 from capability and operation pairs spanning
/// the original TIM gap. This does not grant permission to transmit.
///
/// # Errors
/// Inconsistent, duplicate, or malformed channel information, or a waveform
/// outside the initial single-link AP profile.
pub fn waveform(channel: rf::ChannelDef, frame: BeaconTemplate<'_>) -> Result<Waveform, Error> {
    use ElementId::{Extension, Standard};

    let primary = channel.primary();
    let wide = channel.width() == rf::Width::Mhz80;
    let companion = primary.band == Band::Ghz5
        && primary.number == 36
        && channel.center_khz() == if wide { 5_210_000 } else { 5_180_000 }
        && channel.second_khz().is_none()
        && channel.punctured() == 0;
    if !(wide && companion
        || channel.width() == rf::Width::Mhz20 && matches!(primary.band, Band::Ghz2 | Band::Ghz5))
    {
        return Err(Error::Unsupported);
    }
    let mut seen = 0;
    let mut vht = None;
    for element in Elements::new(&frame.head()[36..]).chain(Elements::new(frame.tail())) {
        let element = element.map_err(|_| Error::Template)?;
        let bytes = element.payload;
        let (kind, valid) = match element.id {
            Standard(3) => (DS, matches!(bytes, [n] if u16::from(*n) == primary.number)),
            Standard(45) => (HT_CAP, bytes.len() == 26 && (!wide || bytes[0] & 2 != 0)),
            Standard(61) => (
                HT_OP,
                bytes.len() == 22
                    && u16::from(bytes[0]) == primary.number
                    && bytes[1] & 7 == if wide { 5 } else { 0 }
                    // This profile has no second centre segment in HT
                    // Operation (CCFS2 for extended VHT NSS bandwidth).
                    && (!companion || u16::from_le_bytes([bytes[2], bytes[3]]) & 0x1fe0 == 0),
            ),
            Extension(35) => (
                HE_CAP,
                he_capabilities(bytes) && (!wide || bytes[6] & 4 != 0),
            ),
            Extension(36) => {
                he_operation(bytes)?;
                (HE_OP, true)
            }
            Standard(191) if companion => {
                let raw: &[u8; 12] = bytes.try_into().map_err(|_| Error::Template)?;
                let [a, b, c, d, mcs @ ..] = *raw;
                let cap = u32::from_le_bytes([a, b, c, d]);
                vht = Some(Vht { cap, mcs });
                (
                    VHT_CAP,
                    cap & 3 != 3 && cap & 0xc != 0xc && (cap >> 8) & 7 <= 4 && (cap >> 26) & 3 != 1,
                )
            }
            Standard(192) if companion => {
                // hostapd describes HE80 via VHT Operation. Channel 36 is
                // the low primary in segment 42, without a second segment.
                let valid = if wide {
                    bytes == [1, 42, 0, 0xfc, 0xff]
                } else {
                    matches!(bytes, [0, 0 | 36, 0, 0xfc, 0xff])
                };
                (VHT_OP, valid)
            }
            Standard(191 | 192) | Extension(59 | 106..=108) => return Err(Error::Unsupported),
            _ => continue,
        };
        if !valid || seen & kind != 0 {
            return Err(Error::Template);
        }
        seen |= kind;
    }
    if wide && seen & !DS != HT_CAP | HT_OP | HE_CAP | HE_OP | VHT_CAP | VHT_OP {
        return Err(Error::Template);
    }
    let phy = match seen & !DS {
        pair if pair == HT_CAP | HT_OP => Ok(rf::Phy::Ofdm),
        both if both == HT_CAP | HT_OP | HE_CAP | HE_OP => Ok(rf::Phy::He),
        all if all == HT_CAP | HT_OP | HE_CAP | HE_OP | VHT_CAP | VHT_OP => Ok(rf::Phy::He),
        0 => Err(Error::Unsupported),
        _ => Err(Error::Template),
    }?;
    Ok(Waveform { phy, vht })
}

/// CCMP-128 and BIP-CMAC-128 are the data and management suites of the
/// initial host-managed WPA3-Personal AP.
pub const CIPHERS: &[u32] = &[CCMP, BIP];
/// The initial AP authenticates stations with userspace SAE.
pub const AKMS: &[u32] = &[SAE];
const CCMP: u32 = 0x000f_ac04;
const BIP: u32 = 0x000f_ac06;
const SAE: u32 = 0x000f_ac08;

/// Bind the initial AP's nl80211 request to the userspace-controlled EAPOL
/// transport.
///
/// Older wpad builds may encode SAE as RSN version 2. Authentication
/// and management protection are independently required in the on-air RSNE.
///
/// # Errors
/// A different cryptographic profile, an offload, or an unowned control port.
pub fn security(crypto: wireless_cfg80211::dispatch::station::Crypto<'_>) -> Result<(), Error> {
    use wireless_cfg80211::dispatch::station::PortTransport;

    if !crypto.privacy
        || !matches!(crypto.wpa_versions, 2 | 4)
        || crypto.group != Some(CCMP)
        || !crypto.pairwise.iter().eq([CCMP])
        || !crypto.akms.iter().eq([SAE])
        || !matches!(crypto.mfp, 0 | 1)
        || crypto.handshake_1x
        || crypto.pmk.is_some()
        || !crypto.port.controlled
        || crypto.port.ethertype != 0x888e
        || crypto.port.no_encrypt
        || !matches!(
            crypto.port.transport,
            PortTransport::Netlink { no_preauth: true }
        )
    {
        return Err(Error::Unsupported);
    }
    Ok(())
}

/// Require exactly one SAE/CCMP RSNE with mandatory PMF on the actual
/// beacon, including replacement templates split at the TIM.
///
/// # Errors
/// No privacy bit, malformed, missing, mixed or duplicate security IEs.
pub fn protected(frame: BeaconTemplate<'_>) -> Result<(), Error> {
    use wireless_ieee80211::security::rsn::Rsn;

    if frame.head()[34] & 0x10 == 0 {
        return Err(Error::Template);
    }
    let mut found = false;
    for element in Elements::new(&frame.head()[36..]).chain(Elements::new(frame.tail())) {
        let element = element.map_err(|_| Error::Template)?;
        match element.id {
            ElementId::Standard(48) => {
                let rsn = Rsn::parse(element.payload).map_err(|_| Error::Template)?;
                if found
                    || !rsn.required()
                    || rsn.group_cipher() != CCMP
                    || !rsn.pairwise_suites().eq([CCMP])
                    || !rsn.akm_suites().eq([SAE])
                    || rsn.management_cipher() != BIP
                {
                    return Err(Error::Template);
                }
                found = true;
            }
            ElementId::Standard(221) if element.payload.starts_with(&[0, 0x50, 0xf2, 1]) => {
                return Err(Error::Template);
            }
            _ => {}
        }
    }
    if !found {
        return Err(Error::Template);
    }
    Ok(())
}

/// Host MLME builds probe and association responses and sends them via
/// `FRAME`.
///
/// Validate the auxiliary IEs wpad supplies for offload-capable
/// drivers. The original host beacon must already carry any beacon IE.
///
/// # Errors
/// Independent template offload, a missing beacon IE or invalid IE stream.
pub fn host_ies(
    beacon: wireless_cfg80211::dispatch::ap::Beacon<'_>,
    frame: BeaconTemplate<'_>,
) -> Result<(), Error> {
    if beacon.probe_response.is_some_and(|bytes| !bytes.is_empty()) {
        return Err(Error::Unsupported);
    }
    for bytes in [beacon.probe_ies, beacon.assoc_ies].into_iter().flatten() {
        for element in Elements::new(bytes) {
            let element = element.map_err(|_| Error::Template)?;
            if !matches!(element.id, ElementId::Standard(70 | 127 | 244)) {
                return Err(Error::Unsupported);
            }
        }
    }
    for element in Elements::new(beacon.ies.unwrap_or_default()) {
        let extra = element.map_err(|_| Error::Template)?;
        let mut elements = Elements::new(&frame.head()[36..]).chain(Elements::new(frame.tail()));
        if !elements.any(|value| value == Ok(extra)) {
            return Err(Error::Unsupported);
        }
    }
    Ok(())
}
