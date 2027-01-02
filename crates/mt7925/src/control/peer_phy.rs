// SPDX-License-Identifier: GPL-2.0-only
//! Convert the selected AP's capability IEs and the boot-derived local
//! station profile into Connac3 peer records. The AP's directional MCS
//! maps are intersected with the opposite local direction.
use super::{Bandwidth, ChannelContext, Eht, Error, He, MpduSize, PeerPhy, Sta, Vht};
use crate::profile::{BandProfile, Width};
mod offer;
use offer::LocalPhy;
pub use offer::{AssociationOffer, OfferRequest};
use wireless_ieee80211::{
    channel::Band,
    element::{ElementId, Elements},
};

/// Qualified capabilities for the selected infrastructure AP.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InitialPhy {
    pub(super) peer: PeerPhy,
    pub(super) modes: [u8; 2],
    pub(super) rates: u16,
    pub(super) qos: bool,
    ht: Option<(u16, [u8; 10])>,
    vht: Option<Vht>,
    he: Option<He>,
    six: Option<u16>,
    eht: Option<Eht>,
}

fn word(bytes: &[u8]) -> Result<u16, Error> {
    Ok(u16::from_le_bytes(
        bytes
            .get(..2)
            .ok_or(Error::Geometry)?
            .try_into()
            .map_err(|_| Error::Geometry)?,
    ))
}

const fn singleton<'a>(slot: &mut Option<&'a [u8]>, bytes: &'a [u8]) -> Result<(), Error> {
    if slot.replace(bytes).is_some() {
        return Err(Error::Records);
    }
    Ok(())
}

#[derive(Default)]
struct Ap<'a> {
    supported: Option<&'a [u8]>,
    extended: Option<&'a [u8]>,
    ht: Option<&'a [u8]>,
    vht: Option<&'a [u8]>,
    he: Option<&'a [u8]>,
    six: Option<&'a [u8]>,
    eht: Option<&'a [u8]>,
    qos: bool,
}

impl<'a> Ap<'a> {
    fn parse(ies: &'a [u8]) -> Result<Self, Error> {
        let mut ap = Self::default();
        for ie in Elements::new(ies) {
            let ie = ie.map_err(|_| Error::Records)?;
            match ie.id {
                ElementId::Standard(1) => singleton(&mut ap.supported, ie.payload)?,
                ElementId::Standard(50) => singleton(&mut ap.extended, ie.payload)?,
                ElementId::Standard(45) => singleton(&mut ap.ht, ie.payload)?,
                ElementId::Standard(191) => singleton(&mut ap.vht, ie.payload)?,
                ElementId::Extension(35) => singleton(&mut ap.he, ie.payload)?,
                ElementId::Extension(59) => singleton(&mut ap.six, ie.payload)?,
                ElementId::Extension(108) => singleton(&mut ap.eht, ie.payload)?,
                ElementId::Standard(12) if ie.payload.len() == 18 => ap.qos = true,
                ElementId::Standard(221)
                    if ie.payload.starts_with(&[0, 0x50, 0xf2, 2])
                        && matches!(ie.payload, [_, _, _, _, 0, 1, _] | [_, _, _, _, 1, 1, ..])
                        && (ie.payload[4] == 0 || ie.payload.len() == 24) =>
                {
                    ap.qos = true;
                }
                _ => {}
            }
        }
        Ok(ap)
    }

    fn rates(&self, local: BandProfile, modes: u8) -> Result<(u16, u16), Error> {
        let mut rates = 0u16;
        let mut basic = 0u16;
        if self.supported.is_some_and(|r| r.is_empty() || r.len() > 8)
            || self.extended.is_some_and(<[u8]>::is_empty)
        {
            return Err(Error::Geometry);
        }
        for byte in [self.supported, self.extended]
            .into_iter()
            .flatten()
            .flatten()
        {
            let code = byte & 0x7f;
            let mandatory = byte & 0x80 != 0;
            if let Some(index) = local
                .rates()
                .iter()
                .position(|rate| rate.bitrate == u16::from(code) * 5)
            {
                rates |= 1 << index;
                if mandatory {
                    basic |= 1 << index;
                }
            } else if mandatory {
                // PHY membership selectors are not rates. SAE H2E is
                // handled by the original security/authentication owner.
                let supported = match code {
                    127 => modes & 0x10 != 0,
                    126 => modes & 0x20 != 0,
                    123 => true,
                    122 => modes & 0x40 != 0,
                    121 => modes & 0x80 != 0,
                    _ => false,
                };
                if !supported {
                    return Err(Error::Geometry);
                }
            }
        }
        if local.band() == Band::Ghz6 {
            // Connac3's legacy rate bookkeeping on 6 GHz does not
            // authorize legacy waveforms (the RF permit requires HE).
            // A 6 GHz AP need not advertise Supported Rates.
            return Ok((0xff, 0x15));
        }
        if rates == 0 {
            return Err(Error::Geometry);
        }
        if basic == 0 {
            // mac80211 uses the lowest supported rate when the AP marks
            // none as basic, rather than inventing unsupported rates.
            basic = 1 << rates.trailing_zeros();
        }
        Ok((rates, basic))
    }
}

fn mcs_map(peer: u16, local: u16) -> u16 {
    let mut result = 0;
    for shift in (0..16).step_by(2) {
        let (p, l) = ((peer >> shift) & 3, (local >> shift) & 3);
        result |= (if p == 3 || l == 3 { 3 } else { p.min(l) }) << shift;
    }
    result
}

struct Ht {
    capability: u16,
    mcs: [u8; 10],
    exponent: u8,
    density: u8,
}

fn ht(local: &LocalPhy, bytes: &[u8]) -> Result<Option<Ht>, Error> {
    if bytes.len() != 26 {
        return Err(Error::Geometry);
    }
    let Some(own) = local.ht else {
        return Ok(None);
    };
    let mut cap = word(bytes)?;
    cap &= own.cap | !0x1073;
    if own.cap & 0x80 == 0 {
        cap &= !0x300;
    }
    if own.cap & 0x300 == 0 {
        cap &= !0x80;
    }
    let mcs = core::array::from_fn(|i| bytes[3 + i] & own.mcs[i]);
    if mcs == [0; 10] {
        return Ok(None);
    }
    Ok(Some(Ht {
        capability: cap,
        mcs,
        exponent: bytes[2] & 3,
        density: (bytes[2] >> 2) & 7,
    }))
}

fn vht(local: &LocalPhy, bytes: &[u8]) -> Result<Option<Vht>, Error> {
    if bytes.len() != 12 {
        return Err(Error::Geometry);
    }
    let Some(own) = local.vht else {
        return Ok(None);
    };
    let peer = u32::from_le_bytes(bytes[..4].try_into().map_err(|_| Error::Geometry)?);
    let mut cap = peer & 0x3fe0_0010;
    cap |= (peer & 3).min(own.cap & 3);
    if own.cap & 0xc == 4 {
        cap |= if matches!(peer & 0xc, 4 | 8) { 4 } else { 0 };
    } else if own.cap & 0xc == 8 {
        cap |= peer & 0xc;
    }
    cap |= peer & own.cap & 0x60;
    // Beamformer/beamformee and STBC are directional.
    for (enabled, advertised) in [
        (0x1000, 0x0007_0800),
        (0x0800, 0x0000_f000),
        (0x0010_0000, 0x0008_0000),
        (0x0008_0000, 0x0010_0000),
        (0x80, 0x700),
        (0x700, 0x80),
    ] {
        if own.cap & enabled != 0 {
            cap |= peer & advertised;
        }
    }
    let receive = mcs_map(word(&bytes[4..])?, word(&own.mcs[4..])?);
    let transmit = mcs_map(word(&bytes[8..])?, word(&own.mcs)?);
    Ok((receive != 0xffff && transmit != 0xffff).then_some(Vht {
        capability: cap,
        receive,
        transmit,
    }))
}

fn he(local: &LocalPhy, bytes: &[u8]) -> Result<Option<He>, Error> {
    let mac: [u8; 6] = bytes
        .get(..6)
        .ok_or(Error::Geometry)?
        .try_into()
        .map_err(|_| Error::Geometry)?;
    let mut phy: [u8; 11] = bytes
        .get(6..17)
        .ok_or(Error::Geometry)?
        .try_into()
        .map_err(|_| Error::Geometry)?;
    let widths = phy[0];
    let length = 21 + 4 * usize::from(widths & 8 != 0) + 4 * usize::from(widths & 16 != 0);
    if bytes.len() < length {
        return Err(Error::Geometry);
    }
    let ppe = if phy[6] & 0x80 != 0 {
        let header = *bytes.get(length).ok_or(Error::Geometry)?;
        (7 + 6 * (usize::from(header & 7) + 1) * (header & 0x78).count_ones() as usize).div_ceil(8)
    } else {
        0
    };
    if bytes.len() != length + ppe {
        return Err(Error::Geometry);
    }
    let Some(own) = local.he else {
        return Ok(None);
    };
    let mcs80 = mcs_map(word(&bytes[17..])?, word(&own.mcs[2..])?);
    let transmit = mcs_map(word(&bytes[19..])?, word(&own.mcs)?);
    if mcs80 == 0xffff || transmit == 0xffff {
        return Ok(None);
    }
    let mcs160 = if widths & own.phy[0] & 8 != 0 {
        let map = mcs_map(word(&bytes[21..])?, word(&own.mcs[6..])?);
        (map != 0xffff && mcs_map(word(&bytes[23..])?, word(&own.mcs[4..])?) != 0xffff)
            .then_some(map)
    } else {
        None
    };
    phy[0] &= own.phy[0] | !0x1e;
    if mcs160.is_none() {
        phy[0] &= !8;
    }
    // Current boot-derived inventory does not expose noncontiguous 80+80.
    phy[0] &= !16;
    Ok(Some(He {
        mac,
        phy,
        mcs80,
        mcs160,
        mcs80p80: None,
        packet_extension: 2,
    }))
}

fn nss(peer: u8, local: u8) -> u8 {
    (peer & 15).min(local >> 4) | ((peer >> 4).min(local & 15) << 4)
}

fn eht(
    local: &LocalPhy,
    he_width: u8,
    bytes: &[u8],
    negotiated_he: He,
) -> Result<Option<Eht>, Error> {
    let mac = bytes
        .get(..2)
        .ok_or(Error::Geometry)?
        .try_into()
        .map_err(|_| Error::Geometry)?;
    let mut phy: [u8; 9] = bytes
        .get(2..11)
        .ok_or(Error::Geometry)?
        .try_into()
        .map_err(|_| Error::Geometry)?;
    let wide = he_width & 8 != 0 && he_width & 2 == 0;
    let ultra = phy[0] & 2 != 0 && he_width & 2 == 0;
    let length = 14 + 3 * usize::from(wide) + 3 * usize::from(ultra);
    if bytes.len() < length {
        return Err(Error::Geometry);
    }
    let ppe = if phy[5] & 8 != 0 {
        let header = word(&bytes[length..])?;
        (9 + 6 * (usize::from(header & 15) + 1) * (header & 0x1f0).count_ones() as usize)
            .div_ceil(8)
    } else {
        0
    };
    if bytes.len() != length + ppe
        || bytes[11..length]
            .iter()
            .any(|byte| byte & 15 > 8 || byte >> 4 > 8)
    {
        return Err(Error::Geometry);
    }
    let Some(own) = local.eht else {
        return Ok(None);
    };
    let local20 = local.profile.he_width() == Width::Mhz20;
    let narrow = negotiated_he.phy[0] & 6 == 0;
    let local_first = if local20 {
        [
            (own.mcs[0] & 15).min(own.mcs[1] & 15) | ((own.mcs[0] >> 4).min(own.mcs[1] >> 4) << 4),
            own.mcs[2],
            own.mcs[3],
        ]
    } else {
        [own.mcs[0], own.mcs[1], own.mcs[2]]
    };
    let mcs80 = core::array::from_fn(|i| nss(bytes[11 + i], local_first[i]));
    if mcs80[0].trailing_zeros() >= 4 || mcs80[0] >> 4 == 0 {
        return Ok(None);
    }
    let mcs20 = narrow.then(|| {
        if local20 {
            [
                nss(bytes[11], own.mcs[0]),
                nss(bytes[11], own.mcs[1]),
                mcs80[1],
                mcs80[2],
            ]
        } else {
            [mcs80[0], mcs80[0], mcs80[1], mcs80[2]]
        }
    });
    let mcs160 = if wide && negotiated_he.mcs160.is_some() {
        let map: [u8; 3] = core::array::from_fn(|i| nss(bytes[14 + i], own.mcs[3 + i]));
        (map[0] & 15 != 0 && map[0] >> 4 != 0).then_some(map)
    } else {
        None
    };
    // MT7925 is a 160 MHz device. Never carry the AP's 320 MHz bit or map.
    phy[0] &= !2;
    Ok(Some(Eht {
        mac,
        phy,
        mcs20,
        mcs80,
        mcs160,
        mcs320: None,
    }))
}

impl InitialPhy {
    /// Resolve actual supported rates and peer capabilities from the
    /// selected AP's IEs, intersecting the boot-qualified station profile.
    /// # Errors
    /// Malformed or duplicate capabilities, unsupported mandatory PHY,
    /// or no common usable modulation.
    #[inline(never)]
    pub fn from_bss(local: BandProfile, ies: &[u8]) -> Result<Self, Error> {
        Self::from_local(&LocalPhy::new(local), ies)
    }

    #[inline(never)]
    fn from_local(local: &LocalPhy, ies: &[u8]) -> Result<Self, Error> {
        let ap = Ap::parse(ies)?;
        let band = local.profile.band();
        let ht = ap.ht.map(|b| ht(local, b)).transpose()?.flatten();
        let vht = ap
            .vht
            .map(|b| vht(local, b))
            .transpose()?
            .flatten()
            .filter(|_| ht.is_some());
        let he = ap.he.map(|b| he(local, b)).transpose()?.flatten();
        let six = ap
            .six
            .map(|bytes| {
                if bytes.len() == 2 {
                    word(bytes)
                } else {
                    Err(Error::Geometry)
                }
            })
            .transpose()?;
        let six = if band == Band::Ghz6 {
            if he.is_none() {
                return Err(Error::Geometry);
            }
            Some(six.filter(|cap| *cap != 0).ok_or(Error::Geometry)?)
        } else {
            None
        };
        let eht = match (ap.eht, ap.he, he) {
            (Some(bytes), Some(raw), Some(negotiated)) => eht(local, raw[6], bytes, negotiated)?,
            _ => None,
        };
        let (mut peer_modes, mut modes) = match band {
            Band::Ghz2 => (3, [6, 0]),
            Band::Ghz5 => (8, [1, 0]),
            Band::Ghz6 => (8, [0xb1, 1]),
            _ => return Err(Error::Geometry),
        };
        let (mut exponent, mut density) = (0, 0);
        if let Some(ref ht) = ht {
            peer_modes |= 0x10;
            modes[0] |= if band == Band::Ghz2 { 8 } else { 16 };
            exponent = ht.exponent;
            density = ht.density;
        }
        if let Some(vht) = vht {
            peer_modes |= 0x20;
            modes[0] |= 0x20;
            exponent = exponent.max(((vht.capability >> 23) & 7) as u8);
        }
        if he.is_some() {
            peer_modes |= 0x40;
            modes[0] |= if band == Band::Ghz2 { 0x40 } else { 0x80 };
        }
        if let Some(six) = six {
            exponent = ((six >> 3) & 7) as u8;
            density = (six & 7) as u8;
        }
        if eht.is_some() {
            peer_modes |= 0x80;
            modes[1] |= match band {
                Band::Ghz2 => 2,
                Band::Ghz5 => 4,
                _ => 8,
            };
        }
        let (mut rates, basic_rates) = ap.rates(local.profile, peer_modes)?;
        if let Some(offered) = local.rates {
            if basic_rates & !offered != 0 {
                return Err(Error::Geometry);
            }
            rates &= offered;
            if rates == 0 {
                return Err(Error::Geometry);
            }
        }
        Ok(Self {
            peer: PeerPhy {
                band,
                modes: peer_modes,
                basic_rates,
                ampdu_exponent: exponent,
                ampdu_density: density,
            },
            modes,
            rates,
            qos: ap.qos || peer_modes & 0xf0 != 0,
            ht: ht.map(|ht| (ht.capability, ht.mcs)),
            vht,
            he,
            six,
            eht,
        })
    }

    /// Whether the mutually qualified peer PHY supports the chosen
    /// contiguous operating width.
    #[must_use = "do not tune wider than the mutually supported PHY"]
    pub fn supports_width(&self, width: Width) -> bool {
        match width {
            Width::Mhz20 => true,
            Width::Mhz40 => {
                self.ht.is_some_and(|(cap, _)| cap & 2 != 0)
                    || self.vht.is_some()
                    || self.he.is_some_and(|he| he.phy[0] & 6 != 0)
            }
            Width::Mhz80 => self.vht.is_some() || self.he.is_some_and(|he| he.phy[0] & 4 != 0),
            Width::Mhz160 => {
                self.vht.is_some_and(|vht| vht.capability & 0xc != 0)
                    || self.he.is_some_and(|he| he.mcs160.is_some())
            }
        }
    }

    // STA_REC_STATE v2 uses the actual peer RX stream count, unlike the
    // zero-based NSS field in an over-the-air operating mode notification.
    pub(super) fn vht_opmode(&self, channel: ChannelContext) -> Result<Option<u8>, Error> {
        let Some(vht) = self.vht else {
            return Ok(None);
        };
        let width = match channel.width {
            Bandwidth::Mhz20 => 0,
            Bandwidth::Mhz40 => 1,
            Bandwidth::Mhz80 => 2,
            Bandwidth::Mhz160 | Bandwidth::Mhz80P80 => 3,
            _ => return Err(Error::Geometry),
        };
        // The receive map is already intersected with our transmit map.
        let streams = (1..=channel.streams[0].min(8))
            .rev()
            .find(|&n| (vht.receive >> (2 * (n - 1))) & 3 != 3)
            .ok_or(Error::Geometry)?;
        Ok(Some((streams << 4) | width))
    }

    /// The actual qualified peer modes and basic-rate set.
    #[must_use = "the qualified peer capabilities constrain transmission"]
    pub const fn peer(self) -> PeerPhy {
        self.peer
    }

    /// Supported legacy rates, in the local band's rate inventory.
    #[must_use = "the supported rate mask constrains transmission"]
    pub const fn rates(self) -> u16 {
        self.rates
    }

    /// BSS PHY flags.
    #[must_use = "the BSS PHY flags constrain configuration"]
    pub const fn modes(self) -> [u8; 2] {
        self.modes
    }

    /// Whether this AP supports `QoS`.
    #[must_use = "peer QoS capability constrains framing"]
    pub const fn qos(self) -> bool {
        self.qos
    }

    /// Recipient BA limits of the mutually negotiated PHY. Connac3
    /// supports normal immediate BA and A-MSDU within A-MPDU. Its
    /// receiver window ceiling is 1024 for EHT, 256 for HE, 64 for
    /// HT/VHT; the negotiated intersection, not the boot maximum,
    /// determines the effective per-peer limit.
    #[must_use = "negotiate only actual receiver capabilities"]
    pub const fn receive_ba(&self, admit: bool) -> wireless_mac80211::rx_ba::Capabilities {
        let (mode, window) = self.aggregation();
        wireless_mac80211::rx_ba::Capabilities {
            mode,
            max_window: window,
            admit,
            delayed_policy: false,
            encoding: wireless_ieee80211::block_ack::Encoding::Normal,
            receive_amsdu: mode.is_some(),
        }
    }

    /// Originator limits for the negotiated PHY. MT7925 packs MPDUs in
    /// firmware after the host negotiates and programs a BA agreement.
    /// Only offer A-MSDU when the station record includes a size limit.
    #[must_use = "only negotiate aggregation with a capable QoS peer"]
    pub fn transmit_ba(&self) -> Option<wireless_mac80211::tx_ba::Capabilities> {
        use wireless_mac80211::tx_ba::{Capabilities, Owner};
        let (mode, max_subframes) = self.aggregation();
        self.qos.then_some(Capabilities {
            owner: Owner::Host,
            mode: mode?,
            max_subframes,
            strict: true,
            amsdu: self.amsdu_size().is_some(),
            encoding: wireless_ieee80211::block_ack::Encoding::Normal,
        })
    }

    // The limit moves between capability elements by band. The firmware
    // uses the VHT size classes even for HT's 3839/7935-byte A-MSDU limits.
    fn amsdu_size(&self) -> Option<MpduSize> {
        let class = match (self.peer.band, &self.eht, &self.vht) {
            (Band::Ghz2, Some(eht), _) => eht.mac[0] >> 6,
            (Band::Ghz6, ..) => ((self.six? >> 6) & 3) as u8,
            (Band::Ghz5, _, Some(vht)) => (vht.capability & 3) as u8,
            (Band::Ghz2 | Band::Ghz5, ..) => u8::from(self.ht?.0 & 0x0800 != 0),
            _ => return None,
        };
        match class {
            0 => Some(MpduSize::Bytes3895),
            1 => Some(MpduSize::Bytes7991),
            2 => Some(MpduSize::Bytes11454),
            _ => None,
        }
    }

    const fn aggregation(
        &self,
    ) -> (
        Option<wireless_mac80211::rx_ba::AggregationMode>,
        core::num::NonZeroU16,
    ) {
        use core::num::NonZeroU16;
        use wireless_mac80211::rx_ba::AggregationMode as Mode;
        if self.eht.is_some() {
            (Some(Mode::Eht), NonZeroU16::MIN.saturating_add(1023))
        } else if self.he.is_some() {
            (Some(Mode::He), NonZeroU16::MIN.saturating_add(255))
        } else if self.ht.is_some() || self.vht.is_some() {
            (Some(Mode::HtOrS1g), NonZeroU16::MIN.saturating_add(63))
        } else {
            (None, NonZeroU16::MIN)
        }
    }

    /// Encode the qualified capability records, never advertising an
    /// advanced mode without its matching negotiated record.
    /// # Errors
    /// Insufficient output or incompatible station record.
    #[inline(never)]
    pub fn encode(self, sta: &mut Sta<'_>) -> Result<(), Error> {
        sta.phy(self.peer)?;
        if let Some((cap, _)) = self.ht {
            sta.ht(cap)?;
        }
        if let Some(vht) = self.vht.or_else(|| self.six.map(|_| Vht::default())) {
            sta.vht(vht)?;
        }
        if let Some(size) = self.amsdu_size() {
            sta.amsdu(Some(size))?;
        }
        if let Some(he) = self.he {
            sta.he(he)?;
        }
        if let Some(six) = self.six {
            sta.he_6ghz(six)?;
        }
        if let Some(eht) = self.eht {
            sta.eht(eht)?;
        }
        sta.rates(self.peer.band, self.rates, self.ht.map(|(_, mcs)| mcs))
    }
}
