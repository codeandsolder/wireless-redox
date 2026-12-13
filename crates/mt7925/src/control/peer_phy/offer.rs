// SPDX-License-Identifier: GPL-2.0-only
//! The local PHY offer is retained through association response programming.
//! AP capabilities are not copied into a station's transmit advertisement.
use super::{Error, InitialPhy, word};
use crate::profile::{BandProfile, Role, Width};
use wireless_ieee80211::{
    channel::Band,
    element::{ElementId, Elements, write_element},
    phy::capability::{Eht, He, Ht, Vht},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct LocalPhy {
    pub(super) profile: BandProfile,
    pub(super) ht: Option<Ht>,
    pub(super) vht: Option<Vht>,
    pub(super) he: Option<He>,
    pub(super) eht: Option<Eht>,
    pub(super) rates: Option<u16>,
}

impl LocalPhy {
    pub(super) fn new(profile: BandProfile) -> Self {
        Self {
            profile,
            ht: profile.ht(),
            vht: profile.vht(),
            he: profile.he(Role::Station),
            eht: profile.eht(Role::Station),
            rates: None,
        }
    }

    const fn restrict(&mut self, peer: &InitialPhy) {
        self.rates = Some(peer.rates());
        if peer.ht.is_none() {
            self.ht = None;
        }
        if peer.vht.is_none() {
            self.vht = None;
        }
        if peer.he.is_none() {
            self.he = None;
        }
        if peer.eht.is_none() {
            self.eht = None;
        }
    }
}

/// Original connection-local restrictions and accepted request bytes.
#[derive(Clone, Copy, Debug)]
pub struct OfferRequest<'a> {
    /// Actual channel geometry, not the widest band advertisement.
    pub width: Width,
    /// Acknowledged RLM TX and RX spatial-stream counts.
    pub streams: [u8; 2],
    /// Disable HT, VHT, HE, EHT and UHR in bit order.
    pub disabled: u8,
    /// Whether the live 6 GHz channel permits AFC client operation.
    /// Required for 6 GHz, absent for legacy bands.
    pub afc_client: Option<bool>,
    /// Original HT capability and modification mask.
    pub ht: Option<(&'a [u8], &'a [u8])>,
    /// Original VHT capability and modification mask.
    pub vht: Option<(&'a [u8], &'a [u8])>,
}

fn ht_override(own: &mut Ht, value: &[u8], mask: &[u8]) -> Result<(), Error> {
    if value.len() != 26 || mask.len() != 26 {
        return Err(Error::Geometry);
    }
    let cap = word(value)?;
    let bits = word(mask)?;
    // Linux permits disabling width, GI, LDPC and AMSDU. Never enable
    // unsupported hardware features or increase a numeric capability.
    own.cap &= !(bits & !cap & 0x0863);
    if bits & 0x4000 != 0 && cap & 0x4000 != 0 {
        own.cap |= 0x4000; // 40 MHz intolerant is a restriction.
        own.cap &= !0x42;
    }
    if bits & 0x0300 != 0 {
        let requested = (cap >> 8) & 3;
        let actual = (own.cap >> 8) & 3;
        own.cap = (own.cap & !0x0300) | (actual.min(requested) << 8);
    }
    if bits & 0x0080 != 0 && cap & 0x0080 == 0 {
        own.cap &= !0x0080;
    }
    for (index, mcs) in own.mcs[..10].iter_mut().enumerate() {
        *mcs &= value[index + 3] | !mask[index + 3];
    }
    if mask[2] & 3 != 0 {
        own.factor = own.factor.min(value[2] & 3);
    }
    if mask[2] & 0x1c != 0 {
        own.density = own.density.max((value[2] >> 2) & 7);
    }
    Ok(())
}

fn vht_override(own: &mut Vht, value: &[u8], mask: &[u8]) -> Result<(), Error> {
    let v: &[u8; 12] = value.try_into().map_err(|_| Error::Geometry)?;
    let m: &[u8; 12] = mask.try_into().map_err(|_| Error::Geometry)?;
    let cap = u32::from_le_bytes([v[0], v[1], v[2], v[3]]);
    let bits = u32::from_le_bytes([m[0], m[1], m[2], m[3]]);
    own.cap &= !(bits & !cap & 0x3000_18f0);
    if bits & 0x0380_0000 != 0 {
        let exponent = ((own.cap >> 23) & 7).min((cap >> 23) & 7);
        own.cap = (own.cap & !0x0380_0000) | (exponent << 23);
    }
    for offset in [0, 4] {
        let original = word(&own.mcs[offset..])?;
        let requested = word(&value[4 + offset..])?;
        let mask = word(&mask[4 + offset..])?;
        let mut map = 0u16;
        for shift in (0..16).step_by(2) {
            let old = (original >> shift) & 3;
            let new = (requested >> shift) & 3;
            let selected = if (mask >> shift) & 3 != 0 {
                if old == 3 || new == 3 {
                    3
                } else {
                    old.min(new)
                }
            } else {
                old
            };
            map |= selected << shift;
        }
        own.mcs[offset..offset + 2].copy_from_slice(&map.to_le_bytes());
    }
    Ok(())
}

/// Exact station advertisement used for one association exchange. The
/// same local maps qualify the later AP response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AssociationOffer {
    local: LocalPhy,
    selected: InitialPhy,
    connectivity: Option<u8>,
    width: Width,
}

impl AssociationOffer {
    /// Derive the offer against the actual selected BSS and boot profile.
    /// # Errors
    /// Invalid overrides, unsupported mandatory PHY or unusable rates.
    #[inline(never)]
    pub fn select(
        profile: BandProfile,
        request: OfferRequest<'_>,
        ap_ies: &[u8],
    ) -> Result<Self, Error> {
        let mut disabled = request.disabled;
        if let Some((value, mask)) = request.ht {
            if value.len() != 26 || mask.len() != 26 {
                return Err(Error::Geometry);
            }
            let no_ht40 = profile.ht().is_some()
                && ((mask[0] & 2 != 0 && value[0] & 2 == 0)
                    || (mask[1] & 0x40 != 0 && value[1] & 0x40 != 0));
            if no_ht40 {
                if request.width > Width::Mhz20 {
                    return Err(Error::Geometry);
                }
                if profile.band() == Band::Ghz5 {
                    disabled |= 1 << 1;
                }
            }
        }
        let profile = profile
            .connection(request.width, disabled, request.streams)
            .map_err(|_| Error::Geometry)?;
        let mut local = LocalPhy::new(profile);
        if let Some(eht) = &mut local.eht
            && request.width < Width::Mhz80
        {
            eht.phy[6] &= !0x10; // no 80 MHz MCS15 on this connection
        }
        if let Some((value, mask)) = request.ht {
            if value.len() != 26 || mask.len() != 26 {
                return Err(Error::Geometry);
            }
            if let Some(ht) = &mut local.ht {
                ht_override(ht, value, mask)?;
            }
        }
        if let Some((value, mask)) = request.vht {
            if value.len() != 12 || mask.len() != 12 {
                return Err(Error::Geometry);
            }
            if let Some(vht) = &mut local.vht {
                vht_override(vht, value, mask)?;
            }
        }
        let selected = InitialPhy::from_local(&local, ap_ies)?;
        if !selected.supports_width(request.width) {
            return Err(Error::Geometry);
        }
        local.restrict(&selected);
        let connectivity = match (profile.band(), request.afc_client) {
            (Band::Ghz6, Some(afc)) => Some(7 | (u8::from(afc) << 3)),
            (Band::Ghz6, None) | (_, Some(_)) => return Err(Error::Geometry),
            (_, None) => None,
        };
        Ok(Self {
            local,
            selected,
            connectivity,
            width: request.width,
        })
    }

    /// Program the accepted peer against the exact advertised local
    /// capabilities, rather than renegotiating from the full hardware.
    /// # Errors
    /// Invalid or incompatible association response.
    pub fn response(&self, ies: &[u8]) -> Result<InitialPhy, Error> {
        let peer = InitialPhy::from_local(&self.local, ies)?;
        if !peer.supports_width(self.width) {
            return Err(Error::Geometry);
        }
        Ok(peer)
    }

    /// Check that the retained offer still fits the live policy without
    /// changing the original on-air capability bytes.
    #[must_use = "the retained offer must satisfy current RF policy"]
    pub fn permitted(&self, width: Width, disabled: u8, afc_client: Option<bool>) -> bool {
        let ceiling = disabled.trailing_zeros().min(4);
        let allowed = ((1u8 << ceiling) - 1) << 4;
        width == self.width
            && self.selected.peer().modes & 0xf0 & !allowed == 0
            && matches!(
                (self.connectivity, afc_client),
                (Some(7), Some(_)) | (Some(15), Some(true)) | (None, None)
            )
    }

    /// Initial negotiated peer modes and rate set.
    #[must_use = "the negotiated peer configuration must be preserved"]
    pub const fn selected(&self) -> &InitialPhy {
        &self.selected
    }

    /// Encode original station capability and rate IEs and retain the
    /// caller's extra information elements in protocol order.
    /// # Errors
    /// Invalid, duplicate generated or oversized elements.
    #[inline(never)]
    pub fn write_ies<'a>(
        &self,
        ssid: &[u8],
        extra: &[u8],
        output: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        if ssid.len() > 32 {
            return Err(Error::Geometry);
        }
        let mut writer = Writer { output, len: 0 };
        let mut extra = Elements::new(extra).peekable();
        writer.ie(ElementId::Standard(0), ssid)?;
        self.write_rates(&mut writer)?;
        // Before HT: security, QoS, power/channel and other legacy IEs.
        writer.extra(&mut extra, Phase::BeforeHt)?;
        self.write_ht_vht(&mut writer, &mut extra)?;
        self.write_he_eht(&mut writer, &mut extra)?;
        if self.selected.qos() {
            writer.ie(ElementId::Standard(221), &[0, 0x50, 0xf2, 2, 0, 1, 0])?;
        }
        writer.extra(&mut extra, Phase::Tail)?;
        Ok(&writer.output[..writer.len])
    }

    fn write_rates(&self, writer: &mut Writer<'_>) -> Result<(), Error> {
        let mut rates = [0; 12];
        let mut count = 0;
        for (index, rate) in self.local.profile.rates().iter().enumerate() {
            if self.selected.rates() & (1 << index) != 0 {
                rates[count] = u8::try_from(rate.bitrate / 5).map_err(|_| Error::Geometry)?;
                count += 1;
            }
        }
        if count == 0 {
            return Err(Error::Geometry);
        }
        writer.ie(ElementId::Standard(1), &rates[..count.min(8)])?;
        if count > 8 {
            writer.ie(ElementId::Standard(50), &rates[8..count])?;
        }
        Ok(())
    }

    fn write_ht_vht(&self, writer: &mut Writer<'_>, extra: &mut Extra<'_>) -> Result<(), Error> {
        if let Some(ht) = self.local.ht {
            let mut bytes = [0; 26];
            // No power-save/SMPS owner yet: advertise SMPS disabled.
            bytes[..2].copy_from_slice(&((ht.cap & !0xc) | 0xc).to_le_bytes());
            bytes[2] = ht.factor | (ht.density << 2);
            bytes[3..19].copy_from_slice(&ht.mcs);
            writer.ie(ElementId::Standard(45), &bytes)?;
        }
        writer.extra(extra, Phase::BeforeVht)?;
        if let Some(vht) = self.local.vht {
            let mut bytes = [0; 12];
            bytes[..4].copy_from_slice(&vht.cap.to_le_bytes());
            bytes[4..].copy_from_slice(&vht.mcs);
            writer.ie(ElementId::Standard(191), &bytes)?;
        }
        Ok(())
    }

    fn write_he_eht(&self, writer: &mut Writer<'_>, extra: &mut Extra<'_>) -> Result<(), Error> {
        writer.extra(extra, Phase::BeforeHe)?;
        if let Some(he) = self.local.he {
            let maps =
                4 + 4 * usize::from(he.phy[0] & 8 != 0) + 4 * usize::from(he.phy[0] & 16 != 0);
            let ppe = if he.phy[6] & 0x80 != 0 {
                (7 + 6
                    * (usize::from(he.ppe[0] & 7) + 1)
                    * (he.ppe[0] & 0x78).count_ones() as usize)
                    .div_ceil(8)
            } else {
                0
            };
            let mut bytes = [0; 54];
            bytes[..6].copy_from_slice(&he.mac);
            bytes[6..17].copy_from_slice(&he.phy);
            bytes[17..17 + maps].copy_from_slice(&he.mcs[..maps]);
            bytes[17 + maps..17 + maps + ppe].copy_from_slice(&he.ppe[..ppe]);
            writer.ie(ElementId::Extension(35), &bytes[..17 + maps + ppe])?;
            if self.local.profile.band() == Band::Ghz6 {
                writer.ie(ElementId::Extension(59), &he.six_ghz)?;
            }
        }
        writer.extra(extra, Phase::BeforeReg)?;
        if let Some(connectivity) = self.connectivity {
            writer.ie(ElementId::Extension(137), &[connectivity])?;
        }
        if let Some(eht) = self.local.eht {
            let maps = match self.local.profile.he_width() {
                Width::Mhz20 => 4,
                Width::Mhz40 | Width::Mhz80 => 3,
                Width::Mhz160 => 6,
            };
            let mut bytes = [0; 17];
            bytes[..2].copy_from_slice(&eht.mac);
            bytes[2..11].copy_from_slice(&eht.phy);
            bytes[11..11 + maps].copy_from_slice(&eht.mcs[..maps]);
            writer.ie(ElementId::Extension(108), &bytes[..11 + maps])?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Phase {
    BeforeHt,
    BeforeVht,
    BeforeHe,
    BeforeReg,
    Tail,
}

impl Phase {
    const fn of(id: ElementId) -> Self {
        match id {
            ElementId::Standard(33 | 36 | 46 | 48 | 54 | 55 | 57 | 59 | 70) => Self::BeforeHt,
            ElementId::Standard(72 | 89 | 94 | 107 | 127) => Self::BeforeVht,
            ElementId::Standard(199) | ElementId::Extension(3..=6 | 12 | 14) => Self::BeforeHe,
            ElementId::Extension(32 | 136) => Self::BeforeReg,
            _ => Self::Tail,
        }
    }
}

struct Writer<'a> {
    output: &'a mut [u8],
    len: usize,
}

impl Writer<'_> {
    fn ie(&mut self, id: ElementId, body: &[u8]) -> Result<(), Error> {
        let output = self.output.get_mut(self.len..).ok_or(Error::Storage)?;
        self.len += write_element(id, body, output)
            .map_err(|_| Error::Storage)?
            .len();
        Ok(())
    }

    fn extra(&mut self, extra: &mut Extra<'_>, phase: Phase) -> Result<(), Error> {
        let mut continuation = false;
        let mut ric = false;
        while let Some(element) = extra.peek() {
            let element = element.as_ref().map_err(|_| Error::Records)?;
            if matches!(
                element.id,
                ElementId::Standard(0 | 1 | 45 | 50 | 191)
                    | ElementId::Extension(35 | 59 | 108 | 137)
            ) || (element.id == ElementId::Standard(221)
                && element.payload.starts_with(&[0, 0x50, 0xf2, 2]))
            {
                return Err(Error::Records);
            }
            if ric
                && matches!(
                    element.id,
                    ElementId::Standard(59 | 72 | 89 | 94 | 107 | 127 | 199)
                )
            {
                ric = false;
            }
            let fragment = element.id == ElementId::Standard(242);
            if fragment && !continuation {
                return Err(Error::Records);
            }
            if !fragment && !ric && Phase::of(element.id) > phase {
                break;
            }
            ric |= phase == Phase::BeforeHt && element.id == ElementId::Standard(57);
            continuation = element.payload.len()
                + usize::from(matches!(element.id, ElementId::Extension(_)))
                == 255;
            self.ie(element.id, element.payload)?;
            let _ = extra.next();
        }
        Ok(())
    }
}

type Extra<'a> = core::iter::Peekable<Elements<'a>>;
