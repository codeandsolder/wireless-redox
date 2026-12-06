// SPDX-License-Identifier: GPL-2.0-only
//! IEEE 802.11 HE Spatial Reuse Parameter Set and Linux HE_OBSS_PD UAPI.
//! Decoding an advertisement does not qualify its contents for transmission.
use super::Error;
use crate::nl80211::{decoder::Request, uapi as u};

const ELEMENT_ID: u8 = 255;
const EXT_ID: u8 = 39;
const OFFSET_PRESENT: u8 = 4;
const SRG_PRESENT: u8 = 8;

/// Original SR Control octet, retaining reserved bits for exact wire round trips.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Control(u8);

impl Control {
    /// Preserve the original wire octet.
    #[must_use = "retain the original SR control field"]
    pub const fn from_wire(raw: u8) -> Self {
        Self(raw)
    }
    /// Exact octet, including reserved bits.
    #[must_use = "encode the original control field"]
    pub const fn wire(self) -> u8 {
        self.0
    }
    /// AP disallows parametrized spatial reuse.
    #[must_use = "honor the advertised PSR constraint"]
    pub const fn psr_disallowed(self) -> bool {
        self.0 & 1 != 0
    }
    /// AP disallows non-SRG OBSS PD spatial reuse.
    #[must_use = "honor the advertised non-SRG constraint"]
    pub const fn non_srg_disallowed(self) -> bool {
        self.0 & 2 != 0
    }
    /// HE-SIG-A spatial reuse value 15 is allowed.
    #[must_use = "retain the advertised HE-SIG-A constraint"]
    pub const fn value15_allowed(self) -> bool {
        self.0 & 16 != 0
    }
    /// Reserved bits are preserved for diagnostics, never used to enable SR.
    #[must_use = "reject unqualified future control semantics"]
    pub const fn reserved(self) -> u8 {
        self.0 & !31
    }
    /// Number of octets after the extension ID, including SR Control.
    #[must_use = "validate the complete optional-field extent"]
    pub const fn body_len(self) -> usize {
        1 + (self.0 & OFFSET_PRESENT != 0) as usize + 18 * (self.0 & SRG_PRESENT != 0) as usize
    }
}

/// SRG fields; bit n denotes color/partial-BSSID value n, in little-endian wire order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Srg {
    /// Minimum offset relative to -82 dBm, in dB.
    pub min_offset: u8,
    /// Maximum offset relative to -82 dBm, in dB.
    pub max_offset: u8,
    /// Color membership bitmap.
    pub colors: u64,
    /// Partial BSSID membership bitmap.
    pub partial_bssids: u64,
}

impl Srg {
    const fn valid(self) -> bool {
        self.min_offset <= self.max_offset && self.max_offset <= 20
    }
}

/// Exact on-air Spatial Reuse Parameter Set element.
/// Geometry is checked at creation; raw field values are independently
/// qualified by the policy before they can influence a transmit decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Parameters {
    control: Control,
    non_srg: Option<u8>,
    srg: Option<Srg>,
}

impl Parameters {
    /// Create an exact element from its original fields.
    /// # Errors
    /// Optional field presence disagrees with SR Control.
    pub const fn new(
        control: Control,
        non_srg: Option<u8>,
        srg: Option<Srg>,
    ) -> Result<Self, Error> {
        if (control.wire() & OFFSET_PRESENT != 0) != non_srg.is_some()
            || (control.wire() & SRG_PRESENT != 0) != srg.is_some()
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            control,
            non_srg,
            srg,
        })
    }

    /// Original control octet.
    #[must_use = "retain the exact advertisement"]
    pub const fn control(self) -> Control {
        self.control
    }
    /// Explicit non-SRG maximum offset, absent when the field is omitted.
    #[must_use = "distinguish absent and explicit offsets"]
    pub const fn non_srg(self) -> Option<u8> {
        self.non_srg
    }
    /// Explicit SRG information.
    #[must_use = "use the original group advertisement"]
    pub const fn srg(self) -> Option<Srg> {
        self.srg
    }

    /// Decode exactly one complete extension IE, including ID and length.
    /// # Errors
    /// Wrong element ID, extension ID, truncated or surplus payload.
    pub fn decode(ie: &[u8]) -> Result<Self, Error> {
        let ([id, len, ext], body) = ie.split_first_chunk::<3>().ok_or(Error::Invalid)?;
        if *id != ELEMENT_ID || *ext != EXT_ID || usize::from(*len) != body.len() + 1 {
            return Err(Error::Invalid);
        }
        Self::decode_body(body)
    }

    /// Find a single original SR element in a complete checked IE stream.
    /// Absence is explicit; duplicate or malformed elements never choose a
    /// more permissive peer policy by silently taking the last occurrence.
    /// # Errors
    /// Malformed IE stream, duplicate SR element, or invalid SR geometry.
    pub fn find(ies: &[u8]) -> Result<Option<Self>, Error> {
        use wireless_ieee80211::element::{ElementId, Elements};
        let mut found = None;
        for element in Elements::new(ies) {
            let element = element.map_err(|_| Error::Invalid)?;
            if element.id == ElementId::Extension(EXT_ID) {
                if found.is_some() {
                    return Err(Error::Invalid);
                }
                found = Some(Self::decode_body(element.payload)?);
            }
        }
        Ok(found)
    }

    fn decode_body(body: &[u8]) -> Result<Self, Error> {
        let (&raw, rest) = body.split_first().ok_or(Error::Invalid)?;
        let control = Control::from_wire(raw);
        if body.len() != control.body_len() {
            return Err(Error::Invalid);
        }
        let (non_srg, rest) = if raw & OFFSET_PRESENT != 0 {
            let (&offset, rest) = rest.split_first().ok_or(Error::Invalid)?;
            (Some(offset), rest)
        } else {
            (None, rest)
        };
        let srg = if raw & SRG_PRESENT != 0 {
            let [
                min_offset,
                max_offset,
                a,
                b,
                c,
                d,
                e,
                f,
                g,
                h,
                i,
                j,
                k,
                l,
                m,
                n,
                o,
                p,
            ] = *rest.first_chunk::<18>().ok_or(Error::Invalid)?;
            Some(Srg {
                min_offset,
                max_offset,
                colors: u64::from_le_bytes([a, b, c, d, e, f, g, h]),
                partial_bssids: u64::from_le_bytes([i, j, k, l, m, n, o, p]),
            })
        } else {
            None
        };
        Self::new(control, non_srg, srg)
    }

    /// Encode the exact original IE without partial writes on capacity failure.
    /// # Errors
    /// Output storage is too short.
    pub fn encode(self, output: &mut [u8]) -> Result<usize, Error> {
        use wireless_ieee80211::element::{ElementId, write_element};
        let mut body = [0u8; 20];
        body[0] = self.control.wire();
        let mut cursor = 1;
        if let Some(offset) = self.non_srg {
            body[cursor] = offset;
            cursor += 1;
        }
        if let Some(srg) = self.srg {
            body[cursor..cursor + 2].copy_from_slice(&[srg.min_offset, srg.max_offset]);
            body[cursor + 2..cursor + 10].copy_from_slice(&srg.colors.to_le_bytes());
            body[cursor + 10..cursor + 18].copy_from_slice(&srg.partial_bssids.to_le_bytes());
        }
        write_element(
            ElementId::Extension(EXT_ID),
            &body[..self.control.body_len()],
            output,
        )
        .map(|wire| wire.len())
        .map_err(|_| Error::Space)
    }

    /// Validate known HE field semantics before using these parameters.
    /// # Errors
    /// Unknown reserved control semantics or offsets outside the HE range.
    pub const fn qualify(self) -> Result<Self, Error> {
        if self.control.reserved() != 0 {
            return Err(Error::Unsupported);
        }
        if matches!(self.non_srg, Some(offset) if offset > 20)
            || matches!(self.srg, Some(srg) if !srg.valid())
        {
            return Err(Error::Invalid);
        }
        Ok(self)
    }
}

/// Original Linux AP control semantics after structural nl80211 policy checking.
/// Distinct from a peer advertisement and from any applied hardware setting.
/// Omitted fields use the zero-initialized C handler values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ControlConfig {
    control: Control,
    fields: Srg,
    non_srg_max: u8,
}

impl ControlConfig {
    /// Decode the already policy-checked HE_OBSS_PD nested attribute.
    /// Last duplicate wins, matching nla_parse_nested. The generated decoder
    /// validates all individual duplicates, their lengths and 1..=20 ranges.
    /// The original handler additionally requires SR_CTRL and min <= max.
    /// # Errors
    /// Missing mandatory control octet or inverted offset limits.
    pub fn from_request(request: &Request<'_, '_>) -> Result<Option<Self>, Error> {
        let Some(attr) = request.get(u::NL80211_ATTR_HE_OBSS_PD) else {
            return Ok(None);
        };
        let mut control = None;
        let mut fields = Srg {
            min_offset: 0,
            max_offset: 0,
            colors: 0,
            partial_bssids: 0,
        };
        let mut non_srg_max = 0;
        for child in attr.children() {
            match child.kind() {
                u::NL80211_HE_OBSS_PD_ATTR_SR_CTRL => {
                    control = Some(Control::from_wire(child.u8().ok_or(Error::Invalid)?));
                }
                u::NL80211_HE_OBSS_PD_ATTR_MIN_OFFSET => {
                    fields.min_offset = child.u8().ok_or(Error::Invalid)?;
                }
                u::NL80211_HE_OBSS_PD_ATTR_MAX_OFFSET => {
                    fields.max_offset = child.u8().ok_or(Error::Invalid)?;
                }
                u::NL80211_HE_OBSS_PD_ATTR_NON_SRG_MAX_OFFSET => {
                    non_srg_max = child.u8().ok_or(Error::Invalid)?;
                }
                u::NL80211_HE_OBSS_PD_ATTR_BSS_COLOR_BITMAP => {
                    fields.colors =
                        u64::from_le_bytes(child.bytes().try_into().map_err(|_| Error::Invalid)?);
                }
                u::NL80211_HE_OBSS_PD_ATTR_PARTIAL_BSSID_BITMAP => {
                    fields.partial_bssids =
                        u64::from_le_bytes(child.bytes().try_into().map_err(|_| Error::Invalid)?);
                }
                _ => return Err(Error::Invalid),
            }
        }
        if fields.min_offset > fields.max_offset {
            return Err(Error::Invalid);
        }
        Ok(Some(Self {
            control: control.ok_or(Error::Invalid)?,
            fields,
            non_srg_max,
        }))
    }

    /// Original requested control octet.
    #[must_use = "retain the original AP control field"]
    pub const fn control(self) -> Control {
        self.control
    }
    /// Normalized C handler SRG fields, including unused values.
    #[must_use = "retain the original normalized AP request"]
    pub const fn fields(self) -> Srg {
        self.fields
    }
    /// Normalized non-SRG offset, including when not advertised.
    #[must_use = "retain the original normalized AP request"]
    pub const fn non_srg_max(self) -> u8 {
        self.non_srg_max
    }

    /// Convert control fields into the exact advertised element geometry.
    /// This does not enable local hardware, even when the element is valid.
    /// # Errors
    /// Unknown or invalid HE field semantics.
    pub fn advertisement(self) -> Result<Parameters, Error> {
        Parameters::new(
            self.control,
            (self.control.wire() & OFFSET_PRESENT != 0).then_some(self.non_srg_max),
            (self.control.wire() & SRG_PRESENT != 0).then_some(self.fields),
        )?
        .qualify()
    }
}
