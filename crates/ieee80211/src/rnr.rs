// SPDX-License-Identifier: GPL-2.0-only
//! Borrowed Reduced Neighbor Report records and MLD partner evidence.
//!
//! The report is an advertisement, not a received partner frame, an
//! authenticated peer, or regulatory permission to tune or transmit.

use crate::{
    channel::{Band, Channel},
    element::{ElementError, ElementId, Elements},
};

/// Reduced Neighbor Report element ID.
pub const ELEMENT_ID: ElementId = ElementId::Standard(201);

/// Neighbor AP Information field header, shared by every record in a group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Group {
    header: u8,
    /// Length of each TBTT Information field.
    pub length: u8,
    /// Advertised global operating class.
    pub operating_class: u8,
    /// Advertised channel number.
    pub channel_number: u8,
}

impl Group {
    /// TBTT Information Field Type (unknown types remain borrowed records).
    #[must_use = "use the advertised record layout type"]
    pub const fn kind(self) -> u8 {
        self.header & 3
    }

    /// Number of records following the header (1 through 16).
    #[must_use = "use the exact number of advertised TBTT records"]
    pub const fn count(self) -> u8 {
        (self.header >> 4) + 1
    }

    /// Filtered Neighbor AP flag.
    #[must_use = "preserve the filtered-neighbor flag"]
    pub const fn filtered(self) -> bool {
        self.header & 4 != 0
    }

    /// Co-located AP flag in the group header.
    #[must_use = "preserve the group co-location flag"]
    pub const fn colocated(self) -> bool {
        self.header & 8 != 0
    }

    /// Original packed group header octet.
    #[must_use = "retain the original packed header"]
    pub const fn raw_header(self) -> u8 {
        self.header
    }

    /// Convert a reference-supported operating class into a band and
    /// channel grid point. A real device must separately qualify the channel.
    #[must_use = "qualify the advertised channel before using it"]
    pub const fn channel(self) -> Option<Channel> {
        // Original ieee80211_operating_class_to_band, including deliberate
        // omissions of operating classes the reference does not recognize.
        let band = match self.operating_class {
            112 | 115..=130 => Band::Ghz5,
            131..=135 | 137 => Band::Ghz6,
            81..=84 => Band::Ghz2,
            180 => Band::Ghz60,
            _ => return None,
        };
        let channel = Channel {
            band,
            number: self.channel_number as u16,
        };
        if channel.frequency_khz().is_some() {
            Some(channel)
        } else {
            None
        }
    }
}

/// Invalid RNR stream geometry or conflicting partner evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Malformed enclosing IE stream.
    Element(ElementError),
    /// Incomplete four-byte Neighbor AP Information header.
    Header,
    /// Count times record length exceeds the current IE payload.
    Records,
    /// Two records identify the same MLD/link but disagree on its evidence.
    Ambiguous,
}

/// A borrowed, complete individual TBTT Information field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record<'a> {
    /// Exact containing group header.
    pub group: Group,
    /// Original record bytes, including unknown formats or trailing fields.
    pub bytes: &'a [u8],
}

impl Record<'_> {
    /// Decode the BSSID-bearing TBTT layouts defined in the pinned Linux
    /// headers (7–9 and 11+ bytes). Other layouts remain available as bytes.
    #[must_use = "retain the decoded TBTT fields or handle unsupported layouts"]
    pub fn tbtt(self) -> Option<Tbtt> {
        if self.group.kind() != 0 {
            return None;
        }
        let (&offset, rest) = self.bytes.split_first()?;
        let (bssid, tail) = rest.split_first_chunk::<6>()?;
        let (short_ssid, tail) = match self.bytes.len() {
            7..=9 => (None, tail),
            11.. => {
                let (ssid, tail) = tail.split_first_chunk::<4>()?;
                (Some(u32::from_le_bytes(*ssid)), tail)
            }
            _ => return None,
        };
        Some(Tbtt {
            offset,
            bssid: *bssid,
            short_ssid,
            bss_parameters: tail.first().copied(),
            psd_20: tail.get(1).map(|p| i8::from_ne_bytes([*p])),
            mld: if short_ssid.is_some() {
                tail.get(2..).and_then(Mld::parse)
            } else {
                None
            },
        })
    }

    /// Decode full TBTT MLD evidence or a type-one MLD-only record.
    #[must_use = "retain MLD evidence only when the record provides it"]
    pub fn partner(self) -> Option<Partner> {
        let (mld, tbtt) = match self.group.kind() {
            0 => {
                let tbtt = self.tbtt()?;
                (
                    tbtt.mld?,
                    Some(PartnerBss {
                        bssid: tbtt.bssid,
                        nontransmitted: tbtt.nontransmitted()?,
                    }),
                )
            }
            1 => (Mld::parse(self.bytes)?, None),
            _ => return None,
        };
        Some(Partner {
            operating_class: self.group.operating_class,
            channel_number: self.group.channel_number,
            mld,
            bss: tbtt,
        })
    }
}

/// BSSID-bearing TBTT Information, with optional fields distinguished
/// from their zero values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tbtt {
    /// Advertised TBTT offset octet.
    pub offset: u8,
    /// Advertised BSSID, not authenticated by this parser.
    pub bssid: [u8; 6],
    /// Short SSID from the 11+ byte layout, if present.
    pub short_ssid: Option<u32>,
    /// Original BSS Parameters bits, when present.
    pub bss_parameters: Option<u8>,
    /// Original signed 20 MHz PSD octet; -128 is reserved, 127 no limit.
    pub psd_20: Option<i8>,
    /// Complete MLD Parameters field when present.
    pub mld: Option<Mld>,
}

impl Tbtt {
    /// A Multiple-BSSID member which is not the transmitted BSSID.
    #[must_use = "distinguish nontransmitted evidence from missing evidence"]
    pub fn nontransmitted(self) -> Option<bool> {
        self.bss_parameters.map(|p| p & 0x0c == 4)
    }
}

/// Exact three-byte MLD Parameters value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mld {
    /// MLD ID within the reporting AP context.
    pub id: u8,
    /// Original packed little-endian parameter word.
    pub parameters: u16,
}

impl Mld {
    fn parse(bytes: &[u8]) -> Option<Self> {
        let [id, lo, hi] = *bytes.first_chunk::<3>()?;
        Some(Self {
            id,
            parameters: u16::from_le_bytes([lo, hi]),
        })
    }

    /// Link identifier (four bits).
    #[must_use = "match the exact advertised MLD link"]
    pub const fn link_id(self) -> u8 {
        self.parameters.to_le_bytes()[0] & 15
    }

    /// BSS Parameters Change Count (eight bits).
    #[must_use = "compare the advertised BSS parameter revision"]
    pub const fn change_count(self) -> u8 {
        (self.parameters >> 4).to_le_bytes()[0]
    }

    /// Updates Included bit.
    #[must_use = "preserve the advertised update status"]
    pub const fn updates_included(self) -> bool {
        self.parameters & 0x1000 != 0
    }

    /// Disabled Link bit. Preserve it even for MLD-only advertisements.
    #[must_use = "exclude disabled links from actionable selection"]
    pub const fn disabled(self) -> bool {
        self.parameters & 0x2000 != 0
    }
}

/// BSS evidence available only from a full TBTT MLD record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PartnerBss {
    /// Advertised partner BSSID.
    pub bssid: [u8; 6],
    /// Nontransmitted MBSSID flag; no BSSID mask/index may be fabricated.
    pub nontransmitted: bool,
}

/// MLD/link channel evidence, not a discovered BSS or a usable link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Partner {
    /// Exact operating class.
    pub operating_class: u8,
    /// Exact channel number.
    pub channel_number: u8,
    /// MLD parameters including disabled/update status.
    pub mld: Mld,
    /// Full BSS evidence, or None for a type-one MLD-only record.
    pub bss: Option<PartnerBss>,
}

impl Partner {
    /// Reference operating-class mapping, not a permission check.
    #[must_use = "qualify the partner channel separately from its advertisement"]
    pub const fn channel(self) -> Option<Channel> {
        Group {
            header: 0,
            length: 0,
            operating_class: self.operating_class,
            channel_number: self.channel_number,
        }
        .channel()
    }

    fn merge(self, other: Self) -> Result<Self, Error> {
        if self.operating_class != other.operating_class
            || self.channel_number != other.channel_number
            || self.mld != other.mld
        {
            return Err(Error::Ambiguous);
        }
        let bss = match (self.bss, other.bss) {
            (Some(a), Some(b)) if a != b => return Err(Error::Ambiguous),
            (a, b) => a.or(b),
        };
        Ok(Self { bss, ..self })
    }
}

/// Fused, fallible iterator over all complete RNR records in an IE stream.
/// Entire groups are bounds-checked before yielding their first member.
#[derive(Clone, Debug)]
pub struct Records<'a> {
    ies: Elements<'a>,
    groups: &'a [u8],
    current: Option<Group>,
    members: &'a [u8],
    remaining: u8,
    failed: bool,
}

impl<'a> Records<'a> {
    /// Start with the original complete information-element stream.
    #[must_use = "consume the iterator to validate the entire advertisement"]
    pub const fn new(ies: &'a [u8]) -> Self {
        Self {
            ies: Elements::new(ies),
            groups: &[],
            current: None,
            members: &[],
            remaining: 0,
            failed: false,
        }
    }

    fn advance(&mut self) -> Result<Option<Record<'a>>, Error> {
        loop {
            if self.remaining != 0 {
                let group = self.current.ok_or(Error::Header)?;
                let (record, rest) = self
                    .members
                    .split_at_checked(usize::from(group.length))
                    .ok_or(Error::Records)?;
                self.members = rest;
                self.remaining -= 1;
                return Ok(Some(Record {
                    group,
                    bytes: record,
                }));
            }
            if self.groups.is_empty() {
                let Some(element) = self.ies.next() else {
                    return Ok(None);
                };
                let element = element.map_err(Error::Element)?;
                if element.id == ELEMENT_ID {
                    self.groups = element.payload;
                }
                continue;
            }
            let (header, rest) = self.groups.split_first_chunk::<4>().ok_or(Error::Header)?;
            let group = Group {
                header: header[0],
                length: header[1],
                operating_class: header[2],
                channel_number: header[3],
            };
            let extent = usize::from(group.count()) * usize::from(group.length);
            let (records, tail) = rest.split_at_checked(extent).ok_or(Error::Records)?;
            self.groups = tail;
            self.current = Some(group);
            self.members = records;
            self.remaining = group.count();
        }
    }
}

impl<'a> Iterator for Records<'a> {
    type Item = Result<Record<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        match self.advance() {
            Ok(record) => record.map(Ok),
            Err(error) => {
                self.failed = true;
                Some(Err(error))
            }
        }
    }
}

impl core::iter::FusedIterator for Records<'_> {}

/// Find unambiguous partner evidence across the entire IE stream.
///
/// Consistent duplicate records are merged, preferring full TBTT evidence
/// over otherwise identical MLD-only evidence. Disabled status and unknown
/// operating classes are preserved for explicit caller qualification.
///
/// # Errors
/// Malformed geometry or disagreeing reports for the requested MLD/link.
/// Unlike the reference first-match callback, a later conflicting or
/// malformed report cannot silently become actionable evidence.
pub fn find_partner(ies: &[u8], mld_id: u8, link_id: u8) -> Result<Option<Partner>, Error> {
    let mut found: Option<Partner> = None;
    for record in Records::new(ies) {
        let Some(partner) = record?.partner() else {
            continue;
        };
        if partner.mld.id == mld_id && partner.mld.link_id() == link_id {
            found = Some(match found {
                Some(previous) => previous.merge(partner)?,
                None => partner,
            });
        }
    }
    Ok(found)
}
