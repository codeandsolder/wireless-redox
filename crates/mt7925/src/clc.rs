// SPDX-License-Identifier: GPL-2.0-only
//! Borrowed country/location configuration tables in the vendor RAM image.
//!
//! These tables describe firmware requests, not host regulatory permission.

use crate::{eeprom::Encapsulation, firmware::Ram};

/// Maximum firmware regulatory rules in one response.
pub const MAX_REG_RULES: usize = 128;
/// Firmware event reporting the verified signed regulatory rules.
pub const VERIFIED_RULES_EVENT: u8 = 0x98;
const HEADER: usize = 16;
const MAX_PAYLOAD: usize = u16::MAX as usize - crate::mcu::UNIFIED_HEADER_LEN;

fn word(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..)
            .and_then(<[u8]>::first_chunk::<4>)
            .copied()
            .ok_or(Error::Geometry)?,
    ))
}

fn extent(bytes: &[u8], offset: usize, len: usize) -> Result<&[u8], Error> {
    bytes
        .get(offset..)
        .and_then(|b| b.get(..len))
        .ok_or(Error::Geometry)
}

/// Invalid or ambiguous CLC data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Record, table, or referenced payload outside its extent.
    Geometry,
    /// Invalid segment reference.
    Segment,
    /// Duplicate table for this board or multiple CLC regions.
    Duplicate,
    /// No tables for the reported board.
    Board,
    /// No matching country (including any explicitly requested fallback).
    Country,
    /// Invalid country selector.
    CountryCode,
    /// Request cannot fit in a unified command or the destination.
    Output,
}

/// Valid host country selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Country([u8; 2]);

impl Country {
    /// World domain.
    pub const WORLD: Self = Self(*b"00");

    /// Validate an uppercase ISO-style country code or the world selector.
    ///
    /// # Errors
    /// Invalid characters.
    pub fn new(code: [u8; 2]) -> Result<Self, Error> {
        if code == *b"00" || code.iter().all(u8::is_ascii_uppercase) {
            Ok(Self(code))
        } else {
            Err(Error::CountryCode)
        }
    }

    /// The exact wire country bytes.
    #[must_use = "use the validated protocol value"]
    pub const fn bytes(self) -> [u8; 2] {
        self.0
    }
}

/// Environment as used by the firmware power-limit command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Environment {
    /// Unspecified.
    Any = 0,
    /// Indoor operation.
    Indoor = 1,
    /// Outdoor operation.
    Outdoor = 2,
}

/// Selected CLC inventory for one hardware encapsulation.
#[derive(Clone, Copy, Debug)]
pub struct Clc<'a> {
    /// Power table.
    pub power: Option<PowerTable<'a>>,
    /// Extended power table.
    pub extended: Option<PowerTable<'a>>,
    /// EHT restrictions.
    pub eht: Option<EhtRestrictions<'a>>,
    /// Signed country records.
    pub regulatory: Option<RegDb<'a>>,
}

impl<'a> Clc<'a> {
    /// Locate the host-only CLC region and validate all selected records.
    ///
    /// # Errors
    /// Malformed region or selected record, duplicate or unmatched board.
    pub fn from_ram(ram: Ram<'a>, board: Encapsulation) -> Result<Option<Self>, Error> {
        let mut regions = ram.regions().filter(|r| !r.downloadable() && r.kind == 2);
        let Some(region) = regions.next() else {
            return Ok(None);
        };
        if regions.next().is_some() {
            return Err(Error::Duplicate);
        }
        Self::parse(region.bytes, board).map(Some)
    }

    /// Select board-specific records using each record's own header layout.
    ///
    /// # Errors
    /// Malformed record or selected table, duplicate or unmatched board.
    pub fn parse(mut bytes: &'a [u8], board: Encapsulation) -> Result<Self, Error> {
        let mut out = Self {
            power: None,
            extended: None,
            eht: None,
            regulatory: None,
        };
        while !bytes.is_empty() {
            let h = bytes.first_chunk::<HEADER>().ok_or(Error::Geometry)?;
            let len = usize::try_from(word(h, 0)?).map_err(|_| Error::Geometry)?;
            if len < HEADER {
                return Err(Error::Geometry);
            }
            let record = bytes.get(..len).ok_or(Error::Geometry)?;
            bytes = &bytes[len..];
            let data = &record[HEADER..];
            let index = h[4];
            // Power uses type0.type; BE and REGD use type2.type.
            let selector = match index {
                0 | 1 => h[7],
                2 | 3 => h[6],
                _ => continue,
            };
            if selector & 3 != board.get() {
                continue;
            }
            match index {
                0 | 1 => {
                    let slot = if index == 0 {
                        &mut out.power
                    } else {
                        &mut out.extended
                    };
                    if slot.is_some() {
                        return Err(Error::Duplicate);
                    }
                    *slot = Some(PowerTable::parse(data, index, h[5], h[8])?);
                }
                2 => {
                    if out.eht.is_some() {
                        return Err(Error::Duplicate);
                    }
                    out.eht = Some(EhtRestrictions::parse(data)?);
                }
                3 => {
                    if out.regulatory.is_some() {
                        return Err(Error::Duplicate);
                    }
                    out.regulatory = Some(RegDb::parse(data)?);
                }
                _ => {}
            }
        }
        if out.power.is_none()
            && out.extended.is_none()
            && out.eht.is_none()
            && out.regulatory.is_none()
        {
            return Err(Error::Board);
        }
        Ok(out)
    }
}

/// Validated power table and its referenced segment storage.
#[derive(Clone, Copy, Debug)]
pub struct PowerTable<'a> {
    data: &'a [u8],
    segments: &'a [[u8; 16]],
    rules: &'a [[u8; 8]],
    index: u8,
    version: u8,
}

impl<'a> PowerTable<'a> {
    fn parse(data: &'a [u8], index: u8, version: u8, count: u8) -> Result<Self, Error> {
        let start = usize::from(count) * 16;
        let (segments, _) = extent(data, 0, start)?.as_chunks::<16>();
        let first = segments.first().ok_or(Error::Segment)?;
        let end = usize::try_from(word(first, 4)?).map_err(|_| Error::Geometry)?;
        let rule_bytes = data.get(start..end).ok_or(Error::Geometry)?;
        let (rules, extra) = rule_bytes.as_chunks::<8>();
        if !extra.is_empty() {
            return Err(Error::Geometry);
        }
        for (i, segment) in segments.iter().enumerate() {
            let offset = usize::try_from(word(segment, 4)?).map_err(|_| Error::Geometry)?;
            let length = usize::try_from(word(segment, 8)?).map_err(|_| Error::Geometry)?;
            if usize::from(segment[0]) != i + 1 || offset < end || length == 0 {
                return Err(Error::Segment);
            }
            extent(data, offset, length)?;
        }
        if rules.iter().any(|r| r[4] == 0 || r[4] > count) {
            return Err(Error::Segment);
        }
        Ok(Self {
            data,
            segments,
            rules,
            index,
            version,
        })
    }

    /// Number of rules, derived from actual table extent rather than the
    /// saturated one-byte country count.
    #[must_use = "use the validated protocol value"]
    pub const fn rule_count(self) -> usize {
        self.rules.len()
    }

    /// Number of segments.
    #[must_use = "use the validated protocol value"]
    pub const fn segment_count(self) -> usize {
        self.segments.len()
    }

    /// Select all matching rules, without silently changing the country.
    pub fn rules(self, country: Country) -> impl Iterator<Item = PowerRule<'a>> {
        self.rules
            .iter()
            .filter(move |r| r[..2] == country.0)
            .filter_map(move |r| {
                let segment = self.segments.get(usize::from(r[4]) - 1)?;
                let offset = usize::try_from(word(segment, 4).ok()?).ok()?;
                let len = usize::try_from(word(segment, 8).ok()?).ok()?;
                Some(PowerRule {
                    index: self.index,
                    version: self.version,
                    country,
                    kind: [r[2], r[3]],
                    flags: r[5],
                    bytes: extent(self.data, offset, len).ok()?,
                })
            })
    }

    /// Resolve the requested country, optionally allowing the explicit
    /// firmware world/indoor fallback. Return the actual selected policy.
    ///
    /// # Errors
    /// No permitted matching rule.
    pub fn selection(
        self,
        country: Country,
        environment: Environment,
        world_fallback: bool,
    ) -> Result<(Country, Environment), Error> {
        if self.rules(country).next().is_some() {
            return Ok((country, environment));
        }
        if world_fallback && self.rules(Country::WORLD).next().is_some() {
            return Ok((Country::WORLD, Environment::Indoor));
        }
        Err(Error::Country)
    }
}

/// One country rule referencing immutable vendor power data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PowerRule<'a> {
    index: u8,
    version: u8,
    country: Country,
    kind: [u8; 2],
    flags: u8,
    bytes: &'a [u8],
}

impl PowerRule<'_> {
    /// Raw firmware channel-configuration flags.
    #[must_use = "use the validated protocol value"]
    pub const fn channel_flags(self) -> u8 {
        if self.version == 1 {
            u8::MAX
        } else {
            self.flags
        }
    }

    /// Original segment bytes.
    #[must_use = "use the validated protocol value"]
    pub const fn data(&self) -> &[u8] {
        self.bytes
    }

    /// Encode the `SET_POWER_LIMIT` request body without modifying the vendor data.
    ///
    /// # Errors
    /// Output too small or request exceeds the unified wire extent.
    pub fn encode(self, environment: Environment, output: &mut [u8]) -> Result<usize, Error> {
        let len = 84usize.checked_add(self.bytes.len()).ok_or(Error::Output)?;
        if len > MAX_PAYLOAD {
            return Err(Error::Output);
        }
        let out = output.get_mut(..len).ok_or(Error::Output)?;
        let size = u16::try_from(self.bytes.len()).map_err(|_| Error::Output)?;
        let tlv_len = u16::try_from(len - 4).map_err(|_| Error::Output)?;
        out[..84].fill(0);
        out[4..6].copy_from_slice(&3u16.to_le_bytes());
        out[6..8].copy_from_slice(&tlv_len.to_le_bytes());
        out[8] = self.version;
        out[10..12].copy_from_slice(&size.to_le_bytes());
        out[12] = self.index;
        out[13] = environment as u8;
        out[16..18].copy_from_slice(&self.country.0);
        out[18..20].copy_from_slice(&self.kind);
        out[84..].copy_from_slice(self.bytes);
        Ok(len)
    }
}

/// Validated EHT restriction records.
#[derive(Clone, Copy, Debug)]
pub struct EhtRestrictions<'a>(&'a [[u8; 16]]);

impl<'a> EhtRestrictions<'a> {
    fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let (rows, extra) = data.as_chunks::<16>();
        let (last, prefix) = rows.split_last().ok_or(Error::Geometry)?;
        if !extra.is_empty() || last[0] & 1 == 0 || prefix.iter().any(|r| r[0] & 1 != 0) {
            return Err(Error::Geometry);
        }
        Ok(Self(rows))
    }

    /// Whether this country is explicitly restricted by the vendor table.
    #[must_use = "use the validated protocol value"]
    pub fn blocks_eht(self, country: Country) -> bool {
        self.0.iter().any(|r| r[4..6] == country.0)
    }
}

/// Validated signed regulatory country database.
#[derive(Clone, Copy, Debug)]
pub struct RegDb<'a> {
    records: &'a [u8],
    trailing: &'a [u8],
}

fn reg_entry(bytes: &[u8]) -> Result<(RegEntry<'_>, &[u8]), Error> {
    let h = bytes.first_chunk::<16>().ok_or(Error::Geometry)?;
    let rules = usize::try_from(word(h, 4)?).map_err(|_| Error::Geometry)?;
    if rules > MAX_REG_RULES {
        return Err(Error::Geometry);
    }
    let size = 20 + 32 * rules;
    let data = extent(bytes, 16, size)?;
    Ok((
        RegEntry {
            country: [h[0], h[1]],
            version: h[2],
            signature_type: h[8],
            rules: u32::try_from(rules).map_err(|_| Error::Geometry)?,
            data,
        },
        &bytes[16 + size..],
    ))
}

impl<'a> RegDb<'a> {
    fn parse(data: &'a [u8]) -> Result<Self, Error> {
        let mut rest = data;
        while rest.len() >= 16 {
            (_, rest) = reg_entry(rest)?;
        }
        Ok(Self {
            records: &data[..data.len() - rest.len()],
            trailing: rest,
        })
    }

    /// Iterate over the validated original country records.
    pub fn entries(self) -> impl Iterator<Item = RegEntry<'a>> {
        let mut bytes = self.records;
        core::iter::from_fn(move || {
            let (entry, rest) = reg_entry(bytes).ok()?;
            bytes = rest;
            Some(entry)
        })
    }

    /// Find a country without substituting another country.
    ///
    /// # Errors
    /// Country missing or ambiguous.
    pub fn entry(self, country: Country) -> Result<RegEntry<'a>, Error> {
        let mut entries = self.entries().filter(|e| e.country == country.0);
        let entry = entries.next().ok_or(Error::Country)?;
        if entries.next().is_some() {
            return Err(Error::Duplicate);
        }
        Ok(entry)
    }

    /// Opaque trailing bytes outside complete records.
    #[must_use = "use the validated protocol value"]
    pub const fn trailing_metadata(self) -> &'a [u8] {
        self.trailing
    }
}

/// Signed country record; the rule bytes must be passed unchanged to firmware.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegEntry<'a> {
    /// Original country bytes.
    pub country: [u8; 2],
    /// Original format version.
    pub version: u8,
    /// Signature scheme selector.
    pub signature_type: u8,
    /// Number of rules in the signed record.
    pub rules: u32,
    data: &'a [u8],
}

impl RegEntry<'_> {
    /// Original signed rule data, including its header and signature.
    #[must_use = "use the validated protocol value"]
    pub const fn data(&self) -> &[u8] {
        self.data
    }

    /// Encode the firmware verification request without changing signed bytes.
    ///
    /// # Errors
    /// Output cannot contain the request.
    pub fn encode(self, output: &mut [u8]) -> Result<usize, Error> {
        let len = 88usize.checked_add(self.data.len()).ok_or(Error::Output)?;
        if len > MAX_PAYLOAD {
            return Err(Error::Output);
        }
        let out = output.get_mut(..len).ok_or(Error::Output)?;
        let tlv_len = u16::try_from(len - 4).map_err(|_| Error::Output)?;
        let size = u32::try_from(self.data.len()).map_err(|_| Error::Output)?;
        out[..88].fill(0);
        out[4..6].copy_from_slice(&6u16.to_le_bytes());
        out[6..8].copy_from_slice(&tlv_len.to_le_bytes());
        out[8] = self.version;
        out[9] = self.signature_type;
        out[12..16].copy_from_slice(&size.to_le_bytes());
        out[16..18].copy_from_slice(&self.country);
        out[20..24].copy_from_slice(&self.rules.to_le_bytes());
        out[88..].copy_from_slice(self.data);
        Ok(len)
    }
}

/// A firmware-verified regulatory rule. No host transmit authorization implied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rule {
    /// Lower frequency in kHz.
    pub start_khz: u32,
    /// Upper frequency in kHz.
    pub end_khz: u32,
    /// Maximum bandwidth in kHz.
    pub bandwidth_khz: u32,
    /// Raw firmware EIRP field (units not established by this protocol).
    pub eirp: u32,
    /// Raw regulatory flags.
    pub flags: u32,
}

fn rule(bytes: &[u8; 32]) -> Result<Rule, Error> {
    let frequency = |offset| {
        word(bytes, offset)?
            .checked_mul(1000)
            .ok_or(Error::Geometry)
    };
    let r = Rule {
        start_khz: frequency(0)?,
        end_khz: frequency(4)?,
        bandwidth_khz: frequency(8)?,
        eirp: word(bytes, 12)?,
        flags: word(bytes, 16)?,
    };
    if r.start_khz == 0 || r.start_khz >= r.end_khz || r.bandwidth_khz == 0 {
        return Err(Error::Geometry);
    }
    Ok(r)
}

/// Borrowed, structurally validated firmware regulatory response.
#[derive(Clone, Copy, Debug)]
pub struct VerifiedRules<'a> {
    /// Firmware DFS-region selector.
    pub dfs_region: u8,
    rows: &'a [[u8; 32]],
}

impl<'a> VerifiedRules<'a> {
    /// Validate the complete rule event before exposing any rule.
    ///
    /// # Errors
    /// Wrong tag, count, extent, or invalid frequencies.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        // The signed-rules event has its own envelope: tag zero and a
        // length counting only the rule array, not an inclusive TLV length.
        let h = bytes.first_chunk::<28>().ok_or(Error::Geometry)?;
        if u16::from_le_bytes([h[4], h[5]]) != 0 {
            return Err(Error::Geometry);
        }
        let rule_bytes = usize::from(u16::from_le_bytes([h[6], h[7]]));
        let n = usize::try_from(word(h, 8)?).map_err(|_| Error::Geometry)?;
        let (rows, extra) = bytes[28..].as_chunks::<32>();
        if n == 0
            || n > MAX_REG_RULES
            || n != rows.len()
            || !extra.is_empty()
            || rule_bytes != bytes.len() - h.len()
        {
            return Err(Error::Geometry);
        }
        for row in rows {
            rule(row)?;
        }
        Ok(Self {
            dfs_region: h[12],
            rows,
        })
    }

    /// Iterate over checked rules.
    pub fn rules(self) -> impl Iterator<Item = Rule> + 'a {
        self.rows.iter().filter_map(|row| rule(row).ok())
    }
}
