// SPDX-License-Identifier: GPL-2.0-only
//! Allocation-free reader of Linux wireless-regdb firmware format v20.
//!
//! The format is defined by the pinned Linux net/wireless/reg.c and wireless-
//! regdb db2fw.py. Structural validation is not signature verification:
//! the platform must authenticate the exact bytes before using these rules
//! as one independent RF authority. A database never supplies board power,
//! firmware permission, a network grant or proof of the installation.

use super::{Classes, DfsRegion, Edca, Limits, PowerClass, Restrictions, Rule, Wmm};

const HEADER: &[u8] = b"RGDB\0\0\0\x14";
const COUNTRY_SIZE: usize = 4;
const MAX_COUNTRIES: usize = 26 * 26 + 1;
const SIX_LOW: u32 = 5_925_000;
const SIX_HIGH: u32 = 7_125_000;

/// Invalid or unsupported regulatory database encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Not the supported regulatory database format.
    Version,
    /// Truncated record or out-of-range word pointer.
    Bounds,
    /// Missing terminator, invalid or duplicate country identity.
    Country,
    /// Unsupported or malformed country, rule or WMM record.
    Record,
}

/// Exact flags stored in v20, before Linux netlink or RF normalization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Flags(u8);

impl Flags {
    /// OFDM is prohibited.
    pub const NO_OFDM: Self = Self(1);
    /// Outdoor operation is prohibited.
    pub const NO_OUTDOOR: Self = Self(2);
    /// Radar detection is required.
    pub const DFS: Self = Self(4);
    /// Initiating radiation is prohibited.
    pub const NO_IR: Self = Self(8);
    /// Maximum bandwidth may span adjacent original rules.
    pub const AUTO_BW: Self = Self(16);

    /// Whether the original rule contains a restriction.
    #[must_use = "retain the original rule flags"]
    pub const fn contains(self, flag: Self) -> bool {
        self.0 & flag.0 == flag.0
    }

    /// Convert the v20 flags to the original nl80211 regulatory rule ABI.
    /// No inferred power-class or board restriction is included here.
    #[must_use = "publish the actual regulatory database flags"]
    pub const fn nl80211(self) -> u32 {
        (self.0 as u32 & 1)
            | ((self.0 as u32 & 0x06) << 2)
            | ((self.0 as u32 & 0x08) << 4)
            | ((self.0 as u32 & 0x10) << 7)
    }

    const fn restrictions(self) -> Restrictions {
        let mut restrictions = Restrictions::NONE;
        if self.contains(Self::NO_OFDM) {
            restrictions = restrictions.union(Restrictions::NO_OFDM);
        }
        if self.contains(Self::NO_OUTDOOR) {
            restrictions = restrictions.union(Restrictions::INDOOR);
        }
        if self.contains(Self::DFS) {
            restrictions = restrictions.union(Restrictions::DFS);
        }
        if self.contains(Self::NO_IR) {
            restrictions = restrictions.union(Restrictions::NO_IR);
        }
        restrictions
    }
}

/// One original rule in database order, including optional v20 fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record {
    /// Original v20 rule flags.
    pub flags: Flags,
    /// Inclusive lower spectrum edge, kHz.
    pub start_khz: u32,
    /// Inclusive upper spectrum edge, kHz.
    pub end_khz: u32,
    /// Raw maximum bandwidth, kHz.
    pub max_bw_khz: u32,
    /// Maximum EIRP in hundredths of a dB.
    pub eirp_mbm: u16,
    /// Original CAC duration, converted from seconds to milliseconds.
    pub cac_ms: u32,
    /// WMM limits in shared units, rounding burst durations down.
    pub wmm: Option<Wmm>,
}

impl Record {
    /// Project this record to the shared RF source. v20 has no 6 GHz
    /// power-class field. Only a wholly 6 GHz, indoor-only rule can be
    /// interpreted as an LPI ceiling; no VLP or AFC permission is inferred.
    /// Ambiguous rules remain in source order but prohibit all transmission,
    /// so omitting a rule cannot expose a later overlapping permission.
    ///
    /// The caller still needs the actual firmware and board sources,
    /// installation environment and the operation-specific RF owner.
    /// # Errors
    /// The record cannot be represented by the shared RF policy.
    pub fn policy_rule(self) -> Result<Rule, Error> {
        let legacy = Classes::one(PowerClass::Legacy);
        let lpi = Classes::one(PowerClass::Lpi);
        let mut restrictions = self.flags.restrictions();
        let classes = if self.end_khz <= SIX_LOW || self.start_khz >= SIX_HIGH {
            legacy
        } else if self.start_khz >= SIX_LOW
            && self.end_khz <= SIX_HIGH
            && self.flags.contains(Flags::NO_OUTDOOR)
        {
            lpi
        } else {
            restrictions = restrictions
                .union(Restrictions::NO_IR)
                .union(Restrictions::NO_CLIENT);
            if self.start_khz < SIX_LOW || self.end_khz > SIX_HIGH {
                legacy.union(lpi)
            } else {
                lpi
            }
        };
        let rule = Rule {
            start_khz: self.start_khz,
            end_khz: self.end_khz,
            max_bw_khz: self.max_bw_khz,
            auto_bw: self.flags.contains(Flags::AUTO_BW),
            classes,
            restrictions,
            limits: Limits {
                eirp_mbm: Some(i32::from(self.eirp_mbm)),
                ..Limits::default()
            },
            cac_ms: self.cac_ms,
            wmm: self.wmm,
        };
        rule.raw_valid().then_some(rule).ok_or(Error::Record)
    }
}

fn bytes(data: &[u8], offset: usize, len: usize) -> Result<&[u8], Error> {
    data.get(offset..offset.checked_add(len).ok_or(Error::Bounds)?)
        .ok_or(Error::Bounds)
}

fn be16(data: &[u8], offset: usize) -> Result<u16, Error> {
    Ok(u16::from_be_bytes(
        bytes(data, offset, 2)?
            .try_into()
            .map_err(|_| Error::Bounds)?,
    ))
}

fn be32(data: &[u8], offset: usize) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(
        bytes(data, offset, 4)?
            .try_into()
            .map_err(|_| Error::Bounds)?,
    ))
}

fn object(data: &[u8], offset: usize, first: usize) -> Result<usize, Error> {
    let ptr = usize::from(be16(data, offset)?) * 4;
    if ptr < first || ptr >= data.len() {
        return Err(Error::Bounds);
    }
    Ok(ptr)
}

fn country_code(code: [u8; 2]) -> bool {
    code == *b"00" || code.iter().all(u8::is_ascii_uppercase)
}

fn edca(data: &[u8]) -> Result<Edca, Error> {
    let [ecw, aifsn, high, low] = *data else {
        return Err(Error::Bounds);
    };
    let min = ecw >> 4;
    let max = ecw & 15;
    if min >= max || aifsn == 0 {
        return Err(Error::Record);
    }
    // The original firmware field is milliseconds. Shared EDCA is in
    // 32-us units; saturating the represented bound only narrows it.
    let cot = u32::from(u16::from_be_bytes([high, low])) * 1000 / 32;
    Ok(Edca {
        cw_min: (1 << min) - 1,
        cw_max: (1 << max) - 1,
        aifsn,
        cot: u16::try_from(cot).unwrap_or(u16::MAX),
    })
}

fn acs(data: &[u8]) -> Result<[Edca; 4], Error> {
    Ok([
        edca(bytes(data, 0, 4)?)?,
        edca(bytes(data, 4, 4)?)?,
        edca(bytes(data, 8, 4)?)?,
        edca(bytes(data, 12, 4)?)?,
    ])
}

fn read_rule_at(data: &[u8], ptr: usize, first: usize) -> Result<Record, Error> {
    if ptr < first || ptr >= data.len() {
        return Err(Error::Bounds);
    }
    let len = usize::from(*data.get(ptr).ok_or(Error::Bounds)?);
    // v20 optional fields are complete 16-bit values. Do not ignore
    // unknown extensions or flags that might impose additional limits.
    if !matches!(len, 16 | 18 | 20) {
        return Err(Error::Record);
    }
    let raw = bytes(data, ptr, len)?;
    let flags = Flags(raw[1]);
    let start_khz = be32(raw, 4)?;
    let end_khz = be32(raw, 8)?;
    let max_bw_khz = be32(raw, 12)?;
    if flags.0 & !0x1f != 0
        || start_khz == 0
        || end_khz <= start_khz
        || max_bw_khz > end_khz - start_khz
        || (max_bw_khz == 0 && !flags.contains(Flags::AUTO_BW))
    {
        return Err(Error::Record);
    }
    let wmm = if len == 20 {
        let ptr = object(data, ptr + 18, first)?;
        let wmm = bytes(data, ptr, 32)?;
        Some(Wmm {
            client: acs(wmm)?,
            ap: acs(bytes(wmm, 16, 16)?)?,
        })
    } else {
        None
    };
    Ok(Record {
        flags,
        start_khz,
        end_khz,
        max_bw_khz,
        eirp_mbm: be16(raw, 2)?,
        cac_ms: if len >= 18 {
            u32::from(be16(raw, 16)?) * 1000
        } else {
            0
        },
        wmm,
    })
}

/// Structurally validated immutable database. Authenticity is the
/// responsibility of the original platform trust owner.
#[derive(Clone, Copy, Debug)]
pub struct Database<'a> {
    data: &'a [u8],
    first_object: usize,
}

impl<'a> Database<'a> {
    /// Validate every referenced country collection, rule and WMM record,
    /// including those not selected by the first country request.
    ///
    /// # Errors
    /// Unknown version, missing table terminator, invalid pointer, record,
    /// duplicate country or unsupported format extension.
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        if !data.starts_with(HEADER) {
            return Err(Error::Version);
        }
        let mut count = 0;
        let first_object = loop {
            let at = HEADER.len() + count * COUNTRY_SIZE;
            let row = bytes(data, at, COUNTRY_SIZE)?;
            if row[2..] == [0, 0] {
                if row[..2] != [0, 0] || count == 0 {
                    return Err(Error::Country);
                }
                break at + COUNTRY_SIZE;
            }
            if count == MAX_COUNTRIES || !country_code([row[0], row[1]]) {
                return Err(Error::Country);
            }
            if data[HEADER.len()..at]
                .as_chunks::<COUNTRY_SIZE>()
                .0
                .iter()
                .any(|old| old[..2] == row[..2])
            {
                return Err(Error::Country);
            }
            count += 1;
        };
        let database = Self { data, first_object };
        for country in database.countries() {
            for rule in country?.rules() {
                rule?;
            }
        }
        Ok(database)
    }

    fn country_at(self, at: usize) -> Result<Country<'a>, Error> {
        let row = bytes(self.data, at, COUNTRY_SIZE)?;
        let ptr = object(self.data, at + 2, self.first_object)?;
        let header = bytes(self.data, ptr, 4)?;
        // Collection header contains only len, count and DFS region in v20.
        if header[0] != 3 {
            return Err(Error::Record);
        }
        let region = match header[2] {
            0 => DfsRegion::Unset,
            1 => DfsRegion::Fcc,
            2 => DfsRegion::Etsi,
            3 => DfsRegion::Jp,
            _ => return Err(Error::Record),
        };
        let pointers = bytes(self.data, ptr + 4, usize::from(header[1]) * 2)?;
        Ok(Country {
            database: self,
            alpha2: [row[0], row[1]],
            dfs_region: region,
            pointers,
        })
    }

    /// Exact country table order (collections may be shared by countries).
    pub fn countries(self) -> impl ExactSizeIterator<Item = Result<Country<'a>, Error>> {
        (HEADER.len()..self.first_object - COUNTRY_SIZE)
            .step_by(COUNTRY_SIZE)
            .map(move |at| self.country_at(at))
    }

    /// Find exactly the requested country, without a world fallback.
    /// # Errors
    /// A referenced record is invalid.
    pub fn country(self, alpha2: [u8; 2]) -> Result<Option<Country<'a>>, Error> {
        for item in self.countries() {
            let country = item?;
            if country.alpha2 == alpha2 {
                return Ok(Some(country));
            }
        }
        Ok(None)
    }
}

/// Borrowed country domain with the original ordered rule pointers.
#[derive(Clone, Copy, Debug)]
pub struct Country<'a> {
    database: Database<'a>,
    pointers: &'a [u8],
    /// Original country identity, including 00 for the world domain.
    pub alpha2: [u8; 2],
    /// Original database DFS region.
    pub dfs_region: DfsRegion,
}

impl<'a> Country<'a> {
    /// Exact number of original rules, including non-WLAN bands.
    #[must_use = "size caller-owned domain storage for the original rule count"]
    pub const fn len(self) -> usize {
        self.pointers.len() / 2
    }

    /// No rules are defined for this country.
    #[must_use = "an empty domain conveys no authority"]
    pub const fn is_empty(self) -> bool {
        self.pointers.is_empty()
    }

    /// Read rules in the original domain order.
    pub fn rules(self) -> impl ExactSizeIterator<Item = Result<Record, Error>> + use<'a> {
        // Use the original relative location; no pointer-to-integer
        // conversion or unaligned reference is needed.
        self.pointers.as_chunks::<2>().0.iter().map(move |row| {
            let word = u16::from_be_bytes(*row);
            self.database.rule_at(word)
        })
    }
}

impl Database<'_> {
    fn rule_at(self, word: u16) -> Result<Record, Error> {
        // Pass a direct validated word offset to the record reader.
        read_rule_at(self.data, usize::from(word) * 4, self.first_object)
    }
}
