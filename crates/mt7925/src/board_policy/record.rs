// SPDX-License-Identifier: GPL-2.0-only
//! Decode a privileged installation owner's explicit, time-bounded power
//! evidence. A record is not a source of inferred RF measurements.

use core::str::{FromStr, Lines, SplitAsciiWhitespace};

use super::{Error, Installation, Power, PowerRange, installation_valid, range_valid};
use crate::{
    clc::{Country, Environment},
    regulatory::Access,
};

/// Exact versioned local deployment record. The original authority
/// specifies occupied spectral intervals, not channel centers.
#[derive(Clone, Debug)]
pub struct Record<'a> {
    country: Country,
    environment: Environment,
    valid_from_unix_ms: u64,
    valid_until_unix_ms: u64,
    rows: Lines<'a>,
    reference: Option<super::stock::Reference>,
}

fn field<T: FromStr>(fields: &mut SplitAsciiWhitespace<'_>) -> Result<T, Error> {
    fields
        .next()
        .ok_or(Error::Installation)?
        .parse()
        .map_err(|_| Error::Installation)
}

fn range(line: &str) -> Result<PowerRange, Error> {
    let mut fields = line.split_ascii_whitespace();
    let start_khz = field(&mut fields)?;
    let end_khz = field(&mut fields)?;
    let access = match fields.next() {
        Some("listen") => Access::Listen,
        Some("client") => Access::Client,
        Some("initiate") => Access::Initiate,
        _ => return Err(Error::Installation),
    };
    let power = Power {
        access,
        conducted: field(&mut fields)?,
        sar: field(&mut fields)?,
        user: field(&mut fields)?,
        antenna_gain: field(&mut fields)?,
        eirp_gain: field(&mut fields)?,
    };
    let range = PowerRange {
        start_khz,
        end_khz,
        power,
    };
    if fields.next().is_some() || !range_valid(&range) {
        return Err(Error::Installation);
    }
    Ok(range)
}

impl<'a> Record<'a> {
    /// Validate the complete original byte record. The first line is the
    /// installation format/board identity, the second is country,
    /// environment, not-before and not-after UNIX milliseconds. The
    /// remaining input is either measured ranges or a fixed stock reference.
    /// No row may be ignored, reordered, silently clamped or inferred.
    ///
    /// # Errors
    /// Invalid encoding, unknown identity/version, inconsistent dates,
    /// malformed, unsorted, overlapping or out-of-band rows.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let text = core::str::from_utf8(bytes).map_err(|_| Error::Installation)?;
        let mut lines = text.lines();
        let stock = match lines.next() {
            Some("wireless-redox-wyse-installation-v1") => false,
            Some("wireless-redox-wyse-stock-v1") => true,
            _ => return Err(Error::Identity),
        };
        let mut metadata = lines
            .next()
            .ok_or(Error::Installation)?
            .split_ascii_whitespace();
        let country = match metadata.next() {
            Some("PL") => Country::new(*b"PL").map_err(|_| Error::Identity)?,
            _ => return Err(Error::Identity),
        };
        let environment = match metadata.next() {
            Some("unknown") => Environment::Any,
            Some("indoor") => Environment::Indoor,
            Some("outdoor") => Environment::Outdoor,
            _ => return Err(Error::Installation),
        };
        let valid_from_unix_ms = field(&mut metadata)?;
        let valid_until_unix_ms = field(&mut metadata)?;
        if metadata.next().is_some()
            || valid_from_unix_ms == 0
            || valid_from_unix_ms >= valid_until_unix_ms
        {
            return Err(Error::Installation);
        }
        let reference = if stock {
            let radio = lines.next().ok_or(Error::Installation)?;
            let powers = lines.next().ok_or(Error::Installation)?;
            if environment != Environment::Indoor || lines.next().is_some() {
                return Err(Error::Installation);
            }
            Some(super::stock::Reference::parse(radio, powers)?)
        } else {
            None
        };
        let mut previous_end = None;
        for row in lines.clone() {
            let current = range(row)?;
            if previous_end.is_some_and(|end| end > current.start_khz) {
                return Err(Error::Installation);
            }
            previous_end = Some(current.end_khz);
        }
        Ok(Self {
            country,
            environment,
            valid_from_unix_ms,
            valid_until_unix_ms,
            rows: lines,
            reference,
        })
    }

    /// Exact number of original range records.
    #[must_use = "inspect the complete installation power inventory"]
    pub fn range_count(&self) -> usize {
        self.rows.clone().count()
    }

    /// Decode original validated records into caller-owned storage. The
    /// result type does not silently drop a row even if decoding fails.
    pub fn ranges(&self) -> impl Iterator<Item = Result<PowerRange, Error>> + '_ {
        self.rows.clone().map(range)
    }

    /// Convert the independently supplied wall-clock validity window
    /// into a single absolute deadline on the actual RF owner's clock.
    /// Rebinding with the same record cannot create a fresh duration.
    ///
    /// # Errors
    /// Time outside the original window, arithmetic overflow, or storage
    /// that does not contain every original range in order.
    pub fn install<R: AsRef<[PowerRange]>>(
        &self,
        ranges: R,
        unix_now_ms: u64,
        monotonic_now_ms: u64,
    ) -> Result<Installation<R>, Error> {
        if unix_now_ms < self.valid_from_unix_ms
            || unix_now_ms >= self.valid_until_unix_ms
            || ranges.as_ref().len() != self.range_count()
            || self
                .ranges()
                .zip(ranges.as_ref())
                .any(|(row, stored)| row != Ok(*stored))
        {
            return Err(Error::Installation);
        }
        let expires_ms = monotonic_now_ms
            .checked_add(self.valid_until_unix_ms - unix_now_ms)
            .ok_or(Error::Installation)?;
        let installation = Installation {
            country: self.country,
            environment: self.environment,
            expires_ms,
            reference: self.reference,
            ranges,
        };
        if !installation_valid(&installation, monotonic_now_ms) {
            return Err(Error::Installation);
        }
        Ok(installation)
    }
}
