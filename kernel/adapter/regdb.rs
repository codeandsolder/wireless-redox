// SPDX-License-Identifier: GPL-2.0-only
//! Verified module-wide regulatory database, with independent RF and
//! discovery projections of the same original ordered rules.
//! Load and prepare outside Core. Install domain snapshots only through
//! the original global regulatory owner and its radio revocation gate.

use core::num::NonZeroU32;
use kernel::prelude::*;
use wireless_cfg80211::{
    dispatch::replies::{RegBandwidth, RegDomain, RegRule, RegScope},
    regulatory::{
        DfsRegion, Rule, Source,
        regdb::{self, Record},
    },
};

use super::firmware_blob::Firmware;

unsafe extern "C" {
    fn wireless_redox_verify_regdb(
        data: *const u8,
        size: usize,
        signature: *const u8,
        sig_size: usize,
    ) -> c_int;
}

/// Exact immutable firmware allocation after signature and structural
/// validation. The parser never becomes an independent trust authority.
pub(crate) struct Verified {
    firmware: Firmware,
}

impl Verified {
    pub(crate) fn load() -> Result<Self> {
        let firmware = Firmware::request_global(c"regulatory.db")?;
        let signature = Firmware::request_global(c"regulatory.db.p7s")?;
        Self::verify(firmware, &signature)
    }

    fn verify(firmware: Firmware, signature: &Firmware) -> Result<Self> {
        let data = firmware.data();
        let sig = signature.data();
        // SAFETY: both immutable firmware allocations outlive the
        // synchronous kernel verification, which retains no byte pointer.
        kernel::error::to_result(unsafe {
            wireless_redox_verify_regdb(data.as_ptr(), data.len(), sig.as_ptr(), sig.len())
        })?;
        regdb::Database::parse(data).map_err(|_| EINVAL)?;
        Ok(Self { firmware })
    }

    /// Construct both projections from one verified country collection.
    /// No implicit world fallback, country guessing, or RF programming.
    #[inline(never)]
    pub(crate) fn country(&self, alpha2: [u8; 2]) -> Result<Domain> {
        let db = regdb::Database::parse(self.firmware.data()).map_err(|_| EINVAL)?;
        let country = db.country(alpha2).map_err(|_| EINVAL)?.ok_or(ENOENT)?;
        let mut records = KVVec::with_capacity(country.len(), GFP_KERNEL)?;
        let mut rules = KVVec::with_capacity(country.len(), GFP_KERNEL)?;
        let mut report = KVVec::with_capacity(country.len(), GFP_KERNEL)?;
        for record in country.rules() {
            let record = record.map_err(|_| EINVAL)?;
            rules.push(record.policy_rule().map_err(|_| EINVAL)?, GFP_KERNEL)?;
            records.push(record, GFP_KERNEL)?;
        }
        for (index, record) in records.iter().enumerate() {
            report.push(report_rule(&records, index, *record)?, GFP_KERNEL)?;
        }
        Ok(Domain {
            alpha2,
            dfs_region: country.dfs_region,
            rules,
            report,
        })
    }
}

/// A selected country, not a radio grant or an independently acknowledged
/// firmware domain. The original owner supplies revision and scope.
pub(crate) struct Domain {
    alpha2: [u8; 2],
    dfs_region: DfsRegion,
    rules: KVVec<Rule>,
    report: KVVec<RegRule>,
}

impl Domain {
    pub(crate) const fn alpha2(&self) -> [u8; 2] {
        self.alpha2
    }

    pub(crate) fn source(&self) -> Source<'_> {
        Source::ordered(self.rules.as_slice())
    }

    pub(crate) fn report(&self, scope: RegScope) -> RegDomain<'_> {
        RegDomain {
            alpha2: self.alpha2,
            dfs_region: self.dfs_region,
            rules: self.report.as_slice(),
            scope,
        }
    }

    pub(crate) const fn dfs_region(&self) -> DfsRegion {
        self.dfs_region
    }
}

fn report_rule(records: &[Record], index: usize, record: Record) -> Result<RegRule> {
    let bandwidth = if let Some(raw) = NonZeroU32::new(record.max_bw_khz) {
        RegBandwidth::Explicit(raw)
    } else {
        // The global report describes the original v20 collection, not
        // the additional 6 GHz restrictions in its RF projection.
        let mut first = record;
        let mut last = record;
        for previous in records[..index].iter().rev() {
            if previous.end_khz < first.start_khz {
                break;
            }
            first = *previous;
        }
        for next in &records[index + 1..] {
            if next.start_khz > last.end_khz {
                break;
            }
            last = *next;
        }
        let width = NonZeroU32::new(last.end_khz.saturating_sub(first.start_khz)).ok_or(EINVAL)?;
        RegBandwidth::Resolved(width)
    };
    Ok(RegRule {
        flags: record.flags.nl80211(),
        start_khz: record.start_khz,
        end_khz: record.end_khz,
        bandwidth,
        gain_mbi: 0,
        eirp_mbm: u32::from(record.eirp_mbm),
        cac_ms: record.cac_ms,
        psd_dbm_mhz: None,
    })
}
