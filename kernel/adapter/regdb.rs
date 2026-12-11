// SPDX-License-Identifier: GPL-2.0-only
//! Verified module-wide regulatory database, with independent RF and
//! discovery projections of the same original ordered rules.
//! Load and prepare outside Core. Install domain snapshots only through
//! the original global regulatory owner and its radio revocation gate.

use core::num::{NonZeroU32, NonZeroU64};
use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::{
    dispatch::{
        self,
        replies::{RegBandwidth, RegDomain, RegRule, RegScope},
    },
    regulatory::{
        DfsRegion, Rule, Source,
        regdb::{self, Record},
    },
    runtime::regulatory::{self, CountryDomain},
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
        // The global report describes the original ordered v20 collection.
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

/// Clones retain the original authenticated database, never reload an
/// uncorrelated country file during an out-of-lock country lookup.
#[derive(Clone)]
pub(crate) struct Loader(Arc<Verified>);

/// Retain the exact selected rule storage for all affected radio owners.
#[derive(Clone)]
pub(crate) struct Snapshot(Arc<Domain>);

impl CountryDomain for Snapshot {
    fn alpha2(&self) -> [u8; 2] {
        self.0.alpha2
    }

    fn report(&self, scope: RegScope) -> RegDomain<'_> {
        self.0.report(scope)
    }
}

impl Snapshot {
    pub(crate) fn domain(&self) -> &Domain {
        &self.0
    }
}

impl regulatory::Loader for Loader {
    type Domain = Snapshot;

    fn country(&self, alpha2: [u8; 2]) -> dispatch::Result<Snapshot> {
        let domain = self
            .0
            .country(alpha2)
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        Ok(Snapshot(
            Arc::new(domain, GFP_KERNEL).map_err(|_| dispatch::Error::NO_MEMORY)?,
        ))
    }
}

/// The actual module-wide control authority uses the same native router
/// implementation tested with retained frontend slots.
pub(crate) type Global = regulatory::Controller<Loader>;

pub(crate) fn global() -> Result<Global> {
    let verified = Arc::new(Verified::load()?, GFP_KERNEL)?;
    // The C family bridge admits one registration per module lifetime.
    Global::new(NonZeroU64::MIN, Loader(verified)).map_err(|error| Error::from_errno(error.linux()))
}
