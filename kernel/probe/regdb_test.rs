// SPDX-License-Identifier: GPL-2.0-only
//! Isolated qualification of the actual native signed-regdb loader.
//! No wireless family, physical device, or RF permission is registered.

use kernel::prelude::*;
use wireless_cfg80211::{
    dispatch::replies::RegScope,
    regulatory::{DfsRegion, PowerClass},
};

#[allow(
    dead_code,
    reason = "production firmware owner has device-local callers"
)]
#[path = "../adapter/firmware_blob.rs"]
mod firmware_blob;
#[path = "../adapter/regdb.rs"]
mod regdb;

module! {
    type: RegdbTest,
    name: "wireless_regdb_test",
    authors: ["wireless-redox contributors"],
    description: "Isolated native verified regulatory database qualification",
    license: "GPL",
}

struct RegdbTest;

impl kernel::Module for RegdbTest {
    fn init(_: &'static ThisModule) -> Result<Self> {
        let db = regdb::Verified::load()?;
        let pl = db.country(*b"PL")?;
        let report = pl.report(RegScope::Global { cell_hint: false });
        // Independently recorded from released wireless-regdb 2026.09.03.
        // Include non-WLAN records in global GET_REG discovery.
        if report.alpha2 != *b"PL"
            || report.rules.len() != 7
            || pl.dfs_region() != DfsRegion::Etsi
            || report.rules[1].eirp_mbm != 2301
            || report.rules[5].bandwidth.khz() != 320_000
            || report.rules[6].start_khz != 57_000_000
        {
            return Err(EINVAL);
        }
        let source = pl.source();
        let lpi = source.rules.get(5).ok_or(EINVAL)?;
        let wmm = lpi.wmm.ok_or(EINVAL)?;
        if !lpi.classes.contains(PowerClass::Lpi)
            || !lpi.classes.contains(PowerClass::Standard)
            || wmm.client[0].cot != 62
            || wmm.ap[2].cw_max != 63
        {
            return Err(EINVAL);
        }
        let world = db.country(*b"00")?;
        if world
            .report(RegScope::Global { cell_hint: false })
            .rules
            .len()
            != 9
            || !matches!(db.country(*b"ZZ"), Err(ENOENT))
        {
            return Err(EINVAL);
        }
        let global = regdb::global()?;
        let initial = global.snapshot();
        if initial
            .domain
            .domain()
            .report(RegScope::Global { cell_hint: false })
            .alpha2
            != *b"00"
            || initial.revision != 1
        {
            return Err(EINVAL);
        }
        pr_info!("wireless-redox: verified regulatory.db and exact PL/world projections\n");
        Ok(Self)
    }
}
