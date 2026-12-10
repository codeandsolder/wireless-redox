// SPDX-License-Identifier: GPL-2.0-only
//! Actual Wyse board policy for the physical Host::initial transaction.
//!
//! The platform owner supplies explicit installation evidence and retains
//! the returned Board for all later waveform power requests. The original
//! native country transaction still verifies/programs the current CLC.

use kernel::{
    alloc::KVVec,
    device::{Core, Device},
    pci,
    prelude::*,
    time::{ClockSource, NSEC_PER_MSEC, RealTime},
};
use wireless_cfg80211::regulatory as rf;
use wireless_ieee80211::channel::{Band, Channel};
use wireless_mt7925::{
    board_policy::{Board, Digests, Identity, Installation, PowerRange, record::Record},
    clc::{Country, Environment},
    host_regulatory::ChannelSnapshot,
    profile::Profile,
    regulatory::flags,
};

use super::{
    boot::{Boot, Initial, Policy},
    physical::{Host, Physical},
};
use crate::{
    firmware_blob::Firmware, mt7925::monotonic_ms, mt7925_driver::Live, wireless_core::Arena,
};

// Exact exported Linux SHA-256 library ABI in the qualified kernel.
unsafe extern "C" {
    fn sha256(data: *const u8, len: usize, out: *mut u8);
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    let mut result = [0; 32];
    // SAFETY: the retained firmware slice remains readable for its entire
    // length; result is an exclusive writable SHA256_DIGEST_SIZE buffer.
    // sha256 is synchronous and retains neither pointer.
    unsafe { sha256(bytes.as_ptr(), bytes.len(), result.as_mut_ptr()) };
    result
}

/// Verify all PCI identity fields before preparing this platform.
pub(crate) fn identity(pdev: &pci::Device<Core>) -> Result<Identity> {
    let actual = Identity {
        vendor: pdev.vendor_id().as_raw(),
        device: pdev.device_id(),
        subsystem_vendor: pdev.subsystem_vendor_id(),
        subsystem_device: pdev.subsystem_device_id(),
    };
    if actual != Identity::WYSE {
        return Err(ENODEV);
    }
    Ok(actual)
}

/// Immutable installation rows retained by the physical board owner.
pub(crate) struct Ranges(KVVec<PowerRange>);

impl AsRef<[PowerRange]> for Ranges {
    fn as_ref(&self) -> &[PowerRange] {
        self.0.as_slice()
    }
}

/// Read the locally administered record before starting native firmware.
/// Only an absent file permits the independently observed PL receive-only
/// default. An invalid, inaccessible or expired supplied record is an error.
#[inline(never)]
pub(crate) fn load(pdev: &pci::Device<Core>) -> Result<Installation<Ranges>> {
    let blob = match Firmware::request(
        pdev.as_ref() as &Device<Core>,
        c"wireless-redox/wyse-mt7925-installation-v1",
    ) {
        Ok(blob) => blob,
        Err(ENOENT) => {
            pr_info!("MT7925 installation record absent: PL receive-only evidence\n");
            return Ok(Installation {
                country: Country::new(*b"PL").map_err(|_| EINVAL)?,
                environment: Environment::Any,
                expires_ms: monotonic_ms()
                    .checked_add(24 * 60 * 60 * 1000)
                    .ok_or(EOVERFLOW)?,
                ranges: Ranges(KVVec::new()),
            });
        }
        Err(error) => return Err(error),
    };
    let record = Record::parse(blob.data()).map_err(|_| {
        pr_err!("MT7925 installation record malformed or foreign\n");
        EINVAL
    })?;
    let count = record.range_count();
    let mut ranges = KVVec::with_capacity(count, GFP_KERNEL)?;
    for range in record.ranges() {
        ranges
            .push_within_capacity(range.map_err(|_| EINVAL)?)
            .map_err(|_| ENOMEM)?;
    }
    // Sample monotonic first so time spent obtaining UTC cannot lengthen
    // the lease. The installation administrator must supply correct UTC.
    let now = monotonic_ms();
    let utc = u64::try_from(RealTime::ktime_get() / NSEC_PER_MSEC).map_err(|_| EINVAL)?;
    let installation = record.install(Ranges(ranges), utc, now).map_err(|_| {
        pr_err!("MT7925 installation record outside validity or invalid\n");
        EINVAL
    })?;
    pr_info!(
        "MT7925 installation record accepted: {} spectral ranges\n",
        count
    );
    Ok(installation)
}

const EMPTY_CHANNEL: Channel = Channel {
    band: Band::Ghz2,
    number: 0,
};

/// Apply the original board, firmware and shared RF authority, and retain
/// the exact installation for subsequent power evidence. The supplied
/// frontend limits are narrowed, never replaced by assumed capabilities.
#[inline(never)]
pub(crate) fn prepare<H: Host, R: AsRef<[PowerRange]>>(
    identity: Identity,
    live: &mut Live<'_, Physical<H>>,
    boot: &mut Boot<'_>,
    installation: Installation<R>,
) -> Result<(Initial, Board<R>)> {
    let board = {
        let (config, images) = live.context.firmware_inputs()?;
        if config.epoch() != live.inventory.epoch() {
            return Err(ENODEV);
        }
        let (patch, ram) = images.bytes();
        Board::new(
            identity,
            config.capabilities,
            Digests {
                ram: digest(ram),
                patch: digest(patch),
            },
            config.clc,
            installation,
            monotonic_ms(),
        )
        .map_err(|_| EINVAL)?
    };
    live.context
        .qualify_retirement_layouts(board.station_layout(), board.hif_layout())?;
    boot.profile = board.profile_limits(boot.profile);
    let profile = Profile::new(live.inventory.capabilities, boot.profile).map_err(|_| EINVAL)?;
    let count = profile.bands().map(|band| band.channels().count()).sum();
    let mut snapshot = Arena::allocate(count, || ChannelSnapshot {
        channel: EMPTY_CHANNEL,
        flags: flags::DISABLED,
        power_dbm: -63,
        reg_power_dbm: -63,
        antenna_gain_dbi: 0,
        dfs_state: 0,
        psd_dbm_mhz: 0,
    })?;
    let mut radio = Arena::allocate(count, || rf::RadioChannel {
        channel: EMPTY_CHANNEL,
        max_bw_khz: 20_000,
        ofdm_bw_khz: 0,
        he_bw_khz: 0,
        eht_bw_khz: 0,
        restrictions: rf::Restrictions::NO_20,
        features: rf::RadioFeatures::NONE,
        radar_regions: rf::DfsRegions::NONE,
    })?;
    let mut board_rules = {
        let mut rules = board.board_rules();
        let first = rules.next().ok_or(EINVAL)?;
        Arena::allocate(1 + rules.count(), || first)?
    };
    let resolved = board
        .resolve(profile, &mut snapshot, &mut radio, &mut board_rules)
        .map_err(|_| EINVAL)?;
    let initial = Initial::prepare::<H>(
        live,
        boot,
        &Policy {
            domain: resolved.domain,
            snapshot: resolved.snapshot,
            shared: resolved.shared,
        },
        |channel| board.limit(channel),
    )?;
    Ok((initial, board))
}
