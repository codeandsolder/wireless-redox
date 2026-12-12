// SPDX-License-Identifier: GPL-2.0-only
//! Actual Wyse board policy for the physical Host::initial transaction.
//!
//! The platform owner supplies explicit installation evidence and retains
//! the returned Board for all later waveform power requests. The original
//! native country transaction still verifies/programs the current CLC.

use kernel::{device::Core, pci, prelude::*};
use wireless_cfg80211::regulatory as rf;
use wireless_ieee80211::channel::{Band, Channel};
use wireless_mt7925::{
    board_policy::{Board, Digests, Identity, Installation},
    ftm::route,
    host_regulatory::ChannelSnapshot,
    profile::Profile,
    regulatory::flags,
};

use super::{
    boot::{Boot, Initial, Policy},
    physical::{Host, Physical},
};
use crate::{mt7925::monotonic_ms, mt7925_driver::Live, wireless_core::Arena};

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

const EMPTY_CHANNEL: Channel = Channel {
    band: Band::Ghz2,
    number: 0,
};

/// Apply the original board, firmware and shared RF authority, and retain
/// the exact installation for subsequent power evidence. The supplied
/// frontend limits are narrowed, never replaced by assumed capabilities.
#[inline(never)]
pub(crate) fn prepare<'installation, H: Host>(
    identity: Identity,
    live: &mut Live<'_, Physical<H>>,
    boot: &mut Boot<'_>,
    installation: Installation<'installation>,
) -> Result<(Initial, Board<'installation>)> {
    let (board, timing_profile) = {
        let (config, images) = live.context.firmware_inputs()?;
        if config.epoch() != live.inventory.epoch() {
            return Err(ENODEV);
        }
        let (patch, ram) = images.bytes();
        let digests = Digests {
            ram: digest(ram),
            patch: digest(patch),
        };
        let timing_profile = route::Profile::qualify(config.epoch(), identity, digests);
        let board = Board::new(
            identity,
            config.capabilities,
            digests,
            config.clc,
            installation,
            monotonic_ms(),
        )
        .map_err(|_| EINVAL)?;
        (board, timing_profile)
    };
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
    let mut rules = board.board_rules();
    let first = rules.next().ok_or(EINVAL)?;
    let mut board_rules = Arena::allocate(1 + rules.count(), || first)?;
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
    if let Some(profile) = timing_profile {
        live.context.control.install_ftm(profile)?;
    }
    Ok((initial, board))
}
