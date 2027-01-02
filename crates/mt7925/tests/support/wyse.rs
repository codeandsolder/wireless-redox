// SPDX-License-Identifier: GPL-2.0-only
//! Synthetic installation and workspaces shared by the client and MCU tests.

use wireless_cfg80211::regulatory as rf;
use wireless_mt7925::{
    board_policy::{Board, PowerRange},
    host_regulatory::ChannelSnapshot,
    profile::Profile,
};

pub const STOCK: &str = "wireless-redox-wyse-stock-v1\nPL indoor 100 10100\n2412 HE20 3 3 02:01:02:03:04:05\n22 26 26 26 13 19 25 26\n";

pub struct Workspace {
    pub native: Vec<ChannelSnapshot>,
    pub radio: Vec<rf::RadioChannel>,
    pub rules: Vec<rf::Rule>,
}

impl Workspace {
    pub fn new(profile: Profile, board: &Board<impl AsRef<[PowerRange]>>) -> Self {
        let channels: Vec<_> = profile
            .bands()
            .flat_map(wireless_mt7925::profile::BandProfile::channels)
            .collect();
        Self {
            native: channels
                .iter()
                .map(|&channel| ChannelSnapshot {
                    channel,
                    flags: 0,
                    power_dbm: 0,
                    reg_power_dbm: 0,
                    antenna_gain_dbi: 0,
                    dfs_state: 0,
                    psd_dbm_mhz: 0,
                })
                .collect(),
            radio: channels
                .iter()
                .map(|&channel| rf::RadioChannel {
                    channel,
                    max_bw_khz: 20_000,
                    ofdm_bw_khz: 0,
                    he_bw_khz: 0,
                    eht_bw_khz: 0,
                    restrictions: rf::Restrictions::NO_20,
                    features: rf::RadioFeatures::NONE,
                    radar_regions: rf::DfsRegions::NONE,
                })
                .collect(),
            rules: board.board_rules().collect(),
        }
    }
}
