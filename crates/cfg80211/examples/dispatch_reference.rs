// SPDX-License-Identifier: GPL-2.0-only
//! Compare exact pinned cfg80211 key geometry for known cipher suites.
use wireless_cfg80211::dispatch::{Limits, Qualified, keys::validate_install};

fn main() {
    let ciphers = [
        0x000f_ac01,
        0x000f_ac02,
        0x000f_ac04,
        0x000f_ac05,
        0x000f_ac08,
        0x000f_ac09,
        0x000f_ac0a,
        0x000f_ac06,
        0x000f_ac0b,
        0x000f_ac0c,
        0x000f_ac0d,
    ];
    for caps in 0..8 {
        let mut features = Qualified::default();
        if caps & 1 != 0 {
            features = features.union(Qualified::EXTENDED_KEY_ID);
        }
        if caps & 2 != 0 {
            features = features.union(Qualified::BEACON_PROTECTION);
        }
        let limits = Limits {
            features,
            ciphers: if caps & 4 != 0 {
                &ciphers
            } else {
                &ciphers[..7]
            },
            ..Limits::default()
        };
        for cipher in ciphers {
            for index in 0..9 {
                for pairwise in [false, true] {
                    for mode in 0..3 {
                        for len in [0, 5, 13, 16, 32, 33] {
                            for seq in [None, Some(0), Some(5), Some(6), Some(7)] {
                                let result = validate_install(
                                    cipher, index, pairwise, mode, len, seq, limits,
                                );
                                println!(
                                    "{}",
                                    result.map_or_else(
                                        wireless_cfg80211::dispatch::Error::linux,
                                        |()| 0
                                    )
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}
