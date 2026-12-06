// SPDX-License-Identifier: GPL-2.0-only
//! HT SMPS and ordinary VHT operating-mode projections for the C oracle.
use wireless_mac80211::smps::{Smps, Vht};

fn main() {
    for raw in 0..=u8::MAX {
        let mode = Smps::from_action(raw).map_or(-1, |mode| i16::from(mode.nl80211()));
        println!("S {raw} {mode}");
    }
    for raw in 0..=u8::MAX {
        if let Some(mode) = Vht::decode(raw)
            && !mode.beamforming
        {
            println!("V {raw} {} {}", mode.rx.get(), mode.width as u8);
        }
    }
}
