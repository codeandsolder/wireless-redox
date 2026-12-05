// SPDX-License-Identifier: GPL-2.0-only
//! Emit ordinary TIM elements for comparison against the original C oracle.

use std::{
    io::{self, Write},
    num::NonZeroU8,
};
use wireless_mac80211::ap::{Aid, Tim};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rng = 0x9e37_79b9_u32;
    let mut output = io::BufWriter::new(io::stdout().lock());
    for i in 0..8192_u16 {
        let mut tim = Tim::new();
        let mut set = |aid| {
            if let Ok(aid) = Aid::new(aid) {
                tim.set(aid, true);
            }
        };
        if i < 2008 {
            set(i);
        } else if i < 4016 {
            set(i - 2008);
            set(2007);
        } else {
            for _ in 0..i % 48 {
                rng ^= rng << 13;
                rng ^= rng >> 17;
                rng ^= rng << 5;
                set(u16::try_from(1 + rng % 2007)?);
            }
        }
        let period = NonZeroU8::new(u8::try_from(1 + i % 255)?).ok_or("period")?;
        let previous = u8::try_from(i / 3 % u16::from(period.get()))?;
        let count = if i % 3 == 0 {
            previous
        } else if previous == 0 {
            period.get() - 1
        } else {
            previous - 1
        };
        let mut bytes = [0; 256];
        let encoded = tim
            .write(period, count, i % 2 != 0, &mut bytes)
            .map_err(|error| format!("{error:?}"))?;
        output.write_all(encoded)?;
    }
    output.flush()?;
    Ok(())
}
