// SPDX-License-Identifier: GPL-2.0-only
use std::{
    io::{self, Write},
    num::NonZeroU64,
};
use wireless_ath12k::{
    scan::{Dwell, Lane, Priority, Request, ShortHint},
    transport::{BootIdentity, Radio, VifTarget},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let radio = Radio {
        boot: BootIdentity {
            device: NonZeroU64::MIN,
            generation: NonZeroU64::MIN,
        },
        firmware_pdev: 7,
    };
    let mut lane = Lane::new(radio);
    let mut output = io::BufWriter::new(io::stdout().lock());
    let mut bytes = [0; 2048];
    let channels = [2412, 2437, 2462, 5180, 5200, 5955, 5975, 6115];
    let ssids: &[&[u8]] = &[b"", b"wireless-redox", b"12345678901234567890123456789012"];
    let bssids = [[255; 6], [2, 1, 2, 3, 4, 5]];
    let mut ies = [0; 512];
    for (i, b) in ies.iter_mut().enumerate() {
        *b = u8::try_from(i % 256)?;
    }
    for i in 0u32..8192 {
        let identity = lane
            .reserve(VifTarget {
                radio,
                vdev: i % 32,
                incarnation: NonZeroU64::MIN,
            })
            .map_err(|e| format!("{e:?}"))?;
        let hints = [ShortHint {
            frequency_flags: 5955,
            ssid: i.wrapping_mul(123_456_789),
        }];
        let flags = 0x10 | (i & 1) | ((i % 5) << 21);
        let req = Request {
            priority: Priority::VeryLow,
            dwell: Dwell {
                active: 50 + i % 100,
                passive: 150 + i % 200,
                ..Dwell::default()
            },
            flags,
            probes: i % 4,
            channels: &channels[..=usize::try_from(i % 8)?],
            ssids: &ssids[..usize::try_from(i % 4)?],
            bssids: &bssids[..=usize::try_from(i % 2)?],
            ies: &ies[..usize::try_from(i % 513)?],
            short_hints: &hints[..usize::try_from(i % 2)?],
            bssid_hints: &[],
        };
        let len = req
            .encode(identity, &mut bytes, 2048)
            .map_err(|e| format!("{e:?}"))?;
        output.write_all(&bytes[..len])?;
        output.write_all(&identity.stop())?;
        lane.cancel(identity).map_err(|e| format!("{e:?}"))?;
    }
    output.flush()?;
    Ok(())
}
