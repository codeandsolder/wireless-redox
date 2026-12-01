// SPDX-License-Identifier: GPL-2.0-only
use std::{
    io::{self, Write},
    num::{NonZeroU32, NonZeroU64},
};
use wireless_ath12k::{
    mgmt_tx::{COMMAND_BYTES, Frequency, Intent, LinkSelection, Mapping, Request},
    transport::{BootIdentity, Radio, VifTarget},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let boot = BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    };
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut frame = [0; 1024];
    let mut buffer = [0; COMMAND_BYTES];
    for sample in 0u32..16384 {
        let length = 26 + usize::try_from((sample * 37) % 999)?;
        for (i, b) in frame[..length].iter_mut().enumerate() {
            *b = sample.wrapping_add(u32::try_from(i)?).to_le_bytes()[0];
        }
        frame[0] = 0xd0;
        frame[1] = 0;
        frame[22] &= 0xf0;
        frame[4..10].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
        frame[10..16].copy_from_slice(&[2, 6, 7, 8, 9, 10]);
        frame[16..22].copy_from_slice(&[2, 6, 7, 8, 9, 10]);
        let addr = NonZeroU64::new(0x1234_5678_0000 + u64::from(sample) * 4096).ok_or("address")?;
        let mapping = Mapping::new(addr, u32::try_from(length)?).map_err(|e| format!("{e:?}"))?;
        let intent = Intent {
            target: VifTarget {
                radio: Radio {
                    boot,
                    firmware_pdev: 7,
                },
                vdev: sample % 64,
                incarnation: NonZeroU64::MIN,
            },
            frequency: Frequency::select(
                sample & 1 != 0,
                sample & 2 != 0,
                if sample & 4 != 0 {
                    NonZeroU32::new(2412 + 5 * (sample % 100))
                } else {
                    None
                },
            ),
            link: LinkSelection::select(sample & 8 != 0, sample & 16 != 0, sample & 32 != 0),
            no_ack: false,
        };
        let request = Request { intent, mapping };
        let size = request
            .encode(u16::try_from(sample % 512)?, &frame[..length], &mut buffer)
            .map_err(|e| format!("{e:?}"))?;
        out.write_all(&buffer[..size])?;
    }
    out.flush()?;
    Ok(())
}
