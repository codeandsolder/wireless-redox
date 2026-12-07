// SPDX-License-Identifier: GPL-2.0-only
use std::{
    io::{self, Write},
    num::NonZeroU64,
};
use wireless_ath12k::{
    transport::{BootIdentity, Radio, VifTarget},
    wmi_beacon::Template,
};
use wireless_mac80211::ap::BeaconTemplate;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let boot = BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    };
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut scratch = [0; 1024];
    for sample in 0u32..8192 {
        let ssid = usize::try_from(sample % 33)?;
        let bitmap = 1 + usize::try_from((sample * 7) % 128)?;
        let vendor = 4 + usize::try_from((sample * 13) % 240)?;
        let mut head = vec![0; 38 + ssid];
        head[0] = 0x80;
        head[4..10].fill(255);
        head[10..16].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
        head[16..22].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
        head[32] = u8::try_from(1 + sample % 255)?;
        head[37] = u8::try_from(ssid)?;
        for (i, byte) in head[38..].iter_mut().enumerate() {
            *byte = b'a' + u8::try_from(i % 26)?;
        }
        let mut tim = vec![
            5,
            u8::try_from(3 + bitmap)?,
            u8::try_from(sample % 3)?,
            3,
            u8::try_from((sample % 8) * 2)?,
        ];
        tim.extend((0..bitmap).map(|i| (sample as usize + i).to_le_bytes()[0]));
        let mut tail = Vec::new();
        if sample & 1 != 0 {
            tail.extend_from_slice(&[
                127,
                11,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                if sample & 4 != 0 { 16 } else { 0 },
            ]);
        }
        if sample & 2 != 0 {
            tail.extend_from_slice(&[71, 3, 2, 0, 0]);
        }
        tail.extend_from_slice(&[221, u8::try_from(vendor)?]);
        tail.extend((0..vendor).map(|i| (sample as usize + i).to_le_bytes()[0]));
        let frame = BeaconTemplate::new(&head, &tail).map_err(|e| format!("{e:?}"))?;
        let template = Template::new(
            VifTarget {
                radio: Radio {
                    boot,
                    firmware_pdev: 7,
                },
                vdev: sample % 17,
                incarnation: NonZeroU64::MIN,
            },
            frame,
            &tim,
        )
        .map_err(|e| format!("{e:?}"))?;
        let len = template.write(&mut scratch).map_err(|e| format!("{e:?}"))?;
        out.write_all(&scratch[..len])?;
    }
    out.flush()?;
    Ok(())
}
