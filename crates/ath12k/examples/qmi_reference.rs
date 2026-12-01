// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use std::io::{self, Read, Write};
use wireless_ath12k::qmi::{
    Datagram, MemoryGrant, MemoryRequest, MemoryType, encode_memory_grants,
};
use wireless_ath12k::qmi_host::{Chip, HostCapabilities, Topology};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = io::stdin().lock();
    let mut output = io::BufWriter::new(io::stdout().lock());
    let mut request_bytes = [0; 1831];
    let mut response_bytes = [0; 895];
    for sample in 0u32..4096 {
        input.read_exact(&mut request_bytes[..7])?;
        let length = usize::from(u16::from_le_bytes([request_bytes[5], request_bytes[6]])) + 7;
        let request = request_bytes
            .get_mut(..length)
            .ok_or("oversized C request")?;
        input.read_exact(&mut request[7..])?;
        let datagram = Datagram::parse(request).map_err(|e| format!("{e:?}"))?;
        let transaction = u16::try_from(sample)?;
        if datagram.header.transaction != transaction {
            return Err("wrong transaction".into());
        }
        let decoded = MemoryRequest::parse(datagram).map_err(|e| format!("{e:?}"))?;
        if u32::from(decoded.count()) != 1 + sample % 52 {
            return Err("wrong segment count".into());
        }
        let mut grants = Vec::with_capacity(usize::from(decoded.count()));
        for (index, segment) in decoded.segments().enumerate() {
            let i = u32::try_from(index)?;
            if segment.size != (sample + 1) * 4096 + i * 8192
                || segment.kind != MemoryType(i32::try_from((sample + i) % 17)? - 4)
                || segment.subregions().len() != usize::try_from((sample + i) % 3)?
            {
                return Err("wrong segment fields".into());
            }
            for (index, region) in segment.subregions().enumerate() {
                let j = u32::try_from(index)?;
                if region.offset
                    != 0x1_0000_0000
                        + u64::from(sample) * 65536
                        + u64::from(i) * 4096
                        + u64::from(j) * 256
                    || region.size != (j + 1) * 256
                    || u32::from(region.secure_flag) != (sample + i + j) % 256
                {
                    return Err("wrong subregion fields".into());
                }
            }
            grants.push(MemoryGrant {
                address: 0x1234_0000_0000 + u64::from(sample) * 0x10_0000 + u64::from(i) * 65536,
                size: segment.size,
                kind: segment.kind,
                restore: u8::try_from((sample + i) % 2)?,
            });
        }
        if grants.len() != usize::from(decoded.count()) {
            return Err("wrong iteration length".into());
        }
        if sample % 7 == 0 {
            grants.clear();
        }
        let length = encode_memory_grants(transaction, &grants, &mut response_bytes)
            .map_err(|e| format!("{e:?}"))?;
        output.write_all(&response_bytes[..length])?;
        emit_host_caps(sample, &mut output)?;
    }
    if input.read(&mut [0])? != 0 {
        return Err("unexpected trailing C requests".into());
    }
    drop(input);
    output.flush()?;
    Ok(())
}

fn emit_host_caps(sample: u32, output: &mut impl Write) -> Result<(), Box<dyn std::error::Error>> {
    let count = 1 + sample % 3;
    let local = (sample / 3) % count;
    let chips = (0..count)
        .map(|i| {
            let wsi = (i + sample / 7) % count;
            Ok(Chip {
                id: u8::try_from(3 + i * 7)?,
                wsi_index: u8::try_from(if sample & 0x10 == 0 {
                    wsi
                } else {
                    count - 1 - wsi
                })?,
                radios: u8::try_from(1 + (sample + i) % 2)?,
            })
        })
        .collect::<Result<Vec<_>, core::num::TryFromIntError>>()?;
    let topology = Topology::new(&chips).map_err(|e| format!("{e:?}"))?;
    let mlo = if sample & 0x8 != 0 {
        Some(
            topology
                .member(
                    u8::try_from(3 + local * 7)?,
                    u8::try_from(sample % 251)?,
                    u16::try_from(sample + 1)?,
                )
                .map_err(|e| format!("{e:?}"))?,
        )
    } else {
        None
    };
    let caps = HostCapabilities {
        memory_mode: u8::try_from(sample % 256)?,
        calibration_done: u8::try_from((sample / 2) % 256)?,
        host_loads_m3: sample & 0x1 != 0,
        internal_sleep_clock: sample & 0x2 != 0,
        features: if sample & 0x4 != 0 {
            NonZeroU64::new(0x8000_0000_0000_0000 | u64::from(sample))
        } else {
            None
        },
        platform_name: None,
        mlo,
    };
    let mut buffer = [0; 268];
    let length = caps
        .encode(u16::try_from(sample)?, &mut buffer)
        .map_err(|e| format!("{e:?}"))?;
    output.write_all(&buffer[..length])?;
    Ok(())
}
