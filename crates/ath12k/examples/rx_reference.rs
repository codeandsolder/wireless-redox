// SPDX-License-Identifier: GPL-2.0-only
//! Replay original RX refill, peer metadata and WBM RX parser fields.
use std::io::{self, Write};
use wireless_ath12k::{
    cookie::Cookie,
    release_layout::{QCN9274, RxManagers, WAVE7},
    rx_wire::{
        ErrorSource, LinkMetadata, MetadataVersion, PhysicalAddress, PushReason, WbmRelease, Window,
    },
};

fn error(value: impl core::fmt::Debug) -> io::Error {
    io::Error::other(format!("{value:?}"))
}
const fn next_word(state: &mut u32) -> u32 {
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    *state
}
fn refill(out: &mut impl Write) -> io::Result<()> {
    for index in 0..65536_u32 {
        let address = (u64::from(index & 255) << 32) | u64::from(index * 4096 + 128);
        let cookie = Cookie::from_raw((index * 17) & 0x000f_ffff).map_err(error)?;
        let manager = (index & 15) as u8;
        out.write_all(
            &Window::new(address)
                .map_err(error)?
                .refill(cookie, manager)
                .map_err(error)?,
        )?;
    }
    Ok(())
}
fn metadata(out: &mut impl Write) -> io::Result<()> {
    let mut random = 0x9a36_c85d;
    for _ in 0..65536 {
        let raw = next_word(&mut random);
        for version in [
            MetadataVersion::V0,
            MetadataVersion::V1,
            MetadataVersion::V1A,
            MetadataVersion::V1B,
        ] {
            let decoded = version.decode(raw);
            let (kind, link) = match decoded.link {
                None => (0, 255),
                Some(LinkMetadata::Logical(link)) => (1, link),
                Some(LinkMetadata::Hardware(link)) => (2, link),
            };
            writeln!(
                out,
                "{} {} {kind} {link} {} {}",
                decoded.peer,
                decoded.vdev,
                decoded.lmac.unwrap_or(255),
                decoded.device.unwrap_or(255)
            )?;
        }
    }
    Ok(())
}
fn release(out: &mut impl Write, bytes: &[u8; 32], managers: RxManagers) -> io::Result<()> {
    let Ok(decoded) = WbmRelease::parse(bytes, managers) else {
        return writeln!(out, "0");
    };
    let source = match decoded.source() {
        ErrorSource::Rxdma => 1,
        ErrorSource::Reo => 2,
    };
    let (reason, code) = match decoded.reason() {
        PushReason::Error(code) => (0, code),
        PushReason::Routing => (1, 0),
        PushReason::Flush => (2, 0),
        PushReason::Unknown(raw) => (raw, 0),
    };
    let msdu = decoded.msdu();
    let physical = match decoded.physical() {
        PhysicalAddress::Full(address) => address,
        PhysicalAddress::Low(low) => u64::from(low),
    };
    writeln!(
        out,
        "1 {} {source} {reason} {code} {} {} {} {} {} {} {physical} {}",
        decoded.cookie().raw(),
        u8::from(msdu.first()),
        u8::from(msdu.last()),
        u8::from(msdu.continuation()),
        u8::from(decoded.converted().is_some()),
        decoded.converted().unwrap_or(0),
        decoded.mpdu().metadata(),
        u8::from(decoded.internal_error())
    )
}
fn releases(out: &mut impl Write, managers: RxManagers) -> io::Result<()> {
    let mut random = 0x1357_9bdf;
    for index in 0..65536_u32 {
        let mut words = core::array::from_fn::<_, 8, _>(|_| next_word(&mut random));
        let converted = index & 1 != 0;
        let source = (index >> 1) & 7;
        let kind = (index >> 4) & 7;
        let manager = (index >> 7) & 15;
        let mut info = (words[2] & !((1 << 16) | 7 | (7 << 6)))
            | (u32::from(converted) << 16)
            | source
            | (kind << 6);
        if converted {
            info = (info & !(15 << 9)) | (manager << 9);
        } else {
            words[1] = (words[1] & !(15 << 8)) | (manager << 8);
        }
        words[2] = info;
        let mut bytes = [0; 32];
        for (chunk, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            *chunk = word.to_le_bytes();
        }
        release(out, &bytes, managers)?;
    }
    Ok(())
}
fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    refill(&mut out)?;
    metadata(&mut out)?;
    for layout in [QCN9274, WAVE7] {
        let managers = layout.rx();
        writeln!(
            out,
            "{} {} {} {}",
            managers.refill(),
            managers.release_ring(),
            managers.release(),
            layout.conversion_mask()
        )?;
        for index in 0..4 {
            let tx = layout.tx(index).map_err(error)?;
            writeln!(out, "{} {}", tx.ring, tx.manager)?;
        }
        releases(&mut out, managers)?;
    }
    out.flush()
}
