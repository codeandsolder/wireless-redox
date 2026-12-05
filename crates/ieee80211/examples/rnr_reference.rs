// SPDX-License-Identifier: GPL-2.0-only
//! Replay native RNR iteration and MLD evidence against original scan.c.
use std::{
    env,
    fs::File,
    io::{BufWriter, Write},
};
use wireless_ieee80211::{
    channel::Band,
    rnr::{Partner, Records},
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn ie(payload: &[u8], out: &mut Vec<u8>) -> TestResult {
    out.extend([201, u8::try_from(payload.len())?]);
    out.extend_from_slice(payload);
    Ok(())
}

fn replay(out: &mut impl Write, ies: &[u8], mld: u8, link: u8) -> TestResult {
    out.write_all(&u16::try_from(ies.len())?.to_le_bytes())?;
    out.write_all(&[mld, link])?;
    out.write_all(ies)?;
    println!("I {mld} {link} {}", ies.len());
    let mut valid = true;
    let mut found: Option<Partner> = None;
    for record in Records::new(ies) {
        let Ok(record) = record else {
            valid = false;
            break;
        };
        let group = record.group;
        print!(
            "R {} {} {} {} {}",
            group.raw_header(),
            group.kind(),
            group.length,
            group.operating_class,
            group.channel_number
        );
        for b in record.bytes {
            print!(" {b:02x}");
        }
        println!();
        // Compare the exact reference first-match interpretation separately
        // from the stricter public ambiguity-checked find_partner policy.
        if found.is_none() {
            found = record
                .partner()
                .filter(|p| p.mld.id == mld && p.mld.link_id() == link);
        }
    }
    println!("V {}", u8::from(valid));
    if let Some(p) = found {
        println!(
            "P {} {} {} {} {}",
            if p.bss.is_some() { 3 } else { 2 },
            p.operating_class,
            p.channel_number,
            p.mld.change_count(),
            u8::from(p.bss.is_some_and(|b| b.nontransmitted))
        );
    } else {
        println!("P 0");
    }
    Ok(())
}

fn band_cases() -> TestResult {
    for class in 0..=u8::MAX {
        // Channel 1 is a grid point in each reference-supported band.
        let ies = [201, 4, 0, 0, class, 1];
        let group = Records::new(&ies)
            .next()
            .ok_or("missing group")?
            .map_err(|e| format!("{e:?}"))?
            .group;
        let band = group.channel().map_or(0, |channel| match channel.band {
            Band::Ghz2 => 2,
            Band::Ghz5 => 5,
            Band::Ghz6 => 6,
            Band::Ghz60 => 60,
            _ => 255,
        });
        println!("B {class} {band}");
    }
    Ok(())
}

fn geometry(out: &mut impl Write) -> TestResult {
    for header in 0..=u8::MAX {
        for length in [
            0_u8, 1, 2, 3, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 31, 63, 127, 251, 255,
        ] {
            let count = usize::from((header >> 4) + 1);
            let extent = count * usize::from(length);
            let mut payload = vec![header, length, 131, 5];
            let mut data = vec![0_u8; extent.min(251)];
            for (i, b) in data.iter_mut().enumerate() {
                *b = i.to_le_bytes()[0].wrapping_add(header);
            }
            payload.extend_from_slice(&data);
            let mut ies = Vec::new();
            ie(&payload, &mut ies)?;
            replay(out, &ies, 1, 2)?;
            if extent != 0 && extent <= 251 {
                payload.pop();
                ies.clear();
                ie(&payload, &mut ies)?;
                replay(out, &ies, 1, 2)?;
            }
        }
    }
    Ok(())
}

fn partners(out: &mut impl Write) -> TestResult {
    for link in 0..16_u8 {
        for changes in 0..=u8::MAX {
            let bits = u16::from(link) | (u16::from(changes) << 4) | (u16::from(changes & 3) << 12);
            let [lo, hi] = bits.to_le_bytes();
            let bss = changes & 15;
            let mut ies = vec![0, 1, b'a'];
            ie(
                &[
                    0, 16, 137, 5, 0, 2, 1, 2, 3, 4, 5, 1, 2, 3, 4, bss, 0, 9, lo, hi,
                ],
                &mut ies,
            )?;
            ie(&[1, 3, 115, 36, 9, lo, hi, 0x10, 0, 81, 1], &mut ies)?;
            replay(out, &ies, 9, link)?;
        }
    }
    // A valid earlier match is retained by the reference callback even if
    // a later group is malformed; the public Rust lookup rejects that stream.
    for tail in [vec![0], vec![0, 16, 131, 5, 1], vec![0, 0, 131, 5, 1, 2, 3]] {
        let mut ies = Vec::new();
        ie(&[1, 3, 131, 5, 9, 7, 1], &mut ies)?;
        ie(&tail, &mut ies)?;
        replay(out, &ies, 9, 7)?;
    }
    Ok(())
}

fn main() -> TestResult {
    let path = env::args_os().nth(1).ok_or("fixture path required")?;
    let mut out = BufWriter::new(File::create(path)?);
    band_cases()?;
    geometry(&mut out)?;
    partners(&mut out)?;
    out.flush()?;
    Ok(())
}
