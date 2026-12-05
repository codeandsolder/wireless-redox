// SPDX-License-Identifier: GPL-2.0-only
//! Compare physical channel/rate inventory and PPE encoding to original C.
use std::io::{self, Write};
use wireless_ath12k::radio_profile::BandProfile;
use wireless_ieee80211::channel::Band;

#[path = "../tests/support/radio_profile.rs"]
mod fixture;
use fixture::{check, inventory};

fn main() -> Result<(), String> {
    let mut caps = inventory(0, true)?;
    let mut output = io::stdout().lock();
    for (index, band) in [Band::Ghz2, Band::Ghz5, Band::Ghz6].into_iter().enumerate() {
        let profile = check(BandProfile::new(&caps, band, true))?.ok_or("band")?;
        for channel in profile.channels() {
            check(writeln!(
                output,
                "channel {index} {} {}",
                channel.number,
                channel.frequency_khz().ok_or("freq")? / 1000
            ))?;
        }
    }
    let low = check(BandProfile::new(&caps, Band::Ghz2, true))?.ok_or("band")?;
    for rate in low.rates() {
        check(writeln!(
            output,
            "rate {} {} {} {}",
            rate.bitrate, rate.flags, rate.value, rate.short
        ))?;
    }
    for nss in 0..8 {
        for ru in 1..16 {
            let words = thresholds(nss, ru);
            caps.phy.he_phy[0][1] |= 0x80 << 16;
            caps.phy.he_ppe[0] = words;
            let profile = check(BandProfile::new(&caps, Band::Ghz2, true))?.ok_or("band")?;
            check(write!(output, "he {nss} {ru} "))?;
            write_hex(&mut output, &profile.he.ok_or("HE")?.ppe)?;
        }
        for ru in 1..32 {
            let mut raw = caps.eht.ok_or("EHT")?;
            raw.phy_5g[1] |= 8 << 8;
            raw.ppe_5g = thresholds(nss, ru);
            caps.eht = Some(raw);
            let profile = check(BandProfile::new(&caps, Band::Ghz6, true))?.ok_or("band")?;
            check(write!(output, "eht {nss} {ru} "))?;
            write_hex(&mut output, &profile.eht.ok_or("EHT")?.ppe)?;
        }
    }
    check(output.flush())
}

fn thresholds(nss: u32, ru: u32) -> [u32; 10] {
    let mut words = [0; 10];
    words[0] = nss;
    words[1] = ru;
    for (i, word) in (0u32..).zip(&mut words[2..]) {
        *word = (0x0512_abcd * (i + 1)) ^ (nss << 19) ^ (ru << 7);
    }
    words
}

fn write_hex(output: &mut impl Write, bytes: &[u8]) -> Result<(), String> {
    for byte in bytes {
        check(write!(output, "{byte:02x}"))?;
    }
    check(writeln!(output))
}
