// SPDX-License-Identifier: GPL-2.0-only
//! Boot-derived inventory compared with the original mt76 C implementation.
use std::io::{self, Write};
use wireless_ieee80211::channel::Band;
use wireless_mt7925::{
    capability::Capabilities,
    legacy::{self, Modulation},
    profile::{BandLimit, Limits, Modes, Profile, Role, Roles, Width},
};

fn profile(nss: u8) -> Result<Profile, String> {
    let caps = Capabilities::parse(&[
        3, 0, 0, 0, 7, 0, 10, 0, 2, 1, 2, 3, 4, 5, 8, 0, 17, 0, 1, 1, 1, 3, nss, 1, 1, 1, 1, 1, 3,
        1, 1, 24, 0, 5, 0, 1,
    ])
    .map_err(|error| format!("{error:?}"))?;
    Profile::new(
        caps,
        Limits {
            roles: Roles::one(Role::Station),
            bands: [Some(BandLimit {
                width: Width::Mhz160,
                modes: Modes::ALL,
                power_dbm: 30,
            }); 3],
            streams: nss,
            random_scan: false,
        },
    )
    .map_err(|error| format!("{error:?}"))
}

fn band_id(band: Band) -> Result<u8, String> {
    match band {
        Band::Ghz2 => Ok(0),
        Band::Ghz5 => Ok(1),
        Band::Ghz6 => Ok(2),
        _ => Err("unadvertised band".into()),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for band in profile(2)?.bands() {
        for channel in band.channels() {
            writeln!(
                out,
                "channel {} {} {} {}",
                band_id(channel.band)?,
                channel.number,
                channel.frequency_khz().ok_or("invalid frequency")? / 1000,
                band.power_dbm()
            )?;
        }
    }
    for rate in legacy::RATES {
        writeln!(
            out,
            "rate {} {} {} {}",
            rate.bitrate,
            u8::from(rate.modulation == Modulation::Cck),
            rate.hardware(),
            rate.short()
        )?;
    }
    for (slot, rate) in (legacy::FIRST_SLOT..).zip(legacy::RATES) {
        writeln!(out, "fixed {} {}", slot, rate.fixed_word())?;
    }
    for nss in 1..=4 {
        for band in profile(nss)?.bands() {
            write!(out, "ppe {nss} {} ", band_id(band.band())?)?;
            for byte in band.he(Role::Station).ok_or("missing HE")?.ppe {
                write!(out, "{byte:02x}")?;
            }
            writeln!(out)?;
        }
    }
    out.flush()?;
    Ok(())
}
