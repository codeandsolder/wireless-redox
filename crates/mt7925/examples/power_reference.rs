// SPDX-License-Identifier: GPL-2.0-only
//! Full Connac3 SKU batches compared to the original C implementation.
use std::io::{self, Write};
use wireless_ieee80211::channel::Band;
use wireless_mt7925::{
    clc::Country,
    power::{self, Rates, Record},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let country = Country::new(*b"PL").map_err(|error| format!("{error:?}"))?;
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut scratch = [0; power::MAX_BATCH];
    for (band, number) in [(Band::Ghz2, 0), (Band::Ghz5, 1), (Band::Ghz6, 3)] {
        for (index, channels) in power::channels(band).chunks(power::BATCH_SIZE).enumerate() {
            let mut records = Vec::new();
            for &channel in channels {
                let mut next = usize::from(channel) + number * 23;
                let mut rate = || {
                    let value = (next % 121).to_le_bytes()[0];
                    next += 1;
                    i8::from_ne_bytes([value]) - 60
                };
                let rates = Rates {
                    cck: core::array::from_fn(|_| rate()),
                    ofdm: core::array::from_fn(|_| rate()),
                    mcs: core::array::from_fn(|_| core::array::from_fn(|_| rate())),
                    he: core::array::from_fn(|_| core::array::from_fn(|_| rate())),
                    eht: core::array::from_fn(|_| core::array::from_fn(|_| rate())),
                };
                records.push(Record {
                    channel,
                    limits: rates.encode(band),
                });
            }
            let len = power::batch(
                country,
                band,
                index * power::BATCH_SIZE,
                &records,
                &mut scratch,
            )
            .map_err(|error| format!("{error:?}"))?;
            out.write_all(&scratch[..len])?;
        }
    }
    out.flush()?;
    Ok(())
}
