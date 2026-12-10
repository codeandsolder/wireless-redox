// SPDX-License-Identifier: GPL-2.0-only
//! Replay normalized measurement rows from the original owner.
//!
//! Input CSV: `sequence,start_ns,end_ns,mcs,nss,gi_ns,attempts,failed,retries`,
//! `attempted_bytes,delivered_bytes,airtime_lower_ns,airtime_upper_ns`.
//! "-" is unknown (GI or any counter); airtime requires both bounds.
//! This fixture uses one canonical HE SU 80 MHz stream and 1000–1500-byte
//! original MSDUs. It is not a decoder for raw firmware telemetry.

use std::{
    io::{self, BufRead},
    num::{NonZeroU8, NonZeroU32, NonZeroU64},
};
use wireless_ieee80211::qos::Tid;
use wireless_mac80211::{
    rate_quality::{
        Allocation, Attribution, Coding, Counts, Duration, Field, Format, Guard, History, Identity,
        Key, Mode, Rate, Sample, SizeClass, Slot, Source, Width, Window,
    },
    telemetry::{Clock, Scope, Stamp, Unit},
    tx_scheduler::{Ac, Priority},
};

fn nz(value: u64) -> Result<NonZeroU64, &'static str> {
    NonZeroU64::new(value).ok_or("zero identity or duration")
}

fn optional(field: &str) -> Result<Option<u64>, &'static str> {
    if field == "-" {
        Ok(None)
    } else {
        field.parse().map(Some).map_err(|_| "invalid numeric field")
    }
}

fn required(field: &str) -> Result<u64, &'static str> {
    optional(field)?.ok_or("missing required field")
}

fn identity() -> Result<Identity, &'static str> {
    Ok(Identity {
        scope: Scope {
            device: nz(1)?,
            radio: nz(2)?,
            interface: Some(nz(3)?),
            link: Some(nz(4)?),
            peer: Some(nz(5)?),
        },
        priority: Priority {
            tid: Tid::new(0).ok_or("invalid TID")?,
            ac: Ac::BestEffort,
        },
        association: nz(6)?,
        channel: nz(7)?,
        chains: nz(8)?,
        sounding: nz(9)?,
    })
}

fn decode(fields: [&str; 13]) -> Result<Sample, &'static str> {
    let [
        _,
        _,
        _,
        mcs,
        nss,
        gi,
        attempts,
        failed,
        retries,
        attempted,
        delivered,
        lower,
        upper,
    ] = fields;
    let guard = match optional(gi)? {
        None => Field::Unknown,
        Some(800) => Field::Measured(Guard::Ns800),
        Some(1600) => Field::Measured(Guard::Ns1600),
        Some(3200) => Field::Measured(Guard::Ns3200),
        _ => return Err("unsupported HE GI"),
    };
    let airtime = match (optional(lower)?, optional(upper)?) {
        (Some(lower), Some(upper)) => Some(Duration::Measured {
            lower: nz(lower)?,
            upper: nz(upper)?,
        }),
        (None, None) => None,
        _ => return Err("incomplete airtime interval"),
    };
    Ok(Sample {
        key: Key {
            rate: Rate {
                mode: Mode::He(mcs.parse().map_err(|_| "invalid MCS")?),
                format: Field::Measured(Format::Su),
                nss: Field::Measured(nss.parse::<NonZeroU8>().map_err(|_| "invalid NSS")?),
                guard,
                allocation: Field::Measured(Allocation::Full(Width::Mhz80)),
                coding: Field::Measured(Coding::Ldpc),
                beamformed: Field::Measured(false),
                stbc: Field::Measured(false),
                dcm: Field::Measured(false),
            },
            size: SizeClass::Bounded {
                min: NonZeroU32::new(1000).ok_or("size")?,
                max: NonZeroU32::new(1500).ok_or("size")?,
            },
        },
        attribution: Attribution::Exact,
        counts: Counts {
            attempts: optional(attempts)?,
            failed_attempts: optional(failed)?,
            retries: optional(retries)?,
            attempted_bytes: optional(attempted)?,
            delivered_bytes: optional(delivered)?,
            ..Counts::default()
        },
        airtime,
        service: None,
    })
}

fn main() -> Result<(), String> {
    let identity = identity()?;
    let clock = Clock {
        domain: nz(1)?,
        hz: nz(1_000_000_000)?,
    };
    let source = Source {
        producer: nz(1)?,
        unit: Unit::Packet,
    };
    let mut storage = vec![Slot::default(); 64];
    let mut history =
        History::new(identity, source, clock, &mut storage).map_err(|e| format!("{e:?}"))?;
    for line in io::stdin().lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: [&str; 13] = line
            .split(',')
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| "expected 13 fields")?;
        let sequence = nz(required(fields[0])?)?;
        let start = Stamp {
            clock,
            ticks: required(fields[1])?,
        };
        let end = Stamp {
            clock,
            ticks: required(fields[2])?,
        };
        let sample = decode(fields)?;
        history
            .ingest(Window {
                source,
                identity,
                sequence,
                start,
                end,
                samples: core::slice::from_ref(&sample),
            })
            .map_err(|e| format!("{e:?}"))?;
        let estimate = history
            .estimate(sample.key, end, 100_000_000)
            .map_err(|e| format!("{e:?}"))?;
        println!(
            "{sequence},{},{:?},{:?},{:?}",
            estimate.windows, estimate.per, estimate.airtime_bps, estimate.payload_efficiency
        );
    }
    Ok(())
}
