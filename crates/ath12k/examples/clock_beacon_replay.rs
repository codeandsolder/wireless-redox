//! Replay an independently witnessed Wave7 WBE beacon receipt.
//! The caller supplies one original capture and its associated witness,
//! with independently established member frequencies and BSSIDs.
//! This checks integer timestamp relationships, not fractional phase,
//! continuous clock operation, absolute accuracy or native acceptance.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    num::NonZeroU64,
};

use wireless_ath12k::{
    ce_hw::Chip,
    clock_telemetry::{MloOffset, OffsetWordOrder, PacketEvidence, Selector},
    ppdu_telemetry::{
        PhyChannel, Profile,
        capture::{Capture, Entry, MAX_BYTES, Record},
        local::{LocalReport, Route},
    },
    transport::{BootIdentity, Radio},
};
use wireless_ieee80211::discovery::{Kind, Observation as Beacon};

type Result<T> = core::result::Result<T, String>;

fn checked<T, E: core::fmt::Debug>(result: core::result::Result<T, E>) -> Result<T> {
    result.map_err(|error| format!("{error:?}"))
}

fn bounded_read(path: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    checked(File::open(path))?
        .take(checked(u64::try_from(MAX_BYTES))? + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() > MAX_BYTES {
        return Err("receipt exceeds bounded storage".into());
    }
    Ok(bytes)
}

fn hex<const N: usize>(text: &str) -> Result<[u8; N]> {
    if text.len() != N * 2 {
        return Err("wrong hex extent".into());
    }
    let mut output = [0; N];
    for (byte, chunk) in output.iter_mut().zip(text.as_bytes().as_chunks::<2>().0) {
        *byte = checked(u8::from_str_radix(checked(std::str::from_utf8(chunk))?, 16))?;
    }
    Ok(output)
}

#[derive(Clone, Copy)]
struct Member {
    freq: u16,
    bssid: [u8; 6],
}

const fn member(chip: Chip) -> usize {
    match chip {
        Chip::Ipq5332 => 0,
        Chip::Qcn6432 => 1,
    }
}

// These identities distinguish the two sources within this one offline
// receipt only; they are not actual hardware generations or clock IDs.
fn route(chip: Chip) -> Result<Route> {
    let device =
        NonZeroU64::new(checked(u64::try_from(member(chip)))? + 1).ok_or("offline member")?;
    Ok(Route {
        radio: Radio {
            boot: BootIdentity {
                device,
                generation: NonZeroU64::MIN,
            },
            firmware_pdev: 0,
        },
        wire_pdev: 1,
        mac: 0,
        local_pdev: 0,
        hardware_link: 0,
    })
}

fn integer_displacement(capture: Capture<'_>) -> Result<(u64, usize)> {
    let mut original = None;
    let mut count = 0;
    for entry in capture.entries() {
        let Entry::Offset(record) = entry else {
            continue;
        };
        let report = checked(MloOffset::parse(record.bytes))?;
        if record.chip != Chip::Ipq5332
            || report.selector()
                != (Selector {
                    pdev_mask: 1,
                    chip: 0,
                })
            || report.mac_frequency_mhz() != 160
            || report.compensation_us_bits() != 0
            || report.compensation_clocks_bits() != 0
            || report.compensation_timer_bits() != 0
        {
            return Err("receipt is outside observed WBE integer-offset profile".into());
        }
        let displacement = report.offset_us_bits(OffsetWordOrder::LowThenHigh);
        if original.is_some_and(|prior| prior != displacement) {
            return Err("integer displacement changed within the receipt".into());
        }
        original = Some(displacement);
        count += 1;
    }
    Ok((original.ok_or("no original IPQ timing report")?, count))
}

fn beacon_candidate(
    record: Record<'_>,
    members: &[Member; 2],
    displacement: u64,
) -> Result<Option<(usize, u64)>> {
    let report = checked(record.report(Profile::Wave7Wbe))?;
    let Some(local) = checked(LocalReport::new(route(record.chip)?, report))? else {
        return Ok(None);
    };
    if !local.user_records().any(|user| user.frame_control == 0x80) {
        return Ok(None);
    }
    let index = member(record.chip);
    if local.common().channel != PhyChannel::FrequencyMhz(members[index].freq) {
        return Err("beacon frequency does not match independent member".into());
    }
    let raw = PacketEvidence::ppdu_start(local)
        .ok_or("beacon without complete start")?
        .raw();
    let timestamp = if index == 0 {
        raw.wrapping_add(displacement)
    } else {
        raw
    };
    Ok(Some((index, timestamp)))
}

fn candidates(
    capture: Capture<'_>,
    members: &[Member; 2],
    displacement: u64,
) -> Result<BTreeMap<(usize, u64), usize>> {
    let mut counts = BTreeMap::new();
    for record in capture.iter() {
        if let Some(key) = beacon_candidate(record, members, displacement)? {
            *counts.entry(key).or_default() += 1;
        }
    }
    Ok(counts)
}

fn witness_key(line: &str, members: &[Member; 2]) -> Result<(usize, u64)> {
    let mut fields = line.split_whitespace();
    if fields.next() != Some("beacon") {
        return Err("not an original beacon record".into());
    }
    let freq: u16 = checked(fields.next().ok_or("frequency")?.parse())?;
    // The witness clock is independent of the router. Validate its syntax
    // but do not use host arrival proximity as a packet join key.
    let _: u64 = checked(fields.next().ok_or("witness arrival")?.parse())?;
    let bytes = hex::<36>(fields.next().ok_or("beacon bytes")?)?;
    if fields.next().is_some() {
        return Err("unexpected witness suffix".into());
    }
    let beacon = checked(Beacon::parse(&bytes))?;
    if beacon.kind != Kind::Beacon || beacon.transmitter != beacon.bssid {
        return Err("witness is not an original transmitting BSS beacon".into());
    }
    let index = members
        .iter()
        .position(|m| m.freq == freq && m.bssid == beacon.bssid)
        .ok_or("foreign witness BSS or channel")?;
    Ok((index, beacon.timestamp))
}

fn reconcile(
    witness: &str,
    members: &[Member; 2],
    candidates: &BTreeMap<(usize, u64), usize>,
) -> Result<[usize; 2]> {
    let mut matched = BTreeSet::new();
    let mut counts = [0; 2];
    for line in witness.lines().filter(|line| line.starts_with("beacon ")) {
        let key = witness_key(line, members)?;
        if candidates.get(&key) != Some(&1) || !matched.insert(key) {
            return Err(format!(
                "missing, ambiguous or duplicate original beacon {key:?}"
            ));
        }
        counts[key.0] += 1;
    }
    if counts.contains(&0) {
        return Err("both physical members must have independent witnesses".into());
    }
    Ok(counts)
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [capture, witness, ipq_freq, ipq_bssid, qcn_freq, qcn_bssid] = args.as_slice() else {
        return Err("usage: clock_beacon_replay CAPTURE WITNESS IPQ_FREQ IPQ_BSSID_HEX QCN_FREQ QCN_BSSID_HEX".into());
    };
    let members = [
        Member {
            freq: checked(ipq_freq.parse())?,
            bssid: hex(ipq_bssid)?,
        },
        Member {
            freq: checked(qcn_freq.parse())?,
            bssid: hex(qcn_bssid)?,
        },
    ];
    if members[0].freq == members[1].freq || members[0].bssid == members[1].bssid {
        return Err("independent member identities required".into());
    }
    let raw = bounded_read(capture)?;
    let capture = checked(Capture::parse(&raw))?;
    if !capture.stats().lossless() {
        return Err("original observer reported loss".into());
    }
    let (displacement, offsets) = integer_displacement(capture)?;
    let candidates = candidates(capture, &members, displacement)?;
    let witness = checked(String::from_utf8(bounded_read(witness)?))?;
    let counts = reconcile(&witness, &members, &candidates)?;
    println!("original capture: {:?}", capture.stats());
    println!(
        "IPQ low-first signed displacement {} us, {offsets} reports",
        i64::from_ne_bytes(displacement.to_ne_bytes())
    );
    println!(
        "candidate beacon reports: {}",
        candidates.values().sum::<usize>()
    );
    println!(
        "unique original air witness matches: IPQ={} QCN={}",
        counts[0], counts[1]
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ambiguous_and_duplicate_original_witnesses_are_not_accepted() -> Result<()> {
        let members = [
            Member {
                freq: 2412,
                bssid: hex("705a6f5abb16")?,
            },
            Member {
                freq: 5975,
                bssid: hex("4e5a6f5abb16")?,
            },
        ];
        let ipq = "beacon 2412 1171680667800 80000000ffffffffffff705a6f5abb16705a6f5abb16000c0540a5fd5701000064003104";
        let qcn = "beacon 5975 1175000000000 80000000ffffffffffff4e5a6f5abb164e5a6f5abb16e00d0460dafd5701000064003100";
        let keys = [witness_key(ipq, &members)?, witness_key(qcn, &members)?];
        let mut candidates = BTreeMap::from([(keys[0], 1), (keys[1], 1)]);
        assert_eq!(
            reconcile(&format!("{ipq}\n{qcn}"), &members, &candidates)?,
            [1, 1]
        );
        assert!(reconcile(&format!("{ipq}\n{ipq}\n{qcn}"), &members, &candidates).is_err());
        candidates.insert(keys[1], 2);
        assert!(reconcile(&format!("{ipq}\n{qcn}"), &members, &candidates).is_err());
        Ok(())
    }
}
