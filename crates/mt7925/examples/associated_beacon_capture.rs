// SPDX-License-Identifier: GPL-2.0-only
//! Inspect full original ring-scoped stock management captures using the
//! native RX descriptor decoder. An observation is not a producer fence.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufReader, Read},
    num::NonZeroU64,
};
use wireless_cfg80211::regulatory::{
    ChannelDef, Limits, PowerClass, Width, network::NetworkAdvertisement,
};
use wireless_ieee80211::{
    frame::Frame,
    management::{Header, Kind},
};
use wireless_mac80211::{
    bip::{Binding, Crypto, Input},
    pmf,
    rx_security::{BipAlgorithm, Scope},
};
use wireless_mt7925::{
    mac_rx::{self, Payload},
    rx,
};

fn error<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|value| format!("{value:?}"))
}

fn word(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let field = bytes.get(offset..offset + 4).ok_or("short record")?;
    Ok(u32::from_le_bytes(error(field.try_into())?))
}

fn mac(text: &str) -> Result<[u8; 6], String> {
    let bytes = text
        .split(':')
        .map(|part| u8::from_str_radix(part, 16))
        .collect::<Result<Vec<_>, _>>();
    error(error(bytes)?.try_into())
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Observation {
    ring: u32,
    hardware_ring: u32,
    wcid: u16,
    address_type: u8,
    frequency_khz: u32,
    offset: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Network {
    channel: ChannelDef,
    class: PowerClass,
    limits: Limits,
}

struct NoCrypto;

impl Crypto<()> for NoCrypto {
    type Error = ();

    fn tag(&mut self, _: BipAlgorithm, (): &(), _: Input<'_>) -> Result<[u8; 16], ()> {
        Err(())
    }
}

/// Offline inspection only: no stock key material is available. The
/// ordinary clear beacon path is exercised, not authenticated BIP or
/// a claim of native RF authority.
fn advertisement(
    bytes: &[u8],
    primary: wireless_ieee80211::channel::Channel,
    bssid: [u8; 6],
    seen_ms: u64,
) -> Result<NetworkAdvertisement<'_>, String> {
    let frame = error(pmf::clear_or_bip(
        bytes,
        pmf::Peer::Unknown,
        Binding {
            transmitter: bssid,
            bssid,
            scope: Scope::Group {
                peer: NonZeroU64::MIN,
                link: NonZeroU64::MIN,
            },
        },
        None,
        &mut NoCrypto,
    ))?;
    error(NetworkAdvertisement::from_beacon(&frame, primary, seen_ms))
}

fn network(
    bytes: &[u8],
    primary: wireless_ieee80211::channel::Channel,
    bssid: [u8; 6],
    seen_ms: u64,
) -> Result<Network, String> {
    let advertisement = advertisement(bytes, primary, bssid, seen_ms)?;
    let channel = error(advertisement.channel().primary_contiguous(Width::Mhz160))?;
    let evidence = error(advertisement.evidence(channel, seen_ms))?;
    Ok(Network {
        channel,
        class: evidence.class,
        limits: evidence.limits,
    })
}

fn inspect(record: &[u8], bssid: [u8; 6]) -> Result<Option<(Observation, Network)>, String> {
    // Observer header: monotonic ns, kind, ring ID, hardware ring, tail,
    // ring extent, raw packet length. Queued records retain original RXD.
    if word(record, 8)? != 1 {
        return Ok(None);
    }
    let raw = record.get(32..).ok_or("short observer header")?;
    let extent = usize::try_from(word(record, 28)?).map_err(|_| "extent")?;
    if raw.len() != extent {
        return Err("queued record did not retain the complete original RXD and payload".into());
    }
    if !rx::classify(word(raw, 0)?).is_mac_frame() {
        return Ok(None);
    }
    let rx = error(mac_rx::parse(core::iter::once(raw)))?;
    if rx.fcs_error()
        || rx.security.icv_error
        || rx.security.tkip_mic_error
        || !matches!(
            rx.payload,
            Payload::Native {
                pad: None,
                ccmp_iv: false
            }
        )
    {
        return Ok(None);
    }
    let payload = raw.get(rx.offset..).ok_or("RX payload")?;
    let frame = error(Frame::parse(payload))?;
    if frame.control().frame_type() != wireless_ieee80211::frame::FrameType::Management {
        return Ok(None);
    }
    let header = error(Header::parse(frame))?;
    if error(header.kind(frame.body()))? != Kind::Beacon
        || header.addresses.receiver != [255; 6]
        || header.addresses.transmitter != bssid
        || header.addresses.bssid != Some(bssid)
    {
        return Ok(None);
    }
    let tail = word(record, 20)?;
    let ring_extent = word(record, 24)?;
    if tail >= ring_extent {
        return Err("invalid original ring geometry".into());
    }
    let seen_ms = u64::from_le_bytes(error(record[..8].try_into())?) / 1_000_000;
    let evidence = network(payload, rx.channel, bssid, seen_ms)?;
    Ok(Some((
        Observation {
            ring: word(record, 12)?,
            hardware_ring: word(record, 16)?,
            wcid: rx.wlan,
            address_type: rx.address_type,
            frequency_khz: rx.channel.frequency_khz().ok_or("channel frequency")?,
            offset: rx.offset,
        },
        evidence,
    )))
}

fn read_record(input: &mut impl Read) -> Result<Option<Vec<u8>>, String> {
    let mut length = [0; 4];
    if error(input.read(&mut length[..1]))? == 0 {
        return Ok(None);
    }
    error(input.read_exact(&mut length[1..]))?;
    let length = usize::try_from(u32::from_le_bytes(length)).map_err(|_| "record length")?;
    if !(32..=32 + 2047).contains(&length) {
        return Err(format!("invalid capture record length {length}"));
    }
    let mut record = vec![0; length];
    error(input.read_exact(&mut record))?;
    Ok(Some(record))
}

fn main() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let path = args
        .next()
        .ok_or("usage: associated_beacon_capture CAPTURE BSSID START_NS END_NS")?;
    let bssid = mac(&args.next().ok_or("missing BSSID")?)?;
    let start: u64 = error(
        args.next()
            .ok_or("missing associated start timestamp")?
            .parse(),
    )?;
    let end: u64 = error(
        args.next()
            .ok_or("missing associated end timestamp")?
            .parse(),
    )?;
    if start >= end {
        return Err("invalid associated capture interval".into());
    }
    if args.next().is_some() {
        return Err("unexpected argument".into());
    }
    let mut input = BufReader::new(error(File::open(path))?);
    let mut observations = BTreeMap::<Observation, Vec<(Network, usize)>>::new();
    let mut records = 0;
    while let Some(record) = read_record(&mut input)? {
        records += 1;
        let time = u64::from_le_bytes(error(record[..8].try_into())?);
        if (start..end).contains(&time)
            && let Some((beacon, network)) = inspect(&record, bssid)?
        {
            let entries = observations.entry(beacon).or_default();
            if let Some((_, count)) = entries.iter_mut().find(|(old, _)| *old == network) {
                *count += 1;
            } else {
                entries.push((network, 1));
            }
        }
    }
    if observations.is_empty() {
        return Err(format!(
            "no complete valid beacons for the requested BSSID in {records} records"
        ));
    }
    for (observation, networks) in observations {
        for (network, count) in networks {
            println!("{observation:?}: {count}; {network:?}");
        }
    }
    println!("total observer records: {records}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Observation, advertisement, error, inspect, read_record};
    use std::io::Cursor;
    use wireless_cfg80211::regulatory::{Limits, PowerClass, Width};
    use wireless_ieee80211::channel::{Band, Channel};

    const BSSID: [u8; 6] = [2, 1, 2, 3, 4, 5];

    fn original() -> Vec<u8> {
        // Original RXD with groups 4 and 3, then the native beacon frame.
        // Descriptor and ring metadata specify WCID 13, non-unicast class 2,
        // primary channel 6, hardware ring 2.
        let mut bytes = vec![0; 32 + 64];
        bytes[8..12].copy_from_slice(&1u32.to_le_bytes());
        bytes[16..20].copy_from_slice(&2u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&17u32.to_le_bytes());
        bytes[24..28].copy_from_slice(&1536u32.to_le_bytes());
        bytes[36..40].copy_from_slice(&(13u32 | (1 << 19) | (1 << 18)).to_le_bytes());
        bytes[44..48].copy_from_slice(&((6u32 << 8) | (2 << 16)).to_le_bytes());
        bytes[64] = 0x80; // Original group-4 frame control.
        bytes.extend_from_slice(&[0x80, 0, 0, 0]);
        bytes.extend_from_slice(&[255; 6]);
        bytes.extend_from_slice(&BSSID);
        bytes.extend_from_slice(&BSSID);
        bytes.extend_from_slice(&[0; 2]);
        bytes.extend_from_slice(&[0; 8]); // TSF
        bytes.extend_from_slice(&[100, 0, 1, 0]); // Interval and capabilities.
        bytes.extend_from_slice(&[0, 3, b'l', b'a', b'b', 3, 1, 6]);
        let raw_len = u32::try_from(bytes.len() - 32).unwrap_or_default();
        bytes[28..32].copy_from_slice(&raw_len.to_le_bytes());
        bytes[32..36].copy_from_slice(&((2u32 << 27) | raw_len).to_le_bytes());
        bytes
    }

    #[test]
    fn exact_target_beacon_retains_descriptor_identity() -> Result<(), String> {
        let bytes = original();
        assert_eq!(
            inspect(&bytes, BSSID)?.map(|(observation, _)| observation),
            Some(Observation {
                ring: 0,
                hardware_ring: 2,
                wcid: 13,
                address_type: 2,
                frequency_khz: 2_437_000,
                offset: 64,
            })
        );
        assert_eq!(inspect(&bytes, [2, 0, 0, 0, 0, 0])?, None);
        Ok(())
    }

    #[test]
    fn captured_wave7_beacons_bound_every_primary_containing_fallback() -> Result<(), String> {
        for (bytes, primary, bssid, class, limits, widths) in [
            (
                include_bytes!("../tests/fixtures/wave7-2ghz-beacon.bin").as_slice(),
                Channel {
                    band: Band::Ghz2,
                    number: 1,
                },
                [0x70, 0x5a, 0x6f, 0x5a, 0xbb, 0x16],
                PowerClass::Legacy,
                Limits {
                    eirp_mbm: Some(2000),
                    ..Limits::default()
                },
                &[Width::Mhz20][..],
            ),
            (
                include_bytes!("../tests/fixtures/wave7-6ghz-beacon.bin").as_slice(),
                Channel {
                    band: Band::Ghz6,
                    number: 5,
                },
                [0x4e, 0x5a, 0x6f, 0x5a, 0xbb, 0x16],
                PowerClass::Lpi,
                Limits {
                    psd_mbm_mhz: Some(-100),
                    ..Limits::default()
                },
                &[Width::Mhz20, Width::Mhz40, Width::Mhz80, Width::Mhz160][..],
            ),
        ] {
            let ap = advertisement(bytes, primary, bssid, 1000)?;
            for &width in widths {
                let used = error(ap.channel().primary_contiguous(width))?;
                let evidence = error(ap.evidence(used, 1000))?;
                assert_eq!(evidence.bssid, bssid);
                assert_eq!(evidence.channel, used);
                assert_eq!(evidence.class, class);
                assert_eq!(evidence.limits, limits);
                assert!(ap.evidence(used, evidence.expires_ms - 1).is_ok());
                assert!(ap.evidence(used, evidence.expires_ms).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn truncated_records_cannot_qualify_the_association() -> Result<(), String> {
        let bytes = original();
        assert!(inspect(&bytes[..96], BSSID).is_err());
        let mut framed = u32::try_from(bytes.len())
            .map_err(|_| "length")?
            .to_le_bytes()
            .to_vec();
        framed.extend_from_slice(&bytes);
        let mut input = Cursor::new(&framed);
        assert_eq!(read_record(&mut input)?, Some(bytes));
        assert_eq!(read_record(&mut input)?, None);
        assert!(read_record(&mut Cursor::new(&framed[..framed.len() - 1])).is_err());
        Ok(())
    }
}
