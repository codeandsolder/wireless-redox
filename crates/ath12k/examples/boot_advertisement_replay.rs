// SPDX-License-Identifier: GPL-2.0-only
//! Replay original `WR_BOOT1` records from one externally sealed OS boot.
//! The evidence describes firmware advertisements, not applied RF state.

use std::{collections::BTreeMap, fmt::Display, fs::File, io::Read, num::NonZeroU64, str::FromStr};
use wireless_ath12k::{
    htc::{ENDPOINT_COUNT, Endpoint, MAX_PAYLOAD, Service},
    wmi::{Header, Message, MessageId, Services, Tag, Tlv},
    wmi_startup::{self, EXT2_SERVICE},
};

const MARKER: &str = "WR_BOOT1 ";
const MAX_CAPTURE: u64 = 64 * 1024 * 1024;
type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Boot {
    device: NonZeroU64,
    generation: NonZeroU64,
}

fn field<'a>(fields: &mut impl Iterator<Item = &'a str>) -> Result<&'a str> {
    fields.next().ok_or_else(|| "missing field".into())
}

fn number<'a, T: FromStr>(fields: &mut impl Iterator<Item = &'a str>) -> Result<T>
where
    T::Err: Display,
{
    let text = field(fields)?;
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("invalid decimal field".into());
    }
    text.parse().map_err(|error: T::Err| error.to_string())
}

fn endpoint<'a>(fields: &mut impl Iterator<Item = &'a str>) -> Result<Endpoint> {
    Endpoint::new(number(fields)?)
        .filter(|value| *value != Endpoint::CONTROL)
        .ok_or_else(|| "invalid service endpoint".into())
}

fn chunk(text: &str) -> Result<Vec<u8>> {
    let body = text
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .ok_or("invalid bitmap byte list")?;
    if body.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = body.split(", ").map(|word| {
        if word.len() != 2 || !word.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err("invalid bitmap byte".into());
        }
        u8::from_str_radix(word, 16).map_err(|error| error.to_string())
    });
    let bytes = bytes.collect::<Result<Vec<_>>>()?;
    if bytes.len() > 64 {
        return Err("oversized bitmap chunk".into());
    }
    Ok(bytes)
}

#[derive(Debug)]
struct Record {
    tag: Tag,
    base: u32,
    len: usize,
    bytes: Vec<u8>,
}

#[derive(Debug)]
struct Pending {
    header: Header,
    len: usize,
    records: Vec<Record>,
    extent: usize,
}

impl Pending {
    fn new(header: Header, len: usize) -> Result<Self> {
        if !(4..=MAX_PAYLOAD).contains(&len) {
            return Err("invalid original WMI length".into());
        }
        Ok(Self {
            header,
            len,
            records: Vec::new(),
            extent: 4,
        })
    }

    fn bitmap<'a>(
        &mut self,
        fields: &mut impl Iterator<Item = &'a str>,
        bytes: Vec<u8>,
    ) -> Result<()> {
        if !matches!(
            self.header.id,
            MessageId::SERVICE_READY | MessageId::SERVICE_AVAILABLE
        ) {
            return Err("bitmap for non-bitmap event".into());
        }
        let ordinal: usize = number(fields)?;
        let tag = Tag(number(fields)?);
        let base = number(fields)?;
        let len: usize = number(fields)?;
        let at: usize = number(fields)?;

        let new_record = ordinal == self.records.len();
        if new_record {
            if at != 0
                || self
                    .records
                    .last()
                    .is_some_and(|last| last.bytes.len() != last.len)
            {
                return Err("new bitmap before prior record completed".into());
            }
            self.extent = self
                .extent
                .checked_add(4)
                .and_then(|value| value.checked_add(len))
                .filter(|value| *value <= self.len)
                .ok_or("bitmap extent exceeds original WMI event")?;
            self.records.push(Record {
                tag,
                base,
                len,
                bytes: Vec::new(),
            });
        } else if ordinal.checked_add(1) != Some(self.records.len()) {
            return Err("bitmap ordinal is not current or next".into());
        }
        let record = self.records.last_mut().ok_or("missing bitmap")?;
        if (record.tag, record.base, record.len) != (tag, base, len)
            || at != record.bytes.len()
            || (at == len && !new_record)
            || bytes.len() != (len - at).min(64)
        {
            return Err("inconsistent or incomplete bitmap chunk".into());
        }
        record.bytes.extend(bytes);
        Ok(())
    }

    fn decode(&self, count: usize, services: &mut Services) -> Result<()> {
        if self.records.len() != count
            || self
                .records
                .iter()
                .any(|record| record.bytes.len() != record.len)
        {
            return Err("incomplete bitmap event".into());
        }
        match self.header.id {
            MessageId::SERVICE_READY if count != 1 => {
                return Err("base event must have exactly one bitmap".into());
            }
            MessageId::SERVICE_READY | MessageId::SERVICE_AVAILABLE => {}
            _ if count == 0 => return Ok(()),
            _ => return Err("unexpected bitmap records".into()),
        }
        // Recreate only the witnessed TLV subset, not an invented complete
        // capability event. The original upper header byte is retained.
        let mut bytes = vec![0; self.extent];
        bytes[..4].copy_from_slice(&self.header.to_wire());
        let mut at = 4;
        for record in &self.records {
            let written = Tlv {
                tag: record.tag,
                value: &record.bytes,
            }
            .write(&mut bytes[at..])
            .map_err(|error| format!("{error:?}"))?;
            at += written.len();
        }
        let message = Message::parse(&bytes).map_err(|error| format!("{error:?}"))?;
        let mut index = 0;
        let mut consistent = true;
        message
            .visit_service_bitmaps(|bitmap| {
                consistent &= self.records.get(index).is_some_and(|record| {
                    record.tag == bitmap.original.tag
                        && record.base == bitmap.offset
                        && record.bytes == bitmap.original.value
                });
                index += 1;
            })
            .map_err(|error| format!("{error:?}"))?;
        if !consistent || index != count {
            return Err("bitmap metadata does not match the wire decoder".into());
        }
        match self.header.id {
            MessageId::SERVICE_READY => services.service_ready(message),
            MessageId::SERVICE_AVAILABLE => services.service_available(message),
            _ => return Err("not a service bitmap event".into()),
        }
        .map_err(|error| format!("{error:?}"))
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Phase {
    #[default]
    Base,
    Extension,
    Extension2,
    UnifiedReady,
    Ready,
}

#[derive(Debug, Default)]
struct Session {
    serial: u64,
    endpoints: [Option<Service>; ENDPOINT_COUNT as usize],
    pending: Option<Pending>,
    phase: Phase,
    services: Services,
    at_ready: Option<Services>,
}

impl Session {
    fn start(&mut self, serial: u64) -> Result<()> {
        if self.pending.is_some() || self.serial.checked_add(1) != Some(serial) {
            return Err("missing, duplicate or unsealed event serial".into());
        }
        self.serial = serial;
        Ok(())
    }

    fn connect(&mut self, endpoint: Endpoint, service: Service) -> Result<()> {
        if !matches!(
            service,
            Service::WMI | Service::WMI_MAC1 | Service::WMI_MAC2 | Service::HTT
        ) || self.endpoints.contains(&Some(service))
            || self.endpoints[usize::from(endpoint.get())].is_some()
        {
            return Err("invalid or duplicate negotiated service".into());
        }
        self.endpoints[usize::from(endpoint.get())] = Some(service);
        Ok(())
    }

    fn wmi(&mut self, endpoint: Endpoint, header: Header, len: usize) -> Result<()> {
        if self.endpoints[usize::from(endpoint.get())] != Some(Service::WMI)
            || (!wmi_startup::is_discovery(header.id) && header.id != MessageId::READY)
        {
            return Err("startup event outside original primary WMI binding".into());
        }
        self.pending = Some(Pending::new(header, len)?);
        Ok(())
    }

    fn seal(&mut self, count: usize) -> Result<()> {
        let pending = self.pending.take().ok_or("end without WMI event")?;
        let mut services = self.services;
        pending.decode(count, &mut services)?;
        self.phase = match (self.phase, pending.header.id) {
            (Phase::Base, MessageId::SERVICE_READY) => Phase::Extension,
            (Phase::Extension, MessageId::SERVICE_READY_EXT) => {
                if services.contains(EXT2_SERVICE) {
                    Phase::Extension2
                } else {
                    Phase::UnifiedReady
                }
            }
            (Phase::Extension2, MessageId::SERVICE_READY_EXT2) => Phase::UnifiedReady,
            (Phase::UnifiedReady, MessageId::READY) => {
                self.at_ready = Some(services);
                Phase::Ready
            }
            (phase, MessageId::SERVICE_AVAILABLE) => {
                if matches!(phase, Phase::UnifiedReady | Phase::Ready)
                    && services.contains(EXT2_SERVICE)
                    && !self.services.contains(EXT2_SERVICE)
                {
                    return Err("late new mandatory extension".into());
                }
                phase
            }
            _ => return Err("out-of-order startup event".into()),
        };
        self.services = services;
        Ok(())
    }

    fn observe<'a>(
        &mut self,
        kind: &str,
        serial: u64,
        fields: &mut impl Iterator<Item = &'a str>,
        raw: Option<&str>,
    ) -> Result<()> {
        match kind {
            "ready" => {
                if self.serial != 0 {
                    return Err("duplicate HTC Ready".into());
                }
                self.start(serial)?;
            }
            "connected" | "wmi" => {
                if self.serial == 0 {
                    return Err("missing original HTC Ready".into());
                }
                self.start(serial)?;
                let endpoint = endpoint(fields)?;
                if kind == "connected" {
                    self.connect(endpoint, Service(number(fields)?))?;
                } else {
                    let id = MessageId::new(number(fields)?).ok_or("invalid WMI ID")?;
                    let upper = number(fields)?;
                    let len = number(fields)?;
                    self.wmi(endpoint, Header { id, upper }, len)?;
                }
            }
            "bitmap" | "end" => {
                if self.serial != serial {
                    return Err("record does not belong to current event".into());
                }
                if kind == "bitmap" {
                    let bytes = chunk(raw.ok_or("missing bitmap bytes")?)?;
                    self.pending
                        .as_mut()
                        .ok_or("bitmap without WMI event")?
                        .bitmap(fields, bytes)?;
                } else {
                    self.seal(number(fields)?)?;
                }
            }
            _ => return Err(format!("invalid or faulted witness: {kind}")),
        }
        if fields.next().is_some() || (raw.is_some() && kind != "bitmap") {
            return Err("unexpected trailing data".into());
        }
        Ok(())
    }
}

fn replay(log: &str) -> Result<BTreeMap<Boot, Session>> {
    let mut boots = BTreeMap::<Boot, Session>::new();
    for (index, line) in log.lines().enumerate() {
        let Some((_, record)) = line.split_once(MARKER) else {
            continue;
        };
        let result = (|| {
            if record.len() > 1024 {
                return Err("oversized witness line".into());
            }
            let (header, raw) = record
                .split_once(" bytes=")
                .map_or((record, None), |(header, raw)| (header, Some(raw)));
            let mut fields = header.split_ascii_whitespace();
            let kind = field(&mut fields)?;
            let boot = Boot {
                device: number(&mut fields)?,
                generation: number(&mut fields)?,
            };
            let serial: u64 = number(&mut fields)?;
            boots
                .entry(boot)
                .or_default()
                .observe(kind, serial, &mut fields, raw)
        })();
        result.map_err(|error| format!("line {}: {error}", index + 1))?;
    }
    if boots.is_empty() || boots.values().any(|boot| boot.pending.is_some()) {
        return Err("no original witnesses or unsealed final event".into());
    }
    Ok(boots)
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [path] = args.as_slice() else {
        return Err("usage: boot_advertisement_replay SINGLE_OS_BOOT_KERNEL_LOG".into());
    };
    let mut log = String::new();
    File::open(path)
        .map_err(|error| error.to_string())?
        .take(MAX_CAPTURE + 1)
        .read_to_string(&mut log)
        .map_err(|error| error.to_string())?;
    if log.len() as u64 > MAX_CAPTURE {
        return Err("capture exceeds 64 MiB".into());
    }
    for (boot, session) in replay(&log)? {
        println!(
            "device={} generation={} serial={} phase={:?}",
            boot.device, boot.generation, session.serial, session.phase
        );
        if let Some(ready) = session.at_ready {
            println!(
                "advertised_at_unified_ready={:?}",
                ready.iter().collect::<Vec<_>>()
            );
        } else {
            println!("incomplete startup; no unified-ready inventory");
        }
        println!(
            "observed_through_last_seal={:?}",
            session.services.iter().collect::<Vec<_>>()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Boot, Phase, replay};
    use std::{fmt::Write, num::NonZeroU64};

    fn base(device: u64, generation: u64, serial: u64, present: bool) -> String {
        // Original base bitmap: service 122 is word 30 bit 2; high bits
        // and trailing bytes are intentionally present but ignored.
        let mut bytes = [0; 129];
        bytes[120..124].copy_from_slice(&[0xa0 | (u8::from(present) << 2), 0xff, 0xff, 0xff]);
        bytes[128] = 0xff;
        let mut log = format!("WR_BOOT1 wmi {device} {generation} {serial} 2 1 0 320\n");
        for (index, chunk) in bytes.chunks(64).enumerate() {
            let at = index * 64;
            // Literal firmware tag and service-base fields, not constructed
            // from the decoder under test.
            let _ = writeln!(
                log,
                "WR_BOOT1 bitmap {device} {generation} {serial} 0 16 0 129 {at} bytes={chunk:02x?}"
            );
        }
        let _ = writeln!(log, "WR_BOOT1 end {device} {generation} {serial} 1");
        log
    }

    fn complete(device: u64, generation: u64, calibration: bool) -> String {
        let k = format!("{device} {generation}");
        let mut log = format!(
            "WR_BOOT1 ready {k} 1\nWR_BOOT1 connected {k} 2 1 768\nWR_BOOT1 connected {k} 3 2 256\n"
        );
        // Early available event, before base. Bits 162 and 249 plus an
        // empty extension array. The latter is a real zero-length record.
        let _ = writeln!(log, "WR_BOOT1 wmi {k} 4 2 3 0 36");
        let _ = writeln!(
            log,
            "WR_BOOT1 bitmap {k} 4 0 559 128 20 0 bytes=[80, 00, 00, 00, 00, 00, 00, 00, 04, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 02]"
        );
        let _ = writeln!(log, "WR_BOOT1 bitmap {k} 4 1 16 256 0 0 bytes=[]");
        let _ = writeln!(log, "WR_BOOT1 end {k} 4 2");
        log.push_str(&base(device, generation, 5, calibration));
        let _ = writeln!(
            log,
            "WR_BOOT1 wmi {k} 6 2 16393 0 144\nWR_BOOT1 end {k} 6 0"
        );
        let _ = writeln!(log, "WR_BOOT1 wmi {k} 7 2 2 0 64\nWR_BOOT1 end {k} 7 0");
        log
    }

    #[test]
    fn exact_original_advertisements_and_interleaved_members() -> Result<(), String> {
        let first = complete(1, 1, true);
        let second = complete(2, 1, false);
        let interleaved = first
            .lines()
            .zip(second.lines())
            .flat_map(|(a, b)| [a, b])
            .map(|line| format!("[ 123.000000] wireless_ath12k: {line}"))
            .collect::<Vec<_>>()
            .join("\n");
        let boots = replay(&interleaved)?;
        assert_eq!(boots.len(), 2);
        for (boot, session) in boots {
            assert_eq!(session.phase, Phase::Ready);
            assert_eq!(session.serial, 7);
            let ready = session.at_ready.ok_or("missing ready")?;
            let expected = if boot.device.get() == 1 {
                vec![122, 162, 249]
            } else {
                vec![162, 249]
            };
            assert_eq!(ready.iter().collect::<Vec<_>>(), expected);
        }
        Ok(())
    }

    #[test]
    fn replay_valid_prefix_and_late_advertisement_without_moving_ready_boundary()
    -> Result<(), String> {
        let mut log = complete(1, 1, true);
        let prefix = log
            .split_once("WR_BOOT1 wmi 1 1 7 ")
            .ok_or("missing fixture marker")?
            .0;
        let boots = replay(prefix)?;
        let key = Boot {
            device: NonZeroU64::MIN,
            generation: NonZeroU64::MIN,
        };
        let session = boots.get(&key).ok_or("missing boot")?;
        assert_eq!(session.phase, Phase::UnifiedReady);
        assert_eq!(session.at_ready, None);
        log.push_str("WR_BOOT1 wmi 1 1 8 2 3 0 12\nWR_BOOT1 bitmap 1 1 8 0 16 256 4 0 bytes=[01, 00, 00, 00]\nWR_BOOT1 end 1 1 8 1\n");
        let boots = replay(&log)?;
        let session = boots.get(&key).ok_or("missing boot")?;
        assert_eq!(
            session
                .at_ready
                .ok_or("missing ready")?
                .iter()
                .collect::<Vec<_>>(),
            [122, 162, 249]
        );
        assert_eq!(
            session.services.iter().collect::<Vec<_>>(),
            [122, 162, 249, 256]
        );
        Ok(())
    }

    #[test]
    fn rejects_lost_events_whole_records_and_bad_chunk_extents() {
        let log = complete(1, 1, true);
        for (old, new) in [
            ("WR_BOOT1 ready 1 1 1\n", ""),
            ("WR_BOOT1 connected 1 1 2 1 768\n", ""),
            ("WR_BOOT1 bitmap 1 1 4 1 16 256 0 0 bytes=[]\n", ""),
            ("WR_BOOT1 end 1 1 4 2\n", ""),
            ("WR_BOOT1 end 1 1 4 2", "WR_BOOT1 end 1 1 4 1"),
            (
                "WR_BOOT1 bitmap 1 1 4 1 16 256 0 0 bytes=[]",
                "WR_BOOT1 bitmap 1 1 4 1 16 256 0 0 bytes=[]\nWR_BOOT1 bitmap 1 1 4 1 16 256 0 0 bytes=[]",
            ),
            (
                "WR_BOOT1 bitmap 1 1 5 0 16 0 129 64",
                "WR_BOOT1 bitmap 1 1 5 0 16 0 129 0",
            ),
            (
                "WR_BOOT1 bitmap 1 1 5 0 16 0 129 128",
                "WR_BOOT1 bitmap 1 1 5 0 16 0 130 128",
            ),
            (
                "WR_BOOT1 bitmap 1 1 5 0 16 0 129 128 bytes=[ff]",
                "WR_BOOT1 bitmap 1 1 5 0 16 0 129 128 bytes=[]",
            ),
            (
                "WR_BOOT1 bitmap 1 1 5 0 16 0 129 128",
                "WR_BOOT1 bitmap 1 2 5 0 16 0 129 128",
            ),
            (
                "WR_BOOT1 wmi 1 1 5 2 1 0 320",
                "WR_BOOT1 wmi 1 1 5 1 1 0 320",
            ),
            (
                "WR_BOOT1 wmi 1 1 5 2 1 0 320",
                "WR_BOOT1 wmi 1 1 5 2 1 0 130",
            ),
            ("WR_BOOT1 end 1 1 7 0\n", ""),
            (
                "WR_BOOT1 bitmap 1 1 4 0 559 128",
                "WR_BOOT1 bitmap 1 1 4 0 559 129",
            ),
            (
                "WR_BOOT1 bitmap 1 1 4 1 16 256",
                "WR_BOOT1 bitmap 1 1 4 1 999 256",
            ),
            (
                "WR_BOOT1 end 1 1 4 2",
                "WR_BOOT1 error 1 1 4 invalid-accepted-event",
            ),
        ] {
            assert!(log.contains(old), "bad test fixture: {old}");
            assert!(
                replay(&log.replacen(old, new, 1)).is_err(),
                "accepted invalid capture: {old}"
            );
        }
        // Lose the entire early SERVICE_AVAILABLE event, not just its TLVs.
        let removed = log
            .lines()
            .filter(|line| !line.contains(" 1 1 4 "))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(replay(&removed).is_err());
    }

    #[test]
    fn extension2_is_required_only_by_accepted_service_220() {
        // Service 220: base 128 + 92, word 2 bit 28.
        let log = complete(1, 1, true).replace(
            "04, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 02",
            "04, 00, 00, 00, 00, 00, 00, 10, 00, 00, 00, 02",
        );
        assert!(replay(&log).is_err());
        let log = log.replace(
            "WR_BOOT1 wmi 1 1 7 2 2 0 64\nWR_BOOT1 end 1 1 7 0",
            "WR_BOOT1 wmi 1 1 7 2 16418 0 128\nWR_BOOT1 end 1 1 7 0\nWR_BOOT1 wmi 1 1 8 2 2 0 64\nWR_BOOT1 end 1 1 8 0",
        );
        assert!(replay(&log).is_ok());
    }
}
