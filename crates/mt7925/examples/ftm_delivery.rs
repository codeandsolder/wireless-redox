// SPDX-License-Identifier: GPL-2.0-only
//! Inventory the original FTM lab RX delivery, native receipt and ACK traces.
//! Host callback times are not RF timestamps. No range is inferred.

use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use wireless_ieee80211::{frame::Frame, ranging::Ftm, scatter::Span};
use wireless_mt7925::{ftm::TimingReport, mac_rx};

#[path = "support/ftm_clock_bridge.rs"]
mod clock_bridge;
#[path = "support/ftm_gate_trace.rs"]
mod gate_trace;

type Result<T> = std::result::Result<T, String>;

fn check<T, E: std::fmt::Debug>(result: std::result::Result<T, E>) -> Result<T> {
    result.map_err(|error| format!("{error:?}"))
}

fn require(condition: bool, message: &str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(message.into())
    }
}

fn bytes<const N: usize>(data: &[u8], offset: usize) -> Result<[u8; N]> {
    data.get(offset..)
        .and_then(<[u8]>::first_chunk::<N>)
        .copied()
        .ok_or_else(|| format!("truncated record at {offset}, need {N} bytes"))
}

fn word(data: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(bytes(data, offset)?))
}

fn stamp(data: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(bytes(data, offset)?))
}

fn words<const N: usize>(data: &[u8], offset: usize) -> Result<[u32; N]> {
    let mut out = [0; N];
    for (i, dst) in out.iter_mut().enumerate() {
        *dst = word(data, offset + i * 4)?;
    }
    Ok(out)
}

fn read_source(path: &Path, file: &str) -> Result<Vec<u8>> {
    let data = check(fs::read(path.join(file)))?;
    // Hash the same bytes consumed by the parser, not a reopened path.
    let mut child = check(
        Command::new("/usr/bin/sha256sum")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn(),
    )?;
    let written = check(
        child
            .stdin
            .take()
            .ok_or("missing hash stdin")?
            .write_all(&data),
    );
    let output = check(child.wait_with_output())?;
    written?;
    require(output.status.success(), "sha256sum failed")?;
    let hash = check(std::str::from_utf8(&output.stdout))?
        .strip_suffix("  -\n")
        .ok_or("invalid sha256sum output")?;
    require(
        hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid digest",
    )?;
    println!("sha256\t{file}\t{hash}");
    Ok(data)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Action {
    stamp: u64,
    vector: u8,
    dialog: u8,
    followup: u8,
    sequence: u16,
    retry: bool,
    rxd_timestamp: Option<u32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Tmr {
    stamp: u64,
    vector: u8,
    raw: [u8; 48],
}

#[derive(Clone, Copy, Debug)]
enum Record {
    Action(Action),
    Tmr(Tmr),
}

#[derive(Clone, Copy, Debug)]
struct Peers {
    responder: [u8; 6],
    initiator: [u8; 6],
}

fn address(text: &str) -> Result<[u8; 6]> {
    let octets = text.split(':').collect::<Vec<_>>();
    require(octets.len() == 6, "expected six MAC address octets")?;
    let mut result = [0; 6];
    for (dst, src) in result.iter_mut().zip(octets) {
        require(src.len() == 2, "expected two hexadecimal digits per octet")?;
        *dst = check(u8::from_str_radix(src, 16))?;
    }
    require(
        result != [0; 6] && result[0] & 1 == 0,
        "expected unicast address",
    )?;
    Ok(result)
}

fn rx_record(time: u64, raw: &[u8], peers: Peers) -> Result<Record> {
    if word(raw, 0)? >> 27 == 4 {
        let exact: [u8; 48] = check(raw.try_into())?;
        let input = check(TimingReport::parse(Span::linear(raw)))?.input();
        require(input.address == peers.responder, "foreign timing report")?;
        let vector = input
            .rx_vector_candidate()
            .ok_or("zero TMR selector")?
            .get();
        return Ok(Record::Tmr(Tmr {
            stamp: time,
            vector,
            raw: exact,
        }));
    }
    let rx = check(mac_rx::parse(raw.chunks(7)))?;
    require(
        !rx.fcs_error()
            && !rx.security.icv_error
            && !rx.security.tkip_mic_error
            && matches!(
                rx.payload,
                mac_rx::Payload::Native {
                    pad: None,
                    ccmp_iv: false
                }
            ),
        "invalid or translated RX action",
    )?;
    let raw = raw.get(rx.offset..).ok_or("RX extent")?;
    let frame = check(Ftm::parse(check(Frame::parse(raw))?))?;
    let addresses = frame.header().addresses;
    require(
        addresses.receiver == peers.initiator
            && addresses.transmitter == peers.responder
            && addresses.bssid == Some(peers.responder),
        "foreign action frame",
    )?;
    let vector = rx.rx_vector_sequence();
    require(vector != 0, "zero action vector")?;
    Ok(Record::Action(Action {
        stamp: time,
        vector,
        dialog: frame.dialog().map_or(0, std::num::NonZeroU8::get),
        followup: frame.feedback().map_or(0, |f| f.token.get()),
        sequence: u16::from_le_bytes(bytes(raw, 22)?),
        retry: frame.header().control.retry(),
        rxd_timestamp: rx.timestamp,
    }))
}

fn rx_records(
    mut data: &[u8],
    epoch: u64,
    peers: Peers,
) -> Result<(Vec<Action>, BTreeMap<u8, Tmr>)> {
    let mut actions = Vec::new();
    let mut vectors = BTreeSet::new();
    let mut tmrs = BTreeMap::new();
    while !data.is_empty() {
        let length = usize::try_from(word(data, 0)?).map_err(|_| "record length")?;
        require(length >= 24, "short RX record")?;
        let (record, rest) = data
            .get(4..)
            .and_then(|b| b.split_at_checked(length))
            .ok_or("truncated RX record")?;
        data = rest;
        let time = stamp(record, 0)?;
        if time < epoch {
            continue;
        }
        match rx_record(time, record.get(8..).ok_or("RX payload")?, peers)? {
            Record::Action(action) => {
                require(vectors.insert(action.vector), "ambiguous action vector")?;
                actions.push(action);
            }
            Record::Tmr(tmr) => require(
                tmrs.insert(tmr.vector, tmr).is_none(),
                "ambiguous TMR vector",
            )?,
        }
    }
    require(!actions.is_empty(), "no actions")?;
    require(tmrs.keys().all(|v| vectors.contains(v)), "unpaired TMR")?;
    Ok((actions, tmrs))
}

#[derive(Clone, Copy, Debug)]
struct Receipt {
    device: u64,
    serial: u64,
    start: u64,
    end: u64,
    frame: u64,
    report: u64,
    raw: [u8; 48],
    phy: [u32; 8],
    ancillary: [u32; 3],
    dialog: u8,
    followup: u8,
    sequence: u16,
    vector: u8,
}

impl Receipt {
    fn parse(data: &[u8], peers: Peers) -> Result<Self> {
        require(
            data.len() == 240 || data.len() == 248,
            "invalid receipt extent",
        )?;
        require(word(data, 120)? == 1, "receipt has no verified ACK")?;
        require(
            words::<3>(data, 192)? == [1, 0, 0],
            "receipt did not complete successfully",
        )?;
        let raw = bytes::<48>(data, 136)?;
        let input = check(TimingReport::parse(Span::linear(&raw)))?.input();
        require(input.address == peers.responder, "foreign receipt")?;
        let result = Self {
            device: stamp(data, 0)?,
            serial: stamp(data, 8)?,
            start: stamp(data, 16)?,
            end: stamp(data, 24)?,
            frame: stamp(data, 32)?,
            report: stamp(data, 40)?,
            raw,
            phy: words(data, 48)?,
            ancillary: words(data, 80)?,
            dialog: data[184],
            followup: data[185],
            sequence: u16::from_le_bytes(bytes(data, 186)?),
            vector: input
                .rx_vector_candidate()
                .ok_or("zero receipt vector")?
                .get(),
        };
        require(
            result.device != 0
                && result.serial != 0
                && result.device <= result.frame.min(result.report)
                && result.frame.max(result.report) <= result.start
                && result.start <= result.end,
            "invalid receipt timing or identity",
        )?;
        Ok(result)
    }

    fn bind(self, action: Action, tmr: Tmr) -> Result<()> {
        require(
            self.vector == action.vector
                && self.vector == tmr.vector
                && self.raw == tmr.raw
                && self.dialog == action.dialog
                && self.followup == action.followup
                && self.sequence == action.sequence,
            "receipt does not bind to exact RX action/TMR",
        )
    }
}

fn receipts(data: &[u8], peers: Peers) -> Result<Vec<Receipt>> {
    let (records, tail) = data.as_chunks::<248>();
    require(
        !records.is_empty() && tail.is_empty(),
        "invalid receipt extent",
    )?;
    let out = records
        .iter()
        .map(|record| Receipt::parse(record, peers))
        .collect::<Result<Vec<_>>>()?;
    let epoch = out[0].device;
    require(
        out.iter().all(|r| r.device == epoch)
            && out
                .windows(2)
                .all(|p| p[0].serial.checked_add(1) == Some(p[1].serial) && p[0].end <= p[1].start),
        "non-consecutive report owners",
    )?;
    Ok(out)
}

#[derive(Debug)]
struct Snapshot {
    start: u64,
    end: u64,
    words: [u32; 124],
}

impl Snapshot {
    fn parse(raw: &[u8; 512]) -> Result<Self> {
        let row = Self {
            start: stamp(raw, 0)?,
            end: stamp(raw, 8)?,
            words: words(raw, 16)?,
        };
        require(row.start <= row.end, "reversed snapshot times")?;
        Ok(row)
    }

    fn matches(&self, r: Receipt) -> bool {
        let w = &self.words;
        self.end <= r.start
            && w[112] >> 28 == 15
            && w[113] >> 28 == 15
            && [w[114], w[123], w[48], w[53]] == [0xd001; 4]
            && w[54..62] == r.phy
            && w[115..123] == r.phy
            && w[95..98] == r.ancillary
    }
}

fn snapshots(raw: &[u8]) -> Result<(Vec<Snapshot>, u32)> {
    let (records, tail) = raw.as_chunks::<512>();
    require(
        !records.is_empty() && tail.is_empty(),
        "invalid snapshot extent",
    )?;
    let rows = records
        .iter()
        .map(Snapshot::parse)
        .collect::<Result<Vec<_>>>()?;
    let mut count = 0_u32;
    for row in &rows {
        let next = row.words[66];
        require(
            next == count || count.checked_add(1) == Some(next),
            "non-monotonic ACK inventory",
        )?;
        count = next;
    }
    let last = rows.last().ok_or("no snapshots")?;
    require(
        last.words[48] == 0xd803 && last.words[53] == 0xd803,
        "route not restored in final snapshot",
    )?;
    Ok((rows, count))
}

#[derive(Clone, Copy, Debug)]
struct Event {
    device: u64,
    serial: u64,
    before: u64,
    verified: u64,
}

impl Event {
    fn parse(raw: &[u8; 32]) -> Result<Self> {
        Ok(Self {
            device: stamp(raw, 0)?,
            serial: stamp(raw, 8)?,
            before: stamp(raw, 16)?,
            verified: stamp(raw, 24)?,
        })
    }

    fn verify(self, device: u64, serial: u64, start: u64, end: u64) -> Result<()> {
        require(
            (self.device, self.serial) == (device, serial)
                && start <= self.before
                && self.before < self.verified
                && self.verified <= end,
            "invalid exact-owner ACK event",
        )
    }
}

fn events(path: &Path, receipts: &[Receipt], native_session: bool) -> Result<Vec<Event>> {
    if !path.join("retire-events.bin").exists() {
        require(!native_session, "missing original native-route ACK event")?;
        return Ok(Vec::new());
    }
    let raw = read_source(path, "retire-events.bin")?;
    let (records, tail) = raw.as_chunks::<32>();
    require(
        tail.is_empty() && records.len() == receipts.len() + usize::from(!native_session),
        "ACK event extent",
    )?;
    let events = records
        .iter()
        .map(Event::parse)
        .collect::<Result<Vec<_>>>()?;
    if !native_session {
        let warm = read_source(path, "repeat-first-capture.bin")?;
        require(warm.len() == 192 && !receipts.is_empty(), "warmup extent")?;
        let first = events[0];
        require(
            first.serial == 1 && first.device != receipts[0].device,
            "warmup owner",
        )?;
        first.verify(
            stamp(&warm, 0)?,
            stamp(&warm, 8)?,
            stamp(&warm, 16)?,
            stamp(&warm, 24)?,
        )?;
    }
    for (event, receipt) in events[usize::from(!native_session)..].iter().zip(receipts) {
        event.verify(receipt.device, receipt.serial, receipt.start, receipt.end)?;
    }
    for event in &events {
        println!(
            "ack\t{}\t{}\t{}\t{}",
            event.device, event.serial, event.before, event.verified
        );
    }
    Ok(events)
}

fn delta(a: u64, b: u64) -> i128 {
    i128::from(a) - i128::from(b)
}

type Samples = BTreeMap<&'static str, Vec<i128>>;

fn sample(samples: &mut Samples, name: &'static str, value: i128) {
    samples.entry(name).or_default().push(value);
}

fn print_stats(mut samples: Samples) {
    // All values are integral nanoseconds; report twice the median and the
    // exact sum/count rather than rounding the timing observations.
    println!("stat_header\tname\tcount\tmin_ns\tmedian_twice_ns\tmax_ns\tsum_ns");
    for (name, values) in &mut samples {
        values.sort_unstable();
        let n = values.len();
        if let (Some(min), Some(max)) = (values.first(), values.last()) {
            let median_twice = values[(n - 1) / 2] + values[n / 2];
            let sum: i128 = values.iter().sum();
            println!("stat\t{name}\t{n}\t{min}\t{median_twice}\t{max}\t{sum}");
        }
    }
}

fn report_samples(
    samples: &mut Samples,
    action: Action,
    receipt: Receipt,
    rows: &[Snapshot],
    event: Option<Event>,
) -> Result<()> {
    let row = rows
        .iter()
        .rev()
        .find(|row| row.matches(receipt))
        .ok_or("no exact coherent admission snapshot")?;
    let latest = receipt.frame.max(receipt.report);
    require(latest <= row.end, "RX delivery after admission")?;
    let lag = delta(receipt.start, receipt.frame);
    let service = delta(receipt.end, receipt.start);
    let snapshot = delta(row.end, row.start);
    let wait = delta(row.start, latest);
    let dispatch = delta(receipt.start, row.end);
    sample(samples, "frame_to_engine_start_ns", lag);
    sample(samples, "host_service_ns", service);
    sample(samples, "snapshot_ns", snapshot);
    sample(samples, "delivery_to_snapshot_start_ns", wait);
    sample(samples, "snapshot_to_engine_start_ns", dispatch);
    println!(
        "receipt\t{}\t{}\t{}\t{lag}\t{service}\t{snapshot}\t{wait}\t{dispatch}",
        action.vector, receipt.serial, receipt.frame
    );
    if let Some(e) = event {
        sample(
            samples,
            "rx_delivery_to_verified_ack_ns",
            delta(e.verified, receipt.frame),
        );
        sample(
            samples,
            "ack_write_readback_fence_ns",
            delta(e.verified, e.before),
        );
        sample(
            samples,
            "verified_ack_to_return_ns",
            delta(receipt.end, e.verified),
        );
    }
    Ok(())
}

fn read_receipts(path: &Path, peers: Peers, native_session: bool) -> Result<Vec<Receipt>> {
    Ok(
        if native_session && !path.join("burst-receipts.bin").exists() {
            let mut data = read_source(path, "native-capture.bin")?;
            let result = read_source(path, "native-result.bin")?;
            require(
                data.len() == 192 && result.len() == 48,
                "single receipt extent",
            )?;
            data.extend_from_slice(&result);
            let receipt = Receipt::parse(&data, peers)?;
            require(receipt.serial == 1, "single-route serial")?;
            vec![receipt]
        } else if path.join("burst-receipts.bin").exists() {
            receipts(&read_source(path, "burst-receipts.bin")?, peers)?
        } else {
            Vec::new()
        },
    )
}

fn analyze(path: &Path, peers: Peers, native_session: bool) -> Result<()> {
    println!("capture\t{}", path.display());
    let log = read_source(path, "host-rxd.log")?;
    require(
        check(std::str::from_utf8(&log))?.contains("invalid=0 read_errors=0 output_errors=0"),
        "unclean RX capture",
    )?;
    let raw = read_source(path, "snapshots.bin")?;
    let (rows, acks) = snapshots(&raw)?;
    let _ = read_source(path, "rx.json")?;
    let receipts = read_receipts(path, peers, native_session)?;
    if native_session {
        require(
            receipts.first().is_some_and(|r| r.serial == 1),
            "native session initial owner",
        )?;
    }
    let native = !receipts.is_empty();
    let raw = read_source(path, "host-rxd.bin")?;
    let (actions, tmrs) = rx_records(&raw, receipts.first().map_or(0, |r| r.device), peers)?;
    let by_vector: BTreeMap<_, _> = receipts
        .iter()
        .enumerate()
        .map(|(i, r)| (r.vector, (i, *r)))
        .collect();
    if native {
        require(
            receipts.len() == by_vector.len()
                && receipts.len() == tmrs.len()
                && usize::try_from(acks).ok() == Some(receipts.len()),
            "receipt/TMR/ACK inventory mismatch",
        )?;
        require(
            by_vector.keys().eq(tmrs.keys()),
            "receipt vector inventory mismatch",
        )?;
    }
    let events = events(path, &receipts, native_session)?;
    clock_bridge::analyze(path, &actions, &receipts, &events, acks)?;
    let mut samples = Samples::new();
    let mut previous_end = None;
    let mut previous_ack = None;
    println!(
        "summary\t{}\t{}\t{}\t{acks}",
        actions.len(),
        tmrs.len(),
        actions.len() - tmrs.len()
    );
    println!("action_header\tstamp_ns\tvector\tdialog\tfollowup\tsequence\tretry\tdelivered");
    println!(
        "receipt_header\tvector\tserial\tframe_ns\tlag_ns\tservice_ns\tsnapshot_ns\twait_ns\tdispatch_ns"
    );
    for action in actions {
        let delivered = tmrs.get(&action.vector);
        if let Some(tmr) = delivered {
            println!("tmr\t{}\t{}", tmr.vector, tmr.stamp);
        }
        println!(
            "action\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            action.stamp,
            action.vector,
            action.dialog,
            action.followup,
            action.sequence,
            action.retry,
            delivered.is_some()
        );
        if let Some(end) = previous_end {
            println!(
                "previous_end_delta\t{}\t{}",
                action.vector,
                delta(action.stamp, end)
            );
            if delivered.is_none() {
                sample(
                    &mut samples,
                    "missing_delivery_minus_previous_engine_end_ns",
                    delta(action.stamp, end),
                );
            }
        }
        if let Some(&(i, receipt)) = by_vector.get(&action.vector) {
            receipt.bind(action, *delivered.ok_or("missing TMR for receipt")?)?;
            let event = events.get(i + usize::from(!native_session)).copied();
            report_samples(&mut samples, action, receipt, &rows, event)?;
            previous_end = Some(receipt.end);
            previous_ack = event.map(|e| e.verified);
        } else if let Some(ack) = previous_ack {
            sample(
                &mut samples,
                "missing_delivery_minus_previous_ack_ns",
                delta(action.stamp, ack),
            );
        }
    }
    print_stats(samples);
    println!("validated");
    Ok(())
}

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1).peekable();
    let native_session = args
        .peek()
        .is_some_and(|arg| arg == "--native-route-session");
    if native_session {
        args.next();
    }
    let require_gates = args.peek().is_some_and(|arg| arg == "--clock-safe-gates");
    if require_gates {
        args.next();
    }
    let peers = Peers {
        responder: address(
            args.next()
                .ok_or("responder MAC required")?
                .to_str()
                .ok_or("responder address encoding")?,
        )?,
        initiator: address(
            args.next()
                .ok_or("initiator MAC required")?
                .to_str()
                .ok_or("initiator address encoding")?,
        )?,
    };
    require(
        peers.responder != peers.initiator,
        "distinct peer addresses required",
    )?;
    let mut paths = args.map(PathBuf::from).peekable();
    require(
        paths.peek().is_some(),
        "expected at least one lab capture directory",
    )?;
    for path in paths {
        analyze(&path, peers, native_session).map_err(|e| format!("{}: {e}", path.display()))?;
        if require_gates {
            gate_trace::analyze(&path, native_session)
                .map_err(|e| format!("{}: {e}", path.display()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_truncated_rx_extent_without_parsing_other_records() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&24_u32.to_le_bytes());
        raw.extend_from_slice(&17_u64.to_le_bytes());
        assert!(
            rx_records(
                &raw,
                0,
                Peers {
                    responder: [2; 6],
                    initiator: [4; 6]
                }
            )
            .is_err()
        );
    }

    #[test]
    fn ack_is_bound_to_original_owner_and_interval() {
        let event = Event {
            device: 4,
            serial: 7,
            before: 12,
            verified: 13,
        };
        assert_eq!(event.verify(4, 7, 10, 14), Ok(()));
        assert!(event.verify(4, 8, 10, 14).is_err());
        assert!(event.verify(5, 7, 10, 14).is_err());
        assert!(event.verify(4, 7, 13, 14).is_err());
        assert!(event.verify(4, 7, 10, 12).is_err());
    }

    #[test]
    fn rejects_incomplete_and_unrestored_snapshots() {
        assert!(snapshots(&[]).is_err());
        assert!(snapshots(&[0; 511]).is_err());
        assert!(snapshots(&[0; 512]).is_err());
    }
}
