// SPDX-License-Identifier: GPL-2.0-only
//! Replay individual TWT fields and pinned mt7915 geometry decisions.
use std::io::{BufWriter, Write, stdout};
use wireless_mac80211::twt::{
    Announcement, Flow, Recurrence,
    wire::{self, Command, Individual, RequestType, Setup},
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const fn command(value: Command) -> u8 {
    match value {
        Command::Request => 0,
        Command::Suggest => 1,
        Command::Demand => 2,
        Command::Grouping => 3,
        Command::Accept => 4,
        Command::Alternate => 5,
        Command::Dictate => 6,
        Command::Reject => 7,
    }
}

fn transcript(raw: u16, control: u8, out: &mut impl Write) -> TestResult {
    let params = Individual::new(
        control,
        RequestType::from_raw(raw),
        0x1122_3344_5566_7788 ^ (u64::from(raw) << 16),
        u8::try_from(raw % 255 + 1)?,
        raw % 4096 + 1,
        0,
    )
    .map_err(|error| format!("{error:?}"))?;
    let body = Setup {
        token: raw.to_le_bytes()[0],
        individual: params,
    }
    .encode();
    let (decoded, rest) = Setup::parse(&body).map_err(|error| format!("{error:?}"))?;
    if decoded.individual != params || !rest.is_empty() {
        return Err("setup roundtrip changed fields".into());
    }
    let request = decoded.individual.request;
    let Flow::Individual(flow) = request.flow() else {
        return Err("wrong flow kind".into());
    };
    let interval = u64::from(decoded.individual.mantissa) << request.exponent();
    let duration =
        u64::from(decoded.individual.min_duration) * decoded.individual.duration_unit_us();
    // Adapter-local qualification, not an assumption of generic mt7915 support.
    let supported = decoded.individual.duration_unit_us() == 256
        && request.recurrence() == Recurrence::Implicit
        && interval >= duration;
    write!(
        out,
        "{} {} {} {} {} {} {} {} {} {} {} {} {}",
        raw,
        decoded.individual.control(),
        u8::from(request.request()),
        command(request.command()),
        u8::from(request.triggered()),
        u8::from(request.recurrence() == Recurrence::Implicit),
        u8::from(request.announcement() == Announcement::Unannounced),
        flow,
        request.exponent(),
        u8::from(request.protected()),
        interval,
        duration,
        u8::from(supported)
    )?;
    for byte in body {
        write!(out, " {byte:02x}")?;
    }
    writeln!(out)?;
    Ok(())
}

fn main() -> TestResult {
    let mut out = BufWriter::new(stdout().lock());
    for raw in 0..=u16::MAX {
        transcript(raw, 0x10, &mut out)?;
        transcript(raw, 0x30, &mut out)?;
    }
    for id in 0..8 {
        let [category, action, flow] =
            wire::teardown(Flow::Individual(id)).map_err(|error| format!("{error:?}"))?;
        writeln!(out, "T {category:02x} {action:02x} {flow:02x}")?;
    }
    out.flush()?;
    Ok(())
}
