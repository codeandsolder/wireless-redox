// SPDX-License-Identifier: GPL-2.0-only
//! Offline interpretation of the captured MT7925 hybrid-MLO diagnostic ABI.
//!
//! The dispatcher and format strings are recovered from the Wyse firmware.
//! Neither request admission nor the response's association with a live
//! command has been qualified. This module cannot transmit a request.
//! All values are raw firmware observations, not calibrated RF measurements.

use crate::tlv;

/// Firmware chip-configuration event identifier, in the unified namespace.
pub const EVENT: u8 = 7;
/// Chip-configuration record tag; inclusive TLV length is 332 bytes.
pub const CONFIG_TAG: u16 = 2;
/// Firmware diagnostic text capacity.
pub const DATA_CAPACITY: usize = 320;
/// Fixed configuration body including header and data storage.
pub const CONFIG_LEN: usize = 8 + DATA_CAPACITY;

/// Diagnostic record geometry or textual-format failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Missing event prefix or incorrect known-record geometry.
    Geometry,
    /// Malformed TLV stream.
    Wire(tlv::Error),
    /// Multiple chip-configuration records in one response.
    Duplicate,
    /// Length exceeds the data storage.
    Extent,
    /// Text is empty, contains embedded NUL or is not printable ASCII.
    Text,
    /// A complete expected line or numeric field is absent or invalid.
    Format,
}

impl From<tlv::Error> for Error {
    fn from(error: tlv::Error) -> Self {
        Self::Wire(error)
    }
}

/// One observed chip-configuration response. Header fields are retained
/// verbatim; the response discriminator still needs a physical capture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record<'a> {
    /// Four bytes before the TLV stream.
    pub prefix: [u8; 4],
    /// Raw configuration identifier.
    pub id: u16,
    /// Raw type byte.
    pub kind: u8,
    /// Raw response type byte.
    pub response_type: u8,
    /// Raw reserved field.
    pub reserved: [u8; 2],
    /// Declared response data, not the unused fixed-capacity tail.
    pub data: &'a [u8],
    /// Entire original body, including unused bytes.
    pub body: &'a [u8; CONFIG_LEN],
}

/// Decode the payload of an externally identified unified chip-config event.
/// This does not identify which request, if any, generated the event.
///
/// # Errors
/// Invalid TLV stream, known-record geometry or declared data extent.
pub fn decode(payload: &[u8]) -> Result<Option<Record<'_>>, Error> {
    let (&prefix, mut input) = payload.split_first_chunk::<4>().ok_or(Error::Geometry)?;
    let mut result = None;
    while !input.is_empty() {
        let (record, rest) = tlv::split(input)?;
        input = rest;
        if record.tag != CONFIG_TAG {
            continue;
        }
        let body: &[u8; CONFIG_LEN] = record.body.try_into().map_err(|_| Error::Geometry)?;
        let len = usize::from(u16::from_le_bytes([body[4], body[5]]));
        let data = body[8..].get(..len).ok_or(Error::Extent)?;
        if result
            .replace(Record {
                prefix,
                id: u16::from_le_bytes([body[0], body[1]]),
                kind: body[2],
                response_type: body[3],
                reserved: [body[6], body[7]],
                data,
                body,
            })
            .is_some()
        {
            return Err(Error::Duplicate);
        }
    }
    Ok(result)
}

impl Record<'_> {
    /// Borrow printable diagnostic text, accepting a single trailing NUL.
    /// The caller must independently verify response identity and text type.
    ///
    /// # Errors
    /// Invalid or empty text.
    pub fn text(&self) -> Result<&str, Error> {
        let data = self.data.strip_suffix(&[0]).unwrap_or(self.data);
        if data.is_empty()
            || !data
                .iter()
                .all(|&byte| byte == b'\n' || (b' '..=b'~').contains(&byte))
        {
            return Err(Error::Text);
        }
        core::str::from_utf8(data).map_err(|_| Error::Text)
    }
}

/// The five selectors in the captured handler's exact jump-table order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Selector {
    /// Global policy and coexistence observation.
    Global,
    /// Selected station's raw metrics.
    Station,
    /// Raw per-band airtime values and pause parameters.
    Airtime,
    /// OBSS, noise and IPI diagnostics.
    Interference,
    /// Per-band firmware-estimated throughput-related fields.
    Throughput,
}

/// Complete parsed diagnostic lines. Fields retain the firmware's decimal
/// or hexadecimal representation rather than imposing units or policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Line {
    /// Global timer, algorithm, supported-link mask, link state.
    Global {
        /// Timer enable value.
        timer: i32,
        /// Algorithm mode.
        algorithm: i32,
        /// Supported-link bit pattern.
        supported: u32,
        /// Link state.
        state: i32,
    },
    /// Forced plan, OBSS and BT settings.
    Forced([i32; 3]),
    /// Plan, OBSS percentage-like value, BT numerator, noise value.
    Plan([i32; 4]),
    /// Current plan, last plan, BT ratio.
    Current([i32; 3]),
    /// Beacon RSSI offsets for 2/5, 2/6 and 5/6 pairs.
    BeaconOffsets([i32; 3]),
    /// Timer pending value.
    Timer(i32),
    /// Firmware WLAN index, raw RF band, long-range flag.
    Station([i32; 3]),
    /// Beacon RSSI, data RSSI, RX rate, TX rate, long-range rate, and three
    /// beacon RSSI backup observations.
    StationMetrics([i32; 8]),
    /// Mode, UL, threshold and timer interval.
    AirtimeMode([i32; 4]),
    /// Raw band selector and TX/RX airtime fields.
    Airtime([i32; 3]),
    /// OBSS enable, check count, three thresholds, three observed values.
    Obss([i32; 8]),
    /// Noise enable, check count, noise threshold, three thresholds and
    /// three observed values.
    Noise([i32; 9]),
    /// Three IPI start and three result fields.
    Ipi([i32; 6]),
    /// Band (2/5/6), airtime ratio, RX PHY rate and computed throughput.
    Throughput {
        /// Band in the diagnostic label, not a radio or link identity.
        band: u8,
        /// Original decimal values.
        values: [i32; 3],
    },
}

/// A borrowed iterator over complete text lines. An unterminated last line
/// is rejected, never interpreted as a complete observation. Blank lines
/// from the original firmware format strings are ignored.
#[derive(Clone, Debug)]
pub struct Lines<'a> {
    selector: Selector,
    remaining: &'a str,
}

impl<'a> Lines<'a> {
    /// Interpret text using its independently identified selector.
    #[must_use]
    pub const fn new(selector: Selector, text: &'a str) -> Self {
        Self {
            selector,
            remaining: text,
        }
    }
}

impl Iterator for Lines<'_> {
    type Item = Result<Line, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.remaining.is_empty() {
                return None;
            }
            let Some((line, remaining)) = self.remaining.split_once('\n') else {
                self.remaining = "";
                return Some(Err(Error::Format));
            };
            self.remaining = remaining;
            if !line.is_empty() {
                return Some(parse_line(self.selector, line));
            }
        }
    }
}

// Split at the original literal delimiters. A number must consume the
// entire field; prefixes, suffixes and unexpected values are not skipped.
fn fields<const N: usize>(
    mut input: &str,
    labels: [&str; N],
    suffix: &str,
) -> Result<[i32; N], Error> {
    let mut values = [0; N];
    for (index, label) in labels.into_iter().enumerate() {
        input = input.strip_prefix(label).ok_or(Error::Format)?;
        let (value, rest) = if let Some(next) = labels.get(index + 1) {
            let (value, _) = input.split_once(next).ok_or(Error::Format)?;
            (value, &input[value.len()..])
        } else {
            (input.strip_suffix(suffix).ok_or(Error::Format)?, "")
        };
        values[index] = value.parse().map_err(|_| Error::Format)?;
        input = rest;
    }
    Ok(values)
}

fn global(line: &str) -> Result<Line, Error> {
    if let Some(rest) = line.strip_prefix("HmTimerEn=") {
        let (timer, rest) = rest.split_once(", HmAlgMode=").ok_or(Error::Format)?;
        let (algorithm, rest) = rest.split_once(", SuppLink=0x").ok_or(Error::Format)?;
        let (supported, state) = rest.split_once(", LinkSts=").ok_or(Error::Format)?;
        return Ok(Line::Global {
            timer: timer.parse().map_err(|_| Error::Format)?,
            algorithm: algorithm.parse().map_err(|_| Error::Format)?,
            supported: u32::from_str_radix(supported, 16).map_err(|_| Error::Format)?,
            state: state.parse().map_err(|_| Error::Format)?,
        });
    }
    if line.starts_with("ForcePlan=") {
        return fields(line, ["ForcePlan=", ", ForceObss=", ",ForceBT="], "").map(Line::Forced);
    }
    if line.starts_with("plan=") {
        return fields(
            line,
            ["plan=", ", OBSS_Pcng=", ", BT_Pcng=", "/100, Noise_Pcng="],
            "",
        )
        .map(Line::Plan);
    }
    if line.starts_with("CurrPlan=") {
        return fields(line, ["CurrPlan=", ", LastPlan=", ", BtRatio="], "").map(Line::Current);
    }
    if line.starts_with("BcnRssiOffset") {
        return fields(line, ["BcnRssiOffset[25/26/56]=", "/", "/"], "").map(Line::BeaconOffsets);
    }
    fields(line, ["Timer is Pending "], "").map(|[value]| Line::Timer(value))
}

fn station(line: &str) -> Result<Line, Error> {
    if line.starts_with("WlanIdx") {
        return fields(line, ["WlanIdx = ", ", RfBand = ", ", IsLongRange = "], " ")
            .map(Line::Station);
    }
    fields(
        line,
        [
            "Beacon Rssi = ",
            ", Data Rssi = ",
            ", RxPhyRate = ",
            ", TxPhyRate = ",
            ", LongRangePhyRate = ",
            ", BcnRssiBk4Probe=",
            ", BcnRssiBk4LngRange=",
            ", BcnRssiBk4PeakRange=",
        ],
        "",
    )
    .map(Line::StationMetrics)
}

fn airtime(line: &str) -> Result<Line, Error> {
    if line.starts_with("Mode=") {
        return fields(
            line,
            ["Mode=", ", UL=", ", Threshold=", ", TimerInterval = "],
            "",
        )
        .map(Line::AirtimeMode);
    }
    fields(
        line,
        ["BandIdx=", ", TxAirTimeInMs=", ", RxAirTimeInMs="],
        "",
    )
    .map(Line::Airtime)
}

fn interference(line: &str) -> Result<Line, Error> {
    if line.starts_with("ObssAlgEn=") {
        return fields(
            line,
            [
                "ObssAlgEn=",
                ", ChkCnt=",
                ", PcngThrd[25/26/56]=",
                "/",
                "/",
                ", Obss[2/5/6]=",
                "/",
                "/",
            ],
            "",
        )
        .map(Line::Obss);
    }
    if line.starts_with("NoiseAlgEn=") {
        return fields(
            line,
            [
                "NoiseAlgEn=",
                ", ChkCnt=",
                ", NoiseThrd=",
                ", PcngThrd[25/26/56]=",
                "/",
                "/",
                ", Noise[2/5/6]=",
                "/",
                "/",
            ],
            "",
        )
        .map(Line::Noise);
    }
    fields(
        line,
        [
            "IpiStart[2/5/6]=",
            "/",
            "/",
            ", IpiResults[2/5/6]=",
            "/",
            "/",
        ],
        "",
    )
    .map(Line::Ipi)
}

fn parse_line(selector: Selector, line: &str) -> Result<Line, Error> {
    match selector {
        Selector::Global => global(line),
        Selector::Station => station(line),
        Selector::Airtime => airtime(line),
        Selector::Interference => interference(line),
        Selector::Throughput => {
            // Validate that all three labels denote the same band.
            let (band, labels) = match line.as_bytes().first() {
                Some(b'2') => (2, ["2gAirTimeRatio=", ", 2gRxPhyRate=", ", 2gTput="]),
                Some(b'5') => (5, ["5gAirTimeRatio=", ", 5gRxPhyRate=", ", 5gTput="]),
                Some(b'6') => (6, ["6gAirTimeRatio=", ", 6gRxPhyRate=", ", 6gTput="]),
                _ => return Err(Error::Format),
            };
            Ok(Line::Throughput {
                band,
                values: fields(line, labels, "")?,
            })
        }
    }
}
