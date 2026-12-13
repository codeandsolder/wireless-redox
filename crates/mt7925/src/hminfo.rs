// SPDX-License-Identifier: GPL-2.0-only
//! Offline interpretation of the captured MT7925 hybrid-MLO diagnostic ABI.
//!
//! The dispatcher and format strings are recovered from the Wyse firmware.
//! The generic chip-config envelope and every fixed idle hminfo selector
//! were captured on the exact Wyse stock firmware. Native physical
//! exchange and active-association interpretation remain separate.
//! Explicit laboratory exchanges require an original serialized session and
//! mailbox boundary; they are not enabled in the production interface.
//! All values are raw firmware observations, not calibrated RF measurements.

use crate::{
    mcu::{self, Command, Operation, Sequence},
    mcu_rx::Origin,
    session::{Reply, Ticket},
    tlv,
    transport::{CheckedFailure, Link, SessionTransport, Solicited},
};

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
    /// Missing, repeated or out-of-order lines in a complete snapshot.
    Snapshot,
    /// Not the captured solicited diagnostic response envelope.
    Envelope,
    /// Response sequence is not the original request's sequence.
    Sequence,
    /// No matching response was captured for this invocation.
    NoCapture,
    /// The matching frame exceeded caller-owned evidence storage.
    CaptureCapacity {
        /// Exact required byte extent; no truncation was performed.
        needed: usize,
    },
    /// The station response identifies a different firmware band or lacks
    /// the original tokenized request in an empty station response.
    Band,
    /// The throughput formatter's arithmetic or raw ratio byte is inconsistent.
    Derived,
}

impl From<tlv::Error> for Error {
    fn from(error: tlv::Error) -> Self {
        Self::Wire(error)
    }
}

/// One observed chip-configuration response. Header fields are retained
/// verbatim; selector interpretation and producer ownership are separate.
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

/// Exact stock diagnostic command descriptor.
///
/// The header's SET dialect is independent of the inner type=1
/// read-only diagnostic selector; the QUERY dialect was not used in the
/// three successful physical control captures.
pub const PROBE_COMMAND: Command = Command::Unified {
    id: 0x0e,
    operation: Operation::Set,
};
/// Fixed request payload size, including the reserved prefix and TLV header.
pub const REQUEST_LEN: usize = 8 + CONFIG_LEN;
/// Entire original diagnostic reply including the hardware RX descriptor.
pub const RESPONSE_LEN: usize = mcu::RX_HEADER_LEN + REQUEST_LEN;

/// A bounded laboratory request. There is deliberately no arbitrary-text
/// constructor or unchecked command selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Probe {
    /// Previously measured synthetic diagnostic, not RF telemetry.
    Control,
    /// Global policy snapshot.
    Global,
    /// Station selector with a raw band discriminator 0, 1 or 2.
    Station(ProbeBand),
    /// Airtime and pause values.
    Airtime,
    /// Interference diagnostics.
    Interference,
    /// Estimated throughput diagnostics.
    Throughput,
}

/// The three bounded selector-1 indices; these are not host band/link IDs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeBand {
    /// Raw selector zero.
    Zero,
    /// Raw selector one.
    One,
    /// Raw selector two.
    Two,
}

impl ProbeBand {
    /// Select the diagnostic probe from an acknowledged host channel band.
    /// No center frequency, radio index or IEEE link number is substituted.
    #[must_use = "retain the acknowledged operating band"]
    pub const fn from_channel_band(band: wireless_ieee80211::channel::Band) -> Option<Self> {
        use wireless_ieee80211::channel::Band;
        match band {
            Band::Ghz2 => Some(Self::Zero),
            Band::Ghz5 => Some(Self::One),
            Band::Ghz6 => Some(Self::Two),
            _ => None,
        }
    }

    /// Classify the raw station RF value using the original Wyse firmware
    /// selector mapping (e0040dcc). These are exact firmware values, not
    /// channel frequencies or a general RF-frequency classification.
    #[must_use = "retain the original diagnostic selector identity"]
    pub const fn from_rf_band(raw: i32) -> Option<Self> {
        match raw {
            2_407_000 => Some(Self::Zero),
            5_000_000 | 5_002_500 => Some(Self::One),
            5_950_000 => Some(Self::Two),
            _ => None,
        }
    }
}

impl Probe {
    /// Exact fixed diagnostic text including its NUL terminator.
    #[must_use = "retain the exact supported command text"]
    pub const fn command_text(self) -> &'static [u8] {
        match self {
            Self::Control => b"test 0\0",
            Self::Global => b"hminfo 0\0",
            Self::Station(ProbeBand::Zero) => b"hminfo 1 0\0",
            Self::Station(ProbeBand::One) => b"hminfo 1 1\0",
            Self::Station(ProbeBand::Two) => b"hminfo 1 2\0",
            Self::Airtime => b"hminfo 2\0",
            Self::Interference => b"hminfo 3\0",
            Self::Throughput => b"hminfo 4\0",
        }
    }

    /// The expected line format, or None for the transport control.
    #[must_use = "select the matching diagnostic format"]
    pub const fn selector(self) -> Option<Selector> {
        match self {
            Self::Control => None,
            Self::Global => Some(Selector::Global),
            Self::Station(_) => Some(Selector::Station),
            Self::Airtime => Some(Selector::Airtime),
            Self::Interference => Some(Selector::Interference),
            Self::Throughput => Some(Selector::Throughput),
        }
    }

    /// Validate the complete diagnostic response against the original request.
    /// A valid envelope with unrelated text does not qualify as a response
    /// to this probe. This does not authenticate the transport producer.
    ///
    /// # Errors
    /// Wrong captured envelope or sequence, incomplete diagnostic snapshot,
    /// station RF value or preserved empty request inconsistent with the
    /// requested discriminator,
    /// inconsistent throughput calculation, or unexpected transport-control response.
    pub fn decode_response(self, packet: &[u8], sequence: Sequence) -> Result<Record<'_>, Error> {
        let record = captured_response(packet, sequence)?;
        if let Self::Station(requested) = self {
            let matches = match record.station_label()? {
                Some(label) => ProbeBand::from_rf_band(label.rf_band) == Some(requested),
                None => {
                    // The exact firmware tokenizes the request in place.
                    // If no matching station exists, the formatter writes
                    // length zero but leaves the tokenized input unchanged
                    // in the fixed config body. Do not treat its bytes as
                    // declared output or infer station presence from them.
                    let text = self.command_text();
                    record.body[8..].get(..text.len()).is_some_and(|tail| {
                        tail.iter().zip(text).all(|(&actual, &expected)| {
                            actual == if expected == b' ' { 0 } else { expected }
                        })
                    })
                }
            };
            if !matches {
                return Err(Error::Band);
            }
        } else if let Some(selector) = self.selector() {
            let snapshot = record.snapshot(selector)?;
            if let (Self::Throughput, Snapshot::Complete(lines)) = (self, snapshot) {
                for line in lines {
                    let Line::Throughput {
                        values: [ratio, rx, estimate],
                        ..
                    } = line?
                    else {
                        return Err(Error::Snapshot);
                    };
                    // e0041152..e00411b2 loads an unsigned ratio byte and
                    // raw rate word, multiplies in RV32, then divides
                    // unsigned by 100. The format uses signed %d.
                    let ratio = u32::from(u8::try_from(ratio).map_err(|_| Error::Derived)?);
                    let computed = ratio.wrapping_mul(rx.cast_unsigned()) / 100;
                    if estimate.cast_unsigned() != computed {
                        return Err(Error::Derived);
                    }
                }
            }
        } else if record.data != b"string\0" {
            return Err(Error::Snapshot);
        }
        Ok(record)
    }

    /// Construct the fixed chip-config payload for a laboratory exchange.
    /// No arbitrary name, SET type or unchecked numeric argument is accepted.
    #[must_use = "submit the complete fixed diagnostic request"]
    pub fn encode(self) -> [u8; REQUEST_LEN] {
        let mut bytes = [0; REQUEST_LEN];
        bytes[4..6].copy_from_slice(&CONFIG_TAG.to_le_bytes());
        bytes[6..8].copy_from_slice(&332_u16.to_le_bytes());
        bytes[10] = 1;
        let text = self.command_text();
        // Every variant has a compile-time literal shorter than 320 bytes.
        let length = text.len().to_le_bytes();
        bytes[12..14].copy_from_slice(&length[..2]);
        bytes[16..16 + text.len()].copy_from_slice(text);
        bytes
    }
}

/// Original matching solicited response identity, independent of validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Matched {
    probe: Probe,
    ticket: Ticket,
    origin: Origin,
    extent: usize,
}

impl Matched {
    /// Original fixed probe, independent of the returned text.
    #[must_use = "retain the original fixed probe identity"]
    pub const fn probe(self) -> Probe {
        self.probe
    }

    /// Original serialized host transaction.
    #[must_use = "retain the original host transaction identity"]
    pub const fn ticket(self) -> Ticket {
        self.ticket
    }

    /// Original physical receive admission.
    #[must_use = "retain the original receive admission"]
    pub const fn origin(self) -> Origin {
        self.origin
    }

    /// Full original response extent, including RX descriptor.
    #[must_use = "retain the full response extent"]
    pub const fn extent(self) -> usize {
        self.extent
    }
}

/// Caller-owned capture storage.
///
/// A matching response is retained even if its envelope or snapshot fails
/// qualification. Oversize replies retain their metadata but never expose
/// truncated or previous packet bytes.
#[derive(Debug)]
pub struct Capture<'a> {
    storage: &'a mut [u8],
    matched: Option<Matched>,
}

impl<'a> Capture<'a> {
    /// Borrow reusable evidence storage; size it for the original receive
    /// extent, not only the expected diagnostic record size.
    #[must_use = "retain caller-owned response evidence"]
    pub const fn new(storage: &'a mut [u8]) -> Self {
        Self {
            storage,
            matched: None,
        }
    }

    /// Discard the previous invocation's evidence before starting preflight.
    pub const fn clear(&mut self) {
        self.matched = None;
    }

    /// Original response identity, including an oversize rejected reply.
    #[must_use = "inspect the original matched response"]
    pub const fn matched(&self) -> Option<Matched> {
        self.matched
    }

    /// Entire matching response, even if its format was rejected.
    /// No data is available for an absent or oversize reply.
    #[must_use = "inspect the retained complete response"]
    pub fn packet(&self) -> Option<&[u8]> {
        self.storage.get(..self.matched?.extent)
    }

    fn retain(&mut self, probe: Probe, response: Solicited<'_>) -> Result<(), Error> {
        let packet = response.packet();
        self.matched = Some(Matched {
            probe,
            ticket: response.ticket(),
            origin: *response.origin(),
            extent: packet.len(),
        });
        let destination = self
            .storage
            .get_mut(..packet.len())
            .ok_or(Error::CaptureCapacity {
                needed: packet.len(),
            })?;
        destination.copy_from_slice(packet);
        Ok(())
    }

    /// Validate the complete retained response against its original probe.
    ///
    /// # Errors
    /// No captured frame, insufficient capacity, wrong response envelope
    /// or incomplete/unexpected diagnostic snapshot.
    pub fn qualified(&self) -> Result<Exchange<'_>, Error> {
        let matched = self.matched.ok_or(Error::NoCapture)?;
        let packet = self.packet().ok_or(Error::CaptureCapacity {
            needed: matched.extent,
        })?;
        matched
            .probe
            .decode_response(packet, matched.ticket.sequence())?;
        let packet = packet.try_into().map_err(|_| Error::Envelope)?;
        Ok(Exchange { matched, packet })
    }
}

/// A complete validated laboratory exchange, borrowing its original capture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Exchange<'a> {
    matched: Matched,
    packet: &'a [u8; RESPONSE_LEN],
}

impl<'a> Exchange<'a> {
    /// Original request and physical receive admission.
    #[must_use = "retain original request and receive identity"]
    pub const fn matched(self) -> Matched {
        self.matched
    }

    /// Retained exact original RX packet.
    #[must_use = "inspect the exact captured packet"]
    pub const fn packet(self) -> &'a [u8; RESPONSE_LEN] {
        self.packet
    }

    /// Interpret the validated raw capture.
    ///
    /// # Errors
    /// The original diagnostic record cannot be decoded.
    pub fn record(self) -> Result<Record<'a>, Error> {
        captured_response(self.packet, self.matched.ticket.sequence())
    }
}

impl Probe {
    /// Execute a single explicitly selected laboratory diagnostic exchange.
    ///
    /// The caller must own the original serialized command session and
    /// qualify the exact firmware/producer fence. The link samples its
    /// mailbox boundary atomically at publication.
    /// No automatic retries or normal-operation polling are provided.
    /// The original matching response remains in the capture even when
    /// validation rejects it; old evidence is inaccessible after a new
    /// invocation until that invocation matches a response.
    ///
    /// # Errors
    /// Publication, original response ownership, protocol or format failed.
    /// A rejected matching response invalidates the command session.
    pub fn exchange<'a, L: Link>(
        self,
        transport: &mut SessionTransport<'_, L>,
        capture: &'a mut Capture<'_>,
    ) -> Result<Exchange<'a>, CheckedFailure<L::Error, Error>> {
        capture.clear();
        transport.transact_checked(
            PROBE_COMMAND,
            Reply::Event(EVENT),
            &self.encode(),
            move |response| {
                capture.retain(self, response)?;
                capture.qualified()
            },
        )
    }
}

/// Validate the full stock MCU RX record before header stripping.
///
/// The caller must supply
/// the sequence from the original serialized request, not infer it from
/// the response. Sequence equality alone cannot authenticate a late reply.
///
/// # Errors
/// Wrong envelope, sequence, TLV or captured diagnostic response type.
pub fn captured_response(packet: &[u8], sequence: Sequence) -> Result<Record<'_>, Error> {
    let header = packet
        .first_chunk::<{ mcu::RX_HEADER_LEN }>()
        .ok_or(Error::Geometry)?;
    if packet.len() != RESPONSE_LEN
        || usize::from(u16::from_le_bytes([header[0], header[1]])) != packet.len()
        || usize::from(u16::from_le_bytes([header[32], header[33]])) != packet.len() - 32
        || header[36] != EVENT
        || header[38] & 6 != 2
    {
        return Err(Error::Envelope);
    }
    if header[37] != sequence.get() {
        return Err(Error::Sequence);
    }
    let record = decode(&packet[mcu::RX_HEADER_LEN..])?.ok_or(Error::Envelope)?;
    if record.id != 0 || record.kind != 1 || record.response_type != 3 {
        return Err(Error::Envelope);
    }
    Ok(record)
}

/// Selector-one formatter's first matching station label. The accompanying
/// metric words may come from a different or already retired station.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StationLabel {
    /// Raw firmware WLAN index.
    pub wlan: i32,
    /// Exact firmware RF discriminator, not a channel frequency.
    pub rf_band: i32,
    /// Shared raw long-range flag.
    pub long_range: i32,
}

impl Record<'_> {
    /// Interpret a complete selector-one response, including its valid empty case.
    ///
    /// # Errors
    /// Malformed or incomplete station snapshot.
    pub fn station_label(&self) -> Result<Option<StationLabel>, Error> {
        match self.snapshot(Selector::Station)? {
            Snapshot::EmptyStation => Ok(None),
            Snapshot::Complete(mut lines) => {
                let Some(Ok(Line::Station([wlan, rf_band, long_range]))) = lines.next() else {
                    return Err(Error::Snapshot);
                };
                Ok(Some(StationLabel {
                    wlan,
                    rf_band,
                    long_range,
                }))
            }
        }
    }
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
    /// Firmware WLAN index, raw RF band, long-range flag. The raw
    /// RF-band value is not the host channel center frequency (physically
    /// observed 2407000 at 2412 MHz and 5950000 at 5975 MHz).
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
    #[must_use = "consume the diagnostic lines with the correct selector"]
    pub const fn new(selector: Selector, text: &'a str) -> Self {
        Self {
            selector,
            remaining: text,
        }
    }
}

/// A complete selector response matching the captured firmware's formatting
/// control flow. This is not a claim of atomic sampling or calibrated values.
#[derive(Clone, Debug)]
pub enum Snapshot<'a> {
    /// Complete original text, with every expected line in firmware order.
    Complete(Lines<'a>),
    /// Selector 1 returned no text. Its firmware search can return zero
    /// length; this does not prove that the host has no associated peer.
    EmptyStation,
}

impl Record<'_> {
    /// Validate a complete response against the selected handler's control
    /// flow, rather than treating a syntactically complete prefix as a
    /// whole sample. The original request identity must be established
    /// independently before selecting this interpretation.
    ///
    /// # Errors
    /// Invalid text, missing, repeated or reordered lines, or unexpected
    /// raw band labels.
    pub fn snapshot(&self, selector: Selector) -> Result<Snapshot<'_>, Error> {
        if self.data.is_empty() && selector == Selector::Station {
            return Ok(Snapshot::EmptyStation);
        }
        let text = self.text()?;
        let expected = match selector {
            Selector::Global => 6,
            Selector::Station => 2,
            Selector::Airtime => 4,
            Selector::Interference | Selector::Throughput => 3,
        };
        let mut count = 0;
        for line in Lines::new(selector, text) {
            let valid = match (selector, count, line?) {
                (Selector::Global, 0, Line::Global { .. })
                | (Selector::Global, 1, Line::Forced(_))
                | (Selector::Global, 2, Line::Plan(_))
                | (Selector::Global, 3, Line::Current(_))
                | (Selector::Global, 4, Line::BeaconOffsets(_))
                | (Selector::Global, 5, Line::Timer(_))
                | (Selector::Station, 0, Line::Station(_))
                | (Selector::Station, 1, Line::StationMetrics(_))
                | (Selector::Airtime, 0, Line::AirtimeMode(_))
                | (Selector::Interference, 0, Line::Obss(_))
                | (Selector::Interference, 1, Line::Noise(_))
                | (Selector::Interference, 2, Line::Ipi(_))
                | (Selector::Throughput, 0, Line::Throughput { band: 2, .. })
                | (Selector::Throughput, 1, Line::Throughput { band: 5, .. })
                | (Selector::Throughput, 2, Line::Throughput { band: 6, .. }) => true,
                (Selector::Airtime, 1..=3, Line::Airtime([band, _, _])) => count - 1 == band,
                _ => false,
            };
            if !valid {
                return Err(Error::Snapshot);
            }
            count += 1;
        }
        if count != expected {
            return Err(Error::Snapshot);
        }
        Ok(Snapshot::Complete(Lines::new(selector, text)))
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
    let mut labels = labels.into_iter();
    if let Some(first) = labels.next() {
        input = input.strip_prefix(first).ok_or(Error::Format)?;
    }
    for value in &mut values {
        let (text, rest) = if let Some(next) = labels.next() {
            input.split_once(next).ok_or(Error::Format)?
        } else {
            (input.strip_suffix(suffix).ok_or(Error::Format)?, "")
        };
        *value = text.parse().map_err(|_| Error::Format)?;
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
