// SPDX-License-Identifier: GPL-2.0-only
//! Bounded decoder for ath12k HALPHY PDEV transmit-power-control telemetry.
//!
//! This is diagnostic firmware telemetry. The table reports calculated rate,
//! CTL, and regulatory limits; it is not an RF measurement or authorization.
//! Wire fields and event ordering follow the pinned ath12k `wmi.h`/`wmi.c`
//! implementation and the Acer QSDK slot layout. The compact response has no
//! echoed request ID, and neither layout echoes the subtype. One request must
//! own an assembler at a time.

use core::num::NonZeroU32;

use crate::wmi::{self, Message, MessageId, Tag, Tlv, Tlvs};

/// HALPHY PDEV TX statistics request mask.
pub const PDEV_TX_STATS_MASK: u32 = 1;
/// HALPHY GET action.
pub const STATS_GET: u32 = 1;
/// Complete WMI request length, including the WMI header.
pub const QUERY_BYTES: usize = 40;
const REQUEST_ID: u32 = 0;

/// Firmware TPC table category selected by the request `subid`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum RequestType {
    /// Single-user PPDU.
    Su = 0,
    /// Single-user transmit beamforming PPDU.
    SuBeamformed = 1,
    /// Multi-user PPDU.
    Mu = 2,
    /// Multi-user transmit beamforming PPDU.
    MuBeamformed = 3,
}

/// Encode a `WMI_REQUEST_HALPHY_CTRL_PATH_STATS` command for one target PDEV.
///
/// The request ID is zero, matching the pinned Linux host which zero-allocates
/// the command and does not set that field. Empty vdev and peer filters follow
/// the PDEV filter. The body is 36 bytes after the four-byte WMI header.
#[must_use = "send the command to request firmware TPC telemetry"]
pub fn query(pdev_id: u32, kind: RequestType) -> [u8; QUERY_BYTES] {
    let mut out = [0; QUERY_BYTES];
    out[0..4].copy_from_slice(
        &MessageId::REQUEST_HALPHY_CTRL_PATH_STATS
            .get()
            .to_le_bytes(),
    );
    put_tlv_header(&mut out, 4, Tag::HALPHY_CTRL_PATH_CMD_FIXED_PARAM, 16);
    out[8..12].copy_from_slice(&PDEV_TX_STATS_MASK.to_le_bytes());
    out[12..16].copy_from_slice(&REQUEST_ID.to_le_bytes());
    out[16..20].copy_from_slice(&STATS_GET.to_le_bytes());
    out[20..24].copy_from_slice(&(kind as u32).to_le_bytes());
    put_tlv_header(&mut out, 24, Tag::ARRAY_U32, 4);
    out[28..32].copy_from_slice(&pdev_id.to_le_bytes());
    put_tlv_header(&mut out, 32, Tag::ARRAY_U32, 0);
    put_tlv_header(&mut out, 36, Tag::ARRAY_FIXED_STRUCT, 0);
    out
}

const MAX_REG_VALUES: usize = 64;
const MAX_RATE_WORDS: usize = 512;
const MAX_CTL_VALUES: usize = 2048;

/// Capacity, sequence, or wire-contract violation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// WMI header/TLV framing failed.
    Wire(wmi::Error),
    /// The event ID is not a HALPHY control-path response.
    WrongMessage,
    /// Required fixed field is missing, duplicated, or has the wrong size.
    Record,
    /// The event includes an unsupported or unrecognized TLV.
    UnknownField(Tag),
    /// The extended response did not echo the original request ID.
    WrongRequest,
    /// The firmware changed the response layout during a request.
    Layout,
    /// Event PDEV does not match the outstanding request.
    WrongPdev {
        /// PDEV selected by the request owner.
        expected: u32,
        /// PDEV reported by firmware.
        received: u32,
    },
    /// Event count is not exactly the next expected sequence number.
    Sequence {
        /// Next event count required by this assembler.
        expected: u32,
        /// Event count reported by firmware.
        received: u32,
    },
    /// Terminal flag does not match the event count or its layout.
    Terminal,
    /// A response arrived after the terminal event.
    Complete,
    /// Array dimensions overflow, are zero, or disagree with payload length.
    Dimensions,
    /// A bounded destination cannot hold the advertised array.
    Capacity,
    /// Reported channel does not match the original target.
    Context,
    /// Required array was absent or did not match the event count.
    Coverage,
    /// Nested TLV stream is malformed.
    Nested(wmi::Error),
}

/// Firmware TPC configuration copied from event zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Config {
    /// Firmware regulatory-domain identifier.
    pub reg_domain: u32,
    /// Channel center frequency in MHz.
    pub channel_mhz: u32,
    /// Firmware PHY mode identifier (not interpreted by this module).
    pub phy_mode: u32,
    /// Twice antenna reduction, as reported by firmware.
    pub twice_antenna_reduction: u32,
    /// Twice maximum regulatory power, as reported by firmware.
    pub twice_max_reg_power: u32,
    /// Twice antenna gain, as reported by firmware.
    pub twice_antenna_gain: u32,
    /// Firmware power limit field.
    pub power_limit: u32,
    /// Firmware rate maximum field.
    pub rate_max: u32,
    /// Number of active transmit chains.
    pub tx_chains: u32,
    /// CTL field.
    pub ctl: u32,
    /// Firmware flags field.
    pub flags: u32,
    /// Firmware capabilities field.
    pub caps: u32,
}

/// Completed telemetry snapshot. Values remain in their firmware units.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    /// Target PDEV identifier echoed by every response segment.
    pub pdev_id: u32,
    /// Request category chosen by the local serialized owner; not echoed.
    pub request_type: RequestType,
    /// Firmware TPC context.
    pub config: Config,
    /// Regulatory-allowed powers as signed quarter-dBm entries.
    pub reg_power: [i16; MAX_REG_VALUES],
    /// Number of populated regulatory entries.
    pub reg_power_len: usize,
    /// First rate table, preserving raw 16-bit firmware words.
    pub rates1: [i16; MAX_RATE_WORDS],
    /// Number of populated first-table entries.
    pub rates1_len: usize,
    /// Second rate table, preserving raw 16-bit firmware words.
    pub rates2: [i16; MAX_RATE_WORDS],
    /// Number of populated second-table entries.
    pub rates2_len: usize,
    /// CTL table in signed firmware byte units.
    pub ctl: [i8; MAX_CTL_VALUES],
    /// Number of populated CTL entries.
    pub ctl_len: usize,
}

/// No-allocation, single-request multi-event assembler.
#[derive(Clone, Debug)]
pub struct Assembler {
    pdev_id: u32,
    next_event: u32,
    layout: Option<Layout>,
    report: Report,
    finished: bool,
}

impl Assembler {
    /// Start collecting one request's event sequence for the raw response
    /// `pdev_id` and request type.
    ///
    /// The compact response uses a zero-based PDEV, while the QSDK layout
    /// echoes the PDEV sent in the command. Neither echoes the request subtype,
    /// so callers must serialize requests and discard the assembler on timeout
    /// or cancellation.
    #[must_use = "retain the assembler across all events in this PDEV request"]
    pub const fn new(pdev_id: u32, request_type: RequestType) -> Self {
        Self {
            pdev_id,
            next_event: 0,
            layout: None,
            report: Report {
                pdev_id,
                request_type,
                config: Config {
                    reg_domain: 0,
                    channel_mhz: 0,
                    phy_mode: 0,
                    twice_antenna_reduction: 0,
                    twice_max_reg_power: 0,
                    twice_antenna_gain: 0,
                    power_limit: 0,
                    rate_max: 0,
                    tx_chains: 0,
                    ctl: 0,
                    flags: 0,
                    caps: 0,
                },
                reg_power: [0; MAX_REG_VALUES],
                reg_power_len: 0,
                rates1: [0; MAX_RATE_WORDS],
                rates1_len: 0,
                rates2: [0; MAX_RATE_WORDS],
                rates2_len: 0,
                ctl: [0; MAX_CTL_VALUES],
                ctl_len: 0,
            },
            finished: false,
        }
    }

    /// Consume one complete WMI response segment; return the report on final.
    ///
    /// Pinned Linux event ordering is 0=config+reg, 1=rate array 1,
    /// 2=rate array 2, 3=CTL table. The terminal bit must be set only on 3.
    ///
    /// # Errors
    /// Returns an error for malformed framing, unexpected PDEV or sequence,
    /// unsupported fields, invalid dimensions, missing coverage, or overflow.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Option<Report>, Error> {
        if self.finished {
            return Err(Error::Complete);
        }
        let pdev = ReplyPdev {
            compact: self.pdev_id,
            qsdk: self.pdev_id,
        };
        let (segment, layout) = Segment::parse(bytes, pdev, self.next_event, self.layout)?;
        match segment {
            Segment::Regulatory { config, power } => {
                copy_i16(
                    power,
                    &mut self.report.reg_power,
                    &mut self.report.reg_power_len,
                )?;
                self.report.config = config;
            }
            Segment::Rates1(data) => {
                copy_i16(data, &mut self.report.rates1, &mut self.report.rates1_len)?;
            }
            Segment::Rates2(data) => {
                copy_i16(data, &mut self.report.rates2, &mut self.report.rates2_len)?;
            }
            Segment::Ctl { data, .. } => {
                copy_i8(data, &mut self.report.ctl, &mut self.report.ctl_len)?;
                self.finished = true;
            }
        }
        self.layout = Some(layout);
        self.next_event += 1;
        if self.finished {
            Ok(Some(self.report))
        } else {
            Ok(None)
        }
    }
}

/// Single-user config and regulatory values for the first two chain counts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Summary {
    /// Firmware-reported channel, hardware and power configuration.
    pub config: Config,
    /// Firmware regulatory ceilings for the first two chain counts, in quarter dBm.
    pub reg_power_quarter_dbm: [i16; 2],
    /// Stock debugfs SU CCK 0x100 targets for one and two chains, in quarter dBm.
    /// Absent on the companion 5 GHz band or when stock would print NA.
    pub cck_0x100_quarter_dbm: [Option<i8>; 2],
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct SummaryAssembler {
    next_event: u32,
    layout: Option<Layout>,
    summary: Option<Summary>,
    cck_rate_power: u8,
}

impl SummaryAssembler {
    pub(crate) const fn new() -> Self {
        Self {
            next_event: 0,
            layout: None,
            summary: None,
            cck_rate_power: 0,
        }
    }

    pub(crate) fn push(
        &mut self,
        bytes: &[u8],
        pdev: NonZeroU32,
        channel_mhz: u32,
        expected_tx_chains: Option<u32>,
    ) -> Result<Option<Summary>, Error> {
        let pdev = ReplyPdev {
            compact: pdev.get() - 1,
            qsdk: pdev.get(),
        };
        let (segment, layout) = Segment::parse(bytes, pdev, self.next_event, self.layout)?;
        match segment {
            Segment::Regulatory { config, power } => {
                // Pinned debugfs indexes these entries by chain-count minus one.
                let &[a, b, c, d] = power.first_chunk::<4>().ok_or(Error::Dimensions)?;
                if config.channel_mhz != channel_mhz
                    || expected_tx_chains.is_some_and(|chains| chains != config.tx_chains)
                {
                    return Err(Error::Context);
                }
                self.summary = Some(Summary {
                    config,
                    reg_power_quarter_dbm: [i16::from_le_bytes([a, b]), i16::from_le_bytes([c, d])],
                    cck_0x100_quarter_dbm: [None; 2],
                });
            }
            Segment::Rates1(data) => {
                // Stock skips the CCK slots outside 2.4 GHz even if present.
                if channel_mhz <= 2483 {
                    self.cck_rate_power = *data.first().ok_or(Error::Coverage)?;
                }
            }
            Segment::Rates2(_) => {}
            Segment::Ctl { data, fixed } => {
                let mut summary = self.summary.ok_or(Error::Coverage)?;
                if channel_mhz <= 2483 && summary.config.tx_chains > 1 {
                    summary.cck_0x100_quarter_dbm = cck_targets(
                        fixed,
                        data,
                        self.cck_rate_power,
                        summary.reg_power_quarter_dbm,
                    )?;
                }
                return Ok(Some(summary));
            }
        }
        self.layout = Some(layout);
        self.next_event += 1;
        Ok(None)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Layout {
    Compact,
    Qsdk,
}

#[derive(Clone, Copy)]
struct ReplyPdev {
    compact: u32,
    qsdk: u32,
}

enum Segment<'a> {
    Regulatory { config: Config, power: &'a [u8] },
    Rates1(&'a [u8]),
    Rates2(&'a [u8]),
    Ctl { data: &'a [u8], fixed: &'a [u8] },
}

struct Arrays<'a> {
    records: Tlvs<'a>,
    regulatory: Option<Tlvs<'a>>,
    data: Tlv<'a>,
}

impl<'a> Arrays<'a> {
    fn compact(top: wmi::Iter<'a>) -> Result<Self, Error> {
        let mut fields = top.filter(|record| {
            !record.value.is_empty()
                || !matches!(
                    record.tag,
                    Tag::ARRAY_STRUCT | Tag::ARRAY_I16 | Tag::ARRAY_BYTE
                )
        });
        let records = fields.next().ok_or(Error::Coverage)?;
        if records.tag != Tag::ARRAY_STRUCT {
            return Err(Error::Coverage);
        }
        let records = records.nested().map_err(Error::Nested)?;
        let data = fields.next().ok_or(Error::Coverage)?;
        if fields.next().is_some() {
            return Err(Error::Coverage);
        }
        Ok(Self {
            records,
            regulatory: None,
            data,
        })
    }

    fn qsdk(mut top: wmi::Iter<'a>, event: u32) -> Result<Self, Error> {
        // The vendor ABI allocates a separate slot for each kind of metadata
        // and raw table. Only this event's slots can contain data.
        let slots = [
            (0, Tag::ARRAY_STRUCT, Some(Tag::TPC_STATS_CONFIG_EVENT)),
            (0, Tag::ARRAY_STRUCT, Some(Tag::TPC_STATS_REG_PWR_ALLOWED)),
            (0, Tag::ARRAY_I16, None),
            (1, Tag::ARRAY_STRUCT, Some(Tag::TPC_STATS_RATES_ARRAY)),
            (1, Tag::ARRAY_I16, None),
            (
                3,
                Tag::ARRAY_STRUCT,
                Some(Tag::TPC_STATS_CTL_PWR_TABLE_EVENT),
            ),
            (3, Tag::ARRAY_BYTE, None),
        ];
        let mut records = None;
        let mut regulatory = None;
        let mut data = None;
        for (stage, tag, nested_tag) in slots {
            let field = top.next().ok_or(Error::Coverage)?;
            // Both rate events use the same metadata and value slots.
            let active = stage == event || (stage == 1 && event == 2);
            let has_data = !field.value.is_empty();
            if field.tag != tag || has_data != active {
                return Err(Error::Coverage);
            }
            if !active {
                continue;
            }
            if let Some(tag) = nested_tag {
                let nested = field.nested().map_err(Error::Nested)?;
                let mut entries = nested.iter();
                let only = entries.next().ok_or(Error::Coverage)?;
                if only.tag != tag || entries.next().is_some() {
                    return Err(Error::Record);
                }
                if tag == Tag::TPC_STATS_REG_PWR_ALLOWED {
                    regulatory = Some(nested);
                } else {
                    records = Some(nested);
                }
            } else {
                data = Some(field);
            }
        }
        if top.next().is_some() {
            return Err(Error::Coverage);
        }
        Ok(Self {
            records: records.ok_or(Error::Coverage)?,
            regulatory,
            data: data.ok_or(Error::Coverage)?,
        })
    }
}

impl<'a> Segment<'a> {
    fn parse(
        bytes: &'a [u8],
        pdev: ReplyPdev,
        expected: u32,
        layout: Option<Layout>,
    ) -> Result<(Self, Layout), Error> {
        let message = Message::parse(bytes).map_err(Error::Wire)?;
        if message.header.id != MessageId::HALPHY_CTRL_PATH_STATS {
            return Err(Error::WrongMessage);
        }
        let mut top = message.tlvs.iter();
        let fixed = top.next().ok_or(Error::Record)?;
        if fixed.tag != Tag::HALPHY_CTRL_PATH_EVENT_FIXED_PARAM {
            return Err(Error::Record);
        }
        // QSDK uses the first fixed word for request ID and the fourth for
        // PDEV. The compact layout instead puts PDEV in the first word.
        let received_layout = match fixed.value.len() {
            12 => Layout::Compact,
            16 => Layout::Qsdk,
            _ => return Err(Error::Record),
        };
        if layout.is_some_and(|layout| layout != received_layout) {
            return Err(Error::Layout);
        }
        let qsdk = received_layout == Layout::Qsdk;
        let (received, pdev) = if qsdk {
            if u32_at(fixed.value, 0)? != REQUEST_ID {
                return Err(Error::WrongRequest);
            }
            (u32_at(fixed.value, 12)?, pdev.qsdk)
        } else {
            (u32_at(fixed.value, 0)?, pdev.compact)
        };
        if received != pdev {
            return Err(Error::WrongPdev {
                expected: pdev,
                received,
            });
        }
        let terminal = u32_at(fixed.value, 4)?;
        let event = u32_at(fixed.value, 8)?;
        if event != expected {
            return Err(Error::Sequence {
                expected,
                received: event,
            });
        }
        if (terminal != 0) != (event == 3) || (!qsdk && terminal > 1) {
            return Err(Error::Terminal);
        }

        let arrays = if qsdk {
            Arrays::qsdk(top, event)?
        } else {
            Arrays::compact(top)?
        };
        let (raw_tag, expected_bytes, config, ctl_fixed) = match event {
            0 => {
                let records = arrays
                    .records
                    .iter()
                    .chain(arrays.regulatory.into_iter().flat_map(Tlvs::iter));
                let (config, bytes) = parse_first(records, if qsdk { 52 } else { 48 })?;
                (Tag::ARRAY_I16, bytes, Some(config), &[][..])
            }
            1 | 2 => (
                Tag::ARRAY_I16,
                parse_rate(arrays.records, event - 1)?,
                None,
                &[][..],
            ),
            3 => {
                let (fixed, bytes) = parse_ctl(arrays.records)?;
                (Tag::ARRAY_BYTE, bytes, None, fixed)
            }
            _ => return Err(Error::Coverage),
        };
        let data = arrays.data;
        // Use the metadata's logical length. TLV alignment bytes carry no values.
        if data.tag != raw_tag
            || data.value.len() < expected_bytes
            || (data.value.len() != expected_bytes
                && data.value.len() != expected_bytes.next_multiple_of(4))
        {
            return Err(Error::Coverage);
        }
        let data = &data.value[..expected_bytes];
        let segment = match config {
            Some(config) => Self::Regulatory {
                config,
                power: data,
            },
            None if event == 1 => Self::Rates1(data),
            None if event == 2 => Self::Rates2(data),
            None => Self::Ctl {
                data,
                fixed: ctl_fixed,
            },
        };
        Ok((segment, received_layout))
    }
}

fn parse_first<'a>(
    records: impl Iterator<Item = Tlv<'a>>,
    config_len: usize,
) -> Result<(Config, usize), Error> {
    let mut config = None;
    let mut reg = None;
    for item in records {
        match item.tag {
            Tag::TPC_STATS_CONFIG_EVENT => {
                if config.is_some() || item.value.len() != config_len {
                    return Err(Error::Record);
                }
                config = Some(parse_config(item.value)?);
            }
            Tag::TPC_STATS_REG_PWR_ALLOWED => {
                if reg.is_some() || item.value.len() != 24 {
                    return Err(Error::Record);
                }
                if u32_at(item.value, 0)? != 0 {
                    return Err(Error::Dimensions);
                }
                let bytes =
                    usize::try_from(u32_at(item.value, 4)?).map_err(|_| Error::Dimensions)?;
                let count = dimensions(item.value, 8, 4)?;
                if bytes != count.checked_mul(2).ok_or(Error::Dimensions)? {
                    return Err(Error::Dimensions);
                }
                reg = Some(bytes);
            }
            tag => return Err(Error::UnknownField(tag)),
        }
    }
    Ok((config.ok_or(Error::Coverage)?, reg.ok_or(Error::Coverage)?))
}

fn parse_rate(records: Tlvs<'_>, expected: u32) -> Result<usize, Error> {
    let mut found = None;
    for item in records.iter() {
        if item.tag != Tag::TPC_STATS_RATES_ARRAY {
            return Err(Error::UnknownField(item.tag));
        }
        if found.is_some() || item.value.len() != 8 {
            return Err(Error::Record);
        }
        let kind = u32_at(item.value, 0)?;
        let bytes = usize::try_from(u32_at(item.value, 4)?).map_err(|_| Error::Dimensions)?;
        if kind != expected || bytes == 0 || bytes % 2 != 0 {
            return Err(Error::Dimensions);
        }
        found = Some(bytes);
    }
    found.ok_or(Error::Coverage)
}

fn parse_ctl(records: Tlvs<'_>) -> Result<(&[u8], usize), Error> {
    let mut found = None;
    for item in records.iter() {
        if item.tag != Tag::TPC_STATS_CTL_PWR_TABLE_EVENT {
            return Err(Error::UnknownField(item.tag));
        }
        if found.is_some() || item.value.len() != 32 {
            return Err(Error::Record);
        }
        let kind = u32_at(item.value, 0)?;
        let bytes = usize::try_from(u32_at(item.value, 4)?).map_err(|_| Error::Dimensions)?;
        let dims = dimensions(item.value, 16, 4)?;
        if kind != 0 || bytes != dims {
            return Err(Error::Dimensions);
        }
        found = Some((item.value, bytes));
    }
    found.ok_or(Error::Coverage)
}

fn cck_targets(
    fixed: &[u8],
    data: &[u8],
    rate: u8,
    regulatory: [i16; 2],
) -> Result<[Option<i8>; 2], Error> {
    // Pinned ath12k indexes CTL by chain count, beamforming state, mode and
    // spatial stream. For SU CCK 0x100, beamforming and stream are both zero.
    const CCK_2GHZ: usize = 10;
    const MODULATION_LIMIT: i16 = 126;
    let streams = usize::try_from(u32_at(fixed, 16)?).map_err(|_| Error::Dimensions)?;
    let modes = usize::try_from(u32_at(fixed, 20)?).map_err(|_| Error::Dimensions)?;
    let beamforming = usize::try_from(u32_at(fixed, 24)?).map_err(|_| Error::Dimensions)?;
    if modes <= CCK_2GHZ {
        return Ok([None; 2]);
    }
    // parse_ctl validated these dimensions' nonzero, bounded total product.
    let stride = beamforming * modes * streams;
    let first = CCK_2GHZ * streams;
    Ok(core::array::from_fn(|chain| {
        let ctl = i8::from_ne_bytes([*data.get(first + chain * stride)?]);
        let regulatory = regulatory[chain];
        if ctl == i8::MIN || regulatory < 0 {
            return None;
        }
        let target = i16::from(rate)
            .min(i16::from(ctl))
            .min(regulatory)
            .min(MODULATION_LIMIT);
        i8::try_from(target).ok()
    }))
}

fn parse_config(bytes: &[u8]) -> Result<Config, Error> {
    let mut w = [0; 12];
    for (i, slot) in w.iter_mut().enumerate() {
        *slot = u32_at(bytes, i * 4)?;
    }
    Ok(Config {
        reg_domain: w[0],
        channel_mhz: w[1],
        phy_mode: w[2],
        twice_antenna_reduction: w[3],
        twice_max_reg_power: w[4],
        twice_antenna_gain: w[5],
        power_limit: w[6],
        rate_max: w[7],
        tx_chains: w[8],
        ctl: w[9],
        flags: w[10],
        caps: w[11],
    })
}

fn dimensions(bytes: &[u8], offset: usize, count: usize) -> Result<usize, Error> {
    let mut product = 1usize;
    for i in 0..count {
        let n = usize::try_from(u32_at(bytes, offset + i * 4)?).map_err(|_| Error::Dimensions)?;
        if n == 0 {
            return Err(Error::Dimensions);
        }
        product = product.checked_mul(n).ok_or(Error::Dimensions)?;
    }
    Ok(product)
}

fn copy_i16<const N: usize>(raw: &[u8], dst: &mut [i16; N], len: &mut usize) -> Result<(), Error> {
    if raw.len() % 2 != 0 {
        return Err(Error::Dimensions);
    }
    let n = raw.len() / 2;
    if n > N {
        return Err(Error::Capacity);
    }
    let (words, _) = raw.as_chunks::<2>();
    for (slot, word) in dst[..n].iter_mut().zip(words) {
        *slot = i16::from_le_bytes(*word);
    }
    *len = n;
    Ok(())
}

fn copy_i8<const N: usize>(raw: &[u8], dst: &mut [i8; N], len: &mut usize) -> Result<(), Error> {
    if raw.len() > N || raw.is_empty() {
        return Err(Error::Capacity);
    }
    for (slot, byte) in dst.iter_mut().zip(raw.iter()) {
        *slot = i8::from_le_bytes([*byte]);
    }
    *len = raw.len();
    Ok(())
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    let word: [u8; 4] = bytes
        .get(offset..offset + 4)
        .ok_or(Error::Record)?
        .try_into()
        .map_err(|_| Error::Record)?;
    Ok(u32::from_le_bytes(word))
}

fn put_tlv_header(out: &mut [u8], offset: usize, tag: Tag, len: u16) {
    let word = (u32::from(tag.0) << 16) | u32::from(len);
    let bytes = word.to_le_bytes();
    out[offset] = bytes[0];
    out[offset + 1] = bytes[1];
    out[offset + 2] = bytes[2];
    out[offset + 3] = bytes[3];
}

#[cfg(test)]
mod tests {
    use super::{Error, cck_targets};

    #[test]
    fn cck_targets_require_original_chain_limits() -> Result<(), Error> {
        let mut fixed = [0; 32];
        fixed[16] = 1;
        fixed[20] = 11;
        fixed[24] = 1;
        fixed[28] = 2;
        let mut ctl = [127; 22];
        ctl[21] = 128;
        assert_eq!(
            cck_targets(&fixed, &ctl, 150, [150, 100])?,
            [Some(126), None]
        );
        assert_eq!(cck_targets(&fixed, &ctl, 150, [-1, 100])?, [None; 2]);
        assert_eq!(
            cck_targets(&fixed, &ctl[..11], 150, [90, 100])?,
            [Some(90), None]
        );
        fixed[20] = 10;
        assert_eq!(cck_targets(&fixed, &ctl[..20], 150, [90, 100])?, [None; 2]);
        Ok(())
    }
}
