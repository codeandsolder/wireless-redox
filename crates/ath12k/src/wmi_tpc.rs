// SPDX-License-Identifier: GPL-2.0-only
//! Bounded decoder for ath12k HALPHY PDEV transmit-power-control telemetry.
//!
//! This is diagnostic firmware telemetry. The table reports calculated rate,
//! CTL, and regulatory limits; it is not an RF measurement or authorization.
//! Wire fields and event ordering follow the pinned ath12k `wmi.h`/`wmi.c`
//! implementation. One serialized request must own an assembler at a time:
//! the firmware response has no echoed request ID or subtype.

use crate::wmi::{self, Message, MessageId, Tag, Tlvs};

/// HALPHY PDEV TX statistics request mask.
pub const PDEV_TX_STATS_MASK: u32 = 1;
/// HALPHY GET action.
pub const STATS_GET: u32 = 1;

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
/// the PDEV filter. WMI header ID is 0x16004 (stats group + 3).
#[must_use = "send the command to request firmware TPC telemetry"]
pub fn query(pdev_id: u32, kind: RequestType) -> [u8; 44] {
    let mut out = [0; 44];
    out[0..4].copy_from_slice(&0x0001_6004_u32.to_le_bytes());
    put_tlv_header(&mut out, 4, Tag::HALPHY_CTRL_PATH_CMD_FIXED_PARAM, 16);
    out[8..12].copy_from_slice(&PDEV_TX_STATS_MASK.to_le_bytes());
    // request_id at 12..16 intentionally remains zero.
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
    /// Terminal flag is not canonical (zero before final, one at final).
    Terminal,
    /// A response arrived after the terminal event.
    Complete,
    /// Array dimensions overflow, are zero, or disagree with payload length.
    Dimensions,
    /// A bounded destination cannot hold the advertised array.
    Capacity,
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
    report: Report,
    finished: bool,
}

impl Assembler {
    /// Start collecting one request's event sequence for `pdev_id` and type.
    ///
    /// Since firmware does not echo request ID/subid, caller must serialize
    /// requests per PDEV and discard the assembler on timeout or cancellation.
    #[must_use = "retain the assembler across all events in this PDEV request"]
    pub const fn new(pdev_id: u32, request_type: RequestType) -> Self {
        Self {
            pdev_id,
            next_event: 0,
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
        let message = Message::parse(bytes).map_err(Error::Wire)?;
        if message.header.id != MessageId::new(0x16004).ok_or(Error::WrongMessage)? {
            return Err(Error::WrongMessage);
        }
        let mut top = message.tlvs.iter();
        let fixed = top.next().ok_or(Error::Record)?;
        if fixed.tag != Tag::HALPHY_CTRL_PATH_EVENT_FIXED_PARAM || fixed.value.len() != 12 {
            return Err(Error::Record);
        }
        let pdev = u32_at(fixed.value, 0)?;
        if pdev != self.pdev_id {
            return Err(Error::WrongPdev {
                expected: self.pdev_id,
                received: pdev,
            });
        }
        let terminal = u32_at(fixed.value, 4)?;
        let event = u32_at(fixed.value, 8)?;
        if event != self.next_event {
            return Err(Error::Sequence {
                expected: self.next_event,
                received: event,
            });
        }
        if terminal > 1 || terminal != u32::from(event == 3) {
            return Err(Error::Terminal);
        }

        let records = top.next().ok_or(Error::Coverage)?;
        if records.tag != Tag::ARRAY_STRUCT {
            return Err(Error::Coverage);
        }
        let nested = Tlvs::parse(records.value).map_err(Error::Nested)?;
        let (raw_tag, expected_bytes) = match event {
            0 => self.parse_first(nested)?,
            1 => (Tag::ARRAY_I16, Self::parse_rate(nested, 0)?),
            2 => (Tag::ARRAY_I16, Self::parse_rate(nested, 1)?),
            3 => (Tag::ARRAY_BYTE, Self::parse_ctl(nested)?),
            _ => {
                return Err(Error::Sequence {
                    expected: self.next_event,
                    received: event,
                });
            }
        };
        let data = top.next().ok_or(Error::Coverage)?;
        if data.tag != raw_tag || data.value.len() != expected_bytes || top.next().is_some() {
            return Err(Error::Coverage);
        }
        match event {
            0 => copy_i16(
                data.value,
                &mut self.report.reg_power,
                &mut self.report.reg_power_len,
            )?,
            1 => copy_i16(
                data.value,
                &mut self.report.rates1,
                &mut self.report.rates1_len,
            )?,
            2 => copy_i16(
                data.value,
                &mut self.report.rates2,
                &mut self.report.rates2_len,
            )?,
            3 => copy_i8(data.value, &mut self.report.ctl, &mut self.report.ctl_len)?,
            _ => return Err(Error::Coverage),
        }
        self.next_event += 1;
        if terminal == 1 {
            self.finished = true;
            Ok(Some(self.report))
        } else {
            Ok(None)
        }
    }

    fn parse_first(&mut self, records: Tlvs<'_>) -> Result<(Tag, usize), Error> {
        let mut config = None;
        let mut reg = None;
        for item in records.iter() {
            match item.tag {
                Tag::TPC_STATS_CONFIG_EVENT => {
                    if config.is_some() || item.value.len() != 48 {
                        return Err(Error::Record);
                    }
                    config = Some(parse_config(item.value)?);
                }
                Tag::TPC_STATS_REG_PWR_ALLOWED => {
                    if reg.is_some() || item.value.len() != 24 {
                        return Err(Error::Record);
                    }
                    let len =
                        usize::try_from(u32_at(item.value, 4)?).map_err(|_| Error::Dimensions)?;
                    let count = dimensions(item.value, 8, 4)?;
                    if len != count.checked_mul(2).ok_or(Error::Dimensions)? {
                        return Err(Error::Dimensions);
                    }
                    reg = Some(count);
                }
                tag => return Err(Error::UnknownField(tag)),
            }
        }
        self.report.config = config.ok_or(Error::Coverage)?;
        let count = reg.ok_or(Error::Coverage)?;
        if count > MAX_REG_VALUES {
            return Err(Error::Capacity);
        }
        Ok((
            Tag::ARRAY_I16,
            count.checked_mul(2).ok_or(Error::Dimensions)?,
        ))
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
            if kind != expected || bytes == 0 || bytes % 2 != 0 || bytes / 2 > MAX_RATE_WORDS {
                return Err(Error::Dimensions);
            }
            found = Some(bytes);
        }
        found.ok_or(Error::Coverage)
    }

    fn parse_ctl(records: Tlvs<'_>) -> Result<usize, Error> {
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
            if kind != 0 || bytes != dims || bytes > MAX_CTL_VALUES {
                return Err(Error::Dimensions);
            }
            found = Some(bytes);
        }
        found.ok_or(Error::Coverage)
    }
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
