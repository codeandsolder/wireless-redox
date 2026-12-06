// SPDX-License-Identifier: GPL-2.0-only
//! PPDU time composition and exact aggregate byte accounting.
use super::{Allocation, Bandwidth, Cck, Error, Guard, Rate};

/// DSSS/CCK PHY header form.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CckPreamble {
    /// 192 us synchronization and PLCP header.
    Long,
    /// 96 us synchronization and PLCP header.
    Short,
}

/// Actual preamble format, including the separately qualified signaling count.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    /// DSSS/CCK.
    Cck(CckPreamble),
    /// Non-HT OFDM.
    Legacy,
    /// HT mixed format.
    HtMixed,
    /// VHT single or multi-user format (same field timing).
    Vht,
    /// HE single-user.
    HeSu,
    /// HE extended range single-user.
    HeErSu,
    /// HE multi-user; number of HE-SIG-B symbols.
    HeMu(u8),
    /// HE trigger-based.
    HeTb,
    /// EHT multi-user format; actual EHT-SIG symbols and compression mode.
    EhtMu {
        /// Number of EHT-SIG symbols.
        sig: u8,
        /// Compressed signaling without OFDMA.
        compressed: bool,
    },
    /// EHT trigger-based.
    EhtTb,
}

/// Qualified HE/EHT long training symbol size and guard combination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LtfMode {
    /// 1x, 0.8 us guard.
    One800,
    /// 1x, 1.6 us guard.
    One1600,
    /// 2x, 0.8 us guard.
    Two800,
    /// 2x, 1.6 us guard.
    Two1600,
    /// 4x, 0.8 us guard.
    Four800,
    /// 4x, 3.2 us guard.
    Four3200,
}

impl LtfMode {
    const fn ns(self) -> u32 {
        match self {
            Self::One800 => 4000,
            Self::One1600 => 4800,
            Self::Two800 => 7200,
            Self::Two1600 => 8000,
            Self::Four800 => 13600,
            Self::Four3200 => 16000,
        }
    }

    const fn guard(self) -> Guard {
        match self {
            Self::One800 | Self::Two800 | Self::Four800 => Guard::Ns800,
            Self::One1600 | Self::Two1600 => Guard::Ns1600,
            Self::Four3200 => Guard::Ns3200,
        }
    }
}

/// Actual training field count, qualified independently of data NSS
/// (e.g. space-time streams, MU training, HT extension streams).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ltf {
    /// Legacy formats without additional training.
    None,
    /// HT/VHT 4 us training symbols.
    Legacy(u8),
    /// HE/EHT training symbols.
    Modern {
        /// Number of training symbols.
        count: u8,
        /// Symbol duration and guard.
        mode: LtfMode,
        /// Total additional training symbols in actual qualified midambles.
        midambles: u16,
    },
}

/// Actual packet extension at the end of the data field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketExtension {
    /// No extension.
    None,
    /// 4 us.
    Us4,
    /// 8 us.
    Us8,
    /// 12 us.
    Us12,
    /// 16 us.
    Us16,
    /// 20 us (EHT).
    Us20,
}

impl PacketExtension {
    const fn ns(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Us4 => 4000,
            Self::Us8 => 8000,
            Self::Us12 => 12000,
            Self::Us16 => 16000,
            Self::Us20 => 20000,
        }
    }
}

/// Explicit PPDU timing inputs, not inferred from the nominal bitrate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Preamble {
    /// Actual format and signaling count.
    pub format: Format,
    /// Actual training field geometry.
    pub ltf: Ltf,
    /// Required 2.4 GHz OFDM signal extension (6 us).
    pub signal_extension: bool,
    /// Actual packet extension.
    pub packet_extension: PacketExtension,
}

impl Preamble {
    fn fields(self, rate: Rate) -> Result<(u32, u32, u32), Error> {
        let nss = streams(rate);
        let (base, modern, trigger) = match (rate, self.format) {
            (Rate::Cck(Cck::M1), Format::Cck(CckPreamble::Short)) => return Err(Error::Invalid),
            (Rate::Cck(_), Format::Cck(p)) => (
                if p == CckPreamble::Long {
                    192000
                } else {
                    96000
                },
                false,
                false,
            ),
            (Rate::Ofdm(_), Format::Legacy) => (20000, false, false),
            (Rate::Ht { .. }, Format::HtMixed) => (32000, false, false),
            (Rate::Vht { .. }, Format::Vht) => (36000, false, false),
            (
                Rate::He {
                    allocation: Allocation::Full(_),
                    ..
                },
                Format::HeSu,
            ) => (36000, true, false),
            (
                Rate::He {
                    mcs: 0..=2,
                    nss: 1,
                    allocation: Allocation::Full(Bandwidth::M20) | Allocation::Ru(super::Ru::R106),
                    ..
                },
                Format::HeErSu,
            ) => (44000, true, false),
            (Rate::He { .. }, Format::HeMu(sig)) if sig != 0 => {
                (36000 + u32::from(sig) * 4000, true, false)
            }
            (Rate::He { .. }, Format::HeTb) => (40000, true, true),
            (
                Rate::Eht {
                    mcs, allocation, ..
                },
                Format::EhtMu { sig, compressed },
            ) if sig != 0
                && (mcs != 14 || compressed)
                && (!compressed || !matches!(allocation, Allocation::Ru(_))) =>
            {
                (36000 + u32::from(sig) * 4000, true, false)
            }
            (
                Rate::Eht {
                    mcs: 0..=13 | 15, ..
                },
                Format::EhtTb,
            ) => (40000, true, true),
            _ => return Err(Error::Invalid),
        };
        let (training, midambles) = match (self.ltf, rate) {
            (Ltf::None, Rate::Cck(_) | Rate::Ofdm(_)) => (0, 0),
            (Ltf::Legacy(count), Rate::Ht { .. })
                if (nss..=4).contains(&count) && matches!(count, 1 | 2 | 4) =>
            {
                (u32::from(count) * 4000, 0)
            }
            (Ltf::Legacy(count), Rate::Vht { .. })
                if (nss..=8).contains(&count) && matches!(count, 1 | 2 | 4 | 6 | 8) =>
            {
                (u32::from(count) * 4000, 0)
            }
            (
                Ltf::Modern {
                    count,
                    mode,
                    midambles,
                },
                Rate::He { gi, .. } | Rate::Eht { gi, .. },
            ) if modern
                && (nss..=8).contains(&count)
                && matches!(count, 1 | 2 | 4 | 6 | 8)
                && mode.guard() == gi =>
            {
                if (trigger
                    && !matches!(
                        mode,
                        LtfMode::One1600 | LtfMode::Two1600 | LtfMode::Four3200
                    ))
                    || (!trigger && mode == LtfMode::One1600)
                    || (!trigger
                        && mode == LtfMode::One800
                        && !matches!(self.format, Format::HeSu | Format::HeErSu))
                    || (matches!(rate, Rate::Eht { .. }) && midambles != 0)
                    || !midambles.is_multiple_of(u16::from(count))
                {
                    return Err(Error::Invalid);
                }
                (
                    u32::from(count) * mode.ns(),
                    u32::from(midambles) * mode.ns(),
                )
            }
            _ => return Err(Error::Invalid),
        };
        let pe = self.packet_extension.ns();
        if (!modern && pe != 0)
            || (pe == 20000 && !matches!(rate, Rate::Eht { .. }))
            || (self.signal_extension && matches!(rate, Rate::Cck(_)))
        {
            return Err(Error::Invalid);
        }
        Ok((
            base + training,
            midambles,
            pe + if self.signal_extension { 6000 } else { 0 },
        ))
    }
}

const fn streams(rate: Rate) -> u8 {
    match rate {
        Rate::Cck(_) | Rate::Ofdm(_) => 1,
        Rate::Ht { mcs, .. } => match mcs {
            0..=31 => mcs / 8 + 1,
            32 => 1,
            33..=38 => 2,
            39..=52 => 3,
            _ => 4,
        },
        Rate::Vht { nss, .. } | Rate::He { nss, .. } | Rate::Eht { nss, .. } => nss,
    }
}

/// Actual coding evidence. The number of BCC encoders is an explicit
/// qualified input; it is not guessed from NSS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Coding {
    /// DSSS/CCK.
    Uncoded,
    /// Binary convolutional coding, with actual encoder count.
    Bcc(u8),
    /// Low-density parity-check coding.
    Ldpc,
}

/// Data-symbol calculation inputs. LDPC shortening/puncturing, HE/EHT
/// pre-FEC padding and common MU/TB lengths require the final qualified
/// symbol count, not the simple nominal lower bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DataField {
    /// Selected coding.
    pub coding: Coding,
    /// STBC uses two-symbol groups.
    pub stbc: bool,
    /// Actual final symbol count when supplied by the qualified PHY encoder.
    /// Without it, only non-HT/HT/VHT BCC lengths can be derived.
    pub qualified_symbols: Option<u32>,
}

fn min_symbols(rate: Rate, bytes: u32, field: DataField) -> Result<u64, Error> {
    let symbols = rate.symbols()?;
    let nss = streams(rate);
    let tails = match field.coding {
        Coding::Uncoded => return Err(Error::Invalid),
        Coding::Ldpc if !matches!(rate, Rate::Ofdm(_)) => 0,
        Coding::Ldpc => return Err(Error::Invalid),
        Coding::Bcc(n) => {
            if n == 0
                || (matches!(rate, Rate::Ht { .. }) && n > 2)
                || (matches!(rate, Rate::Ofdm(_)) && n != 1)
            {
                return Err(Error::Invalid);
            }
            match rate {
                Rate::He {
                    mcs, allocation, ..
                }
                | Rate::Eht {
                    mcs, allocation, ..
                } => {
                    if n != 1
                        || (mcs > 9 && !(matches!(rate, Rate::Eht { .. }) && mcs == 15))
                        || nss > 4
                        || allocation.tones(matches!(rate, Rate::Eht { .. }))? > 234
                    {
                        return Err(Error::Invalid);
                    }
                }
                _ => (),
            }
            u32::from(n) * 6
        }
    };
    if field.stbc && (matches!(rate, Rate::Ofdm(_) | Rate::Eht { .. }) || nss > 4) {
        return Err(Error::Invalid);
    }
    let bits = bytes
        .checked_mul(8)
        .and_then(|b| b.checked_add(16 + tails))
        .ok_or(Error::Length)?;
    let group = if field.stbc { 2 } else { 1 };
    Ok(symbols.minimum(bits).div_ceil(group) * group)
}

/// Actual PPDU duration breakdown in nanoseconds (CCK rounded upward to ns).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timing {
    /// Initial preamble, including training.
    pub preamble_ns: u32,
    /// Total data symbols (zero for DSSS/CCK).
    pub symbols: u32,
    /// Data field, excluding midambles.
    pub data_ns: u32,
    /// Qualified additional midamble training.
    pub midamble_ns: u32,
    /// Packet and signal extensions.
    pub extension_ns: u32,
    total_ns: u32,
}

impl Timing {
    /// Complete PPDU duration, excluding medium access and response frames.
    #[must_use = "use the complete PPDU duration"]
    pub const fn total_ns(self) -> u32 {
        self.total_ns
    }
}

impl Rate {
    /// Nominal lower bound on data symbols with service, coding tails and
    /// STBC grouping. Not a complete LDPC or HE/EHT encoder.
    ///
    /// # Errors
    /// Invalid coding or format, unsupported CCK, overflow.
    pub fn minimum_symbols(self, bytes: u32, field: DataField) -> Result<u32, Error> {
        u32::try_from(min_symbols(self, bytes, field)?).map_err(|_| Error::Length)
    }

    /// Calculate the complete PPDU duration from a PSDU length (including
    /// FCS, delimiters and actual aggregate padding) and qualified timing.
    /// This does not include medium contention, retries or ACK airtime.
    ///
    /// # Errors
    /// Invalid format, coding, count or length; unqualified final data length.
    pub fn duration(
        self,
        bytes: u32,
        preamble: Preamble,
        field: DataField,
    ) -> Result<Timing, Error> {
        if bytes == 0 {
            return Err(Error::Length);
        }
        let (preamble_ns, midamble_ns, extension_ns) = preamble.fields(self)?;
        let (symbols, data_ns) = if let Self::Cck(cck) = self {
            if field.coding != Coding::Uncoded || field.stbc || field.qualified_symbols.is_some() {
                return Err(Error::Invalid);
            }
            let ns = (u64::from(bytes) * 8 * 1_000_000).div_ceil(u64::from(cck.kbps()));
            if ns.div_ceil(1000) > u64::from(u16::MAX) {
                return Err(Error::Length);
            }
            (0, u32::try_from(ns).map_err(|_| Error::Length)?)
        } else {
            if matches!(self, Self::Ofdm(_)) && bytes > 4095 {
                return Err(Error::Length);
            }
            if matches!(self, Self::Ht { .. }) && bytes > 65535 {
                return Err(Error::Length);
            }
            let minimum = self.minimum_symbols(bytes, field)?;
            let symbols = match field.qualified_symbols {
                Some(n) if n >= minimum && (!field.stbc || n.is_multiple_of(2)) => n,
                Some(_) => return Err(Error::Invalid),
                None if matches!(field.coding, Coding::Bcc(_))
                    && !matches!(self, Self::He { .. } | Self::Eht { .. }) =>
                {
                    minimum
                }
                None => return Err(Error::Unsupported),
            };
            (
                symbols,
                symbols
                    .checked_mul(self.symbols()?.ns())
                    .ok_or(Error::Length)?,
            )
        };
        let total_ns = preamble_ns
            .checked_add(data_ns)
            .and_then(|n| n.checked_add(midamble_ns))
            .and_then(|n| n.checked_add(extension_ns))
            .ok_or(Error::Length)?;
        if !matches!(self, Self::Cck(_) | Self::Ofdm(_))
            && total_ns > 5_484_000 + if preamble.signal_extension { 6000 } else { 0 }
        {
            return Err(Error::Length);
        }
        Ok(Timing {
            preamble_ns,
            symbols,
            data_ns,
            midamble_ns,
            extension_ns,
            total_ns,
        })
    }
}

/// Incremental PSDU byte accounting for an A-MPDU, including delimiter and
/// 4-byte alignment between subframes. MPDU lengths include FCS. Actual
/// EOF/density padding is supplied by the aggregation owner.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Aggregate {
    bytes: u32,
    mpdus: u32,
}

impl Aggregate {
    /// Append one MPDU, including its 4-byte delimiter and inter-MPDU
    /// alignment. The caller supplies the qualified per-MPDU maximum.
    ///
    /// # Errors
    /// Invalid MPDU or overflow; original aggregate remains unchanged.
    pub fn push(&mut self, mpdu_bytes: u16, max_mpdu: u16) -> Result<(), Error> {
        if mpdu_bytes < 4 || mpdu_bytes > max_mpdu || max_mpdu > 16383 {
            return Err(Error::Length);
        }
        let padding = (4 - self.bytes % 4) % 4;
        let bytes = self
            .bytes
            .checked_add(padding + 4 + u32::from(mpdu_bytes))
            .ok_or(Error::Length)?;
        let mpdus = self.mpdus.checked_add(1).ok_or(Error::Length)?;
        *self = Self { bytes, mpdus };
        Ok(())
    }

    /// Exact current PSDU length, excluding optional final padding.
    #[must_use = "use aggregate bytes rather than summed payload lengths"]
    pub const fn bytes(self) -> u32 {
        self.bytes
    }

    /// Number of original MPDUs.
    #[must_use = "use the original MPDU count"]
    pub const fn mpdus(self) -> u32 {
        self.mpdus
    }

    /// Include actual final alignment and additional zero-length delimiters
    /// (EOF or minimum MPDU spacing). Does not infer density requirements.
    ///
    /// # Errors
    /// Empty aggregate or length overflow.
    pub fn padded(self, delimiters: u32) -> Result<u32, Error> {
        if self.mpdus == 0 {
            return Err(Error::Length);
        }
        delimiters
            .checked_mul(4)
            .and_then(|d| {
                self.bytes
                    .checked_add((4 - self.bytes % 4) % 4)?
                    .checked_add(d)
            })
            .ok_or(Error::Length)
    }
}

/// Explicit sequence of medium occupancy components. The caller supplies
/// the actual response PPDU (ACK/BA/CTS etc.) and SIFS, not a guessed rate.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Exchange {
    ns: u64,
}

impl Exchange {
    /// Add a separately calculated PPDU and the actual preceding gap.
    ///
    /// # Errors
    /// Sum exceeds the representable range.
    pub fn push(&mut self, timing: Timing, gap_ns: u32) -> Result<(), Error> {
        self.ns = self
            .ns
            .checked_add(u64::from(gap_ns) + u64::from(timing.total_ns()))
            .ok_or(Error::Length)?;
        Ok(())
    }

    /// Complete time occupied by the supplied exchange components in ns.
    #[must_use = "use exchange time, not nominal PHY rate"]
    pub const fn ns(self) -> u64 {
        self.ns
    }
}
