// SPDX-License-Identifier: GPL-2.0-only
//! Exact nominal PHY arithmetic, distinct from measured goodput or capability.
//!
//! Data tone counts and modulation/coding ratios determine the rate; neither
//! Linux rounded reporting tables nor recovered firmware tables are inputs.
//! The caller independently qualifies actual allocation placement, channel
//! permission, peer capabilities, coding and transmit format.
mod allocation;
pub mod capability;
mod duration;
mod fec;
pub use allocation::{Allocation, Bandwidth, Ru, valid_puncturing};
pub use duration::{
    Aggregate, CckPreamble, Coding, DataField, Exchange, Format, Ltf, LtfMode, PacketExtension,
    Preamble, Timing,
};
pub use fec::{Boundary, LdpcPlan};

/// Invalid or unsupported arithmetic input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Not a legal parameter combination for this PHY.
    Invalid,
    /// Requires a separately qualified PHY format or parameter.
    Unsupported,
    /// Arithmetic or protocol length limit exceeded.
    Length,
}

/// Positive-denominator exact ratio, in units specified by its producer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ratio {
    numerator: u32,
    denominator: u32,
}

impl Ratio {
    const fn new(numerator: u32, denominator: u32) -> Self {
        let mut a = numerator;
        let mut b = denominator;
        while b != 0 {
            let rem = a % b;
            a = b;
            b = rem;
        }
        Self {
            numerator: numerator / a,
            denominator: denominator / a,
        }
    }

    /// Reduced numerator.
    #[must_use = "use the exact ratio"]
    pub const fn numerator(self) -> u32 {
        self.numerator
    }

    /// Reduced positive denominator.
    #[must_use = "use the exact ratio"]
    pub const fn denominator(self) -> u32 {
        self.denominator
    }

    /// Round to the nearest integer, ties upward.
    #[must_use = "use the rounded reporting value"]
    pub const fn round(self) -> u32 {
        self.numerator / self.denominator
            + (self.numerator % self.denominator >= self.denominator.div_ceil(2)) as u32
    }
}

/// Supported legacy DSSS/CCK data rates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cck {
    /// 1 Mbps DBPSK.
    M1,
    /// 2 Mbps DQPSK.
    M2,
    /// 5.5 Mbps CCK.
    M5_5,
    /// 11 Mbps CCK.
    M11,
}

impl Cck {
    /// Exact nominal rate in kbps.
    #[must_use = "use the rate in its documented units"]
    pub const fn kbps(self) -> u32 {
        match self {
            Self::M1 => 1000,
            Self::M2 => 2000,
            Self::M5_5 => 5500,
            Self::M11 => 11000,
        }
    }
}

/// Normal 20 MHz legacy OFDM rates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ofdm {
    /// 6 Mbps.
    M6,
    /// 9 Mbps.
    M9,
    /// 12 Mbps.
    M12,
    /// 18 Mbps.
    M18,
    /// 24 Mbps.
    M24,
    /// 36 Mbps.
    M36,
    /// 48 Mbps.
    M48,
    /// 54 Mbps.
    M54,
}

/// Guard interval for HT/VHT.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShortGi {
    /// 800 ns.
    Normal,
    /// 400 ns.
    Short,
}

/// Guard interval for HE/EHT.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Guard {
    /// 800 ns.
    Ns800,
    /// 1600 ns.
    Ns1600,
    /// 3200 ns.
    Ns3200,
}

/// Nominal PHY family and symbol clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rate {
    /// Legacy DSSS/CCK.
    Cck(Cck),
    /// Legacy OFDM, normal 20 MHz.
    Ofdm(Ofdm),
    /// HT MCS 0–76 (stream count and unequal modulation encoded in MCS).
    Ht {
        /// MCS index.
        mcs: u8,
        /// 20 or 40 MHz.
        bandwidth: Bandwidth,
        /// Data guard interval.
        gi: ShortGi,
    },
    /// VHT standard MCS 0–9.
    Vht {
        /// MCS index per spatial stream.
        mcs: u8,
        /// Number of spatial streams.
        nss: u8,
        /// Channel bandwidth.
        bandwidth: Bandwidth,
        /// Data guard interval.
        gi: ShortGi,
    },
    /// HE MCS 0–11, optional dual-carrier modulation.
    He {
        /// MCS index per spatial stream.
        mcs: u8,
        /// Number of spatial streams.
        nss: u8,
        /// Nominal or allocated resource.
        allocation: Allocation,
        /// Data guard interval.
        gi: Guard,
        /// Dual-carrier modulation.
        dcm: bool,
    },
    /// EHT MCS 0–15 including explicitly restricted DUP/DCM.
    Eht {
        /// MCS index per spatial stream.
        mcs: u8,
        /// Number of spatial streams.
        nss: u8,
        /// Nominal or allocated resource.
        allocation: Allocation,
        /// Data guard interval.
        gi: Guard,
    },
}

/// Validated exact data-field symbol capacity and duration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Symbols {
    bits: Ratio,
    ns: u32,
    coded_bits: u32,
    code_rate: Ratio,
}

impl Symbols {
    /// Exact nominal data bits per OFDM symbol (not rounded firmware `N_DBPS`).
    #[must_use = "use exact data symbol capacity"]
    pub const fn bits(self) -> Ratio {
        self.bits
    }

    /// Coded bits per symbol after accounting for any duplication or DCM.
    #[must_use = "use the effective coded symbol capacity"]
    pub const fn coded_bits(self) -> u32 {
        self.coded_bits
    }

    /// FEC information-to-codeword ratio.
    #[must_use = "use the exact code rate"]
    pub const fn code_rate(self) -> Ratio {
        self.code_rate
    }

    /// Data symbol duration including GI, in ns.
    #[must_use = "use the symbol duration"]
    pub const fn ns(self) -> u32 {
        self.ns
    }

    /// Exact nominal rate in kbps.
    #[must_use = "use exact rate"]
    pub const fn kbps(self) -> Ratio {
        // Reduce the symbol duration before multiplying, avoiding a wide
        // intermediate even for 320 MHz, 8 streams, MCS 13.
        let clock = Ratio::new(1_000_000, self.ns);
        Ratio::new(
            self.bits.numerator * clock.numerator,
            self.bits.denominator * clock.denominator,
        )
    }

    /// Nominal lower bound on data symbols for a bit count. The caller must
    /// still account for coding/padding/STBC before using a PPDU duration.
    #[must_use = "use the minimum symbol count, not an actual coded duration"]
    pub const fn minimum(self, bits: u32) -> u64 {
        (bits as u64 * self.bits.denominator as u64).div_ceil(self.bits.numerator as u64)
    }
}

const fn short_ns(gi: ShortGi) -> u32 {
    match gi {
        ShortGi::Normal => 4000,
        ShortGi::Short => 3600,
    }
}

const fn long_ns(gi: Guard) -> u32 {
    match gi {
        Guard::Ns800 => 13600,
        Guard::Ns1600 => 14400,
        Guard::Ns3200 => 16000,
    }
}

// Constellation bits, FEC ratio numerator/denominator and repetition.
const fn modulation(mcs: u8) -> (u32, u32, u32, u32) {
    match mcs {
        0 => (1, 1, 2, 1),
        1 => (2, 1, 2, 1),
        2 => (2, 3, 4, 1),
        3 => (4, 1, 2, 1),
        4 => (4, 3, 4, 1),
        5 => (6, 2, 3, 1),
        6 => (6, 3, 4, 1),
        7 => (6, 5, 6, 1),
        8 => (8, 3, 4, 1),
        9 => (8, 5, 6, 1),
        10 => (10, 3, 4, 1),
        11 => (10, 5, 6, 1),
        12 => (12, 3, 4, 1),
        13 => (12, 5, 6, 1),
        14 => (1, 1, 2, 4),
        _ => (1, 1, 2, 2),
    }
}

impl Symbols {
    const fn from_coded(coded_bits: u32, rate: Ratio, ns: u32) -> Self {
        Self {
            bits: Ratio::new(coded_bits * rate.numerator, rate.denominator),
            ns,
            coded_bits,
            code_rate: rate,
        }
    }
}

fn symbols(tones: u16, mcs: u8, nss: u8, dcm: bool, ns: u32) -> Result<Symbols, Error> {
    let (bits, n, d, repetition) = modulation(mcs);
    let coded = u32::from(tones) * u32::from(nss) * bits;
    let divisor = repetition * if dcm { 2 } else { 1 };
    // Some legal DCM/short-tone geometries can have fractional nominal
    // capacity. Coded bits here must be an actual integer for FEC arithmetic.
    if !coded.is_multiple_of(divisor) {
        return Err(Error::Unsupported);
    }
    Ok(Symbols::from_coded(coded / divisor, Ratio::new(n, d), ns))
}

fn ht_symbols(mcs: u8, bandwidth: Bandwidth, gi: ShortGi) -> Result<Symbols, Error> {
    let tones = match bandwidth {
        Bandwidth::M20 => 52,
        Bandwidth::M40 => 108,
        _ => return Err(Error::Invalid),
    };
    let ns = short_ns(gi);
    if mcs < 32 {
        return symbols(tones, mcs % 8, mcs / 8 + 1, false, ns);
    }
    if mcs == 32 {
        return if bandwidth == Bandwidth::M40 {
            Ok(Symbols::from_coded(48, Ratio::new(1, 2), ns))
        } else {
            Err(Error::Invalid)
        };
    }
    // Unequal modulation uses the total constellation bits across streams.
    // The first half of each group is rate 1/2, the second is rate 3/4.
    let (constellations, index): (&[u32], usize) = match mcs {
        33..=38 => (&[6, 8, 10], usize::from(mcs - 33)),
        39..=52 => (&[8, 10, 10, 12, 14, 14, 16], usize::from(mcs - 39)),
        53..=76 => (
            &[10, 12, 14, 12, 14, 16, 18, 16, 18, 20, 20, 22],
            usize::from(mcs - 53),
        ),
        _ => return Err(Error::Invalid),
    };
    let bits = constellations[index % constellations.len()];
    let ratio = if index < constellations.len() {
        Ratio::new(1, 2)
    } else {
        Ratio::new(3, 4)
    };
    Ok(Symbols::from_coded(u32::from(tones) * bits, ratio, ns))
}

impl Rate {
    /// Validate the modulation, stream count and allocation; return exact
    /// OFDM data-symbol capacity. Legacy DSSS/CCK has no OFDM symbol.
    ///
    /// # Errors
    /// Invalid or unsupported modulation/allocation combination.
    pub fn symbols(self) -> Result<Symbols, Error> {
        match self {
            Self::Cck(_) => Err(Error::Unsupported),
            Self::Ofdm(r) => {
                let (coded, n, d) = match r {
                    Ofdm::M6 => (48, 1, 2),
                    Ofdm::M9 => (48, 3, 4),
                    Ofdm::M12 => (96, 1, 2),
                    Ofdm::M18 => (96, 3, 4),
                    Ofdm::M24 => (192, 1, 2),
                    Ofdm::M36 => (192, 3, 4),
                    Ofdm::M48 => (288, 2, 3),
                    Ofdm::M54 => (288, 3, 4),
                };
                Ok(Symbols::from_coded(coded, Ratio::new(n, d), 4000))
            }
            Self::Ht { mcs, bandwidth, gi } => ht_symbols(mcs, bandwidth, gi),
            Self::Vht {
                mcs,
                nss,
                bandwidth,
                gi,
            } => {
                if mcs > 9 || !(1..=8).contains(&nss) {
                    return Err(Error::Invalid);
                }
                let tones = match bandwidth {
                    Bandwidth::M20 => 52,
                    Bandwidth::M40 => 108,
                    Bandwidth::M80 => 234,
                    Bandwidth::M160 | Bandwidth::M80Plus80 => 468,
                    Bandwidth::M320 => return Err(Error::Invalid),
                };
                if (bandwidth == Bandwidth::M20 && mcs == 9 && !nss.is_multiple_of(3))
                    || (bandwidth == Bandwidth::M80 && mcs == 6 && matches!(nss, 3 | 7))
                    || (bandwidth == Bandwidth::M80 && mcs == 9 && nss == 6)
                    || (matches!(bandwidth, Bandwidth::M160 | Bandwidth::M80Plus80)
                        && mcs == 9
                        && nss == 3)
                {
                    return Err(Error::Invalid);
                }
                symbols(tones, mcs, nss, false, short_ns(gi))
            }
            Self::He {
                mcs,
                nss,
                allocation,
                gi,
                dcm,
            } => {
                if mcs > 11
                    || !(1..=8).contains(&nss)
                    || (dcm && (!matches!(mcs, 0 | 1 | 3 | 4) || nss > 2))
                {
                    return Err(Error::Invalid);
                }
                symbols(allocation.tones(false)?, mcs, nss, dcm, long_ns(gi))
            }
            Self::Eht {
                mcs,
                nss,
                allocation,
                gi,
            } => {
                if mcs > 15 || !(1..=8).contains(&nss) {
                    return Err(Error::Invalid);
                }
                if mcs == 14
                    && !(nss == 1
                        && matches!(
                            allocation,
                            Allocation::Full(Bandwidth::M80 | Bandwidth::M160 | Bandwidth::M320)
                                | Allocation::Ru(Ru::R996 | Ru::Two996 | Ru::Four996)
                        ))
                {
                    return Err(Error::Invalid);
                }
                let tones = allocation.tones(true)?;
                if mcs == 15 && (nss != 1 || matches!(tones, 2428 | 3408)) {
                    return Err(Error::Invalid);
                }
                symbols(tones, mcs, nss, false, long_ns(gi))
            }
        }
    }

    /// HE/EHT effective coded bits in one short pre-FEC segment.
    ///
    /// Unlike dividing the full symbol by four, this accounts for the
    /// standard RU/MRU short-tone table, including DCM and DUP. Actual
    /// padding-bit and common-user signaling constraints are separate.
    ///
    /// # Errors
    /// Invalid rate or unsupported (legacy) format.
    pub fn short_coded_bits(self) -> Result<u32, Error> {
        let _ = self.symbols()?;
        let (mcs, nss, tones, dcm) = match self {
            Self::He {
                mcs,
                nss,
                allocation,
                dcm,
                ..
            } => (mcs, nss, allocation.tones(false)?, dcm),
            Self::Eht {
                mcs,
                nss,
                allocation,
                ..
            } => (mcs, nss, allocation.tones(true)?, mcs == 15),
            _ => return Err(Error::Unsupported),
        };
        let short = if mcs == 14 {
            match tones {
                980 => 60,
                1960 => 120,
                3920 => 246,
                _ => return Err(Error::Invalid),
            }
        } else {
            // DCM columns already account for duplicate subcarriers.
            match (tones, dcm) {
                (24, false) | (48, true) => 6,
                (24, true) => 2,
                (48, false) | (102, true) => 12,
                (72, false) => 18,
                (72, true) => 8,
                (102, false) => 24,
                (126, false) | (234, true) => 30,
                (126, true) => 14,
                (234, false) | (468, true) => 60,
                (468, false) | (980, true) => 120,
                (702, false) | (1448, true) => 180,
                (702, true) => 90,
                (980, false) => 240,
                (1448, false) => 360,
                (1682, false) => 420,
                (1682, true) => 210,
                (1960, false) | (3920, true) => 492,
                (1960, true) => 246,
                (2428, false) => 612,
                (2940, false) => 732,
                (2940, true) => 366,
                (3408, false) => 852,
                (3920, false) => 984,
                _ => return Err(Error::Invalid),
            }
        };
        Ok(short * modulation(mcs).0 * u32::from(nss))
    }

    /// Exact nominal rate in kbps (not goodput).
    ///
    /// # Errors
    /// Invalid or unsupported modulation/allocation combination.
    pub fn kbps(self) -> Result<Ratio, Error> {
        if let Self::Cck(cck) = self {
            return Ok(Ratio::new(cck.kbps(), 1));
        }
        Ok(self.symbols()?.kbps())
    }
}
