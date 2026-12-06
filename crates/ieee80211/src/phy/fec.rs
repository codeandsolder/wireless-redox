// SPDX-License-Identifier: GPL-2.0-only
//! LDPC codeword arrangement from information and coded-bit budgets.
//!
//! The budgets are PHY-format-specific. The caller supplies the initial
//! pre-FEC padded information length and available coded bits; in modern
//! PPDUs the latter includes the qualified short last-symbol segment(s).
use super::{Error, Ratio};

/// Exact shortening, puncturing and repetition counts for IEEE LDPC.
///
/// Counts include all codewords, not the distribution of bits across
/// individual codewords. No encoder or decoder is implied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LdpcPlan {
    codewords: u32,
    codeword_bits: u16,
    information: u32,
    shortened: u32,
    available: u32,
    rate: Ratio,
}

impl LdpcPlan {
    /// Select initial codeword geometry from the PHY's information and
    /// available coded-bit budgets (IEEE 802.11 LDPC encoding process).
    ///
    /// # Errors
    /// Invalid code rate or inconsistent/overflowing bit budgets.
    pub fn new(information: u32, available: u32, rate: Ratio) -> Result<Self, Error> {
        let n = u64::from(rate.numerator());
        let d = u64::from(rate.denominator());
        if !matches!((n, d), (1, 2) | (2, 3) | (3, 4) | (5, 6))
            || information == 0
            || available < information
        {
            return Err(Error::Invalid);
        }
        let info = u64::from(information);
        let avail = u64::from(available);
        let parity = d - n;
        let enough = |threshold: u64| (avail - info) * d >= threshold * parity;
        let (words, length) = match available {
            0..=648 => (1, if enough(912) { 1296 } else { 648 }),
            649..=1296 => (1, if enough(1464) { 1944 } else { 1296 }),
            1297..=1944 => (1, 1944),
            1945..=2592 => (2, if enough(2916) { 1944 } else { 1296 }),
            _ => (info.div_ceil(1944 * n / d), 1944),
        };
        let total = words * u64::from(length);
        if total > u64::from(u32::MAX) {
            return Err(Error::Length);
        }
        if total * n / d < info {
            return Err(Error::Invalid);
        }
        Ok(Self {
            codewords: u32::try_from(words).map_err(|_| Error::Length)?,
            codeword_bits: length,
            information,
            shortened: u32::try_from(total * n / d - info).map_err(|_| Error::Length)?,
            available,
            rate,
        })
    }

    /// Number of LDPC codewords.
    #[must_use = "use the selected codeword geometry"]
    pub const fn codewords(self) -> u32 {
        self.codewords
    }

    /// Codeword length (648, 1296 or 1944 bits).
    #[must_use = "use the selected codeword geometry"]
    pub const fn codeword_bits(self) -> u16 {
        self.codeword_bits
    }

    const fn total(self) -> u32 {
        self.codewords * self.codeword_bits as u32
    }

    /// Information bits padded before encoding.
    #[must_use = "use the initial information budget"]
    pub const fn information(self) -> u32 {
        self.information
    }

    /// Final available coded-bit budget.
    #[must_use = "use the actual coded budget"]
    pub const fn available(self) -> u32 {
        self.available
    }

    /// Shortened systematic bits, not transmitted.
    #[must_use = "use the shortening count"]
    pub const fn shortened(self) -> u32 {
        self.shortened
    }

    /// Punctured parity bits, not transmitted.
    #[must_use = "use the puncture count"]
    pub const fn punctured(self) -> u32 {
        (self.total() - self.shortened()).saturating_sub(self.available)
    }

    /// Repeated bits filling excess coded capacity.
    #[must_use = "use the repetition count"]
    pub const fn repeated(self) -> u32 {
        self.available
            .saturating_sub(self.total() - self.shortened())
    }

    /// IEEE extra-symbol/segment test using exact integer inequalities.
    /// Apply to the initial plan, before any extra allocation is added.
    #[must_use = "qualify the additional LDPC allocation"]
    pub const fn needs_extra(self) -> bool {
        let n = self.rate.numerator() as u64;
        let d = self.rate.denominator() as u64;
        let parity = self.total() as u64 * (d - n) / d;
        let punc = self.punctured() as u64;
        let shrt = self.shortened() as u64;
        (10 * punc > parity && 5 * shrt * (d - n) < 6 * punc * n) || 10 * punc > 3 * parity
    }

    /// Recalculate puncturing/repetition after an extra LDPC allocation
    /// without reselecting codeword geometry or changing shortening.
    ///
    /// # Errors
    /// The new allocation is smaller than the original.
    pub const fn extend(self, available: u32) -> Result<Self, Error> {
        if available < self.available {
            return Err(Error::Invalid);
        }
        Ok(Self { available, ..self })
    }
}

/// Actual HE/EHT pre-FEC allocation boundary. The last STBC group contains
/// one to four segments; all preceding groups use full symbols.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Boundary {
    symbols: u32,
    factor: u8,
}

impl Boundary {
    /// Construct a boundary with 1–4 pre-FEC segments.
    ///
    /// # Errors
    /// Zero symbols or invalid segment factor.
    pub const fn new(symbols: u32, factor: u8) -> Result<Self, Error> {
        if symbols == 0 || factor == 0 || factor > 4 {
            return Err(Error::Invalid);
        }
        Ok(Self { symbols, factor })
    }

    /// Total transmitted data symbols.
    #[must_use = "use the actual symbol count"]
    pub const fn symbols(self) -> u32 {
        self.symbols
    }

    /// Last-group pre-FEC padding factor (1–4).
    #[must_use = "use the actual padding factor"]
    pub const fn factor(self) -> u8 {
        self.factor
    }

    /// Smallest whole-symbol/pre-FEC boundary with the requested coded
    /// capacity. The PHY-qualified full and short coded budgets must
    /// already exclude any fixed reserved bits.
    ///
    /// # Errors
    /// Invalid geometry or overflow.
    pub fn minimum(required: u32, full: u32, short: u32, stbc: bool) -> Result<Self, Error> {
        if required == 0 || full == 0 || short == 0 || short > full / 3 {
            return Err(Error::Invalid);
        }
        let group = if stbc { 2_u64 } else { 1 };
        let full_group = u64::from(full) * group;
        let groups = u64::from(required).div_ceil(full_group);
        let excess = u64::from(required) - (groups - 1) * full_group;
        let factor = excess.div_ceil(u64::from(short) * group).min(4);
        Self::new(
            u32::try_from(groups * group).map_err(|_| Error::Length)?,
            u8::try_from(factor).map_err(|_| Error::Length)?,
        )
    }

    /// Smallest boundary for an information-bit budget and exact code rate.
    /// Used for initial pre-FEC sizing before common MU/TB padding or the
    /// additional LDPC segment. Any format-specific fixed pad bits must be
    /// accounted for in the qualified inputs, not inferred from the rate.
    ///
    /// # Errors
    /// Invalid rate, geometry or overflow.
    pub fn for_information(
        information: u32,
        rate: Ratio,
        full: u32,
        short: u32,
        stbc: bool,
    ) -> Result<Self, Error> {
        if rate.numerator() == 0 || rate.numerator() > rate.denominator() {
            return Err(Error::Invalid);
        }
        let coded = (u64::from(information) * u64::from(rate.denominator()))
            .div_ceil(u64::from(rate.numerator()));
        Self::minimum(
            u32::try_from(coded).map_err(|_| Error::Length)?,
            full,
            short,
            stbc,
        )
    }

    /// Information bits that fit at this boundary, before any separately
    /// qualified fixed padding or alignment. Fractional capacity is rounded
    /// down only at the complete boundary.
    ///
    /// # Errors
    /// Invalid rate, geometry or overflow.
    pub fn information_bits(
        self,
        rate: Ratio,
        full: u32,
        short: u32,
        stbc: bool,
    ) -> Result<u32, Error> {
        if rate.numerator() == 0 || rate.numerator() > rate.denominator() {
            return Err(Error::Invalid);
        }
        let coded = self.coded_bits(full, short, stbc)?;
        u32::try_from(
            u64::from(coded) * u64::from(rate.numerator()) / u64::from(rate.denominator()),
        )
        .map_err(|_| Error::Length)
    }

    /// Advance by one LDPC segment, adding a whole STBC group only when
    /// crossing the factor-4 boundary.
    ///
    /// # Errors
    /// Invalid STBC alignment or overflow.
    pub const fn extra(self, stbc: bool) -> Result<Self, Error> {
        let group = if stbc { 2 } else { 1 };
        if !self.symbols.is_multiple_of(group) {
            return Err(Error::Invalid);
        }
        if self.factor < 4 {
            return Self::new(self.symbols, self.factor + 1);
        }
        match self.symbols.checked_add(group) {
            Some(symbols) => Self::new(symbols, 1),
            None => Err(Error::Length),
        }
    }

    /// Exact coded-bit budget, using the PHY-qualified number of coded
    /// bits per full symbol and per short segment. A factor of four uses
    /// the actual full capacity rather than four rounded short segments.
    ///
    /// # Errors
    /// Invalid capacity, STBC alignment or overflow.
    pub fn coded_bits(self, full: u32, short: u32, stbc: bool) -> Result<u32, Error> {
        let group = if stbc { 2 } else { 1 };
        if short == 0 || full == 0 || short > full / 3 || !self.symbols.is_multiple_of(group) {
            return Err(Error::Invalid);
        }
        let last = if self.factor == 4 {
            full
        } else {
            short * u32::from(self.factor)
        };
        let bits =
            u64::from(self.symbols - group) * u64::from(full) + u64::from(group) * u64::from(last);
        u32::try_from(bits).map_err(|_| Error::Length)
    }
}
