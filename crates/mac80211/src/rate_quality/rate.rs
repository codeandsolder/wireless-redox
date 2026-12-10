// SPDX-License-Identifier: GPL-2.0-only
//! Normalized rate reports; unknown and inferred fields stay explicit.

use super::Error;
use core::num::{NonZeroU8, NonZeroU32};

/// Source of a reported PHY field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Field<T> {
    /// Reported or otherwise independently measured value.
    Measured(T),
    /// Derived value, not directly reported.
    Inferred(T),
    /// Field unavailable in the original report.
    Unknown,
    /// Not applicable to this PHY format.
    NotApplicable,
}

impl<T: Copy> Field<T> {
    /// Value with provenance retained in the original field.
    #[must_use = "use the reported value only with its original provenance"]
    pub const fn value(self) -> Option<T> {
        match self {
            Self::Measured(v) | Self::Inferred(v) => Some(v),
            Self::Unknown | Self::NotApplicable => None,
        }
    }

    /// Whether this field is directly reported.
    #[must_use = "distinguish measured from inferred PHY evidence"]
    pub const fn measured(self) -> bool {
        matches!(self, Self::Measured(_))
    }
}

/// Normalized PHY generation and modulation index.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// Legacy DSSS/CCK bitrate, in kbit/s.
    Cck(NonZeroU32),
    /// Legacy OFDM bitrate, in kbit/s.
    Ofdm(NonZeroU32),
    /// HT MCS index, including unequal modulation and duplicate mode.
    Ht(u8),
    /// VHT MCS.
    Vht(u8),
    /// HE MCS.
    He(u8),
    /// EHT MCS, including special MCS 14/15.
    Eht(u8),
    /// Opaque vendor mode; never a qualified candidate.
    Other {
        /// Vendor or decoder namespace.
        namespace: NonZeroU32,
        /// Original reported code.
        code: u32,
    },
}

/// Actual transmission format, not a capability advertisement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    /// Single-user PPDU.
    Su,
    /// HT greenfield PPDU.
    Greenfield,
    /// HE extended-range single-user PPDU.
    ExtendedSu,
    /// Downlink OFDMA.
    DlOfdma,
    /// Uplink trigger-based OFDMA.
    UlOfdma,
    /// Downlink MU-MIMO.
    DlMuMimo,
    /// Uplink MU-MIMO.
    UlMuMimo,
    /// Downlink combined OFDMA and MU-MIMO.
    DlJoint,
    /// Uplink combined OFDMA and MU-MIMO.
    UlJoint,
}

/// Guard interval or legacy CCK preamble.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Guard {
    /// Short CCK preamble.
    CckShort,
    /// Long CCK preamble.
    CckLong,
    /// 400 ns.
    Ns400,
    /// 800 ns.
    Ns800,
    /// 1600 ns.
    Ns1600,
    /// 3200 ns.
    Ns3200,
}

/// Nominal PPDU bandwidth; the channel generation identifies its geometry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Width {
    /// 5 MHz.
    Mhz5,
    /// 10 MHz.
    Mhz10,
    /// 20 MHz.
    Mhz20,
    /// 40 MHz.
    Mhz40,
    /// 80 MHz.
    Mhz80,
    /// 160 MHz contiguous.
    Mhz160,
    /// 80+80 MHz noncontiguous.
    Mhz80P80,
    /// 320 MHz.
    Mhz320,
}

impl Width {
    const fn mhz(self) -> u16 {
        match self {
            Self::Mhz5 => 5,
            Self::Mhz10 => 10,
            Self::Mhz20 => 20,
            Self::Mhz40 => 40,
            Self::Mhz80 => 80,
            Self::Mhz160 | Self::Mhz80P80 => 160,
            Self::Mhz320 => 320,
        }
    }
}

/// HE/EHT RU or MRU shape, retaining component geometry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ru {
    /// 26 tones.
    R26,
    /// 52 tones.
    R52,
    /// 52+26 tones.
    R52P26,
    /// 106 tones.
    R106,
    /// 106+26 tones.
    R106P26,
    /// 242 tones.
    R242,
    /// 484 tones.
    R484,
    /// 484+242 tones.
    R484P242,
    /// 996 tones.
    R996,
    /// 996+484 tones.
    R996P484,
    /// 996+484+242 tones.
    R996P484P242,
    /// Two 996-tone RUs.
    R2x996,
    /// Two 996-tone RUs plus 484 tones.
    R2x996P484,
    /// Three 996-tone RUs.
    R3x996,
    /// Three 996-tone RUs plus 484 tones.
    R3x996P484,
    /// Four 996-tone RUs.
    R4x996,
}

impl Ru {
    const fn min_width(self) -> u16 {
        match self {
            Self::R26 | Self::R52 | Self::R52P26 | Self::R106 | Self::R106P26 | Self::R242 => 20,
            Self::R484 => 40,
            Self::R484P242 | Self::R996 => 80,
            Self::R996P484 | Self::R996P484P242 | Self::R2x996 => 160,
            Self::R2x996P484 | Self::R3x996 | Self::R3x996P484 | Self::R4x996 => 320,
        }
    }

    const fn he(self) -> bool {
        matches!(
            self,
            Self::R26
                | Self::R52
                | Self::R106
                | Self::R242
                | Self::R484
                | Self::R996
                | Self::R2x996
        )
    }
}

/// Actual resource allocation, independent of maximum peer capabilities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Allocation {
    /// Entire nominal bandwidth (possibly punctured).
    Full(Width),
    /// OFDMA resource geometry.
    Ru {
        /// Nominal PPDU bandwidth.
        width: Width,
        /// Reported RU/MRU shape.
        shape: Ru,
        /// Qualified original allocation position, not a guessed RU index.
        position: Field<u16>,
    },
}

impl Allocation {
    const fn width(self) -> Width {
        match self {
            Self::Full(width) | Self::Ru { width, .. } => width,
        }
    }
}

/// Actual FEC coding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Coding {
    /// Binary convolutional coding.
    Bcc,
    /// LDPC coding.
    Ldpc,
}

/// Normalized PHY observation. No missing field receives a default.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rate {
    /// PHY generation and reported modulation.
    pub mode: Mode,
    /// Transmission format.
    pub format: Field<Format>,
    /// Actual spatial streams.
    pub nss: Field<NonZeroU8>,
    /// Guard interval or legacy preamble.
    pub guard: Field<Guard>,
    /// PPDU bandwidth and resource allocation.
    pub allocation: Field<Allocation>,
    /// FEC coding.
    pub coding: Field<Coding>,
    /// Actual beamforming indication.
    pub beamformed: Field<bool>,
    /// Actual space-time block coding indication.
    pub stbc: Field<bool>,
    /// Actual dual-carrier modulation indication.
    pub dcm: Field<bool>,
}

impl Rate {
    /// Check basic reported geometry, not negotiated capability.
    ///
    /// # Errors
    /// Contradictory known fields or out-of-range standard indices.
    pub fn validate(self) -> Result<(), Error> {
        let valid_mode = match self.mode {
            Mode::Cck(k) => matches!(k.get(), 1000 | 2000 | 5500 | 11000),
            Mode::Ofdm(k) => k.get() > 0,
            Mode::Ht(mcs) => mcs <= 76,
            Mode::Vht(mcs) => mcs <= 9,
            Mode::He(mcs) => mcs <= 11,
            Mode::Eht(mcs) => mcs <= 15,
            Mode::Other { .. } => true,
        };
        if !valid_mode
            || !self.valid_nss()
            || !self.valid_guard()
            || !self.valid_allocation()
            || !self.valid_format()
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    fn valid_nss(self) -> bool {
        let Some(nss) = self.nss.value().map(NonZeroU8::get) else {
            return true;
        };
        match self.mode {
            Mode::Cck(_) | Mode::Ofdm(_) | Mode::Ht(32) => nss == 1,
            Mode::Ht(mcs @ 0..=31) => nss == mcs / 8 + 1,
            Mode::Ht(_) => nss <= 4,
            Mode::Vht(_) | Mode::He(_) => nss <= 8,
            Mode::Eht(_) => nss <= 16,
            Mode::Other { .. } => true,
        }
    }

    const fn valid_guard(self) -> bool {
        let Some(guard) = self.guard.value() else {
            return true;
        };
        match self.mode {
            Mode::Cck(_) => matches!(guard, Guard::CckShort | Guard::CckLong),
            Mode::Ofdm(_) => match self.allocation.value() {
                Some(Allocation::Full(Width::Mhz5)) => matches!(guard, Guard::Ns3200),
                Some(Allocation::Full(Width::Mhz10)) => matches!(guard, Guard::Ns1600),
                Some(Allocation::Full(_)) => matches!(guard, Guard::Ns800),
                _ => matches!(guard, Guard::Ns800 | Guard::Ns1600 | Guard::Ns3200),
            },
            Mode::Ht(_) | Mode::Vht(_) => matches!(guard, Guard::Ns400 | Guard::Ns800),
            Mode::He(_) | Mode::Eht(_) => {
                matches!(guard, Guard::Ns800 | Guard::Ns1600 | Guard::Ns3200)
            }
            Mode::Other { .. } => true,
        }
    }

    const fn valid_allocation(self) -> bool {
        let Some(allocation) = self.allocation.value() else {
            return true;
        };
        let width = allocation.width().mhz();
        match self.mode {
            Mode::Other { .. } => true,
            Mode::Cck(_) => matches!(allocation, Allocation::Full(Width::Mhz20)),
            Mode::Ofdm(_) => matches!(allocation, Allocation::Full(_)) && width <= 20,
            Mode::Ht(32) => matches!(allocation, Allocation::Full(Width::Mhz40)),
            Mode::Ht(_) => matches!(allocation, Allocation::Full(_)) && matches!(width, 20 | 40),
            Mode::Vht(_) => {
                matches!(allocation, Allocation::Full(_)) && width >= 20 && width <= 160
            }
            Mode::He(_) | Mode::Eht(_) => {
                if width < 20 || matches!(self.mode, Mode::He(_)) && width > 160 {
                    return false;
                }
                match allocation {
                    Allocation::Full(_) => true,
                    Allocation::Ru { shape, .. } => {
                        shape.min_width() <= width
                            && (!matches!(self.mode, Mode::He(_)) || shape.he())
                    }
                }
            }
        }
    }

    const fn valid_format(self) -> bool {
        let Some(format) = self.format.value() else {
            return true;
        };
        let valid = match self.mode {
            Mode::Cck(_) | Mode::Ofdm(_) => matches!(format, Format::Su),
            Mode::Ht(_) => matches!(format, Format::Su | Format::Greenfield),
            Mode::Vht(_) => matches!(format, Format::Su | Format::DlMuMimo),
            Mode::He(_) => !matches!(format, Format::Greenfield),
            Mode::Eht(_) => !matches!(format, Format::Greenfield | Format::ExtendedSu),
            Mode::Other { .. } => true,
        };
        if !valid {
            return false;
        }
        match self.allocation.value() {
            Some(Allocation::Full(_)) => !matches!(
                format,
                Format::DlOfdma | Format::UlOfdma | Format::DlJoint | Format::UlJoint
            ),
            Some(Allocation::Ru { .. }) => {
                !matches!(format, Format::Su | Format::Greenfield | Format::ExtendedSu)
            }
            None => true,
        }
    }

    pub(super) const fn streams(self) -> Option<u8> {
        match self.mode {
            Mode::Cck(_) | Mode::Ofdm(_) => Some(1),
            _ => match self.nss.value() {
                Some(nss) => Some(nss.get()),
                None => None,
            },
        }
    }

    /// All relevant fields are measured and sufficient for an exact trial key.
    ///
    /// This does not imply peer, hardware, channel or scheduling eligibility.
    #[must_use = "do not probe with incomplete PHY evidence"]
    pub fn probe_eligible(self) -> bool {
        if self.validate().is_err()
            || matches!(self.mode, Mode::Other { .. })
            || !self.format.measured()
            || !self.allocation.measured()
            || !self.guard.measured()
        {
            return false;
        }
        if let Some(Allocation::Ru { position, .. }) = self.allocation.value()
            && !position.measured()
        {
            return false;
        }
        match self.mode {
            Mode::Cck(_) | Mode::Ofdm(_) => {
                self.nss.value().is_none_or(|nss| nss.get() == 1)
                    && matches!(self.format.value(), Some(Format::Su))
            }
            Mode::Ht(_) | Mode::Vht(_) | Mode::He(_) | Mode::Eht(_) => {
                self.nss.measured()
                    && self.coding.measured()
                    && self.beamformed.measured()
                    && self.stbc.measured()
                    && (self.dcm.measured()
                        || matches!(self.mode, Mode::Ht(_) | Mode::Vht(_))
                            && matches!(self.dcm, Field::NotApplicable))
            }
            Mode::Other { .. } => false,
        }
    }
}
