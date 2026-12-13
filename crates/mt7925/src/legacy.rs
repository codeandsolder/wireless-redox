// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (C) 2016 MediaTek Inc.
// Rate inventory: mt76/mac80211.c, mt76.h and mt7925/init.c.
//! One legacy rate inventory for Linux, firmware setup and TX admission.

use wireless_ieee80211::channel::Band;

/// Legacy modulation represented by a firmware fixed-rate entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Modulation {
    /// DSSS/CCK.
    Cck,
    /// OFDM.
    Ofdm,
}

/// One rate, in the original mt76 rate-table order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rate {
    /// Rate in units of 100 kbit/s.
    pub bitrate: u16,
    /// Modulation.
    pub modulation: Modulation,
    code: u8,
}

impl Rate {
    const fn new(bitrate: u16, modulation: Modulation, code: u8) -> Self {
        Self {
            bitrate,
            modulation,
            code,
        }
    }

    /// Linux hardware value, with PHY mode in the high octet.
    #[must_use = "preserve the hardware rate index"]
    pub const fn hardware(self) -> u16 {
        match self.modulation {
            Modulation::Cck => self.code as u16,
            Modulation::Ofdm => 0x100 | self.code as u16,
        }
    }

    /// Linux short-preamble hardware value.
    #[must_use = "preserve the CCK preamble selector"]
    pub const fn short(self) -> u16 {
        match self.modulation {
            Modulation::Cck => self.code as u16 + 4,
            Modulation::Ofdm => self.hardware(),
        }
    }

    /// Value written into the Connac3 fixed-rate register.
    #[must_use = "program the exact PHY and rate field"]
    pub const fn fixed_word(self) -> u32 {
        match self.modulation {
            Modulation::Cck => self.code as u32,
            Modulation::Ofdm => 64 | self.code as u32,
        }
    }
}

/// First hardware fixed-rate slot populated during boot.
pub const FIRST_SLOT: u8 = 14;

/// All twelve hardware legacy rates.
pub const RATES: [Rate; 12] = [
    Rate::new(10, Modulation::Cck, 0),
    Rate::new(20, Modulation::Cck, 1),
    Rate::new(55, Modulation::Cck, 2),
    Rate::new(110, Modulation::Cck, 3),
    Rate::new(60, Modulation::Ofdm, 11),
    Rate::new(90, Modulation::Ofdm, 15),
    Rate::new(120, Modulation::Ofdm, 10),
    Rate::new(180, Modulation::Ofdm, 14),
    Rate::new(240, Modulation::Ofdm, 9),
    Rate::new(360, Modulation::Ofdm, 13),
    Rate::new(480, Modulation::Ofdm, 8),
    Rate::new(540, Modulation::Ofdm, 12),
];

/// Resolve a firmware fixed-rate slot, rejecting unprogrammed slots.
#[must_use = "qualify the actual programmed rate"]
pub fn fixed(slot: u8) -> Option<Rate> {
    RATES
        .get(usize::from(slot.checked_sub(FIRST_SLOT)?))
        .copied()
}

/// Legacy-rate inventory of the given band. In 6 GHz the OFDM table
/// satisfies cfg80211's band representation; it grants no legacy TX.
#[must_use = "use the band-specific Linux rate inventory"]
pub fn rates(band: Band) -> &'static [Rate] {
    match band {
        Band::Ghz2 => &RATES,
        Band::Ghz5 | Band::Ghz6 => &RATES[4..],
        _ => &[],
    }
}

/// Native fixed HE-SU MCS 0, one spatial stream. The original boot
/// owner programs this even-numbered slot alongside the legacy rates;
/// no reference beacon-table odd slot is displaced.
pub const HE_MCS0_SLOT: u8 = 26;

/// Fixed table entries and their exact RF modulation class.
#[must_use = "RF modulation class constrains transmission"]
pub fn fixed_phy(slot: u8) -> Option<crate::regulatory::Phy> {
    if slot == HE_MCS0_SLOT {
        return Some(crate::regulatory::Phy::He);
    }
    fixed(slot).map(|rate| match rate.modulation {
        Modulation::Cck => crate::regulatory::Phy::Cck,
        Modulation::Ofdm => crate::regulatory::Phy::Ofdm,
    })
}

/// Complete fixed table programmed at native boot. Connac3 HE-SU mode
/// is 8, NSS index 0 denotes one spatial stream, and MCS 0 is index 0.
pub fn fixed_table() -> impl Iterator<Item = (u8, u32)> {
    (FIRST_SLOT..)
        .zip(RATES.map(Rate::fixed_word))
        .chain(core::iter::once((HE_MCS0_SLOT, 8 << 6)))
}

/// Select the fixed management rate from the actual AP basic rate set.
/// Returns no slot for an invalid band, empty or out-of-band rate mask.
#[must_use = "the selected slot must match the AP basic rates"]
pub fn management_slot(band: Band, basic: u16) -> Option<u8> {
    let rates = rates(band);
    if rates.is_empty() || basic == 0 || basic >> rates.len() != 0 {
        return None;
    }
    if band == Band::Ghz6 {
        return Some(HE_MCS0_SLOT);
    }
    let index = u8::try_from(basic.trailing_zeros()).ok()?;
    Some(FIRST_SLOT + if band == Band::Ghz2 { 0 } else { 4 } + index)
}
