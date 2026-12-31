// SPDX-License-Identifier: GPL-2.0-only
//! Common physical capability elements, independent of hardware and role policy.
//!
//! Drivers derive these fields from their actual firmware and host inventory.
//! The fixed-size arrays represent the Linux/IEEE wire storage; EHT fields
//! whose transmitted length depends on other capability bits expose the
//! original variable-length view without copying or reporting union padding.

/// HT capability wire fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ht {
    /// IEEE HT capability bits.
    pub cap: u16,
    /// AMPDU exponent.
    pub factor: u8,
    /// Minimum MPDU spacing selector.
    pub density: u8,
    /// Full supported MCS field.
    pub mcs: [u8; 16],
}

/// VHT capability wire fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Vht {
    /// IEEE VHT capability bits.
    pub cap: u32,
    /// RX/TX MCS maps and highest-rate fields.
    pub mcs: [u8; 8],
}

/// HE capability wire fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct He {
    /// MAC element.
    pub mac: [u8; 6],
    /// PHY element.
    pub phy: [u8; 11],
    /// RX/TX maps for <=80, 160 and 80+80 MHz.
    pub mcs: [u8; 12],
    /// PPE threshold element storage.
    pub ppe: [u8; 25],
    /// 6 GHz capability word, zero for other bands.
    pub six_ghz: [u8; 2],
}

/// EHT capability wire fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Eht {
    /// MAC element.
    pub mac: [u8; 2],
    /// PHY element.
    pub phy: [u8; 9],
    /// 20 MHz-only station or <=80/160/320 MHz MCS union.
    pub mcs: [u8; 9],
    /// PPE threshold element storage.
    pub ppe: [u8; 32],
}

impl Eht {
    /// Actual EHT MCS/NSS wire extent, excluding union padding.
    /// AP/GO advertisements use three groups even when 20 MHz-only;
    /// other 20 MHz-only advertisements use four.
    #[must_use = "publish the actual EHT MCS/NSS extent"]
    pub fn mcs_bytes(&self, he: &He, from_ap: bool) -> &[u8] {
        let widths = he.phy[0];
        let count = if widths & 2 != 0 {
            3
        } else {
            3 * (usize::from(widths & 4 != 0)
                + usize::from(widths & 8 != 0)
                + usize::from(self.phy[0] & 2 != 0))
        };
        let len = if count != 0 {
            count
        } else if from_ap {
            3
        } else {
            4
        };
        &self.mcs[..len]
    }

    /// Exact packed PPE field size; absent thresholds have zero wire bytes.
    /// An encoded header that exceeds the original backing field is invalid.
    #[must_use = "reject truncated PPE thresholds"]
    pub fn ppe_bytes(&self) -> Option<&[u8]> {
        if self.phy[5] & 8 == 0 {
            return Some(&[]);
        }
        let header = u16::from_le_bytes([self.ppe[0], self.ppe[1]]);
        let nss = usize::from(header & 15) + 1;
        let ru = (header & 0x1f0).count_ones() as usize;
        self.ppe.get(..(9 + 6 * nss * ru).div_ceil(8))
    }
}
