// SPDX-License-Identifier: GPL-2.0-only
//! HT/VHT action body and normalized HE OM Control codecs.
//! HE input is the 12-bit Control Information from the admitted A-Control
//! subfield (Control ID 1), not an entire HT Control field.

use super::{Error, Result, Smps, Streams, Uplink, Width};

/// HT SMPS action category.
pub const HT_CATEGORY: u8 = 7;
/// HT SMPS action code.
pub const HT_ACTION: u8 = 1;
/// VHT action category.
pub const VHT_CATEGORY: u8 = 21;
/// VHT operating-mode notification action code.
pub const VHT_ACTION: u8 = 2;

/// VHT receiver NSS interpretation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VhtNss {
    /// Ordinary receive NSS.
    Receive(Streams),
    /// Beamforming-specific interpretation; not ordinary NSS.
    Beamforming(Streams),
}

/// VHT operating-mode notification, with normalized 160/80+80 width.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Vht {
    /// Advertised operating width.
    pub width: Width,
    /// Receive NSS interpretation.
    pub nss: VhtNss,
}

fn streams(encoded: u8) -> Result<Streams> {
    Streams::new(encoded + 1).ok_or(Error::Invalid)
}

const fn width(code: u8) -> Width {
    match code & 3 {
        0 => Width::Mhz20,
        1 => Width::Mhz40,
        2 => Width::Mhz80,
        _ => Width::Mhz160,
    }
}

const fn width_bits(width: Width) -> Result<u8> {
    match width {
        Width::Mhz20 => Ok(0),
        Width::Mhz40 => Ok(1),
        Width::Mhz80 => Ok(2),
        Width::Mhz160 => Ok(3),
        Width::Mhz320 => Err(Error::Unsupported),
    }
}

impl Vht {
    /// Decode original Linux width compatibility and NSS type semantics.
    /// Reserved width-extension bits on 20/40 MHz are ignored as in Linux.
    /// # Errors
    /// Invalid encoded stream count.
    pub fn decode(value: u8) -> Result<Self> {
        let nss = streams((value >> 4) & 7)?;
        Ok(Self {
            width: if value & 7 == 6 {
                Width::Mhz160
            } else {
                width(value)
            },
            nss: if value & 0x80 == 0 {
                VhtNss::Receive(nss)
            } else {
                VhtNss::Beamforming(nss)
            },
        })
    }

    /// Canonical current VHT encoding; use extended 80-width code for 160.
    /// # Errors
    /// Width requiring EHT signaling.
    pub fn encode(self) -> Result<u8> {
        let width = if self.width == Width::Mhz160 {
            6
        } else {
            width_bits(self.width)?
        };
        let (nss, bf) = match self.nss {
            VhtNss::Receive(n) => (n, 0),
            VhtNss::Beamforming(n) => (n, 0x80),
        };
        Ok(width | ((nss.get() - 1) << 4) | bf)
    }
}

/// HE OM Control Information (12 bits, no EHT extension).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct He {
    /// Receive NSS.
    pub rx: Streams,
    /// Transmit NSTS.
    pub tx: Streams,
    /// Operating width.
    pub width: Width,
    /// UL MU control.
    pub uplink: Uplink,
    /// ER SU disable.
    pub er_su_disabled: bool,
    /// DL MU-MIMO resounding recommendation (event, not a persistent limit).
    pub resound: bool,
}

impl He {
    /// Parse the normalized 12-bit field. Both UL disable bits set mean
    /// fully disabled; the stronger restriction wins.
    /// # Errors
    /// Bits outside the HE field or invalid stream count.
    pub fn decode(value: u16) -> Result<Self> {
        if value > 0x0fff {
            return Err(Error::Invalid);
        }
        let [lo, hi] = value.to_le_bytes();
        Ok(Self {
            rx: streams(lo & 7)?,
            tx: streams((lo >> 6) | ((hi & 1) << 2))?,
            width: width(lo >> 3),
            uplink: if value & (1 << 5) != 0 {
                Uplink::Disabled
            } else if value & (1 << 11) != 0 {
                Uplink::NonDataOnly
            } else {
                Uplink::Enabled
            },
            er_su_disabled: value & (1 << 9) != 0,
            resound: value & (1 << 10) != 0,
        })
    }

    /// Encode canonical HE field; no EHT 320 MHz extension is invented.
    /// # Errors
    /// Width outside HE representation.
    pub fn encode(self) -> Result<u16> {
        let ul = match self.uplink {
            Uplink::Enabled => 0,
            Uplink::NonDataOnly => 1 << 11,
            Uplink::Disabled => 1 << 5,
        };
        Ok(u16::from(self.rx.get() - 1)
            | (u16::from(width_bits(self.width)?) << 3)
            | ul
            | (u16::from(self.tx.get() - 1) << 6)
            | (u16::from(self.er_su_disabled) << 9)
            | (u16::from(self.resound) << 10))
    }
}

/// A qualified mode change to send or receive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Notification {
    /// HT SMPS action.
    Smps(Smps),
    /// VHT Operating Mode Notification.
    Vht(Vht),
    /// HE OM Control carried by qualified A-Control transport.
    He(He),
}

impl Notification {
    /// Decode an already admitted plaintext HT/VHT action body.
    /// # Errors
    /// Wrong action, truncated fixed fields or reserved SMPS encoding.
    pub fn action(body: &[u8]) -> Result<Self> {
        match *body.first_chunk::<3>().ok_or(Error::Invalid)? {
            [HT_CATEGORY, HT_ACTION, value] => Ok(Self::Smps(match value {
                0 => Smps::Off,
                1 => Smps::Static,
                3 => Smps::Dynamic,
                _ => return Err(Error::Invalid),
            })),
            [VHT_CATEGORY, VHT_ACTION, value] => Ok(Self::Vht(Vht::decode(value)?)),
            _ => Err(Error::Invalid),
        }
    }

    /// Encode the fixed action body for the original management owner.
    /// # Errors
    /// HE requires A-Control, or width is unsupported.
    pub fn action_body(self) -> Result<[u8; 3]> {
        match self {
            Self::Smps(mode) => Ok([
                HT_CATEGORY,
                HT_ACTION,
                match mode {
                    Smps::Off => 0,
                    Smps::Static => 1,
                    Smps::Dynamic => 3,
                },
            ]),
            Self::Vht(mode) => Ok([VHT_CATEGORY, VHT_ACTION, mode.encode()?]),
            Self::He(_) => Err(Error::Unsupported),
        }
    }
}
