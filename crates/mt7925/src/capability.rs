// SPDX-License-Identifier: GPL-2.0-only
//! NIC capability response (counted, inclusive 16-bit firmware TLVs).

use crate::{
    mcu::{Command, Operation},
    tlv,
};

/// Query the NIC inventory using the firmware's chip-configuration dialect.
pub const COMMAND: Command = Command::Unified {
    id: 0x0e,
    operation: Operation::Set,
};
/// Exact NIC capability request.
pub const REQUEST: [u8; 8] = [0, 0, 0, 0, 3, 0, 4, 0];
/// Solicited NIC capability event.
pub const EVENT: u8 = 0x43;

/// Physical radio inventory, not a regulatory authorization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Phy {
    /// HT capability byte.
    pub ht: u8,
    /// VHT capability byte.
    pub vht: u8,
    /// Firmware's legacy 5 GHz capability byte.
    pub legacy_5ghz: u8,
    /// Firmware bandwidth enumeration.
    pub max_bw: u8,
    nss: u8,
    /// Concurrent-band configuration.
    pub dbdc: u8,
    /// Raw LDPC and STBC flags (TX LDPC, RX LDPC, TX STBC, RX STBC).
    pub coding: [u8; 4],
    /// Hardware RF path mask.
    pub hw_path: u8,
    /// Optional HE capability byte.
    pub he: Option<u8>,
    /// Optional EHT capability byte.
    pub eht: Option<u8>,
}

impl Phy {
    fn parse(body: &[u8]) -> Result<Self, Error> {
        let b = body.first_chunk::<11>().ok_or(Error::Geometry)?;
        if !(1..=8).contains(&b[4]) {
            return Err(Error::Streams(b[4]));
        }
        Ok(Self {
            ht: b[0],
            vht: b[1],
            legacy_5ghz: b[2],
            max_bw: b[3],
            nss: b[4],
            dbdc: b[5],
            coding: [b[6], b[7], b[8], b[9]],
            hw_path: b[10],
            he: body.get(11).copied(),
            eht: body.get(12).copied(),
        })
    }

    /// Number of reported spatial streams.
    #[must_use = "use the validated protocol value"]
    pub const fn nss(self) -> u8 {
        self.nss
    }

    /// The original optional capability byte must explicitly enable HE.
    #[must_use = "do not infer HE from the chip name"]
    pub const fn supports_he(self) -> bool {
        matches!(self.he, Some(flags) if flags & 1 != 0)
    }

    /// Bidirectional LDPC, required for wide HE and EHT payloads.
    #[must_use = "bound wide PHY operation to the actual FEC inventory"]
    pub const fn ldpc(self) -> bool {
        self.coding[0] & 1 != 0 && self.coding[1] & 1 != 0
    }

    /// EHT additionally requires explicit EHT support, HE and LDPC.
    #[must_use = "do not infer EHT from the chip name"]
    pub const fn supports_eht(self) -> bool {
        self.supports_he() && self.ldpc() && matches!(self.eht, Some(flags) if flags & 1 != 0)
    }

    /// Mask of the reported spatial streams.
    #[must_use = "use the validated protocol value"]
    pub const fn antenna_mask(self) -> u8 {
        u8::MAX >> (8_u8.saturating_sub(self.nss))
    }
}

/// Enhanced multi-link capabilities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Eml {
    /// Raw EML capability field.
    pub flags: u16,
    /// Firmware limit on the third hybrid-MLO link's band.
    pub third_link_band_limit: u8,
}

/// Location-engine inventory (NIC capability tag 0x0c).
///
/// This is a hardware capability, not a host RTT/PMSR operation contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Location {
    /// Raw time-of-arrival estimation support byte.
    pub toa_estimation: u8,
    /// Uninterpreted remainder of the four-byte location record.
    pub reserved: [u8; 3],
}

impl Location {
    /// True only when the firmware explicitly reports TOA estimation support.
    #[must_use = "do not infer host ranging support from location hardware"]
    pub const fn supports_toa_estimation(self) -> bool {
        self.toa_estimation == 1
    }
}

/// Parsed firmware inventory. Missing optional capabilities remain unknown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capabilities {
    /// Required PHY inventory.
    pub phy: Phy,
    /// Firmware MAC address, if provided.
    pub mac: Option<[u8; 6]>,
    /// Dedicated 6 GHz capability TLV, if present.
    pub six_ghz: Option<bool>,
    /// Raw chip capability bits.
    pub chip: Option<u64>,
    /// Optional enhanced multi-link inventory.
    pub eml: Option<Eml>,
    /// Location-engine inventory, independently of any host ranging interface.
    pub location: Option<Location>,
}

/// Malformed or ambiguous inventory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Truncated record or inconsistent record count.
    Geometry,
    /// Required PHY record absent.
    MissingPhy,
    /// Duplicate recognized tag.
    Duplicate(u16),
    /// Unsupported spatial stream count.
    Streams(u8),
}

fn replace<T>(slot: &mut Option<T>, value: T, tag: u16) -> Result<(), Error> {
    if slot.replace(value).is_some() {
        Err(Error::Duplicate(tag))
    } else {
        Ok(())
    }
}

impl Capabilities {
    /// Decode the complete counted stream before publishing any inventory.
    ///
    /// # Errors
    /// Malformed, duplicate, or missing required records.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let header = bytes.first_chunk::<4>().ok_or(Error::Geometry)?;
        let count = u16::from_le_bytes([header[0], header[1]]);
        let mut rest = &bytes[4..];
        let (mut phy, mut mac, mut six_ghz, mut chip, mut eml, mut location) =
            (None, None, None, None, None, None);
        for _ in 0..count {
            let (record, next) = tlv::split(rest).map_err(|_| Error::Geometry)?;
            rest = next;
            let body = record.body;
            let tag = record.tag;
            match tag {
                7 => replace(
                    &mut mac,
                    *body.first_chunk::<6>().ok_or(Error::Geometry)?,
                    tag,
                )?,
                8 => replace(&mut phy, Phy::parse(body)?, tag)?,
                0x0c => {
                    let &[toa_estimation, r0, r1, r2] =
                        <&[u8; 4]>::try_from(body).map_err(|_| Error::Geometry)?;
                    replace(
                        &mut location,
                        Location {
                            toa_estimation,
                            reserved: [r0, r1, r2],
                        },
                        tag,
                    )?;
                }
                24 => replace(
                    &mut six_ghz,
                    *body.first().ok_or(Error::Geometry)? != 0,
                    tag,
                )?,
                0x20 => replace(
                    &mut chip,
                    u64::from_le_bytes(*body.first_chunk::<8>().ok_or(Error::Geometry)?),
                    tag,
                )?,
                0x22 => {
                    let b = body.first_chunk::<6>().ok_or(Error::Geometry)?;
                    replace(
                        &mut eml,
                        Eml {
                            flags: u16::from_le_bytes([b[4], b[5]]),
                            third_link_band_limit: b[3],
                        },
                        tag,
                    )?;
                }
                _ => {}
            }
        }
        if !rest.is_empty() {
            return Err(Error::Geometry);
        }
        Ok(Self {
            phy: phy.ok_or(Error::MissingPhy)?,
            mac,
            six_ghz,
            chip,
            eml,
            location,
        })
    }

    /// Whether the reported hardware can support the band (not permission to transmit).
    #[must_use = "use the validated protocol value"]
    pub const fn supports_band(self, band: wireless_ieee80211::channel::Band) -> bool {
        use wireless_ieee80211::channel::Band;
        match band {
            Band::Ghz2 => self.phy.hw_path & 1 != 0,
            Band::Ghz5 => self.phy.hw_path & 2 != 0,
            Band::Ghz6 => matches!(self.six_ghz, Some(true)),
            _ => false,
        }
    }

    /// Usable firmware-provided unicast address.
    #[must_use = "use the validated protocol value"]
    pub fn unicast_mac(self) -> Option<[u8; 6]> {
        self.mac
            .filter(|mac| mac[0] & 1 == 0 && mac.iter().any(|&byte| byte != 0))
    }

    /// Firmware regulatory database support.
    #[must_use = "use the validated protocol value"]
    pub const fn firmware_regulatory(self) -> bool {
        matches!(self.chip, Some(flags) if flags & (1 << 5) != 0)
    }
}
