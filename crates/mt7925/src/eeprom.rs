// SPDX-License-Identifier: GPL-2.0-only
//! Read-only board inventory and firmware EEPROM-source selection.
//!
//! The buffer-mode command selects eFuse as the source; it does not burn fuses.

use crate::{
    mcu::{Command, Operation},
    tlv,
};

/// Query one aligned EEPROM block.
pub const READ: Command = Command::Unified {
    id: 0x2d,
    operation: Operation::Query,
};
/// Solicited eFuse read event (physical MT7925 firmware event 0x48).
pub const READ_EVENT: u8 = 0x48;
/// The eFuse read response uses tag 2, distinct from request tag 1.
const READ_RESPONSE_TAG: u16 = 2;
/// Configure the firmware's EEPROM source.
pub const SELECT: Command = Command::Unified {
    id: 0x2d,
    operation: Operation::Set,
};
/// Select the complete existing eFuse image without uploading or writing data.
pub const SELECT_REQUEST: [u8; 12] = [0, 0, 0, 0, 2, 0, 8, 0, 0, 1, 0, 0];
/// Byte containing the hardware encapsulation selector.
pub const HARDWARE_TYPE: u32 = 0xa71;
/// EEPROM read granularity.
pub const BLOCK_BYTES: u32 = 16;

/// Board encapsulation selector from the EEPROM hardware-type byte.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Encapsulation(u8);

impl Encapsulation {
    /// Decode the low two bits of the hardware-type byte.
    #[must_use = "use the validated protocol value"]
    pub const fn from_hardware_type(byte: u8) -> Self {
        Self(byte & 3)
    }
    /// Return the exact selector.
    #[must_use = "use the validated protocol value"]
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// Encode the read request for the block containing an arbitrary byte offset.
#[must_use = "use the validated protocol value"]
pub const fn read_request(offset: u32) -> [u8; 32] {
    let a = (offset & !(BLOCK_BYTES - 1)).to_le_bytes();
    [
        0, 0, 0, 0, 1, 0, 28, 0, a[0], a[1], a[2], a[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0,
    ]
}

/// A validated block, bound to its returned address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Block {
    address: u32,
    data: [u8; 16],
    /// Raw firmware metadata (version, validity, size, magic, type).
    pub metadata: [u32; 5],
}

/// EEPROM response failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Wrong or truncated response.
    Geometry,
    /// Returned address is not the requested block.
    Address,
    /// Firmware marked the block invalid.
    Invalid,
}

impl Block {
    /// Validate the complete EEPROM event, including its identity.
    ///
    /// # Errors
    /// Wrong tag/address, invalid block, or malformed extent.
    pub fn parse(bytes: &[u8], offset: u32) -> Result<Self, Error> {
        let (record, rest) =
            tlv::split(bytes.get(4..).ok_or(Error::Geometry)?).map_err(|_| Error::Geometry)?;
        if record.tag != READ_RESPONSE_TAG || !rest.is_empty() {
            return Err(Error::Geometry);
        }
        let b = record.body.first_chunk::<72>().ok_or(Error::Geometry)?;
        let word = |at| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        let address = word(4);
        if address != offset & !(BLOCK_BYTES - 1) {
            return Err(Error::Address);
        }
        if word(8) == 0 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            address,
            data: b[40..56].try_into().map_err(|_| Error::Geometry)?,
            metadata: [word(0), word(8), word(12), word(16), word(20)],
        })
    }

    /// Retrieve a byte only if it lies in this exact block.
    #[must_use = "use the validated protocol value"]
    pub fn byte(self, offset: u32) -> Option<u8> {
        let index = usize::try_from(offset.checked_sub(self.address)?).ok()?;
        self.data.get(index).copied()
    }
}
