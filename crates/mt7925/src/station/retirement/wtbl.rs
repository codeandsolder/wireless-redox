// SPDX-License-Identifier: GPL-2.0-only
//! Physical LMAC/UMAC station-table cleanup for the qualified Wyse image.
//! These are observations of table state, not RX/TXS producer fences.

use super::{Layout, Observation, recovery_fault};
use crate::{
    firmware,
    mcu::RegisterQuery,
    status::Station,
    transport::{self, Link, SessionTransport},
};

const LMAC_BANK: u32 = 0x820d_4370;
const LMAC_CLEAR: u32 = 0x820d_4374;
const LMAC_UPDATE: u32 = 0x820d_4380;
const UMAC_BANK: u32 = 0x820c_4104;
const BANKS: [u32; 2] = [LMAC_BANK, UMAC_BANK];
const CONTROLS: [u32; 4] = [LMAC_BANK, UMAC_BANK, LMAC_CLEAR, LMAC_UPDATE];
const LMAC_BASE: u32 = 0x820d_8000;
const UMAC_BASE: u32 = 0x820c_6000;
const UPDATE_BUSY: u32 = 1 << 31;

// ROM clears DW0/1 through the station deletion owner, DW2--9
// directly (DW5 has a readback mask), and DW29--33 via indirect
// operations. Read-only hardware fields in DW7 and DW33 retain the
// observed inactive defaults even after a successful zero write.
// UMAC DW6/DW7 contain key *references*, never key-table bytes.
const LMAC_FIELDS: [(u32, u32, u32); 15] = [
    (0, u32::MAX, 0),
    (1, u32::MAX, 0),
    (2, u32::MAX, 0),
    (3, u32::MAX, 0),
    (4, u32::MAX, 0),
    (5, 0x0009_ffff, 0),
    (6, u32::MAX, 0),
    (7, u32::MAX, u32::MAX),
    (8, u32::MAX, 0),
    (9, u32::MAX, 0),
    (29, u32::MAX, 0),
    (30, u32::MAX, 0),
    (31, u32::MAX, 0),
    (32, u32::MAX, 0),
    (33, u32::MAX, 0x0000_7eff),
];
const UMAC_FIELDS: [(u32, u32, u32); 2] =
    [(6, 0x0000_1fff, 0x0000_1fff), (7, 0x1fff_1fff, 0x1fff_1fff)];
const FIELD_COUNT: usize = LMAC_FIELDS.len() + UMAC_FIELDS.len();
const SAMPLE_COUNT: usize = 2 * CONTROLS.len() + FIELD_COUNT;

/// Exact station-table observation authority. The caller retains the
/// original removal operation and serializes firmware command ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Wtbl {
    station: Station,
    register_dispatch: u32,
}

impl Layout {
    /// Select the physical station-table observer for the original WCID.
    #[must_use = "retain the original station incarnation"]
    pub fn wtbl(self, station: Station) -> Option<Wtbl> {
        (usize::from(station.wlan) < crate::status::STATION_COUNT).then_some(Wtbl {
            station,
            register_dispatch: self.register_dispatch,
        })
    }
}

impl Wtbl {
    /// The original firmware and hardware owner.
    #[must_use = "check the original station identity"]
    pub const fn station(self) -> Station {
        self.station
    }

    const REQUEST_BYTES: usize = 4 + SAMPLE_COUNT * 12;

    /// Validate the live register query dispatcher and recovery state.
    /// The caller brackets this with the latched host recovery check.
    ///
    /// # Errors
    /// The physical register transaction failed.
    pub fn guard<E>(self, mut read: impl FnMut(u32) -> Result<u32, E>) -> Result<Observation, E> {
        if let Some(fault) = firmware::observe_recovery(&mut read)? {
            return Ok(recovery_fault(fault));
        }
        let dispatch = [
            read(self.register_dispatch)?,
            read(self.register_dispatch + 4)?,
        ];
        if dispatch.contains(&u32::MAX) {
            return Ok(Observation::Unavailable);
        }
        if dispatch != [0x0d, 0xe002_f768] {
            return Ok(Observation::LayoutMismatch);
        }
        if let Some(fault) = firmware::observe_recovery(&mut read)? {
            return Ok(recovery_fault(fault));
        }
        Ok(Observation::Clean)
    }

    fn addresses(self) -> [u32; SAMPLE_COUNT] {
        let mut addresses = [0; SAMPLE_COUNT];
        addresses[..CONTROLS.len()].copy_from_slice(&CONTROLS);
        let lmac = LMAC_BASE + u32::from(self.station.wlan) * 256;
        let umac = UMAC_BASE + u32::from(self.station.wlan) * 64;
        for (address, (field, _, _)) in addresses[CONTROLS.len()..].iter_mut().zip(LMAC_FIELDS) {
            *address = lmac + 4 * field;
        }
        for (address, (field, _, _)) in addresses[CONTROLS.len() + LMAC_FIELDS.len()..]
            .iter_mut()
            .zip(UMAC_FIELDS)
        {
            *address = umac + 4 * field;
        }
        addresses[CONTROLS.len() + FIELD_COUNT..].copy_from_slice(&CONTROLS);
        addresses
    }

    /// Observe the exact peer's hardware-table cleanup via firmware-mediated
    /// reads. In particular, an inaccessible all-zero window is not clean.
    /// First establish the station bank, then bracket the complete table
    /// read with both selectors and clear/update controls in one command.
    /// The adapter holds the same exclusive firmware command owner across
    /// both reads. No selector is changed and no key-table read is requested.
    ///
    /// # Errors
    /// Encoding or transport failure; the caller must retain the old owner.
    #[inline(never)]
    pub fn observe<L: Link>(
        self,
        transport: &mut SessionTransport<'_, L>,
    ) -> Result<Observation, transport::Error<L::Error>> {
        if transport.epoch() != self.station.epoch {
            return Err(transport::Error::Session(crate::session::Error::WrongEpoch));
        }
        let mut storage = [0; Self::REQUEST_BYTES];
        let query = RegisterQuery::encode(&BANKS, &mut storage).map_err(transport::Error::Wire)?;
        let mut banks = [0; BANKS.len()];
        for (value, received) in banks
            .iter_mut()
            .zip(transport.read_registers(query)?.iter())
        {
            *value = received;
        }
        if banks.contains(&u32::MAX) {
            return Ok(Observation::Unavailable);
        }
        if banks != [0, 0] {
            return Ok(Observation::Pending);
        }
        let mut values = [0; SAMPLE_COUNT];
        let query = RegisterQuery::encode(&self.addresses(), &mut storage)
            .map_err(transport::Error::Wire)?;
        for (value, received) in values
            .iter_mut()
            .zip(transport.read_registers(query)?.iter())
        {
            *value = received;
        }
        let (before, tail) = values.split_at(CONTROLS.len());
        let (fields, after) = tail.split_at(FIELD_COUNT);
        if before.contains(&u32::MAX) || after.contains(&u32::MAX) {
            return Ok(Observation::Unavailable);
        }
        let controls_clean = |control: &[u32]| {
            control[0] == 0
                && control[1] == 0
                && control[2] & !0x0fff == 0
                && control[3] & UPDATE_BUSY == 0
        };
        let fields_clean = fields
            .iter()
            .copied()
            .zip(LMAC_FIELDS.into_iter().chain(UMAC_FIELDS))
            .all(|(value, (_, mask, expected))| value & mask == expected);
        Ok(
            if controls_clean(before) && controls_clean(after) && fields_clean {
                Observation::Clean
            } else {
                Observation::Pending
            },
        )
    }
}
