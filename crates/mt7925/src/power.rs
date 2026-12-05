// SPDX-License-Identifier: GPL-2.0-only
//! Connac3 per-rate SKU power table layout and bounded firmware batches.
//!
//! The reference uses signed half-dBm values. Regulatory admission is
//! independent of the SKU table: a low power value does not enable a channel.

use wireless_ieee80211::channel::Band;

use crate::clc::Country;

/// Number of signed rate power slots in one firmware SKU.
pub const SKU_LEN: usize = 449;
/// Channel number followed by the complete rate inventory.
pub const RECORD_LEN: usize = SKU_LEN + 1;
/// Reference firmware command header length.
pub const HEADER_LEN: usize = 52;
/// Maximum number of records in one reference-compatible batch.
pub const BATCH_SIZE: usize = 3;
/// Maximum complete batch extent.
pub const MAX_BATCH: usize = HEADER_LEN + BATCH_SIZE * RECORD_LEN;

/// Firmware power-table channel inventory, including bonded centers.
pub const CHANNELS_2GHZ: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14];
/// Firmware 5 GHz power-table channel inventory.
pub const CHANNELS_5GHZ: &[u8] = &[
    36, 38, 40, 42, 44, 46, 48, 50, 52, 54, 56, 58, 60, 62, 64, 100, 102, 104, 106, 108, 110, 112,
    114, 116, 118, 120, 122, 124, 126, 128, 132, 134, 136, 138, 140, 142, 144, 149, 151, 153, 155,
    157, 159, 161, 165, 167,
];
/// Firmware 6 GHz power-table channel inventory.
pub const CHANNELS_6GHZ: &[u8] = &[
    1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23, 25, 27, 29, 33, 35, 37, 39, 41, 43, 45, 47, 49, 51,
    53, 55, 57, 59, 61, 65, 67, 69, 71, 73, 75, 77, 79, 81, 83, 85, 87, 89, 91, 93, 97, 99, 101,
    103, 105, 107, 109, 111, 113, 115, 117, 119, 121, 123, 125, 129, 131, 133, 135, 137, 139, 141,
    143, 145, 147, 149, 151, 153, 155, 157, 161, 163, 165, 167, 169, 171, 173, 175, 177, 179, 181,
    183, 185, 187, 189, 193, 195, 197, 199, 201, 203, 205, 207, 209, 211, 213, 215, 217, 219, 221,
    225, 227, 229, 233,
];

/// Select the exact reference power-table inventory for a supported band.
#[must_use = "use the complete firmware inventory, not only enabled primaries"]
pub const fn channels(band: Band) -> &'static [u8] {
    match band {
        Band::Ghz2 => CHANNELS_2GHZ,
        Band::Ghz5 => CHANNELS_5GHZ,
        Band::Ghz6 => CHANNELS_6GHZ,
        _ => &[],
    }
}

/// Board/host rate limits before packing. Units are signed half-dBm.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rates {
    /// Four CCK rates.
    pub cck: [i8; 4],
    /// Eight OFDM rates.
    pub ofdm: [i8; 8],
    /// Four bandwidth-specific HT/VHT MCS maps.
    pub mcs: [[i8; 10]; 4],
    /// Seven HE resource-unit maps.
    pub he: [[i8; 12]; 7],
    /// Sixteen EHT resource-unit/bandwidth maps.
    pub eht: [[i8; 16]; 16],
}

impl Rates {
    /// A uniform conducted-power ceiling across all rates.
    #[must_use = "retain limits for every modulation"]
    pub const fn uniform(limit: i8) -> Self {
        Self {
            cck: [limit; 4],
            ofdm: [limit; 8],
            mcs: [[limit; 10]; 4],
            he: [[limit; 12]; 7],
            eht: [[limit; 16]; 16],
        }
    }

    // One layout for both direct encoding and intersecting the regulatory
    // ceiling. Unused slots implicitly retain the caller's current value.
    fn segments(&self, band: Band, mut visit: impl FnMut(usize, &[i8])) {
        if band == Band::Ghz2 {
            visit(0, &self.cck);
        }
        visit(4, &self.ofdm);
        let mut offset = 44;
        for row in &self.mcs[..2] {
            visit(offset, &row[..8]);
            offset += 8;
        }
        visit(offset, &self.mcs[0][..1]);
        offset += 1;
        for row in &self.mcs {
            visit(offset, row);
            offset += 12;
        }
        for row in &self.he {
            visit(offset, row);
            offset += 12;
        }
        for row in &self.eht {
            visit(offset, row);
            offset += 16;
        }
    }

    /// Exact reference rate layout including its 127-filled unused slots.
    #[must_use = "submit the packed firmware rate inventory"]
    pub fn encode(&self, band: Band) -> [i8; SKU_LEN] {
        let mut out = [127; SKU_LEN];
        self.segments(band, |offset, rates| {
            out[offset..offset + rates.len()].copy_from_slice(rates);
        });
        out
    }

    /// Intersect an existing SKU ceiling directly with these rate limits.
    /// Clamp host rates to the firmware's usable signed range, preserving
    /// tighter existing limits and leaving unused slots unchanged.
    pub fn restrict(&self, band: Band, limits: &mut [i8; SKU_LEN]) {
        self.segments(band, |offset, rates| {
            for (limit, &rate) in limits[offset..offset + rates.len()].iter_mut().zip(rates) {
                *limit = (*limit).min(rate.max(-127));
            }
        });
    }
}

/// A qualified PSD ceiling in conducted half-dBm/MHz. Per-rate
/// spreading is credited only from the actual board/PHY envelope;
/// an unqualified rate or unknown SKU slot receives no spreading credit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Density<'a> {
    limit: i16,
    spreading: Option<&'a Rates>,
}

impl<'a> Density<'a> {
    /// Construct a representable density bound. Spreading values are
    /// nonnegative half-dB, bounded by the maximum 320 MHz nominal gain
    /// (50 half-dB). This is validation, not a spectral measurement.
    #[must_use = "do not invent power below the firmware's usable range"]
    pub fn new(limit: i16, spreading: Option<&'a Rates>) -> Option<Self> {
        if limit < -127 {
            return None;
        }
        if let Some(spreading) = spreading {
            let mut valid = true;
            spreading.segments(Band::Ghz2, |_, rates| {
                valid &= rates.iter().all(|gain| (0..=50).contains(gain));
            });
            if !valid {
                return None;
            }
        }
        Some(Self { limit, spreading })
    }

    /// Intersect every SKU slot with this density and the rate-specific
    /// qualified envelope. Unused/unknown slots use the scalar bound.
    pub fn restrict(self, band: Band, limits: &mut [i8; SKU_LEN]) {
        let bound = |gain: i8| {
            let limit = self.limit.saturating_add(i16::from(gain)).min(126);
            // new() validates the lower bound and nonnegative gains.
            i8::try_from(limit).unwrap_or(-127)
        };
        let mut cursor = 0;
        if let Some(spreading) = self.spreading {
            spreading.segments(band, |offset, gains| {
                for limit in &mut limits[cursor..offset] {
                    *limit = (*limit).min(bound(0));
                }
                for (limit, gain) in limits[offset..offset + gains.len()].iter_mut().zip(gains) {
                    *limit = (*limit).min(bound(*gain));
                }
                cursor = offset + gains.len();
            });
        }
        for limit in &mut limits[cursor..] {
            *limit = (*limit).min(bound(0));
        }
    }
}

/// One firmware power-table record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Record {
    /// Channel number (including a bonded center, where applicable).
    pub channel: u8,
    /// Packed signed half-dBm rate ceilings.
    pub limits: [i8; SKU_LEN],
}

/// Invalid power-table request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Unsupported band, empty/oversized batch or invalid inventory order.
    Geometry,
    /// Destination does not contain the complete request.
    Output,
}

/// Encode a contiguous range of the exact band inventory. Last-message
/// is derived from the range, not from caller-supplied flags.
///
/// # Errors
/// Invalid batch extent, wrong channel sequence, or insufficient output.
pub fn batch(
    country: Country,
    band: Band,
    offset: usize,
    records: &[Record],
    output: &mut [u8],
) -> Result<usize, Error> {
    let list = channels(band);
    let count = records.len();
    let end = offset.checked_add(count).ok_or(Error::Geometry)?;
    if count == 0
        || count > BATCH_SIZE
        || list.get(offset..end).is_none_or(|slice| {
            !slice
                .iter()
                .copied()
                .eq(records.iter().map(|record| record.channel))
        })
    {
        return Err(Error::Geometry);
    }
    let len = HEADER_LEN + count * RECORD_LEN;
    let out = output.get_mut(..len).ok_or(Error::Output)?;
    out[..HEADER_LEN].fill(0);
    out[4..6].copy_from_slice(&1u16.to_le_bytes());
    out[6..8].copy_from_slice(
        &u16::try_from(len - 4)
            .map_err(|_| Error::Geometry)?
            .to_le_bytes(),
    );
    out[12] = u8::try_from(count).map_err(|_| Error::Geometry)?;
    out[13] = match band {
        Band::Ghz2 => 1,
        Band::Ghz5 => 2,
        Band::Ghz6 => 3,
        _ => return Err(Error::Geometry),
    };
    out[14] = u8::from(end == list.len());
    out[16..18].copy_from_slice(&country.bytes());
    for (record, bytes) in records
        .iter()
        .zip(out[HEADER_LEN..].as_chunks_mut::<RECORD_LEN>().0)
    {
        bytes[0] = record.channel;
        for (byte, limit) in bytes[1..].iter_mut().zip(record.limits) {
            *byte = limit.to_le_bytes()[0];
        }
    }
    Ok(len)
}
