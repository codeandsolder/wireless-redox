// SPDX-License-Identifier: GPL-2.0-only
//! Native radiotap header encoding, independent of packet storage.
//!
//! Field alignment is relative to the header start, not the output pointer.
//! Unknown fields are absent. EHT and U-SIG use the radiotap TLV namespace.

/// Failure to fit a complete radiotap header in caller storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Extent;

/// IEEE radiotap FLAGS: capture contains the original FCS.
pub const FCS: u8 = 0x10;
/// IEEE radiotap FLAGS: receiver reported a failed FCS.
pub const BAD_FCS: u8 = 0x40;
/// IEEE radiotap FLAGS: short CCK preamble.
pub const SHORT_PREAMBLE: u8 = 2;

/// Frequency and modulation flags in the legacy channel field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Channel {
    /// Center frequency in MHz.
    pub mhz: u16,
    /// Original radiotap channel flags.
    pub flags: u16,
}

/// A-MPDU status with caller-established PPDU identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ampdu {
    /// Host-defined aggregate reference.
    pub reference: u32,
    /// Qualified delimiter and last-subframe flags.
    pub flags: u16,
    /// Delimiter CRC, if its known flag is set.
    pub crc: u8,
}

/// EHT information encoded in TLV type 34.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Eht<'a> {
    /// Known common fields.
    pub known: u32,
    /// Original nine radiotap EHT data words.
    pub data: [u32; 9],
    /// Variable-length user information; each word has its own known bits.
    pub users: &'a [u32],
}

/// Mutually exclusive PHY encodings, in wire representation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Phy<'a> {
    /// PHY encoding not known.
    #[default]
    Unknown,
    /// Legacy rate, in 500 kbit/s units.
    Legacy(u8),
    /// HT MCS: known, flags and MCS index bytes.
    Ht([u8; 3]),
    /// VHT: known flags, flags, bandwidth, four MCS/NSS bytes and coding.
    Vht {
        /// Known bitmask.
        known: u16,
        /// VHT flags.
        flags: u8,
        /// Encoded VHT bandwidth.
        bandwidth: u8,
        /// MCS/NSS for each user.
        mcs_nss: [u8; 4],
        /// LDPC coding bitmap.
        coding: u8,
        /// Group ID.
        group: u8,
        /// Partial AID.
        aid: u16,
    },
    /// Six HE data words and optional six HE-MU words.
    He {
        /// HE data.
        data: [u16; 6],
        /// HE-MU flags and channel RU allocation bytes, in wire order.
        mu: Option<[u8; 12]>,
    },
    /// Independent EHT and U-SIG fields.
    Eht {
        /// U-SIG common, value and mask.
        usig: Option<[u32; 3]>,
        /// EHT common and per-user information.
        eht: Option<Eht<'a>>,
    },
}

/// Metadata for a single captured frame; every field is independently optional.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Fields<'a> {
    /// TSFT in microseconds at the start of the MPDU.
    pub tsft: Option<u64>,
    /// Capture flags, if their semantics are established.
    pub flags: Option<u8>,
    /// Channel information.
    pub channel: Option<Channel>,
    /// Signal in calibrated dBm, not an arbitrary RSSI code.
    pub signal_dbm: Option<i8>,
    /// A-MPDU status.
    pub ampdu: Option<Ampdu>,
    /// PHY representation.
    pub phy: Phy<'a>,
}

struct Writer<'a> {
    bytes: &'a mut [u8],
    pos: usize,
    present: u32,
}

impl Writer<'_> {
    fn reserve(&mut self, alignment: usize, length: usize) -> Result<&mut [u8], Extent> {
        let start = self.pos.next_multiple_of(alignment);
        let end = start.checked_add(length).ok_or(Extent)?;
        let padding = start - self.pos;
        let region = self.bytes.get_mut(self.pos..end).ok_or(Extent)?;
        region.fill(0);
        self.pos = end;
        Ok(&mut region[padding..])
    }

    fn field(&mut self, bit: u8, alignment: usize, value: &[u8]) -> Result<(), Extent> {
        self.reserve(alignment, value.len())?.copy_from_slice(value);
        self.present |= 1 << bit;
        Ok(())
    }

    fn tlv(
        &mut self,
        kind: u16,
        count: usize,
        words: impl Iterator<Item = u32>,
    ) -> Result<(), Extent> {
        let length = count.checked_mul(4).ok_or(Extent)?;
        let wire_length = u16::try_from(length).map_err(|_| Extent)?;
        let dst = self.reserve(4, length.checked_add(4).ok_or(Extent)?)?;
        dst[..2].copy_from_slice(&kind.to_le_bytes());
        dst[2..4].copy_from_slice(&wire_length.to_le_bytes());
        for (out, word) in dst[4..].as_chunks_mut::<4>().0.iter_mut().zip(words) {
            out.copy_from_slice(&word.to_le_bytes());
        }
        self.present |= 1 << 28;
        Ok(())
    }

    fn phy(&mut self, phy: Phy<'_>) -> Result<(), Extent> {
        match phy {
            Phy::Ht(value) => self.field(19, 1, &value),
            Phy::Vht {
                known,
                flags,
                bandwidth,
                mcs_nss,
                coding,
                group,
                aid,
            } => {
                let mut bytes = [0; 12];
                bytes[..2].copy_from_slice(&known.to_le_bytes());
                bytes[2] = flags;
                bytes[3] = bandwidth;
                bytes[4..8].copy_from_slice(&mcs_nss);
                bytes[8] = coding;
                bytes[9] = group;
                bytes[10..].copy_from_slice(&aid.to_le_bytes());
                self.field(21, 2, &bytes)
            }
            Phy::He { data, mu } => {
                let mut bytes = [0; 12];
                for (out, word) in bytes.as_chunks_mut::<2>().0.iter_mut().zip(data) {
                    out.copy_from_slice(&word.to_le_bytes());
                }
                self.field(23, 2, &bytes)?;
                if let Some(mu) = mu {
                    self.field(24, 2, &mu)?;
                }
                Ok(())
            }
            Phy::Eht { usig, eht } => {
                if let Some(usig) = usig {
                    self.tlv(33, usig.len(), usig.into_iter())?;
                }
                if let Some(eht) = eht {
                    // The fixed prefix and arbitrarily many users are written
                    // directly without requiring an intermediate allocation.
                    let count = eht.users.len().checked_add(10).ok_or(Extent)?;
                    let words = core::iter::once(eht.known)
                        .chain(eht.data)
                        .chain(eht.users.iter().copied());
                    self.tlv(34, count, words)?;
                }
                Ok(())
            }
            Phy::Unknown | Phy::Legacy(_) => Ok(()),
        }
    }
}

impl Fields<'_> {
    /// Encode a complete radiotap prefix in caller storage.
    ///
    /// The packet body is independent of this buffer. On failure the
    /// destination may contain an incomplete prefix and must not be sent.
    ///
    /// # Errors
    /// The output or radiotap 16-bit length cannot hold the full prefix.
    pub fn encode(self, output: &mut [u8]) -> Result<&[u8], Extent> {
        let mut writer = Writer {
            bytes: output,
            pos: 0,
            present: 0,
        };
        writer.reserve(1, 8)?;
        if let Some(tsft) = self.tsft {
            writer.field(0, 8, &tsft.to_le_bytes())?;
        }
        if let Some(flags) = self.flags {
            writer.field(1, 1, &[flags])?;
        }
        if let Phy::Legacy(rate) = self.phy {
            writer.field(2, 1, &[rate])?;
        }
        if let Some(channel) = self.channel {
            let [a, b] = channel.mhz.to_le_bytes();
            let [c, d] = channel.flags.to_le_bytes();
            writer.field(3, 2, &[a, b, c, d])?;
        }
        if let Some(signal) = self.signal_dbm {
            writer.field(5, 1, &signal.to_le_bytes())?;
        }
        // MCS precedes the aggregate field; all other PHY encodings follow it.
        if let Phy::Ht(_) = self.phy {
            writer.phy(self.phy)?;
        }
        if let Some(ampdu) = self.ampdu {
            let mut value = [0; 8];
            value[..4].copy_from_slice(&ampdu.reference.to_le_bytes());
            value[4..6].copy_from_slice(&ampdu.flags.to_le_bytes());
            value[6] = ampdu.crc;
            writer.field(20, 4, &value)?;
        }
        if !matches!(self.phy, Phy::Ht(_)) {
            writer.phy(self.phy)?;
        }
        let length = u16::try_from(writer.pos).map_err(|_| Extent)?;
        writer.bytes[2..4].copy_from_slice(&length.to_le_bytes());
        writer.bytes[4..8].copy_from_slice(&writer.present.to_le_bytes());
        Ok(&writer.bytes[..writer.pos])
    }
}
