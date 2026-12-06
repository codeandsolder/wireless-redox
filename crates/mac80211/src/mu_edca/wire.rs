// SPDX-License-Identifier: GPL-2.0-only
// Wire geometry: Linux backports 7.2 include/linux/ieee80211-he.h,
// ieee80211.h, net/mac80211/parse.c and mlme.c.
use super::{Error, Result};
use crate::tx_scheduler::Ac;
use core::num::NonZeroU8;
use wireless_ieee80211::element::{Element, ElementId};

/// HE MU EDCA extension element identifier.
pub const EXTENSION_ID: u8 = 38;
/// Exact payload length excluding the extension discriminator.
pub const PAYLOAD_LEN: usize = 13;
/// Complete element length including the two-byte TLV header.
pub const IE_LEN: usize = PAYLOAD_LEN + 3;
const WIRE_ORDER: [Ac; 4] = [Ac::BestEffort, Ac::Background, Ac::Video, Ac::Voice];

/// One MU AC parameter record. AIFSN zero disables contention only;
/// the triggered service path remains available.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record {
    aifsn: u8,
    ecw_min: u8,
    ecw_max: u8,
    acm: bool,
    timer: NonZeroU8,
}

impl Record {
    /// Construct a valid HE MU AC record.
    ///
    /// # Errors
    /// Invalid AIFSN (1 or >15) or inverted/out-of-range CW exponents.
    pub const fn new(
        aifsn: u8,
        ecw_min: u8,
        ecw_max: u8,
        acm: bool,
        timer: NonZeroU8,
    ) -> Result<Self> {
        if aifsn == 1 || aifsn > 15 || ecw_min > ecw_max || ecw_max > 15 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            aifsn,
            ecw_min,
            ecw_max,
            acm,
            timer,
        })
    }

    /// Arbitration interframe space number, zero meaning no contention.
    #[must_use = "preserve the actual contention mode"]
    pub const fn aifsn(self) -> u8 {
        self.aifsn
    }
    /// Minimum contention window exponent.
    #[must_use = "use the qualified exponent"]
    pub const fn ecw_min(self) -> u8 {
        self.ecw_min
    }
    /// Maximum contention window exponent.
    #[must_use = "use the qualified exponent"]
    pub const fn ecw_max(self) -> u8 {
        self.ecw_max
    }
    /// Mandatory admission control field; not a new TSPEC permission.
    #[must_use = "preserve the advertised admission requirement"]
    pub const fn acm(self) -> bool {
        self.acm
    }
    /// Duration in units of eight TUs; zero is reserved in a present IE.
    #[must_use = "use the advertised timer units"]
    pub const fn timer(self) -> NonZeroU8 {
        self.timer
    }
    /// Duration in nanoseconds.
    #[must_use = "use the actual MU EDCA timer duration"]
    pub fn duration_ns(self) -> u64 {
        u64::from(self.timer.get()) * 8_192_000
    }
    /// `CWmin`, inclusive number of backoff slots.
    #[must_use = "program the actual contention window"]
    pub const fn cw_min(self) -> u16 {
        (1 << self.ecw_min) - 1
    }
    /// `CWmax`, inclusive number of backoff slots.
    #[must_use = "program the actual contention window"]
    pub const fn cw_max(self) -> u16 {
        (1 << self.ecw_max) - 1
    }
}

/// Atomic four-AC advertised table in shared scheduler AC order.
/// `QoS` Info's upper nibble is carried verbatim, not interpreted as
/// independent capabilities or admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Parameters {
    qos_info: u8,
    records: [Record; 4],
}

impl Parameters {
    /// Construct a checked table from already validated records.
    #[must_use = "use the complete advertised parameter table"]
    pub const fn new(qos_info: u8, records: [Record; 4]) -> Self {
        Self { qos_info, records }
    }
    /// Original complete `QoS` Info octet.
    #[must_use = "preserve the full QoS Info field"]
    pub const fn qos_info(self) -> u8 {
        self.qos_info
    }
    /// Four-bit update count, not a local generation or ordering proof.
    #[must_use = "use only as a wire update count"]
    pub const fn count(self) -> u8 {
        self.qos_info & 15
    }
    /// Record in shared scheduler AC order.
    #[must_use = "use the exact requested access category"]
    pub const fn record(self, ac: Ac) -> Record {
        self.records[ac.index()]
    }
    /// All four records in shared scheduler order.
    #[must_use = "preserve all access categories"]
    pub const fn records(self) -> [Record; 4] {
        self.records
    }
    /// Decode exactly the HE MU-EDCA payload.
    ///
    /// # Errors
    /// Wrong length, reserved ACI bit, misordered AC, reserved timer,
    /// or malformed contention parameters.
    pub fn decode(payload: &[u8]) -> Result<Self> {
        let [qos, records @ ..] = payload else {
            return Err(Error::Wire);
        };
        if records.len() != 12 {
            return Err(Error::Wire);
        }
        let mut table = [None; 4];
        for (index, (bytes, ac)) in records
            .as_chunks::<3>()
            .0
            .iter()
            .zip(WIRE_ORDER)
            .enumerate()
        {
            if bytes[0] & 0x80 != 0 || usize::from((bytes[0] >> 5) & 3) != index {
                return Err(Error::Invalid);
            }
            table[ac.index()] = Some(Record::new(
                bytes[0] & 15,
                bytes[1] & 15,
                bytes[1] >> 4,
                bytes[0] & 16 != 0,
                NonZeroU8::new(bytes[2]).ok_or(Error::Invalid)?,
            )?);
        }
        let [Some(a), Some(b), Some(c), Some(d)] = table else {
            return Err(Error::Wire);
        };
        Ok(Self::new(*qos, [a, b, c, d]))
    }
    /// Decode a shared extension element.
    ///
    /// # Errors
    /// Wrong identifier or malformed payload.
    pub fn from_ie(element: Element<'_>) -> Result<Self> {
        if element.id != ElementId::Extension(EXTENSION_ID) {
            return Err(Error::Wire);
        }
        Self::decode(element.payload)
    }
    /// Encode exact wire payload in BE/BK/VI/VO order.
    #[must_use = "use the complete encoded wire payload"]
    pub fn payload(self) -> [u8; PAYLOAD_LEN] {
        let mut out = [0; PAYLOAD_LEN];
        out[0] = self.qos_info;
        for (index, ac) in WIRE_ORDER.into_iter().enumerate() {
            let r = self.record(ac);
            let base = 1 + index * 3;
            out[base] =
                (u8::try_from(index).unwrap_or_default() << 5) | (u8::from(r.acm) << 4) | r.aifsn;
            out[base + 1] = r.ecw_min | (r.ecw_max << 4);
            out[base + 2] = r.timer.get();
        }
        out
    }
    /// Encode the complete extension IE, without partial writes.
    ///
    /// # Errors
    /// Insufficient output space.
    pub fn encode_ie(self, out: &mut [u8]) -> Result<usize> {
        let out = out.get_mut(..IE_LEN).ok_or(Error::Space)?;
        out[..3].copy_from_slice(&[255, 14, EXTENSION_ID]);
        out[3..].copy_from_slice(&self.payload());
        Ok(IE_LEN)
    }
}
