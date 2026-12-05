// SPDX-License-Identifier: GPL-2.0-only
//! HE-SIG-A/B monitor decoding. Field provenance is preserved per user.
//!
//! The QCN9224 generated v1/v2 headers independently establish the MU
//! UL/DL bit, extended SU indication and B2 MU NSTS/integrity boundary.
//! The pinned ath12k C masks for UL/DL and B2 MU NSTS overlap other fields.

use wireless_ieee80211::radiotap::Phy;

use crate::{
    monitor_eht::Allocation,
    monitor_telemetry::{Common, User, UserPhy},
};

const INTEGRITY: u32 = 1 << 31;

const fn field(word: u32, shift: u32, mask: u16) -> u16 {
    let [a, b, ..] = (word >> shift).to_le_bytes();
    u16::from_le_bytes([a, b]) & mask
}

/// Original HE-SIG-B2 prefix and optional generated HAL extension.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignalB {
    /// Original signal word, including its integrity indication.
    pub raw: u32,
    /// Optional user-order and content-channel mask word.
    pub extension: Option<u32>,
}

impl SignalB {
    const fn station(self) -> u16 {
        field(self.raw, 0, 0x7ff)
    }

    fn matches(self, phy: UserPhy, mu_mimo: bool) -> bool {
        let nsts = u32::from(field(self.raw, if mu_mimo { 28 } else { 11 }, 7)) + 1;
        self.raw & INTEGRITY != 0
            && u32::from(field(self.raw, 15, 15)) == phy.mcs
            && (self.raw & (1 << 20) != 0) == phy.coding.ldpc
            && (mu_mimo || (self.raw & (1 << 19) != 0) == phy.coding.dcm)
            && nsts == streams(phy)
    }
}

/// Bounded original B1 allocation observations. The HAL word alone does
/// not identify an allocation's position in a wide-band content channel.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SignalB1 {
    records: [u32; 8],
    count: usize,
    overflow: bool,
}

impl SignalB1 {
    /// Retain distinct raw words, marking ambiguous excess observations.
    pub fn push(&mut self, word: u32) {
        if self.records[..self.count].contains(&word) {
            return;
        }
        if let Some(slot) = self.records.get_mut(self.count) {
            *slot = word;
            self.count += 1;
        } else {
            self.overflow = true;
        }
    }

    /// Original observations in arrival order.
    #[must_use = "inspect original allocation observations"]
    pub fn records(&self) -> &[u32] {
        &self.records[..self.count]
    }

    /// True if the fixed record bound was exceeded.
    #[must_use = "reject ambiguous excess observations"]
    pub const fn overflowed(&self) -> bool {
        self.overflow
    }
}

/// Only a 20 MHz PPDU has one allocation octet and one content channel.
/// Repeated records may corroborate this octet; disagreement leaves it unknown.
#[must_use = "publish only an agreed allocation"]
pub fn allocation_20mhz(users: &[User]) -> Option<u8> {
    let mut allocation = None;
    for user in users {
        if user.he_b1.overflowed() {
            return None;
        }
        for word in user.he_b1.records() {
            if word & INTEGRITY == 0 {
                continue;
            }
            let value = word.to_le_bytes()[0];
            if allocation.is_some_and(|old| old != value) {
                return None;
            }
            allocation = Some(value);
        }
    }
    allocation
}

const fn streams(user: UserPhy) -> u32 {
    user.nss * if user.coding.stbc { 2 } else { 1 }
}

fn base(user: UserPhy, format: u16) -> Option<[u16; 6]> {
    if user.packet_type != 4 || user.mcs > 11 || !(1..=8).contains(&user.nss) {
        return None;
    }
    let mut data = [format | 0x02e0, 0, 0, 0, 0, 0];
    data[2] = u16::try_from(user.mcs).ok()? << 8
        | u16::from(user.coding.dcm) << 12
        | u16::from(user.coding.ldpc) << 13
        | u16::from(user.coding.stbc) << 15;
    let nsts = streams(user);
    if nsts <= 8 {
        data[5] = u16::try_from(nsts).ok()?;
    }
    if let Some(gi) = match user.gi {
        0 => Some(0),
        2 => Some(1),
        3 => Some(2),
        _ => None,
    } {
        data[1] |= 2;
        data[4] |= gi << 4;
    }
    Some(data)
}

// Guard interval from the user PHY is independent of HE-SIG-A. If the
// two observations disagree, omit the GI rather than OR their encodings.
const fn training(data: &mut [u16; 6], gi: u16, ltf: u16) {
    if data[1] & 2 != 0 && data[4] & 0x30 != gi << 4 {
        data[1] &= !2;
        data[4] &= !0x30;
    } else {
        data[1] |= 2;
        data[4] = (data[4] & !0x30) | gi << 4;
    }
    data[4] |= ltf << 6;
}

// A verified common signal and the user's receive descriptor can both
// describe data coding. A contradiction must not become a known value.
const fn corroborate(data: &mut [u16; 6], known: u16, mask: u16, value: u16) {
    if data[2] & mask != value {
        data[0] &= !known;
        data[2] &= !mask;
    }
}

fn su(user: UserPhy, [a, b]: [u32; 2]) -> Option<[u16; 6]> {
    // The extension flag is meaningful only on a verified SU signal.
    if a & 1 == 0 || b & INTEGRITY == 0 {
        return None;
    }
    let extended = b & (1 << 26) != 0;
    let mut data = base(user, u16::from(extended))?;
    data[0] |= 0x851c;
    data[1] |= 0x78;
    data[2] |= field(a, 8, 63) | field(a, 1, 1) << 6 | field(a, 2, 1) << 7 | field(b, 8, 1) << 14;
    data[3] = field(a, 15, 15);
    data[4] |= field(b, 11, 3) << 12 | field(b, 10, 1) << 14 | field(b, 13, 1) << 15;
    data[5] |= field(b, 15, 1) << 4 | field(b, 0, 127) << 8;
    let bw = field(a, 19, 3);
    if extended {
        // HE ER SU: full primary 20 MHz or the right-hand 106-tone RU.
        match bw {
            0 => {
                data[0] |= 0x4000;
                data[4] |= 7;
                data[1] |= 0x4000;
            }
            1 => {
                data[0] |= 0x4000;
                data[4] |= 6;
                data[1] |= 0x4100;
            }
            _ => {}
        }
    } else if u32::from(bw) == user.bandwidth {
        data[0] |= 0x4000;
        data[4] |= bw;
    }
    let special = a & (1 << 7) != 0 && b & (1 << 9) != 0;
    // The special 4x/0.8 coding signals DCM+STBC in SIG-A without
    // applying either to the data field.
    let cp = field(a, 21, 3);
    corroborate(&mut data, 0x20, 0x0f00, field(a, 3, 15) << 8);
    corroborate(&mut data, 0x80, 0x2000, field(b, 7, 1) << 13);
    let actual_stbc = if special && cp == 3 {
        0
    } else {
        field(b, 9, 1)
    };
    let actual_dcm = if special && cp == 3 {
        0
    } else {
        field(a, 7, 1)
    };
    corroborate(&mut data, 0x40, 0x1000, actual_dcm << 12);
    corroborate(&mut data, 0x200, 0x8000, actual_stbc << 15);
    let (gi, ltf) = match cp {
        0 => (0, 1),
        1 => (0, 2),
        2 => (1, 2),
        3 if special => (0, 3),
        _ => (2, 3),
    };
    training(&mut data, gi, ltf);
    let doppler = b & (1 << 15) != 0;
    let nsts = field(a, 23, if doppler { 3 } else { 7 }) + 1;
    if data[0] & 0x200 != 0 && u32::from(nsts) == streams(user) {
        // 1, 2, 4, 6, 8 HE-LTF symbols for 1..8 space-time streams.
        let count = [0, 1, 2, 2, 3, 3, 4, 4][usize::from(nsts - 1)];
        data[1] |= 4;
        data[4] |= count << 8;
        if doppler {
            data[1] |= 0x80;
            data[5] |= field(a, 25, 1) << 15;
        }
    } else {
        // Independent PHY and SIG-A NSTS disagree.
        data[5] &= !15;
    }
    Some(data)
}

fn ru(data: &mut [u16; 6], user: UserPhy) {
    if user.bandwidth > 3 {
        return;
    }
    let Some(allocation) = Allocation::from_phy(user).filter(|v| v.size <= 6) else {
        return;
    };
    let Ok(size) = u16::try_from(allocation.size) else {
        return;
    };
    data[0] |= 0x4000;
    data[4] |= size + 4;
    if let Some(index) = allocation.index {
        let per80 = [37, 16, 8, 4, 2, 1, 1][usize::from(size)];
        if let Ok(offset) = u16::try_from(index % per80) {
            data[1] |= 0x4000 | offset << 8;
        }
    }
    // Segment index is in frequency order, not primary/secondary 80 order.
}

fn mu_flags(a: u32, allocation: Option<u8>) -> [u8; 12] {
    let mut flags1 = 0xc040 | field(a, 4, 1) << 5;
    let mcs = field(a, 1, 7);
    if mcs <= 5 {
        flags1 |= 0x10 | mcs;
    }
    let compressed = field(a, 22, 1);
    let bw = field(a, 15, 7);
    let mut flags2 = compressed << 3 | field(a, 18, 15) << 4;
    let mut output = [0; 12];
    if bw <= 3 {
        flags2 |= 0x0404 | bw;
    } else if compressed == 0 {
        // SIG-A bandwidth codes 4..7 combine bandwidth and puncturing.
        let (width, puncture) = if bw <= 5 { (2, bw - 3) } else { (3, bw - 5) };
        flags2 |= 0x0404 | width | puncture << 8;
    }
    if bw == 0
        && compressed == 0
        && let Some(allocation) = allocation
    {
        flags1 |= 0x0100;
        output[4] = allocation;
    }
    output[..2].copy_from_slice(&flags1.to_le_bytes());
    output[2..4].copy_from_slice(&flags2.to_le_bytes());
    output
}

fn mu(
    user: UserPhy,
    [a, b]: [u32; 2],
    record: &User,
    allocation: Option<u8>,
) -> Option<Phy<'static>> {
    let mut data = base(user, 2)?;
    let extra = if b & INTEGRITY != 0 {
        data[0] |= 0x8514;
        data[1] |= 0x68;
        data[2] |= field(a, 5, 63) | field(a, 0, 1) << 7 | field(b, 11, 1) << 14;
        data[3] = field(a, 11, 15);
        data[4] |= field(b, 13, 3) << 12 | field(b, 15, 1) << 15;
        data[5] |= field(a, 25, 1) << 4 | field(b, 0, 127) << 8;
        let (gi, ltf) = match field(a, 23, 3) {
            0 => (0, 3),
            1 => (0, 2),
            2 => (1, 2),
            _ => (2, 3),
        };
        training(&mut data, gi, ltf);
        corroborate(&mut data, 0x200, 0x8000, field(b, 12, 1) << 15);
        if data[0] & 0x200 == 0 {
            data[5] &= !15;
        }
        let count = field(b, 8, 7);
        if count <= 4 {
            data[1] |= 4;
            data[4] |= count << 8;
        }
        Some(mu_flags(a, allocation))
    } else {
        None
    };
    if user.reception == 1 && user.bandwidth <= 3 {
        data[0] |= 0x4000;
        data[4] |= u16::try_from(user.bandwidth).ok()?;
    } else {
        ru(&mut data, user);
    }
    let mu_mimo = matches!(user.reception, 1 | 3);
    let sig = if mu_mimo {
        record.he_b2_mu
    } else {
        record.he_b2_ofdma
    };
    if let Some(sig) = sig.filter(|sig| sig.matches(user, mu_mimo)) {
        data[0] |= 0x0800; // STA-ID known in HE-MU (reuse 2 in HE-TB).
        data[3] |= sig.station() << 4;
        if !mu_mimo {
            data[1] |= 0x10;
            data[4] |= field(sig.raw, 14, 1) << 14;
        }
    }
    Some(Phy::He { data, mu: extra })
}

fn tb(user: UserPhy, common: Common) -> Option<[u16; 6]> {
    let mut data = base(user, 3)?;
    if let Some([a, b]) = common
        .signals
        .he_tb
        .filter(|[a, b]| a & 1 == 0 && b & INTEGRITY != 0)
    {
        data[0] |= 0x3c14;
        data[1] |= 0x40;
        data[2] |= field(a, 1, 63) | 0x80;
        data[3] = field(a, 7, u16::MAX);
        data[5] |= field(b, 0, 127) << 8;
    }
    // Current radiotap HE reserves data6 bits 5..7, despite older Linux
    // definitions for TB PPDU bandwidth. Do not write reserved bits.
    if let Some(phy) = common.phy.filter(|phy| phy.ltf <= 2) {
        data[4] |= u16::try_from(phy.ltf + 1).ok()? << 6;
    }
    ru(&mut data, user);
    Some(data)
}

/// Translate HE telemetry for a single independently identified capture.
/// Unknown wide-band B1 positions are retained in telemetry, not guessed.
#[must_use = "use only the qualified per-capture fields"]
pub fn metadata(user: UserPhy, common: Common, record: &User) -> Option<Phy<'static>> {
    let data = match user.reception {
        0 => su(user, common.signals.he_su?)?,
        1..=3 => {
            return mu(
                user,
                common.signals.he_mu?,
                record,
                common.signals.he_b1_20mhz,
            );
        }
        4..=6
            if common.signals.he_tb.is_some()
                || common.signals.he_su.is_some_and(|[a, _]| a & 1 == 0) =>
        {
            tb(user, common)?
        }
        _ => return None,
    };
    Some(Phy::He { data, mu: None })
}
