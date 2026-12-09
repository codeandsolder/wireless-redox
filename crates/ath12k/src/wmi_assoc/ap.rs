// SPDX-License-Identifier: GPL-2.0-only
// Derived from pinned Linux ath12k/mac.c peer association helpers and
// mac80211 HT/VHT/HE/EHT station capability negotiation.
//! Projection of userspace AP station capabilities onto the live radio.

use super::{Association, Error, Flags, He, Mcs, Ppe, SingleAssociation, Vht};
use crate::{radio_profile::BandProfile, wmi_peer::Target, wmi_vdev::StartProfile};
use wireless_cfg80211::{dispatch::operations::Peer, nl80211::uapi as u};
use wireless_ieee80211::channel::Band;
use wireless_mac80211::ap::Aid;

/// Original live AP security policy and firmware channel.
#[derive(Clone, Copy, Debug)]
pub struct Context<'a> {
    /// Boot-derived, band-specific capability authority.
    pub radio: &'a BandProfile,
    /// Original acknowledged VDEV start profile.
    pub start: StartProfile,
    /// BSS uses RSN/WPA pairwise handshake.
    pub pairwise_handshake: bool,
    /// BSS uses legacy WPA group handshake.
    pub group_handshake: bool,
}

const fn word(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn dword(bytes: &[u8], offset: usize) -> u32 {
    u32::from(word(bytes, offset)) | (u32::from(word(bytes, offset + 2)) << 16)
}

fn words<const N: usize>(bytes: &[u8]) -> [u32; N] {
    let mut result = [0; N];
    for (i, byte) in bytes.iter().enumerate() {
        result[i / 4] |= u32::from(*byte) << (8 * (i % 4));
    }
    result
}

const fn width(mode: u32) -> u16 {
    match mode {
        6 | 7 | 9 | 12 | 17 | 22 | 25 | 32 => 40,
        10 | 13 | 18 | 23 | 26 => 80,
        15 | 20 | 28 => 160,
        30 => 320,
        _ => 20,
    }
}

fn nss(map: u32) -> u32 {
    (0..8)
        .rev()
        .find(|i| (map >> (i * 2)) & 3 != 3)
        .map_or(0, |i| i + 1)
}

fn intersect(peer: u16, local: u16, limit: u32) -> u16 {
    (0..8).fold(0, |result, i| {
        let p = (peer >> (i * 2)) & 3;
        let l = (local >> (i * 2)) & 3;
        let rate = if i >= limit || p == 3 || l == 3 {
            3
        } else {
            p.min(l)
        };
        result | rate << (i * 2)
    })
}

fn maps(peer: &[u8], local: &[u8], limit: u32) -> Mcs {
    Mcs {
        rx: u32::from(intersect(word(peer, 0), word(local, 2), limit)),
        tx: u32::from(intersect(word(peer, 2), word(local, 0), 8)),
    }
}

const fn usable(mcs: Mcs) -> bool {
    mcs.rx != 0xffff && mcs.tx != 0xffff
}

fn density(value: u8) -> u32 {
    [0, 1, 1, 1, 2, 4, 8, 16][usize::from(value & 7)]
}

fn ppe(bytes: &[u8], eht: bool) -> Result<Ppe, Error> {
    let (shift, count, header) = if eht { (4, 5, 9) } else { (3, 4, 7) };
    let first = *bytes.first().ok_or(Error::Capability)?;
    let raw = u16::from(first) | (u16::from(bytes.get(1).copied().unwrap_or(0)) << 8);
    let streams = u32::from(first) & ((1 << shift) - 1);
    let ru = (u32::from(raw) >> shift) & ((1 << count) - 1);
    let bits = header + 6 * (streams + 1) * ru.count_ones();
    if streams >= 8 || ru == 0 || bytes.len() != bits.div_ceil(8) as usize {
        return Err(Error::Capability);
    }
    let mut ppe = Ppe {
        nss_minus_one: streams,
        ru_mask: ru,
        ..Ppe::default()
    };
    let mut bit = header as usize;
    for stream in &mut ppe.values[..=streams as usize] {
        for r in 0..count {
            if ru & (1 << r) == 0 {
                continue;
            }
            let mut value = 0;
            for i in 0..6 {
                value |= u32::from((bytes[bit / 8] >> (bit % 8)) & 1) << i;
                bit += 1;
            }
            *stream |= value << (r * 6);
        }
    }
    Ok(ppe)
}

const fn set_smps(flags: &mut Flags, smps: u16) {
    flags.basic |= match smps {
        0 => Flags::STATIC_MIMOPS,
        1 => Flags::DYNAMIC_MIMOPS,
        3 => Flags::SPATIAL_MUX,
        _ => 0,
    };
}

struct Negotiated {
    rate: [u8; 12],
    rates: usize,
    ht: [u8; 80],
    ht_len: usize,
    he: [Mcs; 2],
    he_len: usize,
    eht: [Mcs; 3],
    eht_len: usize,
    max_width: u16,
    rx_limit: u32,
}

impl Negotiated {
    fn new(ctx: Context<'_>, peer: Peer<'_>) -> Result<Self, Error> {
        let mut max_width = width(u32::from(ctx.start.channel.mode));
        let mut rx_limit = u32::from(ctx.start.streams.tx);
        if let Some(opmode) = peer.operating_mode {
            // Beamforming-specific NSS is not the ordinary receive NSS.
            if opmode & 0x80 == 0 {
                rx_limit = rx_limit.min(u32::from((opmode >> 4) & 7) + 1);
                max_width = max_width.min([20, 40, 80, 160][usize::from(opmode & 3)]);
            }
        }
        if rx_limit == 0 || rx_limit > 8 {
            return Err(Error::Capability);
        }
        Ok(Self {
            rate: [0; 12],
            rates: 0,
            ht: [0; 80],
            ht_len: 0,
            he: [Mcs::default(); 2],
            he_len: 0,
            eht: [Mcs::default(); 3],
            eht_len: 0,
            max_width,
            rx_limit,
        })
    }

    fn legacy(
        &mut self,
        radio: &BandProfile,
        peer: Peer<'_>,
        a: &mut Association<'_>,
    ) -> Result<(), Error> {
        let requested = peer.rates.unwrap_or_default();
        for rate in radio.rates() {
            let code = u8::try_from(rate.bitrate.div_ceil(5)).map_err(|_| Error::Capability)?;
            if requested.iter().any(|r| r & 127 == code) {
                let cck = matches!(code, 2 | 4 | 11 | 22);
                self.rate[self.rates] = code | if cck { 128 } else { 0 };
                self.rates += 1;
            }
        }
        if self.rates == 0 && radio.band() != Band::Ghz6 {
            return Err(Error::Capability);
        }
        a.phy_mode = if radio.band() == Band::Ghz2 {
            if self.rate[..self.rates].iter().any(|r| r & 128 != 0) {
                2
            } else {
                1
            }
        } else {
            0
        };
        Ok(())
    }

    fn ht(
        &mut self,
        ctx: Context<'_>,
        peer: Peer<'_>,
        a: &mut Association<'_>,
    ) -> Result<(), Error> {
        let Some(raw) = peer.ht else { return Ok(()) };
        let raw: &[u8; 26] = raw.try_into().map_err(|_| Error::Capability)?;
        let Some(local) = ctx.radio.ht else {
            return Ok(());
        };
        let cap = word(raw, 0);
        let mut negotiated = cap & (local.cap | !0x1073);
        if self.max_width < 40 {
            negotiated &= !0x42;
        }
        if local.cap & 0x80 == 0 {
            negotiated &= !0x300;
        }
        if local.cap & 0x300 == 0 {
            negotiated &= !0x80;
        }
        for i in 0..80 {
            let stream = i / 8;
            // MCS 0-31 are equal-modulation per-stream rates; higher MCS
            // are only accepted when the original local map advertises them.
            if stream < self.rx_limit.min(4) as usize && raw[3 + stream] & (1 << (i % 8)) != 0 {
                self.ht[self.ht_len] = u8::try_from(i).map_err(|_| Error::Capability)?;
                self.ht_len += 1;
            }
        }
        if self.ht_len == 0 {
            return Err(Error::Capability);
        }
        a.nss = u32::from(self.ht[self.ht_len - 1] / 8 + 1).min(self.rx_limit);
        a.ht_caps = u32::from(negotiated);
        a.max_mpdu = (1 << (13 + (raw[2] & 3))) - 1;
        a.mpdu_density = density(raw[2] >> 2);
        a.flags.basic |= Flags::HT;
        a.rate_caps |= 8;
        if negotiated & 1 != 0 {
            a.flags.basic |= Flags::LDPC;
        }
        if negotiated & 0x60 != 0 {
            a.rate_caps |= 4;
        }
        if negotiated & 0x80 != 0 {
            a.rate_caps |= 0x20;
            a.flags.basic |= Flags::STBC;
        }
        if negotiated & 0x300 != 0 {
            a.rate_caps |= u32::from((negotiated >> 8) & 3) << 6;
            a.flags.basic |= Flags::STBC;
        }
        if a.nss >= 3 {
            a.rate_caps |= 0x200;
        } else if a.nss == 2 {
            a.rate_caps |= 1;
        }
        set_smps(&mut a.flags, (cap >> 2) & 3);
        let wide = self.max_width >= 40 && negotiated & 2 != 0;
        if wide {
            a.rate_caps |= 2;
        }
        a.phy_mode = match (ctx.radio.band() == Band::Ghz2, wide) {
            (false, false) => 4,
            (true, false) => 5,
            (false, true) => 6,
            (true, true) => 7,
        };
        Ok(())
    }

    fn vht(&self, ctx: Context<'_>, peer: Peer<'_>, a: &mut Association<'_>) -> Result<(), Error> {
        let Some(raw) = peer.vht else { return Ok(()) };
        let raw: &[u8; 12] = raw.try_into().map_err(|_| Error::Capability)?;
        let Some(local) = ctx.radio.vht else {
            return Ok(());
        };
        let cap = dword(raw, 0);
        let rx = intersect(word(raw, 4), word(&local.mcs, 4), self.rx_limit);
        let tx = intersect(word(raw, 8), word(&local.mcs, 0), 8);
        if rx == 0xffff || tx == 0xffff {
            return Err(Error::Capability);
        }
        a.nss = nss(u32::from(rx));
        let cap = vht_capability(cap, local.cap);
        a.vht_caps = if tx & 3 == 3 { cap & !(1 << 20) } else { cap };
        a.max_mpdu = a.max_mpdu.max((1 << (13 + ((cap >> 23) & 7))) - 1);
        a.flags.basic |= Flags::VHT;
        a.vht = Some(Vht {
            rx_max: u32::from(word(raw, 6)),
            tx_max: u32::from(word(raw, 10)),
            mcs: Mcs {
                rx: u32::from(rx),
                tx: u32::from(tx) | (1 << 24),
            },
        });
        let wide = if cap & 0xc != 0 && ctx.radio.wide_streams(ctx.start.streams.tx) != 0 {
            160
        } else {
            80
        };
        a.phy_mode = match self.max_width.min(wide) {
            160 => 15,
            80 => 10,
            40 => 9,
            _ => 8,
        };
        if a.phy_mode == 15 {
            let local160 = ctx.radio.wide_streams(ctx.start.streams.tx);
            let wide_nss = a.nss.min(u32::from(local160));
            if wide_nss == 0 {
                return Err(Error::Capability);
            }
            a.bw_rxnss_override = (1 << 31) | (wide_nss - 1);
        }
        Ok(())
    }

    fn he(
        &mut self,
        ctx: Context<'_>,
        peer: Peer<'_>,
        a: &mut Association<'_>,
    ) -> Result<(), Error> {
        let Some(raw) = peer.he else { return Ok(()) };
        let (fixed, rest) = raw.split_at_checked(17).ok_or(Error::Capability)?;
        let peer_width = fixed[6];
        let count = 1 + usize::from(peer_width & 8 != 0) + usize::from(peer_width & 16 != 0);
        let (mcs, trailing) = rest.split_at_checked(count * 4).ok_or(Error::Capability)?;
        let thresholds = if fixed[12] & 0x80 != 0 {
            ppe(trailing, false)?
        } else {
            if !trailing.is_empty() {
                return Err(Error::Capability);
            }
            Ppe::default()
        };
        let Some(local) = ctx.radio.he else {
            return Ok(());
        };
        let band = ctx.radio.band();
        let width_bits = peer_width & local.phy[0];
        let max = if band == Band::Ghz2 {
            if width_bits & 2 != 0 { 40 } else { 20 }
        } else if width_bits & 8 != 0 {
            160
        } else if width_bits & 4 != 0 {
            80
        } else {
            20
        };
        let mut wide = self.max_width.min(max);
        self.he[0] = maps(&mcs[..4], &local.mcs[..4], self.rx_limit);
        if !usable(self.he[0]) {
            return Err(Error::Capability);
        }
        self.he_len = 1;
        if wide >= 160 {
            let m = maps(&mcs[4..8], &local.mcs[4..8], self.rx_limit);
            if usable(m) {
                self.he[1] = m;
                self.he_len = 2;
            } else {
                wide = 80;
            }
        }
        a.nss = nss(self.he[0].rx);
        if wide == 160 {
            a.bw_rxnss_override = (1 << 31) | (nss(self.he[1].rx) - 1);
        } else {
            a.bw_rxnss_override = 0;
        }
        a.flags.basic |= Flags::HE;
        if fixed[0] & 2 != 0 && local.mac[0] & 4 != 0 {
            a.flags.basic |= Flags::TWT_REQUESTER;
        }
        if fixed[0] & 4 != 0 && local.mac[0] & 2 != 0 {
            a.flags.basic |= Flags::TWT_RESPONDER;
        }
        let mut he = He {
            mac: words(&fixed[..6]),
            phy: words(&fixed[6..]),
            ppe: thresholds,
            operations: ctx.start.he_ops & 0xff_ffff,
            ..He::default()
        };
        let exponent = (fixed[3] >> 3) & 3;
        if band == Band::Ghz6 {
            let cap = peer.he_6ghz.ok_or(Error::Capability)?;
            he.band_6ghz = u32::from(cap);
            a.mpdu_density = density(cap.to_le_bytes()[0]);
            a.max_mpdu = (1 << (13 + u32::from(exponent) + u32::from((cap >> 3) & 7))) - 1;
            set_smps(&mut a.flags, (cap >> 9) & 3);
        } else if exponent != 0 {
            let base = if a.vht.is_some() { 20 } else { 16 };
            a.max_mpdu = (1 << (base + exponent)) - 1;
        }
        he.phy[0] = (he.phy[0] & !0x1e) | u32::from(width_bits & 0x0e);
        a.he = he;
        a.phy_mode = match (band == Band::Ghz2, wide) {
            (true, 40) => 22,
            (true, _) => 21,
            (false, 160) => 20,
            (false, 80) => 18,
            (false, 40) => 17,
            (false, _) => 16,
        };
        Ok(())
    }
}

fn eht_map(peer: &[u8], local: &[u8], limit: u32) -> Result<Mcs, Error> {
    let expand = |bytes: &[u8]| -> Result<[u8; 4], Error> {
        match bytes {
            [a, b, c] => Ok([*a, *a, *b, *c]),
            [a, b, c, d] => Ok([*a, *b, *c, *d]),
            _ => Err(Error::Capability),
        }
    };
    let p = expand(peer)?;
    let l = expand(local)?;
    let mut m = Mcs::default();
    for i in 0..4 {
        let (pr, pt, lr, lt) = (p[i] & 15, p[i] >> 4, l[i] & 15, l[i] >> 4);
        if [pr, pt, lr, lt].iter().any(|n| *n > 8) {
            return Err(Error::Capability);
        }
        m.rx |= u32::from(pr.min(lt)).min(limit) << (4 * i);
        m.tx |= u32::from(pt.min(lr)) << (4 * i);
    }
    Ok(m)
}

impl Negotiated {
    fn eht(
        &mut self,
        ctx: Context<'_>,
        peer: Peer<'_>,
        a: &mut Association<'_>,
    ) -> Result<(), Error> {
        let Some(raw) = peer.eht else { return Ok(()) };
        let he = peer.he.ok_or(Error::Capability)?;
        let he_width = *he.get(6).ok_or(Error::Capability)?;
        let (fixed, rest) = raw.split_at_checked(11).ok_or(Error::Capability)?;
        let peer320 = fixed[2] & 2 != 0;
        let base_len = if he_width & 0x1e == 0 { 4 } else { 3 };
        let count = base_len + 3 * usize::from(he_width & 8 != 0) + 3 * usize::from(peer320);
        let (mcs, trailing) = rest.split_at_checked(count).ok_or(Error::Capability)?;
        let thresholds = if fixed[7] & 8 != 0 {
            ppe(trailing, true)?
        } else {
            if !trailing.is_empty() {
                return Err(Error::Capability);
            }
            Ppe::default()
        };
        let Some(local) = ctx.radio.eht else {
            return Ok(());
        };
        let local_he = ctx.radio.he.ok_or(Error::Capability)?;
        if self.he_len == 0 {
            return Err(Error::Capability);
        }
        let local_len = if local_he.phy[0] & 0x1e == 0 { 4 } else { 3 };
        self.eht[0] = eht_map(&mcs[..base_len], &local.mcs[..local_len], self.rx_limit)?;
        if self.eht[0].rx.trailing_zeros() >= 4 || self.eht[0].tx.trailing_zeros() >= 4 {
            return Err(Error::Capability);
        }
        self.eht_len = 1;
        let mut wide = width(a.phy_mode);
        if wide == 160 {
            let m = eht_map(
                &mcs[base_len..base_len + 3],
                &local.mcs[local_len..local_len + 3],
                self.rx_limit,
            )?;
            if m.rx & 15 != 0 && m.tx & 15 != 0 {
                self.eht[1] = m;
                self.eht_len = 2;
            } else {
                wide = 80;
            }
        }
        if self.eht_len == 2
            && self.max_width == 320
            && ctx.radio.band() == Band::Ghz6
            && peer320
            && local.phy[0] & 2 != 0
        {
            let m = eht_map(
                &mcs[base_len + 3..base_len + 6],
                &local.mcs[local_len + 3..local_len + 6],
                self.rx_limit,
            )?;
            if m.rx & 15 != 0 && m.tx & 15 != 0 {
                self.eht[2] = m;
                self.eht_len = 3;
                wide = 320;
            }
        }
        a.nss = self.eht[0].rx & 15;
        a.flags.extended |= Flags::EHT;
        a.eht = super::Eht {
            mac: words(&fixed[..2]),
            phy: words(&fixed[2..]),
            ppe: thresholds,
            ..super::Eht::default()
        };
        a.phy_mode = match (ctx.radio.band() == Band::Ghz2, wide) {
            (true, 40) => 32,
            (true, _) => 31,
            (false, 320) => 30,
            (false, 160) => 28,
            (false, 80) => 26,
            (false, 40) => 25,
            (false, _) => 24,
        };
        if wide != 320 {
            a.eht.phy[0] &= !2;
        }
        a.punct_bitmap = ctx.start.punct_bitmap;
        Ok(())
    }
}

/// Derive and retain the original single-link AP peer WMI parameters.
///
/// # Errors
/// Invalid identity, malformed peer capabilities, or no common PHY/rate.
pub fn negotiate(
    target: Target,
    ctx: Context<'_>,
    peer: Peer<'_>,
) -> Result<SingleAssociation, Error> {
    if peer.address != Some(target.address)
        || peer.mld_address.is_some()
        || peer.link.is_some()
        || peer.vlan.is_some()
    {
        return Err(Error::Target);
    }
    let aid = Aid::new(peer.aid.ok_or(Error::Capability)?).map_err(|_| Error::Capability)?;
    let wme = peer.flag(u::NL80211_STA_FLAG_WME).unwrap_or(false);
    if (!wme && (peer.he.is_some() || peer.eht.is_some() || peer.he_6ghz.is_some()))
        || (peer.eht.is_some() && peer.he.is_none())
        || (peer.he_6ghz.is_some() && (peer.ht.is_some() || peer.vht.is_some()))
    {
        return Err(Error::Capability);
    }

    let mut a = Association {
        new_assoc: true,
        aid: u32::from(aid.get()),
        nss: 1,
        caps: u32::from(peer.capability.unwrap_or_default()),
        listen_interval: u32::from(peer.listen_interval.unwrap_or(1)),
        flags: Flags {
            basic: Flags::AUTH,
            wme,
            association: true,
            ..Flags::default()
        },
        ..Association::default()
    };
    if ctx.pairwise_handshake {
        a.flags.basic |= Flags::PTK;
    }
    if ctx.group_handshake {
        a.flags.basic |= Flags::GTK;
    }
    if peer.flag(u::NL80211_STA_FLAG_MFP) == Some(true) {
        a.flags.basic |= Flags::PMF;
    }
    if wme {
        a.flags.basic |= Flags::QOS;
        if peer.wme.is_some_and(|w| {
            Some(w.delivery) != wireless_mac80211::ap::AccessCategories::new(0).ok()
        }) {
            a.flags.basic |= Flags::APSD;
            a.rate_caps |= 0x400;
        }
    }
    let mut n = Negotiated::new(ctx, peer)?;
    n.legacy(ctx.radio, peer, &mut a)?;
    if wme {
        let mode = ctx.start.channel.mode;
        if mode >= 4 {
            n.ht(ctx, peer, &mut a)?;
        }
        if mode >= 8 {
            n.vht(ctx, peer, &mut a)?;
        }
        if mode >= 16 {
            n.he(ctx, peer, &mut a)?;
        }
        if mode >= 24 {
            n.eht(ctx, peer, &mut a)?;
        }
    }
    if ctx.radio.band() == Band::Ghz6 && n.he_len == 0 {
        return Err(Error::Capability);
    }
    // Derive bandwidth flags from the final common PHY, not the AP channel.
    if width(a.phy_mode) >= 40 && a.flags.basic & Flags::HT != 0 && a.ht_caps & 2 != 0 {
        a.flags.basic |= Flags::BW40;
        a.rate_caps |= 2;
    } else {
        a.rate_caps &= !2;
    }
    match width(a.phy_mode) {
        40 => a.flags.basic |= Flags::BW40,
        80 => a.flags.basic |= Flags::BW80,
        160 => a.flags.basic |= Flags::BW160,
        320 => a.flags.extended |= Flags::BW320,
        _ => (),
    }
    a.legacy_rates = &n.rate[..n.rates];
    a.ht_rates = &n.ht[..n.ht_len];
    a.he.mcs = &n.he[..n.he_len];
    a.eht.mcs = &n.eht[..n.eht_len];
    SingleAssociation::new(target, &a)
}

fn vht_capability(peer: u32, local: u32) -> u32 {
    let mut cap = peer & 0x3fe0_0010;
    cap |= (peer & 3).min(local & 3);
    // Contiguous 160 only. The original radio profile excludes 80+80.
    if local & 0xc != 0 && peer & 0xc != 0 {
        cap |= 4;
    }
    cap |= peer & local & 0x60;
    for (local_mask, peer_mask) in [
        (1 << 12, (1 << 11) | (7 << 16)),
        (1 << 11, (1 << 12) | (7 << 13)),
        (1 << 19, 1 << 20),
        (1 << 20, 1 << 19),
        (1 << 7, 7 << 8),
        (7 << 8, 1 << 7),
    ] {
        if local & local_mask != 0 {
            cap |= peer & peer_mask;
        }
    }
    cap | (peer & local & 0xc000_0000)
}
