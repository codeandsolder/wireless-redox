// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
//! WMI peer association command, following the pinned ath12k WMI builder.
//!
//! The association projection supplies negotiated capabilities; the encoder handles only
//! firmware representation and the reference authorization flag policy.
pub mod ap;

use crate::{wmi::MessageId, wmi_peer::Target};

const FIXED_BYTES: usize = 252;
const MAX_RATES: usize = 128;
const MAX_MCS_SETS: usize = 3;
const MAX_PARTNERS: usize = 4;
/// Maximum complete WMI association message including its header.
pub const MAX_BYTES: usize =
    FIXED_BYTES + 24 + 24 + 2 * MAX_RATES + 2 * MAX_MCS_SETS * 12 + 40 + MAX_PARTNERS * 20;

/// Invalid input or insufficient output capacity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Address or VDEV not representable by the peer protocol.
    Target,
    /// Rate, stream, flag or partner count is outside its wire domain.
    Capability,
    /// Output storage is too short; it was not modified.
    Buffer,
}

/// Requested firmware peer flags. Only flags used by the original builder
/// are accepted. WME, key-handshake policy and empty HT rates gate them.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Flags {
    /// Basic WMI peer capabilities and authorization request.
    pub basic: u32,
    /// Extended EHT and 320 MHz flags.
    pub extended: u32,
    /// WME is negotiated.
    pub wme: bool,
    /// Safe mode skips requested PTK/GTK handshake flags.
    pub safe_mode: bool,
    /// Association path (as opposed to rate-only peer update).
    pub association: bool,
    /// Encryption/decryption is performed by hardware.
    pub crypto: Crypto,
}

/// Crypto location determines whether to suppress initial authorization.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Crypto {
    /// Firmware/hardware crypto enabled.
    #[default]
    Hardware,
    /// Host software handles crypto.
    Host,
}

impl Flags {
    /// Authorization requested by the MAC.
    pub const AUTH: u32 = 1;
    /// `QoS`.
    pub const QOS: u32 = 2;
    /// Pairwise handshake.
    pub const PTK: u32 = 4;
    /// Group handshake.
    pub const GTK: u32 = 0x10;
    /// HE peer.
    pub const HE: u32 = 0x400;
    /// Automatic power-save delivery.
    pub const APSD: u32 = 0x800;
    /// HT peer.
    pub const HT: u32 = 0x1000;
    /// 40 MHz.
    pub const BW40: u32 = 0x2000;
    /// STBC.
    pub const STBC: u32 = 0x8000;
    /// LDPC.
    pub const LDPC: u32 = 0x1_0000;
    /// Dynamic spatial multiplexing power save.
    pub const DYNAMIC_MIMOPS: u32 = 0x2_0000;
    /// Static spatial multiplexing power save.
    pub const STATIC_MIMOPS: u32 = 0x4_0000;
    /// Spatial multiplexing.
    pub const SPATIAL_MUX: u32 = 0x20_0000;
    /// TWT requester.
    pub const TWT_REQUESTER: u32 = 0x40_0000;
    /// TWT responder.
    pub const TWT_RESPONDER: u32 = 0x80_0000;
    /// VHT peer.
    pub const VHT: u32 = 0x200_0000;
    /// 80 MHz.
    pub const BW80: u32 = 0x400_0000;
    /// Protected management frames.
    pub const PMF: u32 = 0x800_0000;
    /// 160 MHz.
    pub const BW160: u32 = 0x4000_0000;
    /// Extended EHT flag.
    pub const EHT: u32 = 1;
    /// Extended 320 MHz flag.
    pub const BW320: u32 = 2;

    /// Whether this negotiated association may receive split Native Wi-Fi A-MSDUs.
    #[must_use = "only enable split A-MSDU after a WME HE association without EHT"]
    pub const fn receive_native_amsdu(self) -> bool {
        self.wme && self.basic & Self::HE != 0 && self.extended & Self::EHT == 0
    }
    const SECURITY: u32 = Self::AUTH | Self::PTK | Self::GTK | Self::PMF;
    const WME: u32 = Self::QOS
        | Self::HE
        | Self::APSD
        | Self::HT
        | Self::BW40
        | Self::STBC
        | Self::LDPC
        | Self::DYNAMIC_MIMOPS
        | Self::STATIC_MIMOPS
        | Self::SPATIAL_MUX
        | Self::TWT_REQUESTER
        | Self::TWT_RESPONDER
        | Self::VHT
        | Self::BW80
        | Self::BW160;

    fn wire(self, has_ht: bool) -> Result<(u32, u32), Error> {
        if self.basic & !(Self::WME | Self::SECURITY) != 0
            || self.extended & !(Self::EHT | Self::BW320) != 0
        {
            return Err(Error::Capability);
        }
        let mut basic = self.basic & if self.wme { u32::MAX } else { Self::SECURITY };
        if basic & Self::PTK != 0 && self.crypto == Crypto::Hardware && self.association {
            basic &= !Self::AUTH;
        }
        if self.safe_mode {
            basic &= !(Self::PTK | Self::GTK);
        }
        if !has_ht {
            basic &= !Self::HT;
        }
        Ok((basic, if self.wme { self.extended } else { 0 }))
    }
}

/// PPE threshold words as negotiated from HE or EHT capabilities.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Ppe {
    /// Spatial stream count minus one.
    pub nss_minus_one: u32,
    /// Resource unit mask.
    pub ru_mask: u32,
    /// Per-stream packed threshold values.
    pub values: [u32; 8],
}
impl Ppe {
    fn write(&self, out: &mut [u8]) {
        words(out, &[self.nss_minus_one, self.ru_mask]);
        words(&mut out[8..], &self.values);
    }
}

/// Receive/transmit MCS capability words for one bandwidth.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Mcs {
    /// RX capability.
    pub rx: u32,
    /// TX capability.
    pub tx: u32,
}

/// VHT maximum rates and MCS capabilities.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Vht {
    /// Receive maximum rate.
    pub rx_max: u32,
    /// Transmit maximum rate.
    pub tx_max: u32,
    /// Receive and transmit MCS maps.
    pub mcs: Mcs,
}

/// HE negotiated capabilities.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct He<'a> {
    /// MAC capability words (base and extension).
    pub mac: [u32; 2],
    /// Internal MAC capability word.
    pub internal: u32,
    /// 6 GHz band capabilities.
    pub band_6ghz: u32,
    /// HE operation word.
    pub operations: u32,
    /// PHY capability words.
    pub phy: [u32; 3],
    /// PPE thresholds.
    pub ppe: Ppe,
    /// MCS maps in negotiated bandwidth order.
    pub mcs: &'a [Mcs],
}

/// EHT negotiated capabilities.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Eht<'a> {
    /// MAC capability words.
    pub mac: [u32; 2],
    /// PHY capability words.
    pub phy: [u32; 3],
    /// PPE thresholds.
    pub ppe: Ppe,
    /// MCS maps in negotiated bandwidth order.
    pub mcs: &'a [Mcs],
    /// Disable MCS15 in EHT operations.
    pub disable_mcs15: bool,
}

/// Association link properties also used in partner records.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LinkFlags {
    /// Association link.
    pub association: bool,
    /// Primary UMAC.
    pub primary: bool,
    /// Logical link index, if valid.
    pub logical: Option<u32>,
}
impl LinkFlags {
    fn bits(self) -> u32 {
        1 | (u32::from(self.association) << 1)
            | (u32::from(self.primary) << 2)
            | (u32::from(self.logical.is_some()) << 3)
    }
}

/// A partner on a physical link (VDEV numbers can repeat across devices).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Partner {
    /// Firmware-local VDEV.
    pub vdev: u32,
    /// Hardware link identifier.
    pub hardware_link: u32,
    /// Role and logical link index.
    pub flags: LinkFlags,
}

/// Multi-link association parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mlo<'a> {
    /// Station MLD address.
    pub address: [u8; 6],
    /// Current link roles.
    pub flags: LinkFlags,
    /// MLD peer ID if assigned.
    pub peer_id: Option<u32>,
    /// IEEE link identifier.
    pub ieee_link: u32,
    /// EML capability field from common info.
    pub eml_cap: u16,
    /// Partner links in firmware order.
    pub partners: &'a [Partner],
}

const fn delay(code: u16, max: u16, base: u32) -> u32 {
    if code == 0 || code > max {
        0
    } else {
        base << (code - 1)
    }
}
impl Mlo<'_> {
    fn validate(&self) -> Result<(), Error> {
        if self.address == [0; 6]
            || self.address[0] & 1 != 0
            || self.partners.len() > MAX_PARTNERS
            || self.ieee_link > 15
            || self.partners.iter().enumerate().any(|(i, p)| {
                p.vdev > 255
                    || self.partners[..i]
                        .iter()
                        .any(|q| q.hardware_link == p.hardware_link)
            })
        {
            return Err(Error::Capability);
        }
        Ok(())
    }
    fn write(&self, out: &mut [u8]) {
        let mut flags = self.flags.bits() | (u32::from(self.peer_id.is_some()) << 4);
        if self.eml_cap & 1 != 0 {
            flags |= 1 << 6;
            words(
                &mut out[28..],
                &[
                    delay((self.eml_cap >> 11) & 15, 10, 128),
                    delay((self.eml_cap >> 4) & 7, 5, 16),
                    delay((self.eml_cap >> 1) & 7, 4, 32),
                ],
            );
        }
        tlv(out, 976, 36);
        words(&mut out[4..], &[flags]);
        out[8..14].copy_from_slice(&self.address);
        words(
            &mut out[16..],
            &[
                self.flags.logical.unwrap_or(0),
                self.peer_id.unwrap_or(0),
                self.ieee_link,
            ],
        );
    }
    fn write_partners(&self, out: &mut [u8]) {
        for (record, partner) in out.as_chunks_mut::<20>().0.iter_mut().zip(self.partners) {
            tlv(record, 968, 16);
            words(
                &mut record[4..],
                &[
                    partner.vdev,
                    partner.hardware_link,
                    partner.flags.bits(),
                    partner.flags.logical.unwrap_or(0),
                ],
            );
        }
    }
}

/// Firmware association parameters, supplied by the MAC capability policy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Association<'a> {
    /// New association rather than reassociation.
    pub new_assoc: bool,
    /// Association identifier.
    pub aid: u32,
    /// Requested capabilities and authorization policy.
    pub flags: Flags,
    /// Capability information.
    pub caps: u32,
    /// Listen interval.
    pub listen_interval: u32,
    /// HT capability word.
    pub ht_caps: u32,
    /// Maximum MPDU size.
    pub max_mpdu: u32,
    /// MPDU density.
    pub mpdu_density: u32,
    /// Rate capability word.
    pub rate_caps: u32,
    /// Number of spatial streams (1–8).
    pub nss: u32,
    /// VHT capability word.
    pub vht_caps: u32,
    /// Firmware PHY mode.
    pub phy_mode: u32,
    /// Bandwidth-specific NSS override.
    pub bw_rxnss_override: u32,
    /// Legacy rate bytes.
    pub legacy_rates: &'a [u8],
    /// HT rate bytes.
    pub ht_rates: &'a [u8],
    /// VHT capability, absent if not negotiated.
    pub vht: Option<Vht>,
    /// HE capabilities.
    pub he: He<'a>,
    /// Minimum data rate.
    pub min_data_rate: u8,
    /// Allowed subchannels (firmware puncturing bitmap).
    pub punct_bitmap: u32,
    /// EHT capabilities.
    pub eht: Eht<'a>,
    /// Multi-link parameters, absent for single-link peers.
    pub mlo: Option<Mlo<'a>>,
}

fn words(out: &mut [u8], values: &[u32]) {
    for (chunk, value) in out.as_chunks_mut::<4>().0.iter_mut().zip(values) {
        *chunk = value.to_le_bytes();
    }
}
fn tlv(out: &mut [u8], tag: u16, len: u16) {
    words(out, &[u32::from(tag) << 16 | u32::from(len)]);
}
fn array(out: &mut [u8], tag: u16, len: usize) -> (&mut [u8], &mut [u8]) {
    let (record, rest) = out.split_at_mut(4 + len);
    // All lengths are validated against the command's compile-time bounds.
    tlv(
        record,
        tag,
        len.to_le_bytes()
            .first_chunk::<2>()
            .copied()
            .map_or(0, u16::from_le_bytes),
    );
    (&mut record[4..], rest)
}
fn rates<'a>(out: &'a mut [u8], bytes: &[u8]) -> &'a mut [u8] {
    let (record, rest) = array(out, 17, bytes.len().next_multiple_of(4));
    record[..bytes.len()].copy_from_slice(bytes);
    rest
}
fn mcs<'a>(out: &'a mut [u8], tag: u16, sets: &[Mcs]) -> &'a mut [u8] {
    let (record, rest) = array(out, 18, sets.len() * 12);
    for (entry, set) in record.as_chunks_mut::<12>().0.iter_mut().zip(sets) {
        tlv(entry, tag, 8);
        words(&mut entry[4..], &[set.rx, set.tx]);
    }
    rest
}

impl Association<'_> {
    fn length(&self, target: Target) -> Result<usize, Error> {
        if target.vif.vdev > 255 || target.address == [0; 6] || target.address[0] & 1 != 0 {
            return Err(Error::Target);
        }
        if !(1..=8).contains(&self.nss)
            || self.legacy_rates.len() > MAX_RATES
            || self.ht_rates.len() > MAX_RATES
            || self.he.mcs.len() > MAX_MCS_SETS
            || self.eht.mcs.len() > MAX_MCS_SETS
        {
            return Err(Error::Capability);
        }
        if let Some(ml) = self.mlo {
            ml.validate()?;
        }
        Ok(FIXED_BYTES
            + 24
            + 24
            + self.legacy_rates.len().next_multiple_of(4)
            + self.ht_rates.len().next_multiple_of(4)
            + 12 * (self.he.mcs.len() + self.eht.mcs.len())
            + self.mlo.map_or(0, |ml| 40 + 20 * ml.partners.len()))
    }
    fn fixed(&self, target: Target, flags: (u32, u32), out: &mut [u8]) -> Result<(), Error> {
        words(out, &[MessageId::PEER_ASSOC.get()]);
        tlv(&mut out[4..], 101, 244);
        out[8..14].copy_from_slice(&target.address);
        words(
            &mut out[16..],
            &[
                target.vif.vdev,
                u32::from(self.new_assoc),
                self.aid,
                flags.0,
                self.caps,
                self.listen_interval,
                self.ht_caps,
                self.max_mpdu,
                self.mpdu_density,
                self.rate_caps,
                self.nss,
                self.vht_caps,
                self.phy_mode,
            ],
        );
        words(
            &mut out[76..],
            &[
                u32::try_from(self.legacy_rates.len()).map_err(|_| Error::Capability)?,
                u32::try_from(self.ht_rates.len()).map_err(|_| Error::Capability)?,
                self.bw_rxnss_override,
            ],
        );
        self.he.ppe.write(&mut out[88..]);
        words(
            &mut out[128..],
            &[
                self.he.mac[0],
                self.he.operations,
                self.he.phy[0],
                self.he.phy[1],
                self.he.phy[2],
                u32::try_from(self.he.mcs.len()).map_err(|_| Error::Capability)?,
                self.he.mac[1],
                self.he.internal,
                u32::from(self.min_data_rate),
                self.he.band_6ghz,
            ],
        );
        words(
            &mut out[180..],
            &[
                flags.1,
                self.punct_bitmap,
                self.eht.mac[0],
                self.eht.mac[1],
                self.eht.phy[0],
                self.eht.phy[1],
                self.eht.phy[2],
                u32::from(self.eht.disable_mcs15) * 0x40,
            ],
        );
        self.eht.ppe.write(&mut out[212..]);
        Ok(())
    }
    /// Serialize the complete association command into caller-owned storage.
    /// # Errors
    /// Invalid target, flags, counts, or insufficient output capacity.
    pub fn write(&self, target: Target, dst: &mut [u8]) -> Result<usize, Error> {
        let len = self.length(target)?;
        let flags = self.flags.wire(!self.ht_rates.is_empty())?;
        let out = dst.get_mut(..len).ok_or(Error::Buffer)?;
        out.fill(0);
        let (fixed, rest) = out.split_at_mut(FIXED_BYTES);
        self.fixed(target, flags, fixed)?;
        let rest = rates(rates(rest, self.legacy_rates), self.ht_rates);
        let (vht, rest) = rest.split_at_mut(24);
        tlv(vht, 102, 20);
        if let Some(v) = self.vht {
            words(&mut vht[4..], &[v.tx_max, v.mcs.tx, v.rx_max, v.mcs.rx]);
        }
        let rest = mcs(rest, 645, self.he.mcs);
        let (ml, rest) = array(rest, 18, if self.mlo.is_some() { 40 } else { 0 });
        if let Some(mlo) = self.mlo {
            mlo.write(ml);
        }
        let rest = mcs(rest, 964, self.eht.mcs);
        let (partners, _) = array(rest, 18, self.mlo.map_or(0, |ml| 20 * ml.partners.len()));
        if let Some(ml) = self.mlo {
            ml.write_partners(partners);
        }
        Ok(len)
    }
}

/// Bounded, immutable single-link association parameters retained across
/// asynchronous peer creation, queue setup and firmware confirmation.
/// Borrowed netlink/capability storage never escapes the request.
#[derive(Debug)]
pub struct SingleAssociation {
    scalar: Association<'static>,
    rates: [u8; MAX_RATES],
    ht: [u8; MAX_RATES],
    he: [Mcs; MAX_MCS_SETS],
    eht: [Mcs; MAX_MCS_SETS],
    lengths: [usize; 4],
}

impl SingleAssociation {
    /// Capture the negotiated parameters before reserving any physical peer.
    ///
    /// # Errors
    /// Invalid target, unsupported multi-link input, capabilities or flags.
    pub fn new(target: Target, input: &Association<'_>) -> Result<Self, Error> {
        if input.mlo.is_some() {
            return Err(Error::Capability);
        }
        input.length(target)?;
        input.flags.wire(!input.ht_rates.is_empty())?;
        let mut rates = [0; MAX_RATES];
        let mut ht = [0; MAX_RATES];
        let mut he = [Mcs::default(); MAX_MCS_SETS];
        let mut eht = [Mcs::default(); MAX_MCS_SETS];
        let lengths = [
            input.legacy_rates.len(),
            input.ht_rates.len(),
            input.he.mcs.len(),
            input.eht.mcs.len(),
        ];
        rates[..lengths[0]].copy_from_slice(input.legacy_rates);
        ht[..lengths[1]].copy_from_slice(input.ht_rates);
        he[..lengths[2]].copy_from_slice(input.he.mcs);
        eht[..lengths[3]].copy_from_slice(input.eht.mcs);
        Ok(Self {
            scalar: Association {
                legacy_rates: &[],
                ht_rates: &[],
                he: He {
                    mcs: &[],
                    ..input.he
                },
                eht: Eht {
                    mcs: &[],
                    ..input.eht
                },
                mlo: None,
                ..*input
            },
            rates,
            ht,
            he,
            eht,
            lengths,
        })
    }

    /// Association identifier from the retained negotiated parameters.
    #[must_use = "register the original negotiated association ID"]
    pub const fn aid(&self) -> u32 {
        self.scalar.aid
    }

    /// The original negotiated protected-management flag.
    #[must_use = "apply negotiated management protection"]
    pub const fn pmf(&self) -> bool {
        self.scalar.flags.basic & Flags::PMF != 0
    }

    /// Whether the original negotiated association uses `QoS`.
    #[must_use = "select the negotiated queue geometry"]
    pub const fn qos(&self) -> bool {
        self.scalar.flags.basic & Flags::QOS != 0
    }

    /// Borrow the exact original negotiated parameters for firmware encoding.
    #[must_use = "encode the original retained parameters"]
    pub fn parameters(&self) -> Association<'_> {
        Association {
            legacy_rates: &self.rates[..self.lengths[0]],
            ht_rates: &self.ht[..self.lengths[1]],
            he: He {
                mcs: &self.he[..self.lengths[2]],
                ..self.scalar.he
            },
            eht: Eht {
                mcs: &self.eht[..self.lengths[3]],
                ..self.scalar.eht
            },
            ..self.scalar
        }
    }
}
