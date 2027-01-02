// SPDX-License-Identifier: GPL-2.0-only
//! Project original normalized measurements into the nl80211 station ABI.
//! Derive a numeric HE bitrate only from a complete observed allocation.

use super::{Capability, LinkRate};
use crate::nl80211::uapi as u;
use wireless_ieee80211::phy::{Bandwidth, Guard, Ru};
use wireless_mac80211::rate_quality::{Allocation, Format, Index, Mode, Phy, Rate};

type Field = (u16, Option<u8>);
const ABSENT: Field = (0, None);

/// Report the individually observed HE MCS and guard interval when the
/// hardware provides insufficient evidence for a complete rate.
pub fn with_he_mcs_gi<R>(mcs: u8, gi: Guard, consume: impl FnOnce(Option<LinkRate<'_>>) -> R) -> R {
    if mcs > 11 {
        return consume(None);
    }
    let mcs = [mcs];
    let guard = [match gi {
        Guard::Ns800 => 0,
        Guard::Ns1600 => 1,
        Guard::Ns3200 => 2,
    }];
    let fields = [
        Capability {
            kind: u::NL80211_RATE_INFO_HE_MCS,
            bytes: &mcs,
        },
        Capability {
            kind: u::NL80211_RATE_INFO_HE_GI,
            bytes: &guard,
        },
    ];
    consume(Some(LinkRate {
        bitrate: None,
        fields: &fields,
    }))
}

/// Project an original normalized rate into the station report without
/// inventing a bitrate, guard interval, or allocation.
///
/// The callback borrows locally assembled fields. A PHY format that has no
/// truthful representation in this UAPI is omitted, rather than encoded
/// using the default values of an unrelated format.
pub fn with_observed_rate<R>(
    observed: Option<Rate>,
    consume: impl FnOnce(Option<LinkRate<'_>>) -> R,
) -> R {
    let Some(observed) = observed.and_then(observed_rate) else {
        return consume(None);
    };
    let mut fields = [Capability {
        kind: 0,
        bytes: &[],
    }; 6];
    let mut len = 0;
    for (field, (kind, value)) in fields
        .iter_mut()
        .zip(observed.fields.iter().filter(|(kind, _)| *kind != 0))
    {
        *field = Capability {
            kind: *kind,
            bytes: value.as_slice(),
        };
        len += 1;
    }
    consume(fields.get(..len).map(|fields| LinkRate {
        bitrate: observed.bitrate,
        fields,
    }))
}

struct ObservedRate {
    bitrate: Option<u32>,
    // All non-bitrate UAPI fields here are either flags or single octets.
    fields: [Field; 6],
}

const fn ru_field(phy: Phy, ru: Ru) -> Option<Field> {
    let (kind, code) = match phy {
        Phy::He => (
            u::NL80211_RATE_INFO_HE_RU_ALLOC,
            match ru {
                Ru::R26 => 0,
                Ru::R52 => 1,
                Ru::R106 => 2,
                Ru::R242 => 3,
                Ru::R484 => 4,
                Ru::R996 => 5,
                Ru::Two996 => 6,
                _ => return None,
            },
        ),
        Phy::Eht => (
            u::NL80211_RATE_INFO_EHT_RU_ALLOC,
            match ru {
                Ru::R26 => 0,
                Ru::R52 => 1,
                Ru::R52Plus26 => 2,
                Ru::R106 => 3,
                Ru::R106Plus26 => 4,
                Ru::R242 => 5,
                Ru::R484 => 6,
                Ru::R484Plus242 => 7,
                Ru::R996 => 8,
                Ru::R996Plus484 => 9,
                Ru::R996Plus484Plus242 => 10,
                Ru::Two996 => 11,
                Ru::Two996Plus484 => 12,
                Ru::Three996 => 13,
                Ru::Three996Plus484 => 14,
                Ru::Four996 => 15,
            },
        ),
        _ => return None,
    };
    Some((kind, Some(code)))
}

fn shape_fields(rate: Rate, width: u32) -> Option<[Field; 2]> {
    let bandwidth = match rate.allocation {
        Some(Allocation::Ru(ru)) => {
            if ru.minimum_bandwidth().subchannels() * 20 > width {
                return None;
            }
            return Some([ABSENT, ru_field(rate.phy, ru)?]);
        }
        // There is no puncturing field in the station rate ABI. Report the
        // actual PHY width only; never compute a full-band bitrate from it.
        Some(Allocation::Full(bandwidth) | Allocation::Punctured { bandwidth, .. }) => {
            if bandwidth.subchannels() * 20 != width {
                return None;
            }
            Some(bandwidth)
        }
        None => None,
    };
    // A missing RU in a MU or extended-range report must not turn
    // into a full-band rate.
    if bandwidth.is_none()
        && matches!(rate.phy, Phy::He | Phy::Eht)
        && (rate.mode != Some(Mode::Su)
            || !matches!(
                (rate.phy, rate.format),
                (Phy::He, Some(Format::HeSu)) | (Phy::Eht, Some(Format::EhtMu))
            ))
    {
        return None;
    }
    let kind = match (width, bandwidth) {
        (20, _) => 0,
        (40, _) => u::NL80211_RATE_INFO_40_MHZ_WIDTH,
        (80, _) => u::NL80211_RATE_INFO_80_MHZ_WIDTH,
        (160, Some(Bandwidth::M80Plus80)) => u::NL80211_RATE_INFO_80P80_MHZ_WIDTH,
        (160, _) => u::NL80211_RATE_INFO_160_MHZ_WIDTH,
        (320, _) => u::NL80211_RATE_INFO_320_MHZ_WIDTH,
        _ => return None,
    };
    Some([(kind, None), ABSENT])
}

fn observed_rate(rate: Rate) -> Option<ObservedRate> {
    if !rate.valid() {
        return None;
    }
    let width = rate.width_mhz?.get();
    if !matches!(width, 20 | 40 | 80 | 160 | 320) || (rate.phy != Phy::Eht && width > 160) {
        return None;
    }
    let [width_field, allocation] = shape_fields(rate, width)?;
    let nss = rate.nss.and_then(|nss| u8::try_from(nss.get()).ok());
    let gi = rate.gi_ns.map(core::num::NonZeroU32::get);
    let mut bitrate = None;
    let [mcs, streams, guard, dcm] = match (rate.phy, rate.index) {
        (Phy::Dsss | Phy::Ofdm, Index::Legacy(legacy)) if width == 20 && nss == Some(1) => {
            bitrate = Some(legacy.get());
            [ABSENT; 4]
        }
        (Phy::Ht, Index::Mcs(mcs)) if matches!(width, 20 | 40) => {
            let streams = nss.filter(|nss| (1..=4).contains(nss))?;
            [
                (u::NL80211_RATE_INFO_MCS, Some((streams - 1) * 8 + mcs)),
                ABSENT,
                short_gi(gi?)?,
                ABSENT,
            ]
        }
        (Phy::Ht, Index::HtSpecial(mcs))
            if matches!(width, 20 | 40) && (mcs != 32 || width == 40) =>
        {
            [
                (u::NL80211_RATE_INFO_MCS, Some(mcs)),
                ABSENT,
                short_gi(gi?)?,
                ABSENT,
            ]
        }
        (Phy::Vht, Index::Mcs(mcs)) if matches!(width, 20 | 40 | 80 | 160) => [
            (u::NL80211_RATE_INFO_VHT_MCS, Some(mcs)),
            (
                u::NL80211_RATE_INFO_VHT_NSS,
                Some(nss.filter(|nss| (1..=8).contains(nss))?),
            ),
            short_gi(gi?)?,
            ABSENT,
        ],
        (Phy::He | Phy::Eht, Index::Mcs(mcs)) => {
            let streams = nss?;
            let fields = he_eht_fields(rate, mcs, streams, gi)?;
            if rate.phy == Phy::He {
                bitrate = he_bitrate(rate, mcs, streams, gi);
            }
            fields
        }
        _ => return None,
    };
    Some(ObservedRate {
        bitrate,
        fields: [width_field, allocation, mcs, streams, guard, dcm],
    })
}

fn he_bitrate(rate: Rate, mcs: u8, nss: u8, gi: Option<u32>) -> Option<u32> {
    let kbps = wireless_ieee80211::phy::Rate::He {
        mcs,
        nss,
        allocation: rate.allocation?,
        gi: match gi? {
            800 => Guard::Ns800,
            1600 => Guard::Ns1600,
            3200 => Guard::Ns3200,
            _ => return None,
        },
        dcm: rate.dcm?,
    }
    .kbps()
    .ok()?;
    // Both nl80211 bitrate attributes count whole 100 kbit/s units.
    Some(kbps.numerator() / kbps.denominator() / 100)
}

fn he_eht_fields(rate: Rate, mcs: u8, nss: u8, gi: Option<u32>) -> Option<[Field; 4]> {
    if !(1..=8).contains(&nss) {
        return None;
    }
    let (mcs_kind, nss_kind, gi_kind) = if rate.phy == Phy::He {
        (
            u::NL80211_RATE_INFO_HE_MCS,
            u::NL80211_RATE_INFO_HE_NSS,
            u::NL80211_RATE_INFO_HE_GI,
        )
    } else {
        (
            u::NL80211_RATE_INFO_EHT_MCS,
            u::NL80211_RATE_INFO_EHT_NSS,
            u::NL80211_RATE_INFO_EHT_GI,
        )
    };
    let guard = match gi {
        None => ABSENT,
        Some(800) => (gi_kind, Some(0)),
        Some(1600) => (gi_kind, Some(1)),
        Some(3200) => (gi_kind, Some(2)),
        _ => return None,
    };
    let dcm = if rate.phy == Phy::He {
        rate.dcm.map_or(ABSENT, |dcm| {
            (u::NL80211_RATE_INFO_HE_DCM, Some(u8::from(dcm)))
        })
    } else {
        ABSENT
    };
    Some([(mcs_kind, Some(mcs)), (nss_kind, Some(nss)), guard, dcm])
}

const fn short_gi(gi: u32) -> Option<Field> {
    match gi {
        400 => Some((u::NL80211_RATE_INFO_SHORT_GI, None)),
        // Absence of the short-GI flag represents known long GI in HT/VHT.
        800 => Some(ABSENT),
        _ => None,
    }
}
