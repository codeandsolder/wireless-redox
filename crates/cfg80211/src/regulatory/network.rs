// SPDX-License-Identifier: GPL-2.0-only
//! Client RF evidence from the exact received AP advertisement.
//!
//! Channel operation and TPE encoding follow the pinned Linux 6.18
//! ieee80211_{ht,vht,he,eht}.h and mac80211/util.c, parse.c, mlme.c.
//! An AP supplies additional constraints, not local installation authority.

use crate::dispatch::bss::{self, Advertisement};
use wireless_ieee80211::{
    channel::{Band, Channel},
    element::{ElementId, Elements},
};

use super::{
    ChannelDef, Error, Grant, Limits, NetworkEvidence, NetworkGrant, Owner, PolicyProvider,
    PowerClass, Width,
};

const fn singleton<'a>(slot: &mut Option<&'a [u8]>, bytes: &'a [u8]) -> Result<(), Error> {
    if slot.replace(bytes).is_some() {
        return Err(Error::Evidence);
    }
    Ok(())
}

#[derive(Debug, Default)]
struct Operation<'a> {
    ds: Option<&'a [u8]>,
    ht: Option<&'a [u8]>,
    vht: Option<&'a [u8]>,
    vht_cap: Option<&'a [u8]>,
    he: Option<&'a [u8]>,
    eht: Option<&'a [u8]>,
    country: Option<&'a [u8]>,
    reduction: Option<&'a [u8]>,
}

impl<'a> Operation<'a> {
    fn parse(ies: &'a [u8]) -> Result<Self, Error> {
        let mut op = Self::default();
        for element in Elements::new(ies) {
            let element = element.map_err(|_| Error::Evidence)?;
            let slot = match element.id {
                ElementId::Standard(3) => &mut op.ds,
                ElementId::Standard(7) => &mut op.country,
                ElementId::Standard(32) => &mut op.reduction,
                ElementId::Standard(61) => &mut op.ht,
                ElementId::Standard(191) => &mut op.vht_cap,
                ElementId::Standard(192) => &mut op.vht,
                ElementId::Extension(36) => &mut op.he,
                ElementId::Extension(106) => &mut op.eht,
                _ => continue,
            };
            singleton(slot, element.payload)?;
        }
        Ok(op)
    }
}

fn frequency(band: Band, number: u8) -> Result<u32, Error> {
    Channel {
        band,
        number: u16::from(number),
    }
    .frequency_khz()
    .ok_or(Error::Geometry)
}

fn geometry(
    primary: Channel,
    width: Width,
    center: u8,
    second: Option<u8>,
    punctured: u16,
) -> Result<ChannelDef, Error> {
    ChannelDef::new(
        primary,
        width,
        frequency(primary.band, center)?,
        second
            .map(|number| frequency(primary.band, number))
            .transpose()?,
        punctured,
    )
}

fn nominal(channel: ChannelDef) -> Result<ChannelDef, Error> {
    ChannelDef::new(
        channel.primary(),
        channel.width(),
        channel.center_khz(),
        channel.second_khz(),
        0,
    )
}

fn ht(primary: Channel, op: Option<&[u8]>) -> Result<ChannelDef, Error> {
    let center = primary.frequency_khz().ok_or(Error::Geometry)?;
    let Some(op) = op else {
        return ChannelDef::new(primary, Width::Legacy20, center, None, 0);
    };
    if op.len() != 22 || u16::from(op[0]) != primary.number {
        return Err(Error::Evidence);
    }
    let (width, center) = match op[1] & 3 {
        0 => (Width::Mhz20, center),
        1 => (
            Width::Mhz40,
            center.checked_add(10_000).ok_or(Error::Geometry)?,
        ),
        3 => (
            Width::Mhz40,
            center.checked_sub(10_000).ok_or(Error::Geometry)?,
        ),
        _ => return Err(Error::Geometry),
    };
    ChannelDef::new(primary, width, center, None, 0)
}

/// Decode revised 80/160/80+80 operation signaling; the explicit older
/// width encodings are handled by the VHT caller.
fn wide(primary: Channel, center: u8, second: u8) -> Result<ChannelDef, Error> {
    match second {
        0 => geometry(primary, Width::Mhz80, center, None, 0),
        other if other.abs_diff(center) == 8 => {
            let channel = geometry(primary, Width::Mhz160, other, None, 0)?;
            let narrow = geometry(primary, Width::Mhz80, center, None, 0)?;
            if channel.compatible(narrow) != Some(channel) {
                return Err(Error::Geometry);
            }
            Ok(channel)
        }
        other => geometry(primary, Width::Mhz80P80, center, Some(other), 0),
    }
}

fn vht(
    primary: Channel,
    base: ChannelDef,
    op: &[u8],
    caps: Option<&[u8]>,
    ht: Option<&[u8]>,
) -> Result<ChannelDef, Error> {
    let [width, first, second, ..] = *op else {
        return Err(Error::Evidence);
    };
    if ht.is_none() {
        return Err(Error::Evidence);
    }
    let mut second = second;
    if let Some(caps) = caps {
        if caps.len() != 12 {
            return Err(Error::Evidence);
        }
        let bytes = caps.get(..4).ok_or(Error::Evidence)?;
        let capability = u32::from_le_bytes(bytes.try_into().map_err(|_| Error::Evidence)?);
        let extension = (capability >> 30) as u8;
        let width_cap = ((capability >> 2) & 3) as u8;
        let ht = ht.ok_or(Error::Evidence)?;
        let ccfs2 = ((u16::from_le_bytes([ht[2], ht[3]]) & 0x1fe0) >> 5) as u8;
        second = match (width_cap, extension) {
            (0, 0) => 0,
            (0, 1..=3) => ccfs2,
            (1, 1 | 2) if second == 0 => ccfs2,
            (1, 0..=3) | (2, 0 | 3) => second,
            _ => return Err(Error::Evidence),
        };
    }
    let result = match width {
        0 => base,
        1 => wide(primary, first, second)?,
        2 => geometry(primary, Width::Mhz160, first, None, 0)?,
        3 => geometry(primary, Width::Mhz80P80, first, Some(second), 0)?,
        _ => return Err(Error::Geometry),
    };
    if result.compatible(base) != Some(result) {
        return Err(Error::Geometry);
    }
    Ok(result)
}

type HeFields<'a> = (Option<&'a [u8]>, Option<&'a [u8]>);

fn he_fields(he: &[u8]) -> Result<HeFields<'_>, Error> {
    let params = u32::from_le_bytes(
        he.get(..4)
            .ok_or(Error::Evidence)?
            .try_into()
            .map_err(|_| Error::Evidence)?,
    );
    let mut rest = he.get(6..).ok_or(Error::Evidence)?;
    let vht = if params & 0x4000 != 0 {
        let (field, tail) = rest.split_at_checked(3).ok_or(Error::Evidence)?;
        rest = tail;
        Some(field)
    } else {
        None
    };
    if params & 0x8000 != 0 {
        rest = rest.get(1..).ok_or(Error::Evidence)?;
    }
    let six = if params & 0x20000 != 0 {
        Some(rest.get(..5).ok_or(Error::Evidence)?)
    } else {
        None
    };
    Ok((vht, six))
}

fn six(primary: Channel, field: &[u8]) -> Result<(ChannelDef, PowerClass), Error> {
    let [number, control, center, second, _] = *field else {
        return Err(Error::Evidence);
    };
    if u16::from(number) != primary.number {
        return Err(Error::Evidence);
    }
    let class = match (control & 0x78) >> 3 {
        0 | 3 => PowerClass::Lpi,
        1 | 4 | 8 => PowerClass::Standard,
        2 => PowerClass::Vlp,
        _ => return Err(Error::Evidence),
    };
    let channel = match (control & 3, second) {
        (0, 0) => geometry(primary, Width::Mhz20, center, None, 0)?,
        (1, 0) => geometry(primary, Width::Mhz40, center, None, 0)?,
        (2, 0) => geometry(primary, Width::Mhz80, center, None, 0)?,
        (3, _) => wide(primary, center, second)?,
        _ => return Err(Error::Geometry),
    };
    Ok((channel, class))
}

fn eht(primary: Channel, base: ChannelDef, op: &[u8]) -> Result<ChannelDef, Error> {
    let params = *op.first().ok_or(Error::Evidence)?;
    let rest = op.get(5..).ok_or(Error::Evidence)?;
    if params & 1 == 0 {
        if params & 2 != 0 {
            return Err(Error::Evidence);
        }
        return Ok(base);
    }
    let [control, first, second, ..] = *rest else {
        return Err(Error::Evidence);
    };
    let punctured = if params & 2 != 0 {
        u16::from_le_bytes(
            rest.get(3..5)
                .ok_or(Error::Evidence)?
                .try_into()
                .map_err(|_| Error::Evidence)?,
        )
    } else {
        0
    };
    let (width, center) = match control & 7 {
        0 => (Width::Mhz20, first),
        1 => (Width::Mhz40, first),
        2 => (Width::Mhz80, first),
        3 => (Width::Mhz160, second),
        4 => (Width::Mhz320, second),
        _ => return Err(Error::Geometry),
    };
    let channel = geometry(primary, width, center, None, punctured)?;
    let nominal = nominal(channel)?;
    // HE/VHT can describe a narrower primary-containing view of the EHT
    // BSS. Punctures outside that view must not invalidate its geometry.
    if nominal.compatible(base).is_none() {
        return Err(Error::Geometry);
    }
    Ok(channel)
}

fn operation(primary: Channel, op: &Operation<'_>) -> Result<(ChannelDef, PowerClass), Error> {
    if primary.band == Band::Ghz2
        && op
            .ds
            .is_some_and(|ds| ds.len() != 1 || u16::from(ds[0]) != primary.number)
    {
        return Err(Error::Evidence);
    }
    if op.vht.is_some_and(|field| field.len() != 5) {
        return Err(Error::Evidence);
    }
    let (he_vht, he_six) = op.he.map(he_fields).transpose()?.unwrap_or((None, None));
    let (mut channel, class) = match primary.band {
        Band::Ghz6 => six(primary, he_six.ok_or(Error::Evidence)?)?,
        Band::Ghz2 | Band::Ghz5 => {
            let base = ht(primary, op.ht)?;
            let channel = he_vht
                .or(op.vht)
                .map(|field| vht(primary, base, field, op.vht_cap, op.ht))
                .transpose()?
                .unwrap_or(base);
            (channel, PowerClass::Legacy)
        }
        _ => return Err(Error::Geometry),
    };
    if let Some(field) = op.eht {
        channel = eht(primary, channel, field)?;
    }
    Ok((channel, class))
}

fn power_value(raw: u8) -> Option<i32> {
    (raw != 127).then_some(i32::from(raw.cast_signed()) * 50)
}

fn minimum(values: impl Iterator<Item = u8>) -> Option<i32> {
    values.filter_map(power_value).min()
}

/// Decode default-category TPE and select only the original occupied
/// subchannels. EHT extension values follow the HE primary-containing
/// group, then the remaining channels in ascending frequency order.
fn envelope(raw: &[u8], ap: ChannelDef, used: ChannelDef) -> Result<Option<Limits>, Error> {
    let (&info, values) = raw.split_first().ok_or(Error::Evidence)?;
    let count = usize::from(info & 7);
    let interpretation = (info >> 3) & 7;
    let category = info >> 6;
    if category > 1 {
        return Err(Error::Evidence);
    }
    let mut limits = Limits::default();
    match interpretation {
        0 | 2 => {
            if count > 3 || values.len() < count + 1 {
                return Err(Error::Evidence);
            }
            let widths = used.nominal_subchannels().count().trailing_zeros() as usize + 1;
            let fields = if count == 3 && values.len() > 4 {
                5
            } else {
                count + 1
            };
            limits.eirp_mbm = minimum(values[..widths.min(fields)].iter().copied());
        }
        1 | 3 => {
            if count > 4 {
                return Err(Error::Evidence);
            }
            let n = if count == 0 { 1 } else { 1 << (count - 1) };
            let (base, extension) = values.split_at_checked(n).ok_or(Error::Evidence)?;
            let extension = if let Some((&header, rest)) = extension.split_first() {
                rest.get(..usize::from(header & 15))
                    .ok_or(Error::Evidence)?
            } else {
                &[]
            };
            if count == 0 {
                limits.psd_mbm_mhz = power_value(base[0]);
            } else {
                let mut channels = [0; 16];
                let mut have = 0;
                for sub in ap.nominal_subchannels() {
                    let slot = channels.get_mut(have).ok_or(Error::Geometry)?;
                    *slot = sub.center_khz;
                    have += 1;
                }
                if n + extension.len() > have {
                    return Err(Error::Evidence);
                }
                channels[..have].sort_unstable();
                let primary = ap.primary().frequency_khz().ok_or(Error::Geometry)?;
                let position = channels[..have]
                    .iter()
                    .position(|&f| f == primary)
                    .ok_or(Error::Geometry)?;
                let offset = position / n * n;
                let mut ceiling = None;
                for sub in used.subchannels() {
                    let i = channels[..have]
                        .iter()
                        .position(|&f| f == sub.center_khz)
                        .ok_or(Error::Geometry)?;
                    let value = if i < offset {
                        extension.get(i)
                    } else if i < offset + n {
                        base.get(i - offset)
                    } else {
                        extension.get(i - n)
                    };
                    if let Some(value) = value.and_then(|&v| power_value(v)) {
                        ceiling = Some(ceiling.map_or(value, |old: i32| old.min(value)));
                    }
                }
                limits.psd_mbm_mhz = ceiling;
            }
        }
        _ => return Err(Error::Evidence),
    }
    // Subordinate-client limits never authorize the ordinary station role.
    Ok((category == 0).then_some(limits))
}

fn country_limits(op: &Operation<'_>, used: ChannelDef) -> Result<Limits, Error> {
    let mut limits = Limits::default();
    if used.primary().band == Band::Ghz6 {
        // The Country triplet power field is reserved in this band.
        return Ok(limits);
    }
    let reduction = match op.reduction {
        None => 0,
        Some([value]) => i32::from(*value),
        Some(_) => return Err(Error::Evidence),
    };
    let Some(country) = op.country else {
        return if op.reduction.is_some() {
            Err(Error::Evidence)
        } else {
            Ok(limits)
        };
    };
    if country.len() < 6 || !country.len().is_multiple_of(2) {
        return Err(Error::Evidence);
    }
    let triplets = &country[3..];
    let (chunks, remainder) = triplets.as_chunks::<3>();
    if !matches!(remainder, [] | [0]) {
        return Err(Error::Evidence);
    }
    let mut primary = false;
    let step = if used.primary().band == Band::Ghz2 {
        1
    } else {
        4
    };
    for triplet in chunks {
        if triplet[0] >= 201 {
            continue;
        }
        if triplet[1] == 0 {
            return Err(Error::Evidence);
        }
        for sub in used.subchannels() {
            let number = Channel::from_frequency_khz(used.primary().band, sub.center_khz)
                .ok_or(Error::Geometry)?
                .number;
            if let Some(delta) = number.checked_sub(u16::from(triplet[0]))
                && delta.is_multiple_of(step)
                && delta / step < u16::from(triplet[1])
            {
                primary |= sub.primary;
                let ceiling = (i32::from(triplet[2].cast_signed()) - reduction) * 100;
                limits = limits.intersection(Limits {
                    eirp_mbm: Some(ceiling),
                    ..Limits::default()
                });
            }
        }
    }
    if op.reduction.is_some() && !primary {
        return Err(Error::Evidence);
    }
    Ok(limits)
}

/// Original AP advertisement, parsed without inferring local RF authority.
#[derive(Debug)]
pub struct NetworkAdvertisement<'a> {
    bssid: [u8; 6],
    seen_ms: u64,
    ies: &'a [u8],
    channel: ChannelDef,
    class: PowerClass,
    op: Operation<'a>,
}

impl<'a> NetworkAdvertisement<'a> {
    /// Parse the actual primary, advertised channel operation and power class.
    /// # Errors
    /// Malformed/conflicting operation or missing 6 GHz power-category evidence.
    #[inline(never)]
    pub fn parse(advertisement: &Advertisement<'a>, primary: Channel) -> Result<Self, Error> {
        if Some(advertisement.metadata.frequency_khz) != primary.frequency_khz() {
            return Err(Error::Evidence);
        }
        Self::from_fields(
            advertisement.bssid,
            primary,
            advertisement.metadata.seen_ms,
            advertisement.ies,
        )
    }

    /// Parse an original admitted, directly transmitted associated beacon.
    ///
    /// The caller has already joined the actual native RX route and PMF
    /// policy. Retain the receive timestamp, never the deferred work time.
    /// # Errors
    /// Wrong management subtype, foreign BSSID or malformed advertisement.
    #[inline(never)]
    pub fn from_beacon(
        frame: &wireless_mac80211::pmf::Admitted<'a>,
        primary: Channel,
        seen_ms: u64,
    ) -> Result<Self, Error> {
        use wireless_ieee80211::management::Kind;
        let addresses = frame.header.addresses;
        if frame.header.kind(frame.body).ok() != Some(Kind::Beacon)
            || addresses.receiver != [255; 6]
            || addresses.bssid != Some(addresses.transmitter)
        {
            return Err(Error::Evidence);
        }
        Self::from_fields(
            addresses.transmitter,
            primary,
            seen_ms,
            frame.body.get(12..).ok_or(Error::Evidence)?,
        )
    }

    #[inline(never)]
    fn from_fields(
        bssid: [u8; 6],
        primary: Channel,
        seen_ms: u64,
        ies: &'a [u8],
    ) -> Result<Self, Error> {
        let op = Operation::parse(ies)?;
        let (channel, class) = operation(primary, &op)?;
        Ok(Self {
            bssid,
            seen_ms,
            ies,
            channel,
            class,
            op,
        })
    }

    /// The actual AP operating definition, including punctures.
    #[must_use = "select only compatible primary-containing waveforms"]
    pub const fn channel(&self) -> ChannelDef {
        self.channel
    }

    /// Qualify a selected primary-containing context and every narrower
    /// fallback. Limits are the common ceiling across those emissions;
    /// the independent local regulatory and board authorities still apply.
    /// # Errors
    /// Incompatible geometry, expired observation or malformed/missing limits.
    #[inline(never)]
    pub fn evidence(&self, used: ChannelDef, now: u64) -> Result<NetworkEvidence, Error> {
        if self.channel.compatible(used) != Some(self.channel) || !bss::recent(now, self.seen_ms) {
            return Err(Error::Evidence);
        }
        let expires_ms = self
            .seen_ms
            .checked_add(bss::MAX_AGE_MS)
            .filter(|&expiry| now < expiry)
            .ok_or(Error::Evidence)?;
        let mut limits = country_limits(&self.op, used)?;
        let mut have_tpe = false;
        for element in Elements::new(self.ies) {
            let element = element.map_err(|_| Error::Evidence)?;
            if element.id == ElementId::Standard(195)
                && let Some(bound) = envelope(element.payload, self.channel, used)?
            {
                have_tpe = true;
                limits = limits.intersection(bound);
            }
        }
        if self.class != PowerClass::Legacy && !have_tpe {
            return Err(Error::Evidence);
        }
        Ok(NetworkEvidence {
            bssid: self.bssid,
            class: self.class,
            channel: used,
            limits,
            expires_ms,
        })
    }
}

/// Original associated-beacon observation, with its native arrival time.
#[derive(Clone, Copy, Debug)]
pub struct Beacon<'a, 'frame> {
    /// Actual PMF-admitted frame, already joined to the original connection.
    pub frame: &'a wireless_mac80211::pmf::Admitted<'frame>,
    /// Actual receive channel from the native descriptor.
    pub primary: Channel,
    /// Host monotonic receive timestamp, captured before deferred delivery.
    pub seen_ms: u64,
}

/// Freshness of one original client set and its independent installation cap.
/// This is not a second RF grant owner; the shared authority owns all expiry.
#[derive(Debug)]
pub struct ClientLifetime {
    installation_expiry: u64,
    last_observed_ms: u64,
}

impl ClientLifetime {
    /// Retain the original observed time before applying the board cap.
    /// # Errors
    /// Invalid original BSS evidence expiry.
    pub fn new(
        evidence: NetworkEvidence,
        installation_expiry: u64,
    ) -> Result<(Self, NetworkEvidence), Error> {
        let last_observed_ms = evidence
            .expires_ms
            .checked_sub(bss::MAX_AGE_MS)
            .ok_or(Error::Evidence)?;
        Ok((
            Self {
                installation_expiry,
                last_observed_ms,
            },
            NetworkEvidence {
                expires_ms: evidence.expires_ms.min(installation_expiry),
                ..evidence
            },
        ))
    }

    /// Requalify the complete original client set from its actual beacon.
    ///
    /// Older deferred observations cannot renew or revoke the set. Changed
    /// channel, power or class requires retirement, not an expiry-only
    /// update. A caller must close the original producers on any error.
    /// Successful renewal keeps every physical configuration identical.
    /// # Errors
    /// Invalid observation, changed constraints or lost authorization.
    #[inline(never)]
    pub fn renew<R: PolicyProvider>(
        &mut self,
        owner: &mut Owner<'_, R>,
        network: &mut NetworkGrant,
        grants: &mut [Option<Grant>],
        beacon: Beacon<'_, '_>,
        now: u64,
    ) -> Result<(), Error> {
        if beacon.seen_ms < self.last_observed_ms {
            return Ok(());
        }
        let original = network.evidence();
        let ap = NetworkAdvertisement::from_beacon(beacon.frame, beacon.primary, beacon.seen_ms)?;
        let fresh = ap.evidence(original.channel, now)?;
        let evidence = NetworkEvidence {
            expires_ms: fresh.expires_ms.min(self.installation_expiry),
            ..fresh
        };
        if evidence
            != (NetworkEvidence {
                expires_ms: evidence.expires_ms,
                ..original
            })
        {
            return Err(Error::Evidence);
        }
        if owner.client_set_deadline(*network, grants, now)?.is_none() {
            return Err(Error::Stale);
        }
        if evidence.expires_ms > original.expires_ms {
            owner.renew_client_set(network, grants, evidence, evidence.expires_ms, now)?;
        }
        self.last_observed_ms = beacon.seen_ms;
        Ok(())
    }
}
