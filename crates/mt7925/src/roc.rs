// SPDX-License-Identifier: GPL-2.0-only
//! Connac3 channel privilege requests, including multi-link grants.
//!
//! The ROC width enumeration differs from the BSS RLM width enumeration.
//! A firmware grant is temporary channel privilege, not RF authorization.

use wireless_ieee80211::channel::Band;

use crate::{
    capability::Capabilities,
    control::{Bandwidth, ChannelContext},
    mcu::{Command, Operation},
    regulatory::{Access, Permit, Regulatory},
    scan,
    station::{Kind, Phase, Registry},
    status::Station,
    tlv,
};

/// Unified remain-on-channel command.
pub const COMMAND: Command = Command::Unified {
    id: 0x27,
    operation: Operation::Set,
};
/// Unsolicited grant event.
pub const EVENT: u8 = 0x27;
/// Maximum primary and subordinate links in one request.
pub const MAX_LINKS: usize = 3;
/// Maximum request extent.
pub const MAX_REQUEST: usize = 4 + MAX_LINKS * 24;
/// Reference grant wait in milliseconds.
pub const GRANT_WAIT_MS: u64 = 4000;

/// Host-selected channel privilege purpose.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose {
    /// Join an existing network.
    Join,
    /// Remain on a channel without implicitly authorizing transmission.
    Listen,
    /// Off-channel transmission with an explicit transmit permit.
    Transmit,
    /// Start a group owner/BSS.
    StartBss,
    /// Obtain channel privilege for DFS listening, not a CAC result.
    Cac,
    /// Simultaneous multi-link operation selected by the association owner.
    Str,
    /// Multi-link single-radio operation (AG/AA selected by band).
    Mlsr,
    /// Three-link hybrid operation.
    Hybrid,
    /// Enhanced multi-link single-radio operation.
    Emlsr,
}

impl Purpose {
    const fn access(self) -> Access {
        match self {
            Self::Listen | Self::Cac => Access::Listen,
            Self::Join | Self::Transmit | Self::Str | Self::Mlsr | Self::Hybrid | Self::Emlsr => {
                Access::Client
            }
            Self::StartBss => Access::Initiate,
        }
    }

    const fn multiple(self) -> bool {
        matches!(self, Self::Str | Self::Mlsr | Self::Hybrid | Self::Emlsr)
    }
}

/// One exact interface incarnation and its current regulatory permission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Link {
    /// Active interface owning the requested BSS.
    pub station: Station,
    /// Exact permitted channel geometry.
    pub permit: Permit,
}

/// Borrowed channel privilege plan; first link is the original primary.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// Requested operation.
    pub purpose: Purpose,
    /// Link inventory in primary-first order.
    pub links: &'a [Link],
    /// Requested privilege interval in milliseconds.
    pub duration_ms: u32,
}

/// ROC validation or event failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid BSS, channel, interval or link geometry.
    Geometry,
    /// Regulatory permission is stale or insufficient.
    Denied,
    /// Requested MLO mode is not reported by the hardware.
    Capability,
    /// Insufficient output.
    Output,
    /// Malformed event TLV.
    Wire(tlv::Error),
}

impl From<tlv::Error> for Error {
    fn from(error: tlv::Error) -> Self {
        Self::Wire(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Target {
    pub(crate) link: Link,
    pub(crate) bss: u8,
    pub(crate) band: u8,
    pub(crate) width: u8,
    pub(crate) primary: u8,
    pub(crate) center: u8,
    pub(crate) sco: u8,
}

/// Exact command identity and validated link inventory retained until abort/fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Prepared {
    pub(crate) targets: [Option<Target>; MAX_LINKS],
    pub(crate) token: u8,
    pub(crate) request_type: u8,
    pub(crate) duration_ms: u32,
    pub(crate) purpose: Purpose,
}

fn geometry(channel: ChannelContext) -> Result<(u8, u8, u8, u8, u8), Error> {
    channel.body().map_err(|_| Error::Geometry)?;
    let band = scan::band(channel.control.band).ok_or(Error::Geometry)?;
    let primary = u8::try_from(channel.control.number).map_err(|_| Error::Geometry)?;
    let center = u8::try_from(channel.center.number).map_err(|_| Error::Geometry)?;
    let (width, mhz) = match channel.width {
        Bandwidth::Mhz20 => (0, 20),
        Bandwidth::Mhz40 => (0, 40),
        Bandwidth::Mhz80 => (1, 80),
        Bandwidth::Mhz160 => (2, 160),
        _ => return Err(Error::Geometry),
    };
    // The local reference uses the primary 40 MHz block for SCO in
    // single-link ROC, not simply the sign of primary versus full center.
    let sco = if mhz == 20 {
        0
    } else {
        let start = i32::from(center) - (mhz / 5 / 2 - 2);
        let index = (i32::from(primary) - start) / 4;
        if index % 2 == 0 { 1 } else { 3 }
    };
    Ok((band, width, primary, center, sco))
}

fn request_type(purpose: Purpose, count: usize, caps: Capabilities, ag: bool) -> Result<u8, Error> {
    let chip = caps.chip.unwrap_or(0);
    if purpose.multiple() && (chip & (1 << 8) == 0 || count < 2) {
        return Err(Error::Capability);
    }
    if !purpose.multiple() && count != 1 {
        return Err(Error::Geometry);
    }
    match purpose {
        Purpose::Join => Ok(0),
        Purpose::Listen => Ok(1),
        Purpose::Transmit => Ok(2),
        Purpose::StartBss => Ok(3),
        Purpose::Cac => Ok(4),
        Purpose::Str if caps.phy.dbdc != 0 && (count == 2 || chip & (1 << 10) != 0) => Ok(0),
        Purpose::Mlsr if count == 2 => Ok(if ag { 10 } else { 11 }),
        Purpose::Hybrid if count == 3 && chip & (1 << 10) != 0 => Ok(12),
        Purpose::Emlsr if count == 2 && chip & (1 << 9) != 0 => Ok(13),
        _ => Err(Error::Capability),
    }
}

impl Request<'_> {
    /// Resolve all target incarnations and permissions before encoding.
    ///
    /// # Errors
    /// Invalid or duplicate links, unsupported mode, or stale permits.
    pub fn prepare(
        &self,
        registry: &Registry,
        regulatory: &Regulatory,
        caps: Capabilities,
        token: u8,
    ) -> Result<Prepared, Error> {
        if self.links.is_empty() || self.links.len() > MAX_LINKS || self.duration_ms == 0 {
            return Err(Error::Geometry);
        }
        let mut targets = [None; MAX_LINKS];
        let mut ag = false;
        for (index, link) in self.links.iter().copied().enumerate() {
            if !regulatory.current(link.permit)
                || link.permit.access() < self.purpose.access()
                || link.permit.generation().epoch() != link.station.epoch
            {
                return Err(Error::Denied);
            }
            let record = registry.record(link.station).map_err(|_| Error::Geometry)?;
            let Kind::Interface { bss } = record.kind else {
                return Err(Error::Geometry);
            };
            if record.phase != Phase::Active
                || targets.iter().flatten().any(|old: &Target| old.bss == bss)
            {
                return Err(Error::Geometry);
            }
            let channel = link.permit.channel();
            if matches!(
                self.purpose,
                Purpose::Listen | Purpose::Transmit | Purpose::Cac
            ) && channel.width != Bandwidth::Mhz20
            {
                return Err(Error::Geometry);
            }
            let (band, width, primary, center, sco) = geometry(channel)?;
            ag |= channel.control.band == Band::Ghz2;
            targets[index] = Some(Target {
                link,
                bss,
                band,
                width,
                primary,
                center,
                sco,
            });
        }
        let request_type = request_type(self.purpose, self.links.len(), caps, ag)?;
        Ok(Prepared {
            targets,
            token,
            request_type,
            duration_ms: self.duration_ms,
            purpose: self.purpose,
        })
    }
}

impl Prepared {
    /// Encode exact primary-first acquire/sub-link TLVs.
    ///
    /// # Errors
    /// Insufficient output for the full request.
    pub fn encode(self, output: &mut [u8]) -> Result<usize, Error> {
        let count = self.targets.iter().flatten().count();
        let len = 4 + count * 24;
        let out = output.get_mut(..len).ok_or(Error::Output)?;
        out.fill(0);
        for (index, target) in self.targets.iter().flatten().enumerate() {
            let at = 4 + index * 24;
            let body = &mut out[at..at + 24];
            body[0] = if index == 0 { 0 } else { 3 };
            body[2] = 24;
            body[4] = target.bss;
            body[5] = self.token;
            body[6] = target.primary;
            body[7] = target.sco;
            body[8] = target.band;
            body[9] = target.width;
            body[10] = target.center;
            body[12] = target.width;
            body[13] = target.center;
            body[15] = self.request_type;
            body[16..20].copy_from_slice(&self.duration_ms.to_le_bytes());
            body[20] = if self.purpose == Purpose::Str {
                0xfe
            } else {
                0xff
            };
            body[22] = u8::from(self.purpose.multiple());
        }
        Ok(len)
    }

    /// Abort the original primary BSS and token, including subordinate links.
    #[must_use = "abort exactly the original channel privilege"]
    pub fn abort(self) -> [u8; 16] {
        let bss = self.targets[0].map_or(0, |target| target.bss);
        [
            0, 0, 0, 0, 1, 0, 12, 0, bss, self.token, 0xff, 0, 0, 0, 0, 0,
        ]
    }

    /// Check every retained permit without changing the original selection.
    #[must_use = "never enable transmission using stale regulatory permission"]
    pub fn current(self, regulatory: &Regulatory) -> bool {
        self.targets
            .iter()
            .flatten()
            .all(|target| regulatory.current(target.link.permit))
    }

    /// Original interface incarnations included in the privilege.
    pub fn stations(&self) -> impl Iterator<Item = Station> + '_ {
        self.targets
            .iter()
            .flatten()
            .map(|target| target.link.station)
    }
}

/// Firmware grant for one original BSS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Grant {
    /// Whether this is a subordinate-link grant.
    pub subordinate: bool,
    /// Original firmware BSS.
    pub bss: u8,
    /// Wire privilege token.
    pub token: u8,
    /// Raw firmware result status.
    pub status: u8,
    /// Primary channel.
    pub primary: u8,
    /// Secondary channel orientation.
    pub sco: u8,
    /// RF frequency band.
    pub band: u8,
    /// ROC-specific width code.
    pub width: u8,
    /// First center.
    pub center: u8,
    /// Second center.
    pub center2: u8,
    /// Original request type.
    pub request_type: u8,
    /// Assigned concurrent radio index.
    pub radio: u8,
    /// Granted interval in milliseconds.
    pub duration_ms: u32,
}

/// Validated grant batch; no partial event is exposed.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Grants {
    entries: [Option<Grant>; MAX_LINKS],
}

impl Grants {
    /// Borrow all recognized primary/subordinate grants.
    pub fn iter(&self) -> impl Iterator<Item = Grant> + '_ {
        self.entries.iter().flatten().copied()
    }
}

/// Decode the complete ROC event TLV stream.
///
/// # Errors
/// Malformed prefix/record or more than three grant records.
pub fn grants(payload: &[u8]) -> Result<Grants, Error> {
    let mut input = payload.get(4..).ok_or(Error::Geometry)?;
    let mut grants = Grants::default();
    let mut count = 0;
    while !input.is_empty() {
        let (record, rest) = tlv::split(input)?;
        input = rest;
        if !matches!(record.tag, 0 | 4) {
            continue;
        }
        let b = record.body.first_chunk::<16>().ok_or(Error::Geometry)?;
        let grant = Grant {
            subordinate: record.tag == 4,
            bss: b[0],
            token: b[1],
            status: b[2],
            primary: b[3],
            sco: b[4],
            band: b[5],
            width: b[6],
            center: b[7],
            center2: b[8],
            request_type: b[9],
            radio: b[10],
            duration_ms: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
        };
        let slot = grants.entries.get_mut(count).ok_or(Error::Geometry)?;
        *slot = Some(grant);
        count += 1;
    }
    Ok(grants)
}
