// SPDX-License-Identifier: GPL-2.0-only
//! Allocation-free native-endian nl80211 generic-netlink payload encoding.
//!
//! The kernel adapter supplies family ID, namespace, multicast routing
//! and the live interface binding. No Linux skb layout enters this crate.

use core::num::NonZeroU32;
use wireless_mac80211::{
    pmf::{Notice, NoticeKind},
    rx_security::{MichaelFailure, Scope},
};

pub const CMD_MICHAEL_MIC_FAILURE: u8 = 41;
pub const CMD_UNPROT_DEAUTHENTICATE: u8 = 70;
pub const CMD_UNPROT_DISASSOCIATE: u8 = 71;
pub const CMD_UNPROT_BEACON: u8 = 138;
pub const ATTR_WIPHY: u16 = 1;
pub const ATTR_IFINDEX: u16 = 3;
pub const ATTR_MAC: u16 = 6;
pub const ATTR_KEY_IDX: u16 = 8;
pub const ATTR_KEY_SEQ: u16 = 10;
pub const ATTR_FRAME: u16 = 51;
pub const ATTR_KEY_TYPE: u16 = 55;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Interface {
    pub wiphy: u32,
    pub ifindex: NonZeroU32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Multicast {
    Mlme,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    ShortOutput,
    AttributeLength,
}

const fn aligned(length: usize) -> usize {
    (length + 3) & !3
}

/// Write native-endian netlink attributes into a caller-owned buffer.
/// The entire attribute, including padding, is checked before mutation.
#[derive(Debug)]
pub struct Attributes<'a> {
    remaining: &'a mut [u8],
}

impl<'a> Attributes<'a> {
    #[must_use = "retain the attribute cursor"]
    pub const fn new(output: &'a mut [u8]) -> Self {
        Self { remaining: output }
    }

    /// # Errors
    /// Invalid wire length or insufficient remaining storage.
    pub fn push(&mut self, kind: u16, bytes: &[u8]) -> Result<(), Error> {
        let length = bytes
            .len()
            .checked_add(4)
            .and_then(|n| u16::try_from(n).ok())
            .ok_or(Error::AttributeLength)?;
        let size = aligned(usize::from(length));
        if self.remaining.len() < size {
            return Err(Error::ShortOutput);
        }
        let (attr, remaining) = core::mem::take(&mut self.remaining).split_at_mut(size);
        attr[..2].copy_from_slice(&length.to_ne_bytes());
        attr[2..4].copy_from_slice(&kind.to_ne_bytes());
        attr[4..usize::from(length)].copy_from_slice(bytes);
        attr[usize::from(length)..].fill(0);
        self.remaining = remaining;
        Ok(())
    }
}

const MLME_HEADER_BYTES: usize = 20;
const BEACON_REPORT_INTERVAL_MS: u64 = 10_000;

fn mlme_header(
    command: u8,
    interface: Interface,
    output: &mut [u8],
) -> Result<Attributes<'_>, Error> {
    if output.len() < MLME_HEADER_BYTES {
        return Err(Error::ShortOutput);
    }
    output[..4].copy_from_slice(&[command, 1, 0, 0]);
    let mut attrs = Attributes::new(&mut output[4..]);
    attrs.push(ATTR_WIPHY, &interface.wiphy.to_ne_bytes())?;
    attrs.push(ATTR_IFINDEX, &interface.ifindex.get().to_ne_bytes())?;
    Ok(attrs)
}

/// One reporter per live wireless interface, not per radio or peer.
/// It owns cfg80211's beacon notification throttle; userspace owns SA
/// Query and reconnect policy.
#[derive(Debug)]
pub struct UnprotectedReporter {
    interface: Interface,
    last_beacon_ms: Option<u64>,
}

impl UnprotectedReporter {
    pub const GROUP: Multicast = Multicast::Mlme;

    #[must_use = "retain the per-interface beacon report state"]
    pub const fn new(interface: Interface) -> Self {
        Self {
            interface,
            last_beacon_ms: None,
        }
    }

    /// Encode the unprotected management event in the existing nl80211 ABI.
    /// The timestamp is monotonic milliseconds, with wraparound allowed.
    /// A throttled beacon leaves the destination and reporter unchanged.
    /// # Errors
    /// Invalid attribute extent or insufficient output; neither consumes
    /// the reporting interval.
    pub fn encode(
        &mut self,
        now_ms: u64,
        notice: Notice<'_>,
        output: &mut [u8],
    ) -> Result<Option<usize>, Error> {
        let command = match notice.kind() {
            NoticeKind::Deauthentication => CMD_UNPROT_DEAUTHENTICATE,
            NoticeKind::Disassociation => CMD_UNPROT_DISASSOCIATE,
            NoticeKind::Beacon => CMD_UNPROT_BEACON,
        };
        let beacon = notice.kind() == NoticeKind::Beacon;
        if beacon
            && self.last_beacon_ms.is_some_and(|last| {
                let elapsed = now_ms.wrapping_sub(last);
                !(BEACON_REPORT_INTERVAL_MS..(1u64 << 63)).contains(&elapsed)
            })
        {
            return Ok(None);
        }
        let extent = notice
            .bytes()
            .len()
            .checked_add(4)
            .and_then(|length| u16::try_from(length).ok())
            .ok_or(Error::AttributeLength)?;
        let size = MLME_HEADER_BYTES + aligned(usize::from(extent));
        let out = output.get_mut(..size).ok_or(Error::ShortOutput)?;
        let mut attrs = mlme_header(command, self.interface, out)?;
        attrs.push(ATTR_FRAME, notice.bytes())?;
        if beacon {
            self.last_beacon_ms = Some(now_ms);
        }
        Ok(Some(size))
    }
}

/// A locally verified failure, routed to the live VIF's MLME multicast
/// group. `hostapd` and `wpa_supplicant` own the countermeasure policy and timers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MichaelEvent {
    pub interface: Interface,
    pub failure: MichaelFailure,
}

impl MichaelEvent {
    pub const PAYLOAD_BYTES: usize = 60;

    pub const GROUP: Multicast = Multicast::Mlme;

    /// Encode genlmsghdr and attributes; the outer netlink header is
    /// supplied by the kernel's generic netlink transport.
    /// # Errors
    /// Insufficient output leaves the entire destination unchanged.
    pub fn encode(self, output: &mut [u8]) -> Result<usize, Error> {
        let output = output
            .get_mut(..Self::PAYLOAD_BYTES)
            .ok_or(Error::ShortOutput)?;
        let identity = self.failure.identity();
        let kind = u32::from(matches!(identity.scope, Scope::Pairwise { .. }));
        let mut attrs = mlme_header(CMD_MICHAEL_MIC_FAILURE, self.interface, output)?;
        attrs.push(ATTR_MAC, &self.failure.transmitter())?;
        attrs.push(ATTR_KEY_TYPE, &kind.to_ne_bytes())?;
        attrs.push(ATTR_KEY_IDX, &[identity.index])?;
        attrs.push(ATTR_KEY_SEQ, &self.failure.first().get().to_le_bytes()[..6])?;
        Ok(Self::PAYLOAD_BYTES)
    }
}
