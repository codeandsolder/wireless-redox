// SPDX-License-Identifier: GPL-2.0-only
//! Allocation-free native-endian nl80211 generic-netlink payloads.
//!
//! The kernel adapter supplies family ID, namespace, multicast routing
//! and the live interface binding. No Linux skb layout enters this crate.

/// Checked borrowed request decoding.
pub mod decoder;
mod schema;
/// Numeric identifiers from pinned nl80211 UAPI.
pub mod uapi;

use core::num::NonZeroU32;
use wireless_mac80211::{
    pmf::{Notice, NoticeKind},
    rx_security::{MichaelFailure, Scope},
};

/// Command reporting a verified Michael MIC failure.
pub const CMD_MICHAEL_MIC_FAILURE: u8 = uapi::NL80211_CMD_MICHAEL_MIC_FAILURE;
/// Command reporting an unprotected deauthentication frame.
pub const CMD_UNPROT_DEAUTHENTICATE: u8 = uapi::NL80211_CMD_UNPROT_DEAUTHENTICATE;
/// Command reporting an unprotected disassociation frame.
pub const CMD_UNPROT_DISASSOCIATE: u8 = uapi::NL80211_CMD_UNPROT_DISASSOCIATE;
/// Command reporting an unprotected beacon.
pub const CMD_UNPROT_BEACON: u8 = uapi::NL80211_CMD_UNPROT_BEACON;
/// Attribute identifying the wireless physical device.
pub const ATTR_WIPHY: u16 = uapi::NL80211_ATTR_WIPHY;
/// Attribute identifying the network interface.
pub const ATTR_IFINDEX: u16 = uapi::NL80211_ATTR_IFINDEX;
/// Attribute containing the transmitter MAC address.
pub const ATTR_MAC: u16 = uapi::NL80211_ATTR_MAC;
/// Attribute containing the key index.
pub const ATTR_KEY_IDX: u16 = uapi::NL80211_ATTR_KEY_IDX;
/// Attribute containing the key sequence bytes.
pub const ATTR_KEY_SEQ: u16 = uapi::NL80211_ATTR_KEY_SEQ;
/// Attribute containing the original management frame.
pub const ATTR_FRAME: u16 = uapi::NL80211_ATTR_FRAME;
/// Attribute identifying the pairwise or group key type.
pub const ATTR_KEY_TYPE: u16 = uapi::NL80211_ATTR_KEY_TYPE;

/// Live interface identity supplied by the kernel adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Interface {
    /// Wireless physical-device index.
    pub wiphy: u32,
    /// Nonzero network interface index.
    pub ifindex: NonZeroU32,
}

/// Generic netlink multicast group selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Multicast {
    /// Wiphy and interface configuration changes.
    Config,
    /// Scan lifecycle notifications.
    Scan,
    /// Regulatory domain changes.
    Regulatory,
    /// Management-layer notification group.
    Mlme,
}

/// Generic netlink payload encoding failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Output cannot contain the complete encoded message.
    ShortOutput,
    /// Attribute length cannot be represented in the wire header.
    AttributeLength,
}

const fn aligned(length: usize) -> usize {
    (length + 3) & !3
}

/// Write native-endian netlink attributes into caller-owned storage.
/// Failed operations do not advance the committed cursor.
#[derive(Debug)]
pub struct Attributes<'a> {
    output: &'a mut [u8],
    position: usize,
    base: usize,
}

impl<'a> Attributes<'a> {
    /// Create a cursor over caller-provided output storage.
    #[must_use = "retain the attribute cursor"]
    pub const fn new(output: &'a mut [u8]) -> Self {
        Self::at(output, 20)
    }

    /// Create a cursor at the given outer-netlink-relative byte offset.
    #[must_use = "retain the attribute cursor and its alignment"]
    pub const fn at(output: &'a mut [u8], base: usize) -> Self {
        Self {
            output,
            position: 0,
            base,
        }
    }

    /// Number of successfully committed bytes.
    #[must_use = "publish only committed message bytes"]
    pub const fn len(&self) -> usize {
        self.position
    }

    /// Whether no attributes are committed.
    #[must_use = "check the committed attribute extent"]
    pub const fn is_empty(&self) -> bool {
        self.position == 0
    }

    fn reserve(&mut self, kind: u16, payload: usize) -> Result<&mut [u8], Error> {
        let length = payload
            .checked_add(4)
            .and_then(|n| u16::try_from(n).ok())
            .ok_or(Error::AttributeLength)?;
        let size = aligned(usize::from(length));
        let end = self.position.checked_add(size).ok_or(Error::ShortOutput)?;
        let attr = self
            .output
            .get_mut(self.position..end)
            .ok_or(Error::ShortOutput)?;
        attr[..2].copy_from_slice(&length.to_ne_bytes());
        attr[2..4].copy_from_slice(&kind.to_ne_bytes());
        attr[usize::from(length)..].fill(0);
        self.position = end;
        Ok(&mut attr[4..usize::from(length)])
    }

    /// Append an attribute.
    /// # Errors
    /// Invalid wire length or insufficient remaining storage.
    pub fn push(&mut self, kind: u16, bytes: &[u8]) -> Result<(), Error> {
        self.reserve(kind, bytes.len())?.copy_from_slice(bytes);
        Ok(())
    }

    /// Append a presence flag.
    /// # Errors
    /// Insufficient output.
    pub fn flag(&mut self, kind: u16) -> Result<(), Error> {
        self.push(kind, &[])
    }

    /// Append a native-endian byte.
    /// # Errors
    /// Insufficient output.
    pub fn u8(&mut self, kind: u16, value: u8) -> Result<(), Error> {
        self.push(kind, &[value])
    }

    /// Append a native-endian u16.
    /// # Errors
    /// Insufficient output.
    pub fn u16(&mut self, kind: u16, value: u16) -> Result<(), Error> {
        self.push(kind, &value.to_ne_bytes())
    }

    /// Append a native-endian u32.
    /// # Errors
    /// Insufficient output.
    pub fn u32(&mut self, kind: u16, value: u32) -> Result<(), Error> {
        self.push(kind, &value.to_ne_bytes())
    }

    /// Append a u64, including a Linux padding attribute when the target
    /// requires 64-bit alignment. Roll back both on failure.
    /// # Errors
    /// Insufficient output.
    pub fn u64(&mut self, kind: u16, value: u64, pad: u16, align64: bool) -> Result<(), Error> {
        let original = self.position;
        if align64 && (self.base.wrapping_add(original).wrapping_add(4)) % 8 != 0 {
            self.flag(pad)?;
        }
        let result = self.push(kind, &value.to_ne_bytes());
        if result.is_err() {
            self.position = original;
        }
        result
    }

    /// Append a NUL-terminated string, without allocating a temporary copy.
    /// # Errors
    /// Invalid wire length or insufficient output.
    pub fn string(&mut self, kind: u16, value: &[u8]) -> Result<(), Error> {
        let length = value.len().checked_add(1).ok_or(Error::AttributeLength)?;
        let target = self.reserve(kind, length)?;
        target[..value.len()].copy_from_slice(value);
        target[value.len()] = 0;
        Ok(())
    }

    /// Append a native-endian u32 array as one attribute.
    /// # Errors
    /// Invalid wire length or insufficient output.
    pub fn words(&mut self, kind: u16, values: &[u32]) -> Result<(), Error> {
        let length = values.len().checked_mul(4).ok_or(Error::AttributeLength)?;
        let target = self.reserve(kind, length)?;
        for (out, value) in target.as_chunks_mut::<4>().0.iter_mut().zip(values) {
            out.copy_from_slice(&value.to_ne_bytes());
        }
        Ok(())
    }

    /// Append a nested attribute. Pass the original raw attribute ID,
    /// including `NLA_F_NESTED` only where the Linux ABI sets it.
    /// Child failure leaves the parent cursor unchanged.
    /// # Errors
    /// Child encoding failure or length overflow.
    pub fn nest(
        &mut self,
        kind: u16,
        fill: impl FnOnce(&mut Attributes<'_>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let start = self.position;
        let child_start = start.checked_add(4).ok_or(Error::ShortOutput)?;
        let payload = self
            .output
            .get_mut(child_start..)
            .ok_or(Error::ShortOutput)?;
        let mut child = Attributes::at(payload, self.base.wrapping_add(child_start));
        fill(&mut child)?;
        let length = u16::try_from(child.len() + 4).map_err(|_| Error::AttributeLength)?;
        let end = start + usize::from(length);
        self.output[start..start + 2].copy_from_slice(&length.to_ne_bytes());
        self.output[start + 2..child_start].copy_from_slice(&kind.to_ne_bytes());
        self.position = end;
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
    /// Multicast group for unprotected management notifications.
    pub const GROUP: Multicast = Multicast::Mlme;

    /// Create an independent reporting state for a live interface.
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
    /// Live interface associated with the verified MIC failure.
    pub interface: Interface,
    /// Locally verified security failure and key identity.
    pub failure: MichaelFailure,
}

impl MichaelEvent {
    /// Complete generic netlink payload size, excluding the outer header.
    pub const PAYLOAD_BYTES: usize = 60;

    /// Multicast group for verified MIC failure notifications.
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
