// SPDX-License-Identifier: GPL-2.0-only
//! Allocation-free native-endian nl80211 generic-netlink payload encoding.
//!
//! The kernel adapter supplies family ID, namespace, multicast routing
//! and the live interface binding. No Linux skb layout enters this crate.

use core::num::NonZeroU32;
use wireless_mac80211::rx_security::{MichaelFailure, Scope};

pub const CMD_MICHAEL_MIC_FAILURE: u8 = 41;
pub const ATTR_WIPHY: u16 = 1;
pub const ATTR_IFINDEX: u16 = 3;
pub const ATTR_MAC: u16 = 6;
pub const ATTR_KEY_IDX: u16 = 8;
pub const ATTR_KEY_SEQ: u16 = 10;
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

/// A locally verified failure, routed to the live VIF's MLME multicast
/// group. `hostapd` and `wpa_supplicant` own the countermeasure policy and timers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MichaelEvent {
    pub interface: Interface,
    pub failure: MichaelFailure,
}

impl MichaelEvent {
    pub const PAYLOAD_BYTES: usize = 60;

    #[must_use = "select the correct generic-netlink multicast group"]
    pub const fn group(self) -> Multicast {
        Multicast::Mlme
    }

    /// Encode genlmsghdr and attributes; the outer netlink header is
    /// supplied by the kernel's generic netlink transport.
    /// # Errors
    /// Insufficient output leaves the entire destination unchanged.
    pub fn encode(self, output: &mut [u8]) -> Result<usize, Error> {
        let output = output
            .get_mut(..Self::PAYLOAD_BYTES)
            .ok_or(Error::ShortOutput)?;
        output[..4].copy_from_slice(&[CMD_MICHAEL_MIC_FAILURE, 1, 0, 0]);
        let identity = self.failure.identity();
        let kind = u32::from(matches!(identity.scope, Scope::Pairwise { .. }));
        let mut attrs = Attributes::new(&mut output[4..]);
        attrs.push(ATTR_WIPHY, &self.interface.wiphy.to_ne_bytes())?;
        attrs.push(ATTR_IFINDEX, &self.interface.ifindex.get().to_ne_bytes())?;
        attrs.push(ATTR_MAC, &self.failure.transmitter())?;
        attrs.push(ATTR_KEY_TYPE, &kind.to_ne_bytes())?;
        attrs.push(ATTR_KEY_IDX, &[identity.index])?;
        attrs.push(ATTR_KEY_SEQ, &self.failure.first().get().to_le_bytes()[..6])?;
        Ok(Self::PAYLOAD_BYTES)
    }
}
