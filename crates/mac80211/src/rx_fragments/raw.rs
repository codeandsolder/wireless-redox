// SPDX-License-Identifier: GPL-2.0-only
//! Checked plaintext MPDU spans and the hardware REO reinjection format.
//!
//! This is not a newly encrypted over-the-air frame: the first IV and
//! final per-MPDU trailer are retained solely for the receive datapath.

use core::num::NonZeroU64;
use wireless_ieee80211::{frame::Frame, scatter::Span};

use super::{
    Domain, Error as AdmissionError, Fragment, PacketNumber, Protection, Set, michael::Michael,
};

const FCS: usize = 4;
const MIC: usize = 8;

/// Supported raw receive layouts.
///
/// The caller must establish successful
/// hardware decryption/authentication with the current receive key before
/// admitting any protected frame. No software decryption is implied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cipher {
    Open,
    Tkip,
    TkipMichael,
    Ccmp128,
    Ccmp256,
    Gcmp128,
    Gcmp256,
}

impl Cipher {
    #[must_use = "bound the retained raw crypto header"]
    pub const fn iv(self) -> usize {
        if matches!(self, Self::Open) { 0 } else { 8 }
    }
    #[must_use = "bound the raw per-MPDU trailer including FCS"]
    pub const fn trailer(self) -> usize {
        match self {
            Self::Open => FCS,
            Self::Tkip | Self::TkipMichael => 4 + FCS,
            Self::Ccmp128 => 8 + FCS,
            Self::Ccmp256 | Self::Gcmp128 | Self::Gcmp256 => 16 + FCS,
        }
    }
}

/// Receive security context from the current authenticated key incarnation.
/// The Michael RX key is supplied separately during final verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Key {
    pub generation: NonZeroU64,
    pub index: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Layout {
    cipher: Cipher,
    key_index: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Context {
    pub domain: Domain,
    pub cipher: Cipher,
    pub key: Option<Key>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Admission(AdmissionError),
    Header,
    Truncated,
    Key,
    NotComplete,
    ChangedFragment,
    MissingMichaelKey,
    MichaelMismatch,
    OutputTooSmall,
    Length,
}

struct View<'a> {
    fragment: Fragment,
    header_iv: &'a [u8],
    payload: &'a [u8],
    trailer: &'a [u8],
}

impl Context {
    fn view(self, bytes: &[u8]) -> Result<View<'_>, Error> {
        let frame = Frame::parse(bytes).map_err(|_| Error::Header)?;
        let (iv, body) = frame
            .body()
            .split_at_checked(self.cipher.iv())
            .ok_or(Error::Truncated)?;
        let (payload, trailer) = body
            .split_at_checked(
                body.len()
                    .checked_sub(self.cipher.trailer())
                    .ok_or(Error::Truncated)?,
            )
            .ok_or(Error::Truncated)?;
        let key_index = match self.key {
            Some(key)
                if key.index < 4
                    && iv
                        .get(3)
                        .is_some_and(|flags| flags >> 6 == key.index && flags & 0x20 != 0) =>
            {
                key.index
            }
            None if self.cipher == Cipher::Open => 0,
            _ => return Err(Error::Key),
        };
        if matches!(self.cipher, Cipher::Tkip | Cipher::TkipMichael)
            && frame.control().frame_type() != wireless_ieee80211::frame::FrameType::Data
        {
            return Err(Error::Header);
        }
        let protection = match (self.cipher, self.key) {
            (Cipher::Open, None) => Protection::Open,
            (Cipher::Tkip, Some(key)) => Protection::Authenticated {
                key: key.generation,
            },
            (Cipher::TkipMichael, Some(key)) => Protection::DeferredMic {
                key: key.generation,
            },
            (Cipher::Ccmp128 | Cipher::Ccmp256 | Cipher::Gcmp128 | Cipher::Gcmp256, Some(key)) => {
                Protection::Consecutive {
                    key: key.generation,
                    pn: PacketNumber::from_ext_iv(iv).map_err(Error::Admission)?,
                }
            }
            _ => return Err(Error::Key),
        };
        let mut fragment = Fragment::parse_payload(self.domain, frame, protection, payload.len())
            .map_err(Error::Admission)?;
        fragment.signature.raw_layout = Some(Layout {
            cipher: self.cipher,
            key_index,
        });
        Ok(View {
            fragment,
            header_iv: &bytes[..frame.header().len() + iv.len()],
            payload,
            trailer,
        })
    }

    /// Admit only the normalized payload extent. Crypto overhead and FCS
    /// are excluded; the whole-MSDU Michael MIC is part of the payload.
    ///
    /// # Errors
    /// Rejects inconsistent protection, missing IV/trailer or malformed header.
    pub fn admit(self, bytes: &[u8]) -> Result<Fragment, Error> {
        Ok(self.view(bytes)?.fragment)
    }
}

/// Successful output geometry. The bytes are suitable only for hardware
/// reinjection using the retained first-fragment link descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Materialized {
    pub frame_bytes: usize,
    pub payload_bytes: usize,
}

impl<T> Set<'_, T> {
    /// Verify and materialize an entire completed fragment sequence.
    ///
    /// Re-read all admitted spans before writing anything, verify the
    /// optional whole-MSDU MIC across fragment boundaries, then copy
    /// the first header/IV, ordered payloads and final trailer once.
    /// No allocations, packet transfers or output writes on validation failure.
    ///
    /// # Errors
    /// Requires a complete sequence, unchanged authenticated fragments,
    /// the correct current security context and adequate destination.
    pub fn materialize_raw(
        &self,
        context: Context,
        michael_key: Option<[u8; 8]>,
        bytes: impl for<'b> Fn(&'b T) -> &'b [u8],
        output: &mut [u8],
    ) -> Result<Materialized, Error> {
        if !self.complete() {
            return Err(Error::NotComplete);
        }
        let signature = self.signature.ok_or(Error::NotComplete)?;
        let mut payloads = [None; super::FRAGMENTS];
        let mut header_iv = None;
        let mut trailer = None;
        for (slot, stored) in payloads.iter_mut().zip(self.slots.iter().flatten()) {
            let view = context.view(bytes(&stored.owner))?;
            if view.fragment != stored.fragment {
                return Err(Error::ChangedFragment);
            }
            if stored.fragment.number == 0 {
                header_iv = Some(view.header_iv);
            }
            if !stored.fragment.more {
                trailer = Some(view.trailer);
            }
            *slot = Some(view.payload);
        }
        let header_iv = header_iv.ok_or(Error::NotComplete)?;
        let trailer = trailer.ok_or(Error::NotComplete)?;
        let frame_bytes = header_iv
            .len()
            .checked_add(self.payload_bytes)
            .and_then(|length| length.checked_add(trailer.len()))
            .ok_or(Error::Length)?;
        let output = output.get_mut(..frame_bytes).ok_or(Error::OutputTooSmall)?;
        let mut mic = if context.cipher == Cipher::TkipMichael {
            Some(Michael::new(
                michael_key.ok_or(Error::MissingMichaelKey)?,
                signature.addresses,
                signature.tid.map_or(0, wireless_ieee80211::qos::Tid::get),
            ))
        } else {
            None
        };
        let payload_bytes = if mic.is_some() {
            self.payload_bytes
                .checked_sub(MIC)
                .ok_or(Error::Truncated)?
        } else {
            self.payload_bytes
        };
        let mut remaining = payload_bytes;
        let mut received = [0; MIC];
        let mut received_len = 0;
        // Preflight every owner and every extent before changing the output.
        for payload in payloads.iter().flatten() {
            if let Some(state) = mic.as_mut() {
                let count = remaining.min(payload.len());
                state.update(&payload[..count]);
                remaining -= count;
                let suffix = &payload[count..];
                let end = received_len + suffix.len();
                received
                    .get_mut(received_len..end)
                    .ok_or(Error::Length)?
                    .copy_from_slice(suffix);
                received_len = end;
            }
        }
        if let Some(state) = mic {
            let expected = state.finish();
            let difference = expected
                .iter()
                .zip(received)
                .fold(0u8, |acc, (left, right)| acc | (left ^ right));
            if remaining != 0 || received_len != MIC || difference != 0 {
                return Err(Error::MichaelMismatch);
            }
        }
        let (header, mut rest) = output.split_at_mut(header_iv.len());
        header.copy_from_slice(header_iv);
        header[1] &= !4; // More Fragments
        for payload in payloads.iter().flatten() {
            let (destination, next) = rest.split_at_mut(payload.len());
            destination.copy_from_slice(payload);
            rest = next;
        }
        rest.copy_from_slice(trailer);
        Ok(Materialized {
            frame_bytes,
            payload_bytes,
        })
    }
}

/// Calculate the Michael MIC of an authenticated plaintext MSDU.
///
/// # Errors
/// Requires a checked data header with valid address roles.
pub fn michael_mic(key: [u8; 8], frame: Frame<'_>, payload: Span<'_>) -> Result<[u8; 8], Error> {
    if frame.control().frame_type() != wireless_ieee80211::frame::FrameType::Data {
        return Err(Error::Header);
    }
    let mut state = Michael::new(
        key,
        frame.addresses().ok_or(Error::Header)?,
        frame.tid().map_or(0, wireless_ieee80211::qos::Tid::get),
    );
    for chunk in payload.chunks() {
        state.update(chunk);
    }
    Ok(state.finish())
}
