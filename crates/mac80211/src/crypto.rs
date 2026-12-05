// SPDX-License-Identifier: GPL-2.0-only
//! Shared software security dispatch. No AES or ARC4 primitive lives here.
//!
//! The transport retains its packet owners and lends disjoint CPU-accessible
//! spans only after DMA completion. Providers are synchronous and trusted to
//! reject authentication failures. A failed operation destroys the writable
//! plaintext extent, and RX replay commits only after complete authentication.

pub mod aead;
pub mod tkip;

use crate::{
    bip, pmf,
    rx_fragments::{Domain, Fragment, PacketNumber, Protection, raw::michael_mic},
    rx_security::{
        self, Algorithm, BipAlgorithm, CapturedKey, KeyEpoch, Keys, MichaelFailure, Proof, Traffic,
    },
};
use wireless_ieee80211::{
    frame::{Addresses, Frame, FrameType},
    scatter::Span,
    sequence::SequenceControl,
};

/// Operation direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    /// Encrypt and produce a tag.
    Seal,
    /// Decrypt and verify the tag.
    Open,
}

/// Synchronous primitive provider. A prepared key is borrowed through the
/// whole call. No packet borrow or request may escape, even on failure.
pub trait Provider<K> {
    /// Primitive-specific failure.
    type Error;

    /// Authenticate a scatter payload in place, with a detached tag.
    /// # Errors
    /// Invalid transform, resource exhaustion or authentication failure.
    fn aead(
        &mut self,
        key: &K,
        algorithm: Algorithm,
        input: &aead::Input,
        body: &mut [&mut [u8]],
        tag: &mut [u8],
        direction: Direction,
    ) -> Result<(), Self::Error>;

    /// Calculate a complete 16-byte CMAC or GMAC over the BIP transcript.
    /// # Errors
    /// Invalid transform or resource exhaustion.
    fn bip(
        &mut self,
        key: &K,
        algorithm: BipAlgorithm,
        input: &bip::Input<'_>,
    ) -> Result<[u8; 16], Self::Error>;

    /// Apply one continuous ARC4 stream to all payload spans and the ICV.
    /// # Errors
    /// ARC4 unavailable or invalid request.
    fn arc4(
        &mut self,
        seed: &[u8; 16],
        body: &mut [&mut [u8]],
        icv: &mut [u8; 4],
    ) -> Result<(), Self::Error>;

    /// Update the uncomplemented little-endian CRC32 state.
    fn crc32(&mut self, state: u32, bytes: &[u8]) -> u32;

    /// Explicitly erase secret or unauthenticated bytes.
    fn erase(&mut self, bytes: &mut [u8]);
}

/// Software security failure. Failed authentication is never a replay proof.
#[derive(Debug)]
pub enum Error<E> {
    /// Malformed frame, inconsistent cipher, address, or extent.
    Invalid,
    /// Kernel or other trusted primitive failure.
    Primitive(E),
    /// Key lifecycle or replay failure.
    Security(rx_security::Error),
    /// TKIP per-MPDU ICV did not match.
    Icv,
    /// Confirmed whole-MSDU Michael failure after replay preflight.
    Michael(MichaelFailure),
}

impl<E> From<rx_security::Error> for Error<E> {
    fn from(error: rx_security::Error) -> Self {
        Self::Security(error)
    }
}

/// Receive metadata retained with the original packet owner.
#[derive(Clone, Copy, Debug)]
pub struct Receive {
    /// Key and packet number captured before reordering.
    pub captured: CapturedKey,
    /// Original peer/link fragment domain.
    pub domain: Domain,
    /// Negotiated SPP A-MSDU authentication.
    pub spp_amsdu: bool,
    /// Actual unicast management link addresses, if translated.
    pub link_addresses: Option<[[u8; 6]; 3]>,
}

/// Proof of individual software MPDU authentication, not yet committed.
/// TKIP retains a pending whole-MSDU Michael requirement.
#[derive(Debug)]
#[must_use]
pub struct Opened {
    epoch: KeyEpoch,
    number: PacketNumber,
    traffic: Traffic,
    addresses: Addresses,
    sequence: SequenceControl,
    fragment: Option<Fragment>,
    bytes: usize,
}

impl Opened {
    /// Fragment metadata for the existing shared reassembly collector.
    #[must_use]
    pub const fn fragment(&self) -> Option<Fragment> {
        self.fragment
    }

    /// Exact captured receive key.
    #[must_use]
    pub const fn epoch(&self) -> KeyEpoch {
        self.epoch
    }
}

/// A fully authenticated MSDU and its normalized plaintext length.
#[derive(Debug)]
#[must_use]
pub struct Admitted {
    /// Replay proof for the complete MPDU or fragment sequence.
    pub proof: Proof,
    /// Payload bytes excluding the deferred TKIP MIC.
    pub payload_bytes: usize,
}

/// Shared dispatcher; each instance owns its provider's request workspace.
#[derive(Debug)]
pub struct Engine<P> {
    provider: P,
}

fn length(body: &[&mut [u8]]) -> Option<usize> {
    body.iter()
        .try_fold(0usize, |total, chunk| total.checked_add(chunk.len()))
}

fn tag_size(algorithm: Algorithm) -> usize {
    aead::tag_bytes(algorithm).unwrap_or(4)
}

fn valid_length(algorithm: Algorithm, bytes: usize) -> bool {
    if matches!(algorithm, Algorithm::Ccmp128 | Algorithm::Ccmp256) {
        u16::try_from(bytes).is_ok()
    } else {
        u32::try_from(bytes).is_ok()
    }
}

fn equal(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0, |diff, (a, b)| diff | (a ^ b))
            == 0
}

#[derive(Clone, Copy)]
struct Crypt<'a> {
    algorithm: Algorithm,
    frame: Frame<'a>,
    number: PacketNumber,
    spp: bool,
    addresses: Option<[[u8; 6]; 3]>,
    direction: Direction,
}

impl<P> Engine<P> {
    /// Construct with a prepared synchronous primitive provider.
    pub const fn new(provider: P) -> Self {
        Self { provider }
    }

    /// Recover the provider, for workspace growth in process context.
    #[must_use]
    pub fn into_provider(self) -> P {
        self.provider
    }

    fn crypt<K: AsRef<[u8]>>(
        &mut self,
        key: &K,
        operation: Crypt<'_>,
        body: &mut [&mut [u8]],
        tag: &mut [u8],
    ) -> Result<(), Error<P::Error>>
    where
        P: Provider<K>,
    {
        let Crypt {
            algorithm,
            frame,
            number,
            spp,
            addresses,
            direction,
        } = operation;
        if key.as_ref().len() != algorithm.key_bytes()
            || tag.len() != tag_size(algorithm)
            || !length(body).is_some_and(|bytes| valid_length(algorithm, bytes))
        {
            return Err(Error::Invalid);
        }
        let result = if algorithm == Algorithm::Tkip {
            if frame.control().frame_type() != FrameType::Data {
                return Err(Error::Invalid);
            }
            let transmitter = frame.addresses().ok_or(Error::Invalid)?.transmitter;
            let temporal = key.as_ref().first_chunk::<16>().ok_or(Error::Invalid)?;
            let icv: &mut [u8; 4] = tag.try_into().map_err(|_| Error::Invalid)?;
            if direction == Direction::Seal {
                let crc = body
                    .iter()
                    .fold(!0, |state, chunk| self.provider.crc32(state, chunk));
                *icv = (!crc).to_le_bytes();
            }
            let mut seed = tkip::seed(temporal, transmitter, number);
            let result = self
                .provider
                .arc4(&seed, body, icv)
                .map_err(Error::Primitive);
            self.provider.erase(&mut seed);
            result.and_then(|()| {
                if direction == Direction::Open {
                    let crc = body
                        .iter()
                        .fold(!0, |state, chunk| self.provider.crc32(state, chunk));
                    if !equal(icv, &(!crc).to_le_bytes()) {
                        return Err(Error::Icv);
                    }
                }
                Ok(())
            })
        } else {
            let input = aead::input(algorithm, frame, number, spp, addresses)
                .map_err(|_| Error::Invalid)?;
            self.provider
                .aead(key, algorithm, &input, body, tag, direction)
                .map_err(Error::Primitive)
        };
        if result.is_err() {
            for chunk in body {
                self.provider.erase(chunk);
            }
            self.provider.erase(tag);
        }
        result
    }

    /// Authenticate an MPDU in its original writable packet spans.
    /// Reordering and owner validation precede this call. No replay floor is
    /// advanced here, including when a TKIP ICV or fragment tag is valid.
    ///
    /// # Errors
    /// Malformed framing, stale key/PN, replay or cryptographic failure.
    pub fn open_mpdu<K: AsRef<[u8]>>(
        &mut self,
        keys: &Keys<K>,
        receive: Receive,
        frame: Frame<'_>,
        iv: &[u8; 8],
        body: &mut [&mut [u8]],
        tag: &mut [u8],
    ) -> Result<Opened, Error<P::Error>>
    where
        P: Provider<K>,
    {
        let epoch = receive.captured.epoch();
        let algorithm = epoch.algorithm();
        let number = algorithm.packet_number(iv, epoch.identity().index)?;
        let addresses = frame.addresses().ok_or(Error::Invalid)?;
        let peer = match keys.scope() {
            rx_security::Scope::Pairwise { peer } | rx_security::Scope::Group { peer, .. } => peer,
        };
        if peer != receive.domain.peer {
            return Err(Error::Invalid);
        }
        let sequence = frame.sequence_control().ok_or(Error::Invalid)?;
        let traffic = Traffic::from_frame(frame).ok_or(Error::Invalid)?;
        if !frame.control().protected()
            || number != receive.captured.number()
            || matches!(keys.scope(), rx_security::Scope::Pairwise { .. })
                == (addresses.receiver[0] & 1 != 0)
            || (algorithm == Algorithm::Tkip && iv[..3] != tkip::iv_prefix(number))
        {
            return Err(Error::Invalid);
        }
        keys.check_epoch(epoch)?;
        let ticket = keys.preflight(epoch.identity(), traffic, &[number])?;
        // The ticket establishes admission, but the complete MSDU must
        // obtain a fresh ticket after authentication and fragment collection.
        keys.check_ticket(&ticket)?;
        let bytes = length(body).ok_or(Error::Invalid)?;
        let fragment = if sequence.fragment() != 0 || frame.control().more_fragments() {
            let key = epoch.identity().generation;
            let protection = if algorithm == Algorithm::Tkip {
                Protection::DeferredMic { key }
            } else {
                Protection::Consecutive { key, pn: number }
            };
            Some(
                Fragment::parse_plaintext(receive.domain, frame, protection, bytes)
                    .map_err(|_| Error::Invalid)?,
            )
        } else {
            None
        };
        self.crypt(
            keys.material(epoch.identity())?,
            Crypt {
                algorithm,
                frame,
                number,
                spp: receive.spp_amsdu,
                addresses: receive.link_addresses,
                direction: Direction::Open,
            },
            body,
            tag,
        )?;
        Ok(Opened {
            epoch,
            number,
            traffic,
            addresses,
            sequence,
            fragment,
            bytes,
        })
    }

    /// Finish an authenticated single MPDU or ordered fragment sequence.
    /// For TKIP the caller presents the reassembled plaintext including
    /// Michael; its final eight bytes are verified before replay commits.
    /// The caller retains precisely the packet owners used by `open_mpdu`.
    ///
    /// # Errors
    /// Incomplete or mixed fragment sequence, stale key, malformed extent,
    /// replay or Michael mismatch.
    pub fn finish<K: AsRef<[u8]>>(
        &mut self,
        keys: &mut Keys<K>,
        opened: &[Opened],
        first_frame: Frame<'_>,
        plaintext: Span<'_>,
    ) -> Result<Admitted, Error<P::Error>>
    where
        P: Provider<K>,
    {
        let first = opened.first().ok_or(Error::Invalid)?;
        if opened.len() > 16
            || first_frame.addresses() != Some(first.addresses)
            || first_frame.sequence_control() != Some(first.sequence)
            || Traffic::from_frame(first_frame) != Some(first.traffic)
        {
            return Err(Error::Invalid);
        }
        let mut numbers = [first.number; 16];
        let mut total = 0usize;
        for (index, item) in opened.iter().enumerate() {
            if item.epoch != first.epoch || item.traffic != first.traffic {
                return Err(Error::Invalid);
            }
            match (first.fragment, item.fragment) {
                (None, None) if opened.len() == 1 => {}
                (Some(start), Some(fragment))
                    if usize::from(fragment.number()) == index
                        && fragment.more() == (index + 1 != opened.len()) =>
                {
                    start.check_sequence(fragment).map_err(|_| Error::Invalid)?;
                }
                _ => return Err(Error::Invalid),
            }
            numbers[index] = item.number;
            total = total.checked_add(item.bytes).ok_or(Error::Invalid)?;
        }
        if plaintext.len() != total {
            return Err(Error::Invalid);
        }
        keys.check_epoch(first.epoch)?;
        let ticket = keys.preflight(
            first.epoch.identity(),
            first.traffic,
            &numbers[..opened.len()],
        )?;
        let payload_bytes = if first.epoch.algorithm() == Algorithm::Tkip {
            let bytes = total.checked_sub(8).ok_or(Error::Invalid)?;
            let received = plaintext.read::<8>(bytes).map_err(|_| Error::Invalid)?;
            let payload = plaintext.range(0, bytes).map_err(|_| Error::Invalid)?;
            let mut mic_key: [u8; 8] = keys
                .material(first.epoch.identity())?
                .as_ref()
                .get(24..32)
                .ok_or(Error::Invalid)?
                .try_into()
                .map_err(|_| Error::Invalid)?;
            let expected = michael_mic(mic_key, first_frame, payload).map_err(|_| Error::Invalid);
            self.provider.erase(&mut mic_key);
            if !equal(&expected?, &received) {
                return Err(Error::Michael(
                    keys.michael_failure(ticket, first.addresses.transmitter)?,
                ));
            }
            bytes
        } else {
            total
        };
        Ok(Admitted {
            proof: keys.commit_authenticated(ticket)?,
            payload_bytes,
        })
    }

    /// Generate a TKIP transmit Michael MIC before fragmenting the MSDU.
    /// # Errors
    /// Invalid/stale key, non-host TX scope, or malformed header.
    pub fn tx_michael<K: AsRef<[u8]>>(
        &mut self,
        keys: &Keys<K>,
        epoch: KeyEpoch,
        frame: Frame<'_>,
        payload: Span<'_>,
    ) -> Result<[u8; 8], Error<P::Error>>
    where
        P: Provider<K>,
    {
        if !keys.software_tx() || epoch.algorithm() != Algorithm::Tkip {
            return Err(Error::Invalid);
        }
        keys.check_epoch(epoch)?;
        let mut key: [u8; 8] = keys
            .material(epoch.identity())?
            .as_ref()
            .get(16..24)
            .ok_or(Error::Invalid)?
            .try_into()
            .map_err(|_| Error::Invalid)?;
        let result = michael_mic(key, frame, payload).map_err(|_| Error::Invalid);
        self.provider.erase(&mut key);
        result
    }

    /// Encrypt an MPDU using the key table's exclusively host-owned PN space.
    /// The caller sets Protected in the original header and provides exact
    /// detached tag storage. TKIP payload must already contain the MSDU MIC
    /// before fragmentation. Retries reuse ciphertext, never this operation.
    /// # Errors
    /// Malformed header/extent, firmware-owned key, stale key, PN exhaustion
    /// or primitive failure. A reserved PN is burned even on failure.
    pub fn seal_mpdu<K: AsRef<[u8]>>(
        &mut self,
        keys: &mut Keys<K>,
        epoch: KeyEpoch,
        frame: Frame<'_>,
        spp: bool,
        body: &mut [&mut [u8]],
        tag: &mut [u8],
    ) -> Result<[u8; 8], Error<P::Error>>
    where
        P: Provider<K>,
    {
        let addresses = frame.addresses().ok_or(Error::Invalid)?;
        if !frame.control().protected()
            || Traffic::from_frame(frame).is_none()
            || matches!(keys.scope(), rx_security::Scope::Pairwise { .. })
                == (addresses.receiver[0] & 1 != 0)
        {
            return Err(Error::Invalid);
        }
        let number = keys.reserve_tx_number(epoch)?;
        let algorithm = epoch.algorithm();
        self.crypt(
            keys.material(epoch.identity())?,
            Crypt {
                algorithm,
                frame,
                number,
                spp,
                addresses: None,
                direction: Direction::Seal,
            },
            body,
            tag,
        )?;
        let pn = number.get().to_le_bytes();
        let prefix = if algorithm == Algorithm::Tkip {
            tkip::iv_prefix(number)
        } else {
            [pn[0], pn[1], 0]
        };
        Ok([
            prefix[0],
            prefix[1],
            prefix[2],
            0x20 | (epoch.identity().index << 6),
            pn[2],
            pn[3],
            pn[4],
            pn[5],
        ])
    }
}

impl<K: AsRef<[u8]>, P: Provider<K>> bip::Crypto<K> for Engine<P> {
    type Error = Error<P::Error>;

    fn tag(
        &mut self,
        algorithm: BipAlgorithm,
        key: &K,
        input: bip::Input<'_>,
    ) -> Result<[u8; 16], Self::Error> {
        if key.as_ref().len() != algorithm.key_bytes() || input.nonce.is_some() != algorithm.gmac()
        {
            return Err(Error::Invalid);
        }
        self.provider
            .bip(key, algorithm, &input)
            .map_err(Error::Primitive)
    }
}

impl<K: AsRef<[u8]>, P: Provider<K>> pmf::Decrypt<K> for Engine<P> {
    type Error = Error<P::Error>;

    fn authenticate<'a>(
        &mut self,
        input: pmf::EncryptedInput<'a>,
        key: &K,
        scratch: &'a mut [u8],
    ) -> Result<&'a [u8], Self::Error> {
        let tag_bytes = aead::tag_bytes(input.algorithm).ok_or(Error::Invalid)?;
        let encrypted = input.frame.body().get(8..).ok_or(Error::Invalid)?;
        let bytes = encrypted
            .len()
            .checked_sub(tag_bytes)
            .ok_or(Error::Invalid)?;
        let body = scratch.get_mut(..bytes).ok_or(Error::Invalid)?;
        let mut tag = [0; 16];
        tag[..tag_bytes].copy_from_slice(&encrypted[bytes..]);
        body.copy_from_slice(&encrypted[..bytes]);
        self.crypt(
            key,
            Crypt {
                algorithm: input.algorithm,
                frame: input.frame,
                number: input.number,
                spp: false,
                addresses: Some(input.link_addresses),
                direction: Direction::Open,
            },
            &mut [body],
            &mut tag[..tag_bytes],
        )?;
        Ok(body)
    }
}
