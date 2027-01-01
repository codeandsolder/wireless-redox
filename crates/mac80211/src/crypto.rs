// SPDX-License-Identifier: GPL-2.0-only
//! Shared software security dispatch. No AES or ARC4 primitive lives here.
//!
//! The transport retains its packet owners and lends disjoint CPU-accessible
//! spans only after DMA completion. Providers are synchronous and trusted to
//! reject authentication failures. A failed operation destroys the writable
//! plaintext extent, and RX replay commits only after complete authentication.

pub mod aead;
mod secret;
pub mod tkip;
pub use secret::{bip_tag, equal};

use core::num::NonZeroU64;

use crate::{
    bip, pmf,
    rx_fragments::{Domain, Fragment, PacketNumber, Protection, raw::michael_mic_ref},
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
    /// Management plaintext did not match the retained on-air tag.
    ManagementMic,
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
    /// Non-reusable link incarnation, independent of the numeric link ID.
    pub link_generation: NonZeroU64,
    /// Negotiated SPP A-MSDU authentication.
    pub spp_amsdu: bool,
    /// Actual unicast management link addresses, if translated.
    pub link_addresses: Option<[[u8; 6]; 3]>,
}

/// Proof of individual software MPDU authentication, not yet committed.
/// TKIP retains a pending whole-MSDU Michael requirement.
#[derive(Debug)]
#[must_use = "retain authentication evidence with the original packet owner"]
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
    #[must_use = "preserve authenticated fragment identity during assembly"]
    pub const fn fragment(&self) -> Option<Fragment> {
        self.fragment
    }

    /// Exact captured receive key.
    #[must_use = "retain the exact key incarnation"]
    pub const fn epoch(&self) -> KeyEpoch {
        self.epoch
    }
}

/// Non-cloneable reservation of consecutive transmit packet numbers.
/// Publish fragments in sequence and drop the whole MSDU on any failure.
#[derive(Debug)]
#[must_use = "consume the reserved packet-number range only once"]
pub struct TxBatch {
    epoch: KeyEpoch,
    first: PacketNumber,
    fragment: Fragment,
    domain: Domain,
    count: u8,
    next: u8,
}

/// A fully authenticated MSDU and its normalized plaintext length.
#[derive(Debug)]
#[must_use = "retain replay proof with the admitted plaintext owner"]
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

fn michael_key(material: &[u8], direction: Direction) -> Option<&[u8; 8]> {
    let tkip: &[u8; 32] = material.try_into().ok()?;
    let (parts, _) = tkip.as_chunks::<8>();
    Some(&parts[if direction == Direction::Seal { 2 } else { 3 }])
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

impl<'a> Crypt<'a> {
    const fn management(input: pmf::EncryptedInput<'a>, direction: Direction) -> Self {
        Self {
            algorithm: input.algorithm,
            frame: input.frame,
            number: input.number,
            spp: false,
            addresses: Some(input.link_addresses),
            direction,
        }
    }
}

impl<P> Engine<P> {
    /// Construct with a prepared synchronous primitive provider.
    pub const fn new(provider: P) -> Self {
        Self { provider }
    }

    /// Recover the provider, for workspace growth in process context.
    #[must_use = "retain the reusable primitive workspace"]
    pub fn into_provider(self) -> P {
        self.provider
    }

    /// Verify a management body already decoded by the selected receive
    /// producer. The original extended IV and on-air tag must be retained.
    /// The caller selects this format before authentication.
    pub fn retained_management_mic<K: AsRef<[u8]>>(&mut self) -> impl pmf::Decrypt<K> + '_
    where
        P: Provider<K>,
    {
        RetainedManagementMic(self)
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
            if frame.control().frame_type() != FrameType::Data
                || frame
                    .qos_control()
                    .is_some_and(wireless_ieee80211::qos::QosControl::amsdu_present)
            {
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
            let mut seed = [0; 16];
            tkip::seed(temporal, transmitter, number, &mut seed);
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
        iv: [u8; 8],
        body: &mut [&mut [u8]],
        tag: &mut [u8],
    ) -> Result<Opened, Error<P::Error>>
    where
        P: Provider<K>,
    {
        let epoch = receive.captured.epoch();
        let algorithm = epoch.algorithm();
        let number = algorithm.packet_number(&iv, epoch.identity().index)?;
        let addresses = frame.addresses().ok_or(Error::Invalid)?;
        let expected = rx_security::Scope::for_receiver(
            receive.domain.peer,
            receive.link_generation,
            addresses.receiver,
        );
        if keys.scope() != expected {
            return Err(Error::Invalid);
        }
        let sequence = frame.sequence_control().ok_or(Error::Invalid)?;
        let traffic = Traffic::from_frame(frame).ok_or(Error::Invalid)?;
        if !frame.control().protected()
            || number != receive.captured.number()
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
    /// Evidence is consumed on success or failure; rejected owners must be dropped.
    ///
    /// # Errors
    /// Incomplete or mixed fragment sequence, stale key, malformed extent,
    /// replay or Michael mismatch.
    pub fn finish<K: AsRef<[u8]>>(
        keys: &mut Keys<K>,
        opened: impl IntoIterator<Item = Opened>,
        first_frame: Frame<'_>,
        plaintext: Span<'_>,
    ) -> Result<Admitted, Error<P::Error>>
    where
        P: Provider<K>,
    {
        let mut items = opened.into_iter();
        let first = items.next().ok_or(Error::Invalid)?;
        if first_frame.addresses() != Some(first.addresses)
            || first_frame.sequence_control() != Some(first.sequence)
            || Traffic::from_frame(first_frame) != Some(first.traffic)
        {
            return Err(Error::Invalid);
        }
        let mut numbers = [first.number; 16];
        let mut total = 0usize;
        let mut count = 0;
        let (epoch, traffic, addresses, first_fragment) =
            (first.epoch, first.traffic, first.addresses, first.fragment);
        let mut sequence = core::iter::once(first).chain(items).peekable();
        while let Some(item) = sequence.next() {
            let index = count;
            if index >= numbers.len() {
                return Err(Error::Invalid);
            }
            count += 1;
            if item.epoch != epoch || item.traffic != traffic {
                return Err(Error::Invalid);
            }
            match (first_fragment, item.fragment) {
                (None, None) if index == 0 && sequence.peek().is_none() => {}
                (Some(start), Some(fragment))
                    if usize::from(fragment.number()) == index
                        && fragment.more() == sequence.peek().is_some() =>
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
        keys.check_epoch(epoch)?;
        let ticket = keys.preflight(epoch.identity(), traffic, &numbers[..count])?;
        let payload_bytes = if epoch.algorithm() == Algorithm::Tkip {
            let bytes = total.checked_sub(8).ok_or(Error::Invalid)?;
            let received = plaintext.read::<8>(bytes).map_err(|_| Error::Invalid)?;
            let payload = plaintext.range(0, bytes).map_err(|_| Error::Invalid)?;
            let mic_key = michael_key(keys.material(epoch.identity())?.as_ref(), Direction::Open)
                .ok_or(Error::Invalid)?;
            let expected =
                michael_mic_ref(mic_key, first_frame, payload).map_err(|_| Error::Invalid);
            if !equal(&expected?, &received) {
                return Err(Error::Michael(
                    keys.michael_failure(ticket, addresses.transmitter)?,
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
        let key = michael_key(keys.material(epoch.identity())?.as_ref(), Direction::Seal)
            .ok_or(Error::Invalid)?;
        michael_mic_ref(key, frame, payload).map_err(|_| Error::Invalid)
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
            || frame.control().more_fragments()
            || frame
                .sequence_control()
                .is_none_or(|sequence| sequence.fragment() != 0)
            || Traffic::from_frame(frame).is_none()
            || matches!(keys.scope(), rx_security::Scope::Pairwise { .. })
                == (addresses.receiver[0] & 1 != 0)
        {
            return Err(Error::Invalid);
        }
        let number = keys.reserve_tx_numbers(epoch, 1)?;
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
        Ok(encode_iv(epoch, number))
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
        let (encrypted, received_tag) = management_body(input).ok_or(Error::Invalid)?;
        let body = scratch.get_mut(..encrypted.len()).ok_or(Error::Invalid)?;
        let mut tag = [0; 16];
        let tag = &mut tag[..received_tag.len()];
        tag.copy_from_slice(received_tag);
        body.copy_from_slice(encrypted);
        self.crypt(
            key,
            Crypt::management(input, Direction::Open),
            &mut [body],
            tag,
        )?;
        Ok(body)
    }
}

fn management_body(input: pmf::EncryptedInput<'_>) -> Option<(&[u8], &[u8])> {
    let tag_bytes = aead::tag_bytes(input.algorithm)?;
    let data = input.frame.body().get(8..)?;
    data.split_at_checked(data.len().checked_sub(tag_bytes)?)
}

struct RetainedManagementMic<'a, P>(&'a mut Engine<P>);

impl<K: AsRef<[u8]>, P: Provider<K>> pmf::Decrypt<K> for RetainedManagementMic<'_, P> {
    type Error = Error<P::Error>;

    fn authenticate<'a>(
        &mut self,
        input: pmf::EncryptedInput<'a>,
        key: &K,
        scratch: &'a mut [u8],
    ) -> Result<&'a [u8], Self::Error> {
        let (plaintext, received_tag) = management_body(input).ok_or(Error::Invalid)?;
        let body = scratch.get_mut(..plaintext.len()).ok_or(Error::Invalid)?;
        let mut computed = [0; 16];
        let computed = &mut computed[..received_tag.len()];
        body.copy_from_slice(plaintext);
        self.0.crypt(
            key,
            Crypt::management(input, Direction::Seal),
            &mut [body],
            computed,
        )?;
        let valid = equal(computed, received_tag);
        self.0.provider.erase(body);
        self.0.provider.erase(computed);
        if !valid {
            return Err(Error::ManagementMic);
        }
        Ok(plaintext)
    }
}

fn encode_iv(epoch: KeyEpoch, number: PacketNumber) -> [u8; 8] {
    let pn = number.get().to_le_bytes();
    let prefix = if epoch.algorithm() == Algorithm::Tkip {
        tkip::iv_prefix(number)
    } else {
        [pn[0], pn[1], 0]
    };
    [
        prefix[0],
        prefix[1],
        prefix[2],
        0x20 | (epoch.identity().index << 6),
        pn[2],
        pn[3],
        pn[4],
        pn[5],
    ]
}

fn tx_fragment(
    epoch: KeyEpoch,
    domain: Domain,
    frame: Frame<'_>,
    number: PacketNumber,
    bytes: usize,
) -> Result<Fragment, crate::rx_fragments::Error> {
    let key = epoch.identity().generation;
    let protection = if epoch.algorithm() == Algorithm::Tkip {
        Protection::DeferredMic { key }
    } else {
        Protection::Consecutive { key, pn: number }
    };
    Fragment::parse_plaintext(domain, frame, protection, bytes)
}

impl TxBatch {
    /// Reserve a contiguous PN range for a complete fragmented MSDU.
    /// Caller supplies the first protected fragment's header and exact count.
    /// All unused PNs are burned on cancellation; retry must retain the
    /// already-encrypted owners rather than creating new ciphertext.
    /// # Errors
    /// Invalid fragment count/header, wrong key ownership or exhausted PN.
    pub fn reserve<K>(
        keys: &mut Keys<K>,
        epoch: KeyEpoch,
        domain: Domain,
        first_frame: Frame<'_>,
        count: u8,
    ) -> Result<Self, rx_security::Error> {
        if !(2..=16).contains(&count)
            || first_frame
                .sequence_control()
                .is_none_or(|seq| seq.fragment() != 0)
            || !first_frame.control().more_fragments()
            || !matches!(keys.scope(), rx_security::Scope::Pairwise { peer } if peer == domain.peer)
        {
            return Err(rx_security::Error::InvalidSequence);
        }
        let first = keys.reserve_tx_numbers(epoch, count)?;
        let fragment = tx_fragment(epoch, domain, first_frame, first, 0)
            .map_err(|_| rx_security::Error::InvalidSequence)?;
        Ok(Self {
            epoch,
            first,
            fragment,
            domain,
            count,
            next: 0,
        })
    }
}

impl<P> Engine<P> {
    /// Encrypt the next original fragment using its reserved consecutive PN.
    /// This does not publish to a transmit ring. A failure invalidates the
    /// remaining batch; the owning queue discards every unpublished fragment.
    /// # Errors
    /// Stale key, changed fragment identity/order, malformed extent or crypto failure.
    pub fn seal_fragment<K: AsRef<[u8]>>(
        &mut self,
        keys: &Keys<K>,
        batch: &mut TxBatch,
        frame: Frame<'_>,
        spp: bool,
        body: &mut [&mut [u8]],
        tag: &mut [u8],
    ) -> Result<[u8; 8], Error<P::Error>>
    where
        P: Provider<K>,
    {
        let index = batch.next;
        // A failed operation cannot resume the batch.
        batch.next = batch.count;
        if index >= batch.count || !keys.software_tx() {
            return Err(Error::Invalid);
        }
        keys.check_epoch(batch.epoch)?;
        let number =
            PacketNumber::new(batch.first.get() + u64::from(index)).ok_or(Error::Invalid)?;
        let fragment = tx_fragment(
            batch.epoch,
            batch.domain,
            frame,
            number,
            length(body).ok_or(Error::Invalid)?,
        )
        .map_err(|_| Error::Invalid)?;
        if fragment.number() != index
            || fragment.more() != (index + 1 != batch.count)
            || batch.fragment.check_sequence(fragment).is_err()
        {
            return Err(Error::Invalid);
        }
        self.crypt(
            keys.material(batch.epoch.identity())?,
            Crypt {
                algorithm: batch.epoch.algorithm(),
                frame,
                number,
                spp,
                addresses: None,
                direction: Direction::Seal,
            },
            body,
            tag,
        )?;
        batch.next = index + 1;
        Ok(encode_iv(batch.epoch, number))
    }
}

/// Clear initialized integer state and keep the stores observable through
/// a compiler barrier. This is safe Rust; qualify the generated stores
/// for each compiler. It cannot guarantee erasure of register spills.
pub(crate) fn erase<T: Copy + Default>(words: &mut [T]) {
    words.fill(T::default());
    let _ = core::hint::black_box(words);
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// An explicitly consumed temporary byte array, erased on every exit.
pub(crate) struct Bytes<const N: usize>(pub(crate) [u8; N]);

impl<const N: usize> Drop for Bytes<N> {
    fn drop(&mut self) {
        erase(&mut self.0);
    }
}
