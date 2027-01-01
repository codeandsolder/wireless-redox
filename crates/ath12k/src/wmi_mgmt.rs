// SPDX-License-Identifier: BSD-3-Clause-Clear
// Wire layout from ath12k/wmi.h and wmi.c.
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
//! Management RX event parsing and native BIP admission.
//!
//! WMI owns essential management RX delivery. The packet array is
//! bounded by its own TLV, not by the enclosing HTC message.

use crate::{
    ce_hw::Chip,
    peer::{self, LinkId, Registry, Resolved},
    transport::{BootIdentity, Radio, RadioReady, VifTarget},
    wmi::{self, Message, MessageId, Tag},
    wmi_init::Decap,
};
use wireless_ieee80211::{
    block_ack,
    channel::{Band, Channel},
    discovery::{self, Observation},
    frame::{Frame, FrameType},
    management::Header,
};
use wireless_mac80211::{
    bip::{Binding, Crypto},
    crypto::{Engine, Provider},
    pmf::{self, Admitted, Decrypt, Peer},
    rx_security::{Algorithm, BipKeys, Keys, Proof, Scope, Traffic},
};

/// Original firmware management receive status bitfield.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Status(u32);

impl Status {
    /// Raw firmware receive status flags.
    #[must_use = "retain firmware RX status flags"]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Whether firmware reported a CRC, decryption or key-cache failure.
    #[must_use = "drop CRC, decrypt and key-cache failures"]
    pub const fn fatal(self) -> bool {
        self.0 & 0x29 != 0
    }

    /// Whether firmware reported a Michael integrity failure.
    #[must_use = "route Michael MIC failures to the security event path"]
    pub const fn michael_failed(self) -> bool {
        self.0 & 0x10 != 0
    }

    /// Whether all firmware receive error flags are clear.
    #[must_use = "BIP admission requires an error-free management event"]
    pub const fn clean(self) -> bool {
        self.0 == 0
    }
}

/// Firmware management receive metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Metadata {
    /// Reported channel number.
    pub channel: u32,
    /// Reported signal-to-noise ratio value.
    pub snr: u32,
    /// Firmware receive rate value.
    pub rate: u32,
    /// Firmware physical-layer mode selector.
    pub phy_mode: u32,
    /// Decoded firmware receive status flags.
    pub status: Status,
    /// Four original per-chain RSSI words.
    pub chain_rssi: [u32; 4],
    /// Raw firmware receive metadata flags.
    pub flags: u32,
    /// Reported signed receive signal strength.
    pub rssi: i32,
    /// Reported TSF delta.
    pub tsf_delta: u32,
    /// Reported 64-bit timestamp synchronization value.
    pub tsf: u64,
    /// Firmware physical-device identifier.
    pub pdev: u32,
    /// Reported receive frequency.
    pub frequency: u32,
}

/// Management receive parsing, routing or admission failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Underlying WMI message or TLV validation failure.
    Wire(wmi::Error),
    /// Event identifier does not identify management receive.
    WrongMessage,
    /// Required fixed receive header is absent.
    MissingHeader,
    /// More than one fixed receive header is present.
    DuplicateHeader,
    /// Fixed receive header lacks its mandatory prefix.
    ShortHeader,
    /// Frame byte-array record is absent.
    MissingFrame,
    /// Advertised frame extent exceeds its enclosing array.
    InvalidExtent,
    /// Received management frame header or subtype is invalid.
    InvalidFrame,
    /// Firmware receive status does not permit the requested admission path.
    ReceiveStatus,
    /// Received physical-device identity does not match the selected radio.
    WrongRadio,
    /// Channel availability check prevents management receive admission.
    Cac,
    /// Live peer registry validation failed.
    Peer(peer::Error),
    /// Protected management frame admission or integrity verification failed.
    Protection(pmf::Error),
    /// The acknowledged hardware or association does not establish this WMI format.
    UnsupportedProtectedFormat,
    /// Received frame does not match the selected live association.
    WrongAssociation,
    /// Received frequency does not match the qualified channel.
    WrongChannel,
    /// Receiver address does not match the selected local interface.
    WrongReceiver,
    /// Shared MAC discovery-frame decoding or validation failed.
    Discovery(discovery::Error),
}

impl From<wmi::Error> for Error {
    fn from(error: wmi::Error) -> Self {
        Self::Wire(error)
    }
}
impl From<peer::Error> for Error {
    fn from(error: peer::Error) -> Self {
        Self::Peer(error)
    }
}
impl From<pmf::Error> for Error {
    fn from(error: pmf::Error) -> Self {
        Self::Protection(error)
    }
}

/// Complete WMI event. Frame bytes exclude TLV padding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Received<'a> {
    metadata: Metadata,
    bytes: &'a [u8],
    offset: usize,
    payload_len: usize,
}

impl<'a> Received<'a> {
    /// # Errors
    /// Requires one fixed header and the first frame array. Rejects a
    /// declared length that would read beyond that array into another TLV.
    pub fn parse(payload: &'a [u8]) -> Result<Self, Error> {
        let message = Message::parse(payload)?;
        if message.header.id != MessageId::MGMT_RX {
            return Err(Error::WrongMessage);
        }
        let mut fixed = None;
        let mut frame = None;
        for tlv in message.tlvs.iter() {
            match tlv.tag {
                Tag::MGMT_RX_HEADER => {
                    if fixed.replace(tlv.value).is_some() {
                        return Err(Error::DuplicateHeader);
                    }
                }
                Tag::ARRAY_BYTE if frame.is_none() => frame = Some(tlv.value),
                _ => {}
            }
        }
        let fixed = fixed
            .ok_or(Error::MissingHeader)?
            .first_chunk::<68>()
            .ok_or(Error::ShortHeader)?;
        let mut words = [0; 17];
        for (word, chunk) in words.iter_mut().zip(fixed.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*chunk);
        }
        let [
            channel,
            snr,
            rate,
            phy_mode,
            length,
            status,
            rssi0,
            rssi1,
            rssi2,
            rssi3,
            flags,
            rssi,
            tsf_delta,
            tsf_low,
            tsf_high,
            pdev,
            frequency,
        ] = words;
        let bytes = frame
            .ok_or(Error::MissingFrame)?
            .get(..usize::try_from(length).map_err(|_| Error::InvalidExtent)?)
            .ok_or(Error::InvalidExtent)?;
        let parsed = Frame::parse(bytes).map_err(|_| Error::InvalidFrame)?;
        if parsed.control().frame_type() != FrameType::Management {
            return Err(Error::InvalidFrame);
        }
        let offset = bytes
            .as_ptr()
            .addr()
            .checked_sub(message.tlvs.bytes().as_ptr().addr())
            .and_then(|offset| offset.checked_add(4))
            .ok_or(Error::InvalidExtent)?;
        Ok(Self {
            metadata: Metadata {
                channel,
                snr,
                rate,
                phy_mode,
                status: Status(status),
                chain_rssi: [rssi0, rssi1, rssi2, rssi3],
                flags,
                rssi: i32::from_le_bytes(rssi.to_le_bytes()),
                tsf_delta,
                tsf: u64::from(tsf_low) | (u64::from(tsf_high) << 32),
                pdev,
                frequency,
            },
            bytes,
            offset,
            payload_len: payload.len(),
        })
    }

    /// Length of the complete validated WMI payload, including ancillary
    /// TLVs following the MPDU. Does not include the HTC header or trailer.
    #[must_use = "retain the enclosing WMI event for typed ancillary metadata"]
    pub const fn payload_len(&self) -> usize {
        self.payload_len
    }

    /// Exact offset of the management MPDU within the original WMI payload.
    #[must_use = "retain the original validated frame extent"]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// Original decoded firmware receive metadata.
    #[must_use = "retain the original radio and PHY metadata"]
    pub const fn metadata(&self) -> Metadata {
        self.metadata
    }

    /// Exact borrowed frame bytes excluding enclosing TLV padding.
    #[must_use = "use only the validated frame array"]
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Observe an unauthenticated BSS advertisement on a qualified live
    /// channel. This is separate from association admission, so it cannot
    /// authorize a peer, change keys, or commit a replay counter.
    ///
    /// # Errors
    /// Wrong radio/epoch, RX error, invalid channel, malformed advertisement,
    /// or a probe response addressed to another station.
    pub fn discover(
        &self,
        source: Radio,
        route: DiscoveryRoute<'_>,
    ) -> Result<Discovery<'a>, Error> {
        if source != route.target.radio || self.metadata.pdev != source.firmware_pdev {
            return Err(Error::WrongRadio);
        }
        if !self.metadata.status.clean() {
            return Err(Error::ReceiveStatus);
        }
        let frequency = route.channel.frequency_khz().ok_or(Error::WrongChannel)?;
        if self.metadata.frequency != 0 {
            if self.metadata.frequency.checked_mul(1000) != Some(frequency) {
                return Err(Error::WrongChannel);
            }
        } else if self.metadata.channel != u32::from(route.channel.number) {
            return Err(Error::WrongChannel);
        }
        let observation = Observation::parse(self.bytes).map_err(Error::Discovery)?;
        // Broadcast probe responses are valid, including on 6 GHz.
        // Individually addressed replies must match a live local scan
        // address (which may be randomized).
        if observation.receiver != [255; 6]
            && !route.local_addresses.contains(&observation.receiver)
        {
            return Err(Error::WrongReceiver);
        }
        Ok(Discovery {
            target: route.target,
            channel: route.channel,
            metadata: self.metadata,
            observation,
        })
    }

    fn resolve(
        &self,
        registry: &Registry<'_>,
        route: ReceiveLink,
    ) -> Result<(Resolved, Frame<'a>, Header), Error> {
        if self.metadata.pdev != route.firmware_pdev {
            return Err(Error::WrongRadio);
        }
        if route.cac_running {
            return Err(Error::Cac);
        }
        if !self.metadata.status.clean() {
            return Err(Error::ReceiveStatus);
        }
        let peer = registry.live_link(route.link)?;
        if peer.boot != route.boot
            || peer.spec.device != route.device
            || peer.spec.pdev != route.pdev
            || peer.spec.vif.radio.firmware_pdev != route.firmware_pdev
        {
            return Err(Error::WrongRadio);
        }
        let frame = Frame::parse(self.bytes).map_err(|_| Error::InvalidFrame)?;
        let header = Header::parse(frame).map_err(pmf::Error::from)?;
        if header.addresses.transmitter != peer.spec.address
            || header.addresses.bssid != Some(route.bssid)
            || (!header.group() && header.addresses.receiver != route.local)
        {
            return Err(Error::WrongAssociation);
        }
        Ok((peer, frame, header))
    }

    /// Admit clear and BIP management frames on a live association. The
    /// association owns policy; missing crypto keys cannot relax it.
    /// # Errors
    /// Rejects stale boot/radio/link, CAC, firmware errors, bad addresses,
    /// missing required protection or invalid BIP.
    pub fn admit_clear<K>(
        &self,
        registry: &Registry<'_>,
        route: ReceiveLink,
        policy: Peer,
        keys: Option<&mut BipKeys<K>>,
        crypto: &mut impl Crypto<K>,
    ) -> Result<Admitted<'a>, Error> {
        let (peer, _, _) = self.resolve(registry, route)?;
        if policy == Peer::Unknown {
            return Err(Error::WrongAssociation);
        }
        let binding = Binding {
            scope: Scope::Group {
                peer: peer.station.generation(),
                link: peer.link.generation(),
            },
            transmitter: peer.spec.address,
            bssid: route.bssid,
        };
        Ok(pmf::clear_or_bip(
            self.bytes, policy, binding, keys, crypto,
        )?)
    }

    /// Extract a reportable PMF rejection of this exact WMI frame.
    /// Radio, CAC, stale peer and other failures are not MLME notices.
    #[must_use = "notify userspace without admitting the rejected management frame"]
    pub fn unprotected_notice(&self, error: Error) -> Option<pmf::Notice<'a>> {
        match error {
            Error::Protection(error) => pmf::Notice::from_rejection(self.bytes, error),
            _ => None,
        }
    }

    /// Admit a protected management MPDU with retained extended IV/tag.
    /// The provider must authenticate the exact frame, or qualify firmware
    /// plaintext with the negotiated hardware profile; Protected alone is
    /// not proof. MLO uses the actual link addresses, before translation.
    /// # Errors
    /// Invalid radio/association or protection, stale key/PN, failed
    /// authentication or malformed plaintext management body.
    pub fn admit_encrypted<K>(
        &self,
        registry: &Registry<'_>,
        route: ReceiveLink,
        policy: Peer,
        keys: &mut Keys<K>,
        crypto: &mut impl Decrypt<K>,
        scratch: &'a mut [u8],
    ) -> Result<Admitted<'a>, Error> {
        let (peer, frame, header) = self.resolve(registry, route)?;
        let scope = if header.group() {
            Scope::Group {
                peer: peer.station.generation(),
                link: peer.link.generation(),
            }
        } else {
            Scope::Pairwise {
                peer: peer.station.generation(),
            }
        };
        Ok(pmf::encrypted(frame, policy, scope, keys, crypto, scratch)?)
    }
}

/// Adapter-owned mapping of the WMI endpoint and firmware pdev identity
/// to the association selected by the native VIF routing layer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceiveLink {
    /// Original physical firmware boot.
    pub boot: BootIdentity,
    /// Physical device index within the group.
    pub device: u8,
    /// Local physical-device index.
    pub pdev: u8,
    /// Firmware physical-device identifier echoed by receive events.
    pub firmware_pdev: u32,
    /// Exact native link incarnation.
    pub link: LinkId,
    /// Current associated BSSID.
    pub bssid: [u8; 6],
    /// Local interface address of the selected link.
    pub local: [u8; 6],
    /// Whether channel availability checking is in progress.
    pub cac_running: bool,
}

/// The adapter selects a live VIF incarnation and regulatory-qualified
/// channel. Frequency is not inferred from a band-ambiguous channel number.
#[derive(Clone, Copy, Debug)]
pub struct DiscoveryRoute<'a> {
    /// Selected live virtual-device incarnation.
    pub target: VifTarget,
    /// Regulatory-qualified receive channel.
    pub channel: Channel,
    /// Local interface addresses admitted for discovery routing.
    pub local_addresses: &'a [[u8; 6]],
}

/// Decoded discovery observation associated with the selected live interface.
#[derive(Clone, Copy, Debug)]
pub struct Discovery<'a> {
    /// Selected live virtual-device incarnation.
    pub target: VifTarget,
    /// Qualified channel on which the observation was received.
    pub channel: Channel,
    /// Original firmware management receive metadata.
    pub metadata: Metadata,
    /// Parsed shared MAC discovery observation.
    pub observation: Observation<'a>,
}

/// Live AP receive route selected by the original inventory and RF owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApRoute {
    /// Original transmitting VDEV incarnation.
    pub target: VifTarget,
    /// Qualified primary channel.
    pub channel: Channel,
    /// Original AP BSSID.
    pub bssid: [u8; 6],
}

/// Unassociated management indication. This never creates, authenticates
/// or authorizes a station. Only the original userspace/MLME owner may do so.
#[derive(Debug)]
pub struct Unassociated<'a> {
    /// Exact AP incarnation receiving this indication.
    pub target: VifTarget,
    /// Firmware metadata retained for the nl80211 frame indication.
    pub metadata: Metadata,
    /// Original unchanged MPDU, borrowing the returned CPU packet.
    pub frame: &'a [u8],
}

impl ApRoute {
    fn qualify(self, source: Radio, metadata: Metadata) -> Result<(), Error> {
        if source != self.target.radio || metadata.pdev != source.firmware_pdev {
            return Err(Error::WrongRadio);
        }
        if !metadata.status.clean() {
            return Err(Error::ReceiveStatus);
        }
        let frequency = self.channel.frequency_khz().ok_or(Error::WrongChannel)?;
        if metadata.frequency != 0 {
            if metadata.frequency.checked_mul(1000) != Some(frequency) {
                return Err(Error::WrongChannel);
            }
        } else if metadata.channel != u32::from(self.channel.number) {
            return Err(Error::WrongChannel);
        }
        Ok(())
    }

    /// Admit initial management traffic on the exact running AP.
    /// Use only when the original peer lookup found no established peer;
    /// established peers require the separate association/PMF admission path.
    ///
    /// # Errors
    /// Foreign radio/channel, damaged frame, foreign addresses, or a frame
    /// which requires an established association or cryptographic proof.
    pub fn unassociated(
        self,
        source: Radio,
        metadata: Metadata,
        bytes: &[u8],
    ) -> Result<Unassociated<'_>, Error> {
        self.qualify(source, metadata)?;
        let frame = Frame::parse(bytes).map_err(|_| Error::InvalidFrame)?;
        let header = Header::parse(frame).map_err(pmf::Error::from)?;
        let addresses = header.addresses;
        if addresses.transmitter == [0; 6]
            || addresses.transmitter[0] & 1 != 0
            || addresses.transmitter == self.bssid
        {
            return Err(Error::WrongAssociation);
        }
        if pmf::plan(frame, Peer::Unknown)? != pmf::Plan::Clear {
            return Err(Error::WrongAssociation);
        }
        let broadcast = [255; 6];
        let kind = header.kind(frame.body()).map_err(pmf::Error::from)?;
        let wildcard = header.control.subtype() == 4
            || matches!(kind, wireless_ieee80211::management::Kind::Action(action) if !action.robust());
        if addresses.receiver != self.bssid && !(wildcard && addresses.receiver == broadcast) {
            return Err(Error::WrongReceiver);
        }
        if addresses.bssid != Some(self.bssid) && !(wildcard && addresses.bssid == Some(broadcast))
        {
            return Err(Error::WrongAssociation);
        }
        if !matches!(header.control.subtype(), 0 | 2 | 4 | 11 | 13) {
            return Err(Error::WrongAssociation);
        }
        Ok(Unassociated {
            target: self.target,
            metadata,
            frame: bytes,
        })
    }
}

/// Established AP management frame selected by exact firmware peer and RF
/// evidence.
///
/// Authentication runs outside the IRQ-safe peer-registry lock;
/// the process-context caller retains the original serialized peer owner.
#[derive(Debug)]
pub struct Associated<'a> {
    peer: Resolved,
    revision: Option<u64>,
    band: Band,
    frame: Frame<'a>,
    header: Header,
    bytes: &'a [u8],
}

impl ApRoute {
    /// Resolve management RX on the original associated AP peer. The WMI
    /// association receipt is mandatory, but ordinary data activation need
    /// not have finished yet. No transitional peer falls back to this path.
    ///
    /// # Errors
    /// Foreign or stale routing, wrong channel, bad frame or association.
    pub fn associated<'a>(
        self,
        registry: &Registry<'_>,
        link: LinkId,
        source: Radio,
        metadata: Metadata,
        bytes: &'a [u8],
    ) -> Result<Associated<'a>, Error> {
        self.qualify(source, metadata)?;
        let state = registry.snapshot(link)?;
        if state.busy || !state.associated {
            return Err(Error::WrongAssociation);
        }
        let peer = registry.mapped_link(link)?;
        if peer.spec.vif != self.target {
            return Err(Error::WrongAssociation);
        }
        let frame = Frame::parse(bytes).map_err(|_| Error::InvalidFrame)?;
        let header = Header::parse(frame).map_err(pmf::Error::from)?;
        if header.addresses.transmitter != peer.spec.address
            || header.addresses.bssid != Some(self.bssid)
            || (header.addresses.receiver != self.bssid && !header.group())
        {
            return Err(Error::WrongAssociation);
        }
        Ok(Associated {
            peer,
            revision: registry.tx_revision(link).ok(),
            band: self.channel.band,
            frame,
            header,
            bytes,
        })
    }
}

impl<'a> Associated<'a> {
    /// Whether the admitted wire frame carries the encrypted-body flag.
    /// This is a path selector, never authentication evidence.
    #[must_use = "use the actual authenticated protection state"]
    pub const fn protected(&self) -> bool {
        self.header.control.protected()
    }

    const fn group(&self) -> Scope {
        Scope::Group {
            peer: self.peer.station.generation(),
            link: self.peer.link.generation(),
        }
    }

    /// Admit clear or integrity-protected management with the original
    /// negotiated security policy and key authority.
    ///
    /// # Errors
    /// Unknown policy, wrong key scope, missing protection or failed MIC.
    pub fn admit_clear<K>(
        self,
        policy: Peer,
        keys: Option<&mut BipKeys<K>>,
        crypto: &mut impl Crypto<K>,
    ) -> Result<AssociatedAdmission<'a>, Error> {
        if !matches!(
            policy,
            Peer::Known {
                associated: true,
                ..
            }
        ) {
            return Err(Error::WrongAssociation);
        }
        let binding = Binding {
            scope: self.group(),
            transmitter: self.peer.spec.address,
            bssid: self.header.addresses.bssid.ok_or(Error::WrongAssociation)?,
        };
        let admitted = pmf::clear_or_bip(self.bytes, policy, binding, keys, crypto)?;
        Ok(AssociatedAdmission {
            peer: self.peer,
            revision: self.revision,
            admitted,
        })
    }

    /// Authenticate protected management and commit the original replay
    /// state only after validation. The caller retains the serialized
    /// original peer and key owner during this operation.
    ///
    /// # Errors
    /// Wrong association, missing key, invalid tag, replay or body.
    pub fn admit_encrypted<K>(
        self,
        policy: Peer,
        keys: &mut Keys<K>,
        crypto: &mut impl Decrypt<K>,
        scratch: &'a mut [u8],
    ) -> Result<AssociatedAdmission<'a>, Error> {
        if !matches!(
            policy,
            Peer::Known {
                associated: true,
                ..
            }
        ) {
            return Err(Error::WrongAssociation);
        }
        let scope = if self.header.group() {
            self.group()
        } else {
            Scope::Pairwise {
                peer: self.peer.station.generation(),
            }
        };
        let admitted = pmf::encrypted(self.frame, policy, scope, keys, crypto, scratch)?;
        Ok(AssociatedAdmission {
            peer: self.peer,
            revision: self.revision,
            admitted,
        })
    }

    /// Verify the retained on-air MIC of a firmware-decoded native AP
    /// management frame. The producer must be the original WMI RX endpoint.
    /// Stock ath12k `ath12k_mgmt_rx_event` (Linux 6.18.64) documents the
    /// decrypted body with Protected set. Its CCMP consumer expects the IV
    /// and MIC extent to remain. The host still verifies the actual tag bytes.
    ///
    /// # Errors
    /// Unknown producer profile, incorrect association, missing or different
    /// cipher, invalid retained tag, or other protected management rejection.
    pub fn admit_native_ap_wmi<K: AsRef<[u8]>, P: Provider<K>>(
        self,
        ready: &RadioReady,
        policy: Peer,
        keys: &mut Keys<K>,
        crypto: &mut Engine<P>,
        scratch: &'a mut [u8],
    ) -> Result<AssociatedAdmission<'a>, Error> {
        let plan = ready.plan();
        if ready.radio() != self.peer.spec.vif.radio
            || plan.chip() != Chip::Ipq5332
            || plan.resources().decap() != Decap::NativeWifi
            || self.band != Band::Ghz2
            || self.peer.mld.is_some()
            || self.header.group()
            || !self.protected()
            || !matches!(
                policy,
                Peer::Known {
                    associated: true,
                    pmf: true,
                    pairwise_required: true,
                    encrypted_association: false,
                    ..
                }
            )
        {
            return Err(Error::UnsupportedProtectedFormat);
        }
        let &[_, _, _, flags, ..] = self.frame.body() else {
            return Err(pmf::Error::InvalidCrypto.into());
        };
        let epoch = keys.epoch(flags >> 6).ok_or(pmf::Error::MissingKey)?;
        if epoch.algorithm() != Algorithm::Ccmp128 {
            return Err(Error::UnsupportedProtectedFormat);
        }
        self.admit_encrypted(policy, keys, &mut crypto.retained_management_mic(), scratch)
    }
}

/// Management admission coupled to the exact original peer and association
/// revision. An authenticated action must not survive reassociation merely
/// because the same firmware peer number is retained.
#[derive(Debug)]
pub struct AssociatedAdmission<'a> {
    peer: Resolved,
    revision: Option<u64>,
    admitted: Admitted<'a>,
}

impl<'a> AssociatedAdmission<'a> {
    /// Borrow the admitted plaintext for ordinary MLME indication.
    #[must_use = "retain the original admitted management frame"]
    pub const fn admitted(&self) -> &Admitted<'a> {
        &self.admitted
    }

    /// Consume the admitted action before host RX Block Ack dispatch.
    ///
    /// # Errors
    /// Group frames, non-BA actions, malformed bodies or no live association.
    pub fn block_ack(self) -> Result<BlockAck<'a>, Error> {
        if self.admitted.header.group() || self.admitted.header.control.subtype() != 13 {
            return Err(Error::InvalidFrame);
        }
        let revision = self.revision.ok_or(Error::WrongAssociation)?;
        let action =
            block_ack::Action::parse_body(self.admitted.body).map_err(|_| Error::InvalidFrame)?;
        Ok(BlockAck {
            peer: self.peer,
            revision,
            proof: self.admitted.proof,
            action,
        })
    }
}

/// One admitted unicast Block Ack action. Only the original management
/// admission path can construct this witness.
#[derive(Debug)]
pub struct BlockAck<'a> {
    peer: Resolved,
    revision: u64,
    proof: Option<Proof>,
    action: block_ack::Action<'a>,
}

impl<'a> BlockAck<'a> {
    /// The receive traffic domain to fence before consuming this action.
    /// Firmware-owned TX responses and recipient-originated DELBA do not
    /// alter a host RX agreement.
    #[must_use = "select the original receive agreement domain"]
    pub const fn receive_tid(&self) -> Option<wireless_ieee80211::qos::Tid> {
        match self.action {
            block_ack::Action::AddRequest(request) => Some(request.parameters.tid()),
            block_ack::Action::Delete(request) if request.parameters.initiator() => {
                Some(request.parameters.tid())
            }
            _ => None,
        }
    }

    /// Resolve the admitted action at its actual mutation boundary.
    ///
    /// # Errors
    /// Stale or foreign association or key epoch, including a retained map after reauth.
    pub fn resolve<K>(
        self,
        registry: &Registry<'_>,
        link: LinkId,
        keys: &Keys<K>,
    ) -> Result<block_ack::Action<'a>, Error> {
        if self.peer.link != link
            || registry.live_link(link)? != self.peer
            || registry.tx_revision(link)? != self.revision
        {
            return Err(Error::WrongAssociation);
        }
        let scope = Scope::Pairwise {
            peer: self.peer.station.generation(),
        };
        if keys.scope() != scope || !keys.stable() || keys.receive_only() {
            return Err(Error::Protection(pmf::Error::WrongScope));
        }
        if let Some(proof) = self.proof {
            if proof.identity().scope != scope || proof.traffic() != Traffic::Management {
                return Err(Error::Protection(pmf::Error::WrongScope));
            }
            keys.check_proof(&proof).map_err(pmf::Error::from)?;
        }
        Ok(self.action)
    }
}
