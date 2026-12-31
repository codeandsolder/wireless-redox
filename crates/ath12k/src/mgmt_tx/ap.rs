// SPDX-License-Identifier: GPL-2.0-only
//! Single-link AP management TX policy and firmware MPDU preparation.
//!
//! No packet number or key is owned here; the original key table supplies
//! the IV or integrity proof. The reference ath12k path generates CCMP/GCMP
//! management IVs in mac80211 and reserves firmware MIC tailroom before WMI.

use super::{Frequency, Intent, LinkSelection};
use crate::wmi_mgmt::ApRoute;
use wireless_cfg80211::dispatch::operations::FrameTx;
use wireless_ieee80211::{
    frame::Frame,
    management::{Header, Kind},
    security::rsn::ManagementProtection,
    sequence::{Sequence, SequenceControl},
};
use wireless_mac80211::{
    bip::{self, Binding},
    crypto::aead,
    rx_security::{self, BipAlgorithm, BipKeys, KeyEpoch, Keys, Scope},
};

/// Qualified receiver selected by the original AP and physical peer owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Receiver {
    /// An initial management destination, with no established peer.
    Unassociated,
    /// Exact associated station and its negotiated management protection.
    Associated {
        /// Original associated link address.
        address: [u8; 6],
        /// Original pairwise key scope.
        scope: Scope,
        /// Per-peer negotiated PMF (not merely BSS capability).
        pmf: bool,
    },
    /// Group destination scoped to the AP self peer and link.
    Group(Scope),
}

/// Protection selected by the original BSS/peer policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protection {
    /// No encryption or integrity tag.
    Clear,
    /// Hardware temporal-key encryption with host-generated management IV.
    Firmware(Scope),
    /// Host-owned group management integrity key.
    Integrity(Scope),
}

/// AP management transmission admission or framing failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid frame geometry, addresses or role.
    Frame,
    /// Channel, link or wait operation lacks qualified routing.
    Routing,
    /// Unknown, stale or inappropriate peer.
    Peer,
    /// Required protection or the original selected key is unavailable.
    Protection,
    /// Original or prepared frame extent is too large or destination too short.
    Buffer,
    /// Original temporal key rejected IV allocation.
    Key(rx_security::Error),
    /// Shared BIP construction failed.
    Bip(bip::Error),
}

/// Validated borrowed original plaintext management request.
#[derive(Debug)]
pub struct Plan<'a> {
    intent: Intent,
    frame: Frame<'a>,
    bytes: &'a [u8],
    protection: Protection,
    sequence: Sequence,
}

impl<'a> Plan<'a> {
    /// Qualify a local AP transmission, without allocating or changing a key.
    ///
    /// # Errors
    /// Malformed frame, foreign route, or unqualified peer/security policy.
    pub fn new(
        route: ApRoute,
        request: FrameTx<'a>,
        receiver: Receiver,
        policy: ManagementProtection,
        sequence: Sequence,
    ) -> Result<Self, Error> {
        if request.link.is_some()
            || request
                .frequency_khz
                .is_some_and(|freq| Some(freq) != route.channel.frequency_khz())
            || request.duration_ms.is_some_and(|duration| duration != 0)
        {
            return Err(Error::Routing);
        }
        let frame = Frame::parse(request.frame).map_err(|_| Error::Frame)?;
        let header = Header::parse(frame).map_err(|_| Error::Frame)?;
        let kind = header.kind(frame.body()).map_err(|_| Error::Frame)?;
        let addresses = header.addresses;
        let public = matches!(kind, Kind::Action(action) if action.category == 4);
        // Userspace supplies plaintext. Firmware owns periodic beacons;
        // it must not gain a second beacon producer through FRAME.
        if header.control.order()
            || header.control.protected()
            || !matches!(header.control.subtype(), 1 | 3 | 5 | 10 | 11 | 12 | 13 | 14)
            || addresses.transmitter != route.bssid
            || (addresses.bssid != Some(route.bssid)
                && !(public && addresses.bssid == Some([255; 6])))
            || addresses.receiver == [0; 6]
        {
            return Err(Error::Frame);
        }
        let protection = Self::protection_for(header, kind, receiver, policy)?;
        Ok(Self {
            intent: Intent {
                target: route.target,
                frequency: Frequency::Current,
                link: LinkSelection::Explicit,
                no_ack: request.no_ack,
            },
            frame,
            bytes: request.frame,
            protection,
            sequence,
        })
    }

    fn write_sequence(&self, output: &mut [u8]) -> Result<(), Error> {
        let control = SequenceControl::new(self.sequence, 0).ok_or(Error::Frame)?;
        output
            .get_mut(22..24)
            .ok_or(Error::Buffer)?
            .copy_from_slice(&control.to_wire());
        Ok(())
    }

    fn protection_for(
        header: Header,
        kind: Kind,
        receiver: Receiver,
        policy: ManagementProtection,
    ) -> Result<Protection, Error> {
        match receiver {
            Receiver::Unassociated if !header.group() => {
                if matches!(kind, Kind::Action(action) if action.robust()) {
                    return Err(Error::Peer);
                }
                Ok(Protection::Clear)
            }
            Receiver::Associated {
                address,
                scope,
                pmf,
            } if !header.group()
                && address == header.addresses.receiver
                && matches!(scope, Scope::Pairwise { .. })
                && policy.accepts(pmf) =>
            {
                Ok(if pmf && kind.robust() {
                    Protection::Firmware(scope)
                } else {
                    Protection::Clear
                })
            }
            Receiver::Group(scope) if header.group() && matches!(scope, Scope::Group { .. }) => {
                Ok(if kind.group_privacy() {
                    Protection::Firmware(scope)
                } else if kind.robust() && policy.capable() {
                    Protection::Integrity(scope)
                } else {
                    Protection::Clear
                })
            }
            _ => Err(Error::Peer),
        }
    }

    /// Original qualified WMI route and acknowledgement request.
    #[must_use = "preserve the original management request"]
    pub const fn intent(&self) -> Intent {
        self.intent
    }

    /// Protection required by this exact management request.
    #[must_use = "apply the original management protection policy"]
    pub const fn protection(&self) -> Protection {
        self.protection
    }

    /// Original userspace plaintext bytes for terminal TX status.
    #[must_use = "retain the original frame through terminal status"]
    pub const fn original(&self) -> &'a [u8] {
        self.bytes
    }

    /// Original frame length; only clear management can use the bytes as-is.
    ///
    /// # Errors
    /// A protected frame requires its original key authority.
    pub fn clear(&self) -> Result<&'a [u8], Error> {
        if self.protection != Protection::Clear {
            return Err(Error::Protection);
        }
        Ok(self.bytes)
    }

    /// Copy an unprotected frame with the original AP sequence assignment.
    ///
    /// # Errors
    /// Wrong protection class or output shorter than the original frame.
    pub fn write_clear(&self, output: &mut [u8]) -> Result<usize, Error> {
        let bytes = self.clear()?;
        let output = output.get_mut(..bytes.len()).ok_or(Error::Buffer)?;
        output.copy_from_slice(bytes);
        self.write_sequence(output)?;
        Ok(bytes.len())
    }

    /// Required extent including the host IV and hardware MIC tailroom.
    ///
    /// # Errors
    /// Wrong key scope, unsupported cipher or unrepresentable extent.
    pub fn firmware_len(&self, epoch: KeyEpoch) -> Result<usize, Error> {
        if self.protection != Protection::Firmware(epoch.identity().scope) {
            return Err(Error::Protection);
        }
        let tag = aead::tag_bytes(epoch.algorithm()).ok_or(Error::Protection)?;
        self.bytes.len().checked_add(8 + tag).ok_or(Error::Buffer)
    }

    /// Prepare exactly the MPDU expected by the pinned ath12k WMI TX path.
    /// No additional PN authority or software encryption is introduced.
    ///
    /// # Errors
    /// Invalid key, stale epoch, short destination or exhausted PN.
    pub fn write_firmware<K>(
        &self,
        keys: &mut Keys<K>,
        epoch: KeyEpoch,
        output: &mut [u8],
    ) -> Result<usize, Error> {
        let length = self.firmware_len(epoch)?;
        if keys.scope() != epoch.identity().scope || !keys.stable() {
            return Err(Error::Protection);
        }
        let output = output.get_mut(..length).ok_or(Error::Buffer)?;
        let iv = keys.hardware_management_iv(epoch).map_err(Error::Key)?;
        let header_len = self.frame.header().len();
        output[..header_len].copy_from_slice(self.frame.header());
        self.write_sequence(output)?;
        output[1] |= 0x40;
        output[header_len..header_len + 8].copy_from_slice(&iv);
        let body_end = self.bytes.len() + 8;
        output[header_len + 8..body_end].copy_from_slice(self.frame.body());
        output[body_end..].fill(0);
        Ok(length)
    }

    /// Required extent for a host-owned IGTK and its MMIE.
    ///
    /// # Errors
    /// Wrong scope or key class, or unrepresentable extent.
    pub fn integrity_len(&self, epoch: KeyEpoch<BipAlgorithm>) -> Result<usize, Error> {
        if self.protection != Protection::Integrity(epoch.identity().scope)
            || !matches!(epoch.identity().index, 4 | 5)
        {
            return Err(Error::Protection);
        }
        self.bytes
            .len()
            .checked_add(10 + epoch.algorithm().mic_bytes())
            .ok_or(Error::Buffer)
    }

    /// Prepare a group robust management MPDU using the original host IGTK.
    ///
    /// # Errors
    /// Wrong key, short destination, exhausted IPN or failed authentication.
    pub fn write_integrity<K>(
        &self,
        keys: &mut BipKeys<K>,
        epoch: KeyEpoch<BipAlgorithm>,
        crypto: &mut impl bip::Crypto<K>,
        output: &mut [u8],
    ) -> Result<usize, Error> {
        let length = self.integrity_len(epoch)?;
        keys.check_epoch(epoch).map_err(Error::Key)?;
        let output = output.get_mut(..length).ok_or(Error::Buffer)?;
        let header = Header::parse(self.frame).map_err(|_| Error::Frame)?;
        let binding = Binding {
            scope: epoch.identity().scope,
            transmitter: header.addresses.transmitter,
            bssid: header.addresses.bssid.ok_or(Error::Frame)?,
        };
        output[..self.bytes.len()].copy_from_slice(self.bytes);
        self.write_sequence(output)?;
        bip::protect(
            keys,
            binding,
            epoch.identity(),
            output,
            self.bytes.len(),
            crypto,
        )
        .map_err(Error::Bip)
    }
}

/// Block Ack response body generated by the host MLME after negotiation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockAckReply {
    /// The original receive agreement has been acknowledged by hardware.
    Accepted(wireless_mac80211::rx_ba::Agreement),
    /// Rejected negotiation; preserve the request's protocol identity.
    Declined {
        /// Response action encoding.
        encoding: wireless_ieee80211::block_ack::Encoding,
        /// Original dialog token.
        dialog: u8,
        /// Declined request's TID and policy, with local A-MSDU support.
        parameters: wireless_ieee80211::block_ack::Parameters,
        /// Original requested inactivity timeout.
        timeout_tu: u16,
        /// Shared negotiation rejection.
        reason: wireless_mac80211::rx_ba::Reject,
    },
}

impl BlockAckReply {
    /// Retain the decline independent of the receive packet's lifetime.
    #[must_use = "transmit the qualified decline response"]
    pub fn declined(
        request: wireless_ieee80211::block_ack::AddRequest<'_>,
        reason: wireless_mac80211::rx_ba::Reject,
        receive_amsdu: bool,
    ) -> Self {
        use wireless_ieee80211::block_ack::Parameters;
        // A zero advertised window is sufficient for a declined agreement.
        // TID and policy originate in the checked wire parameter set.
        let parameters = Parameters::from_wire([
            (request.parameters.to_wire()[0] & 0x3e) | u8::from(receive_amsdu),
            0,
        ]);
        Self::Declined {
            encoding: request.encoding,
            dialog: request.dialog_token,
            parameters,
            timeout_tu: request.timeout_tu,
            reason,
        }
    }

    /// The actual acknowledged agreement, if any.
    #[must_use = "qualify the original receive agreement"]
    pub const fn agreement(self) -> Option<wireless_mac80211::rx_ba::Agreement> {
        match self {
            Self::Accepted(agreement) => Some(agreement),
            Self::Declined { .. } => None,
        }
    }

    /// Encode a complete plaintext management MPDU for normal AP TX
    /// qualification and PMF processing. The original interface's sequence
    /// authority supplies the assigned number; this type owns no counter.
    ///
    /// # Errors
    /// Foreign or group receiver, invalid local address or short output.
    pub fn write_frame(
        self,
        bssid: [u8; 6],
        peer: [u8; 6],
        sequence: wireless_ieee80211::sequence::Sequence,
        output: &mut [u8],
    ) -> Result<&mut [u8], Error> {
        use wireless_ieee80211::{
            block_ack::{Action, AddResponse},
            sequence::SequenceControl,
        };
        if peer[0] & 1 != 0
            || peer == [0; 6]
            || bssid[0] & 1 != 0
            || bssid == [0; 6]
            || peer == bssid
        {
            return Err(Error::Peer);
        }
        let (header, body) = output.split_at_mut_checked(24).ok_or(Error::Buffer)?;
        let length = match self {
            Self::Accepted(agreement) => agreement.write_response(body),
            Self::Declined {
                encoding,
                dialog,
                parameters,
                timeout_tu,
                reason,
            } => Action::AddResponse(AddResponse {
                encoding,
                dialog_token: dialog,
                status: reason.status(),
                parameters,
                timeout_tu,
                elements: &[],
            })
            .write_body(body),
        }
        .map_err(|_| Error::Buffer)?
        .len();
        header.fill(0);
        header[0] = 0xd0;
        header[4..10].copy_from_slice(&peer);
        header[10..16].copy_from_slice(&bssid);
        header[16..22].copy_from_slice(&bssid);
        header[22..24].copy_from_slice(
            &SequenceControl::new(sequence, 0)
                .ok_or(Error::Frame)?
                .to_wire(),
        );
        Ok(&mut output[..24 + length])
    }
}
