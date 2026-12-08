// SPDX-License-Identifier: GPL-2.0-only
//! Exact native management transmission ownership, independent of data TXQs.

use core::num::NonZeroU64;
use wireless_ieee80211::{block_ack, element::Elements, frame::Frame, management::Header};
use wireless_mac80211::{
    mlme::{self, Transmission, policy::Algorithm, wire},
    rx_security::{self, KeyEpoch, Scope},
};

use crate::management_rx::Binding;

/// Failure to qualify the original physical MLME transmission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// A different or superseded connection, link, or transmission.
    Stale,
    /// An original physical frame is still outstanding.
    Busy,
    /// Malformed frame or different wire transaction/address.
    Frame,
    /// Incompatible physical publication transition.
    Phase,
    /// A qualified protected association owner is required.
    Protection,
    /// Native MLME rejected the requested operation.
    Mlme(mlme::Error),
}

/// Exact management TX account shared by the native packet and host slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    binding: Binding,
    purpose: Purpose,
}

/// Logical owner of one physical management transmission. Associated
/// actions have their own serial and cannot complete an MLME ticket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose {
    /// Original MLME transmission.
    Mlme(mlme::Ticket, Transmission),
    /// Original associated action, with exact hardware pairwise key epoch.
    Action {
        /// Non-reusable serial of the station's management slot.
        serial: NonZeroU64,
        /// Selected programming epoch, absent for clear management.
        key: Option<KeyEpoch>,
    },
}

impl Receipt {
    /// Bind an original management transmission to the actual primary link.
    /// # Errors
    /// The connection, source, or transmission is not current.
    pub fn new(
        binding: Binding,
        station: &mlme::Station,
        ticket: mlme::Ticket,
    ) -> Result<Self, Error> {
        let rx = binding.rx();
        let request = station.request(ticket.connection()).ok_or(Error::Stale)?;
        if rx.connection != ticket.connection()
            || rx.id != request.target.primary()
            || Binding::new(binding.source(), binding.source().interface(), station).ok()
                != Some(binding)
        {
            return Err(Error::Stale);
        }
        let kind = station.transmission(ticket).map_err(Error::Mlme)?;
        // FILS association encryption is not a normal clear or CCMP
        // management frame. Do not send a plaintext request in its place.
        if matches!(kind, Transmission::Association { .. })
            && matches!(request.authentication, mlme::AuthOwner::External(algorithm) if matches!(algorithm.wire(), 4..=6))
        {
            return Err(Error::Protection);
        }
        Ok(Self {
            binding,
            purpose: Purpose::Mlme(ticket, kind),
        })
    }

    /// Original logical owner, independent of physical packet completion.
    #[must_use = "route completion to the original owner"]
    pub const fn purpose(self) -> Purpose {
        self.purpose
    }

    /// Original hardware pairwise protection, if any.
    #[must_use = "program the exact original key epoch"]
    pub const fn key(self) -> Option<KeyEpoch> {
        match self.purpose {
            Purpose::Mlme(..) => None,
            Purpose::Action { key, .. } => key,
        }
    }

    /// Original physical source and logical link.
    #[must_use = "qualify the original native egress"]
    pub const fn binding(self) -> Binding {
        self.binding
    }

    /// Check the final CPU management frame before mapping. Actual link
    /// addresses are required. Associated protected actions carry plaintext
    /// for the exact hardware pairwise epoch, not pre-encrypted bytes.
    /// # Errors
    /// Wrong wire subtype, addresses, transaction or IE geometry.
    pub fn check_frame(self, bytes: &[u8]) -> Result<(), Error> {
        let frame = Frame::parse(bytes).map_err(|_| Error::Frame)?;
        let header = Header::parse(frame).map_err(|_| Error::Frame)?;
        let link = self.binding.source().link();
        let addresses = header.addresses;
        if header.control.protected() != self.key().is_some()
            || header.control.order()
            || addresses.receiver != link.addresses.peer
            || addresses.transmitter != link.addresses.local
            || addresses.bssid != Some(link.addresses.bssid)
        {
            return Err(Error::Frame);
        }
        let body = frame.body();
        let auth = |algorithm, transaction, status| {
            if header.control.subtype() != 11 {
                return Err(Error::Frame);
            }
            let auth = wire::Auth::parse(body).map_err(|_| Error::Frame)?;
            if auth.algorithm != algorithm
                || auth.transaction != transaction
                || auth.status != status
            {
                return Err(Error::Frame);
            }
            Ok(())
        };
        let Purpose::Mlme(_, kind) = self.purpose else {
            if header.control.subtype() != 13 || block_ack::Action::parse_body(body).is_err() {
                return Err(Error::Frame);
            }
            return Ok(());
        };
        match kind {
            Transmission::OpenAuthentication => {
                auth(Algorithm::OPEN, 1, 0)?;
                for ie in Elements::new(body.get(6..).ok_or(Error::Frame)?) {
                    ie.map_err(|_| Error::Frame)?;
                }
            }
            Transmission::SplitAuthentication {
                algorithm,
                transaction,
                status,
                ..
            } => auth(algorithm, transaction, status)?,
            Transmission::Association { previous } => {
                let fixed = if let Some(previous) = previous {
                    if header.control.subtype() != 2
                        || body.get(4..10) != Some(previous.bytes().as_slice())
                    {
                        return Err(Error::Frame);
                    }
                    10
                } else {
                    if header.control.subtype() != 0 {
                        return Err(Error::Frame);
                    }
                    4
                };
                for ie in Elements::new(body.get(fixed..).ok_or(Error::Frame)?) {
                    ie.map_err(|_| Error::Frame)?;
                }
            }
        }
        Ok(())
    }

    /// Revalidate the original host and physical binding before doorbell.
    /// # Errors
    /// Replaced binding or no longer current transmission.
    pub fn check(self, binding: Binding, station: &mlme::Station) -> Result<(), Error> {
        match self.purpose {
            Purpose::Mlme(ticket, _) => {
                if Self::new(binding, station, ticket)? != self {
                    return Err(Error::Stale);
                }
            }
            Purpose::Action { key, .. } => {
                if binding != self.binding
                    || Binding::new(binding.source(), binding.source().interface(), station).ok()
                        != Some(binding)
                    || station.admission(binding.rx()) == mlme::Admission::Closed
                {
                    return Err(Error::Stale);
                }
                if key.is_some_and(|epoch| {
                    epoch.identity().scope
                        != (Scope::Pairwise {
                            peer: binding.source().link().peer,
                        })
                        || epoch.algorithm() == rx_security::Algorithm::Tkip
                        || epoch.identity().index >= 4
                }) {
                    return Err(Error::Protection);
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Private,
    Armed,
}

/// One physical in-flight management packet for a station.
///
/// A newer
/// timeout/retry may supersede its ticket, but cannot steal its slot.
/// The same packet, PID and DMA owner must retire before a new reservation.
#[derive(Debug, Default)]
pub struct Slot {
    pending: Option<(Receipt, Phase)>,
    serial: u64,
}

impl Slot {
    /// Whether the original physical packet has not yet retired.
    #[must_use = "join physical ownership before retiring the connection"]
    pub const fn occupied(&self) -> bool {
        self.pending.is_some()
    }

    /// Reserve exactly one current transmission prior to native staging.
    /// # Errors
    /// Existing original owner, stale transmission, or wrong frame.
    pub fn reserve(
        &mut self,
        receipt: Receipt,
        binding: Binding,
        station: &mlme::Station,
        bytes: &[u8],
    ) -> Result<(), Error> {
        if !matches!(receipt.purpose, Purpose::Mlme(..)) {
            return Err(Error::Stale);
        }
        self.reserve_checked(receipt, binding, station, bytes)
    }

    fn reserve_checked(
        &mut self,
        receipt: Receipt,
        binding: Binding,
        station: &mlme::Station,
        bytes: &[u8],
    ) -> Result<(), Error> {
        if self.occupied() {
            return Err(Error::Busy);
        }
        if let Purpose::Action { serial, .. } = receipt.purpose
            && self.serial.checked_add(1) != Some(serial.get())
        {
            return Err(Error::Stale);
        }
        receipt.check(binding, station)?;
        receipt.check_frame(bytes)?;
        if let Purpose::Action { serial, .. } = receipt.purpose {
            self.serial = serial.get();
        }
        self.pending = Some((receipt, Phase::Private));
        Ok(())
    }

    /// Reserve an independent associated Block Ack action. The original
    /// accepted control owner supplies the exact body; the same physical
    /// slot, PID and DMA lifetime are used as for MLME transmissions.
    /// # Errors
    /// Occupied slot, exhausted identity, stale link, wrong key or frame.
    pub fn reserve_action(
        &mut self,
        binding: Binding,
        station: &mlme::Station,
        key: Option<KeyEpoch>,
        body: &[u8],
        bytes: &[u8],
    ) -> Result<Receipt, Error> {
        if self.occupied() {
            return Err(Error::Busy);
        }
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Phase)?;
        let receipt = Receipt {
            binding,
            purpose: Purpose::Action { serial, key },
        };
        if Frame::parse(bytes).map_err(|_| Error::Frame)?.body() != body {
            return Err(Error::Frame);
        }
        self.reserve_checked(receipt, binding, station, bytes)?;
        Ok(receipt)
    }

    /// Check the complete staged account without mutation.
    /// # Errors
    /// Wrong physical slot or stale shared MLME operation.
    pub fn validate(
        &self,
        receipt: Receipt,
        binding: Binding,
        station: &mlme::Station,
    ) -> Result<(), Error> {
        if self.pending != Some((receipt, Phase::Private)) {
            return Err(Error::Stale);
        }
        receipt.check(binding, station)
    }

    /// Arm the exact original account under the physical publication gate.
    /// # Errors
    /// Wrong slot or superseded operation.
    pub fn arm(
        &mut self,
        receipt: Receipt,
        binding: Binding,
        station: &mut mlme::Station,
    ) -> Result<(), Error> {
        self.validate(receipt, binding, station)?;
        if let Purpose::Mlme(ticket, Transmission::SplitAuthentication { exchange, .. }) =
            receipt.purpose
        {
            station
                .split_tx_arm(exchange, ticket)
                .map_err(Error::Mlme)?;
        }
        self.pending = Some((receipt, Phase::Armed));
        Ok(())
    }

    /// Undo only a definitive pre-doorbell rollback, retaining the packet.
    /// # Errors
    /// Wrong original account or native arm state.
    pub fn rollback(&mut self, receipt: Receipt, station: &mut mlme::Station) -> Result<(), Error> {
        if self.pending != Some((receipt, Phase::Armed)) {
            return Err(Error::Stale);
        }
        if let Purpose::Mlme(ticket, Transmission::SplitAuthentication { exchange, .. }) =
            receipt.purpose
        {
            station
                .split_tx_rollback(exchange, ticket)
                .map_err(Error::Mlme)?;
        }
        self.pending = Some((receipt, Phase::Private));
        Ok(())
    }

    /// Join the returned physical packet after complete DMA/token/PID
    /// retirement or definite private cancellation. A positive ACK is
    /// impossible for a never-armed packet. Superseded receipts still
    /// retire their own slot without advancing the replacement's MLME.
    /// # Errors
    /// Foreign receipt or inconsistent positive terminal evidence.
    pub fn finish(&mut self, receipt: Receipt, acked: bool) -> Result<(), Error> {
        self.check_finish(receipt, acked)?;
        self.pending = None;
        Ok(())
    }

    /// Check terminal evidence before committing the original MLME state.
    /// # Errors
    /// Foreign or positive never-armed receipt.
    pub fn check_finish(&self, receipt: Receipt, acked: bool) -> Result<(), Error> {
        let (original, phase) = self.pending.ok_or(Error::Stale)?;
        if original != receipt {
            return Err(Error::Stale);
        }
        if acked && phase != Phase::Armed {
            return Err(Error::Phase);
        }
        Ok(())
    }
}
