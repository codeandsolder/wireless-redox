// SPDX-License-Identifier: GPL-2.0-only
//! Exact native management transmission ownership, independent of data TXQs.

use wireless_ieee80211::{element::Elements, frame::Frame, management::Header};
use wireless_mac80211::mlme::{self, Transmission, policy::Algorithm, wire};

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
    ticket: mlme::Ticket,
    kind: Transmission,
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
            ticket,
            kind,
        })
    }

    /// Original shared management ticket.
    #[must_use = "route completion to the original attempt"]
    pub const fn ticket(self) -> mlme::Ticket {
        self.ticket
    }

    /// Original physical source and logical link.
    #[must_use = "qualify the original native egress"]
    pub const fn binding(self) -> Binding {
        self.binding
    }

    /// Original management wire operation.
    #[must_use = "encode only the selected management operation"]
    pub const fn kind(self) -> Transmission {
        self.kind
    }

    /// Check the final on-wire management frame before mapping. The initial
    /// clear exchange path uses the actual link addresses, not a new
    /// inferred peer or a substituted MLD receiver. Crypto-qualified
    /// encrypted management transmissions require a separate security owner.
    /// # Errors
    /// Wrong wire subtype, addresses, transaction or IE geometry.
    pub fn check_frame(self, bytes: &[u8]) -> Result<(), Error> {
        let frame = Frame::parse(bytes).map_err(|_| Error::Frame)?;
        let header = Header::parse(frame).map_err(|_| Error::Frame)?;
        let link = self.binding.source().link();
        let addresses = header.addresses;
        if header.control.protected()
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
        match self.kind {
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
        if Self::new(binding, station, self.ticket)? != self {
            return Err(Error::Stale);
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
        if self.occupied() {
            return Err(Error::Busy);
        }
        receipt.check(binding, station)?;
        receipt.check_frame(bytes)?;
        self.pending = Some((receipt, Phase::Private));
        Ok(())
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
        if let Transmission::SplitAuthentication { exchange, .. } = receipt.kind {
            station
                .split_tx_arm(exchange, receipt.ticket)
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
        if let Transmission::SplitAuthentication { exchange, .. } = receipt.kind {
            station
                .split_tx_rollback(exchange, receipt.ticket)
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
