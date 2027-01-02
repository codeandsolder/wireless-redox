// SPDX-License-Identifier: GPL-2.0-only
//! Exact native management transmission ownership, independent of data TXQs.

use core::num::{NonZeroU32, NonZeroU64};
use wireless_ieee80211::{block_ack, element::Elements, frame::Frame, management::Header};
use wireless_mac80211::{
    mlme::{self, Transmission, policy::Algorithm, wire},
    rx_security::{self, KeyEpoch, Scope},
    twt::wire as twt_wire,
};

use crate::management_rx::Binding;

/// Timing for the native host SME. Each management transmission owns
/// a status slot until its exact completion or cancellation. The MLME
/// must keep the corresponding TX ticket pending during that interval.
#[must_use = "use the timing of the actual management transport"]
pub const fn timing(driver_ms: NonZeroU32, external_ms: NonZeroU32) -> mlme::Timing {
    mlme::Timing {
        reports_ack: true,
        firmware_sme: false,
        driver_ms,
        external_ms,
        firmware_ms: external_ms,
    }
}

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

/// Qualified wire grammar of an associated action. The original protocol
/// owner still validates the exact body, dialog, lifetime and RF admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActionClass {
    /// Robust Block Ack action, using the existing pairwise PMF policy.
    BlockAck,
    /// Non-robust individual S1G TWT setup action.
    TwtSetup,
    /// Non-robust individual S1G TWT teardown action.
    TwtTeardown,
}

impl ActionClass {
    /// Validate one supported complete action body. Unknown actions are
    /// not implicitly granted a management TX path.
    /// # Errors
    /// Malformed or unsupported wire action.
    pub fn parse(body: &[u8]) -> Result<Self, Error> {
        if block_ack::Action::parse_body(body).is_ok() {
            return Ok(Self::BlockAck);
        }
        if twt_wire::Setup::parse(body).is_ok_and(|(_, rest)| rest.is_empty()) {
            return Ok(Self::TwtSetup);
        }
        if twt_wire::parse_teardown(body).is_ok() {
            return Ok(Self::TwtTeardown);
        }
        Err(Error::Frame)
    }

    /// The actual management action class determines the pairwise key
    /// policy. TWT service-period protection is not PMF encryption.
    #[must_use = "select protection from the exact action class"]
    pub const fn requires_pairwise(self, pmf: bool) -> bool {
        matches!(self, Self::BlockAck) && pmf
    }

    const fn check_key(self, key: Option<KeyEpoch>) -> Result<(), Error> {
        if key.is_some() && !self.requires_pairwise(true) {
            return Err(Error::Protection);
        }
        Ok(())
    }
}

/// Logical owner of one physical management transmission. Associated
/// actions have their own serial and cannot complete an MLME ticket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose {
    /// Original MLME transmission.
    Mlme(mlme::Ticket, Transmission),
    /// Original terminal management transmission. Unlike ordinary MLME
    /// TX, completion joins physical ownership without advancing MLME.
    Termination {
        /// Exact retained drain ticket, unchanged during recovery.
        ticket: mlme::Ticket,
        /// Original termination subtype and reason.
        frame: Termination,
        /// Exact installed hardware pairwise protection, when required.
        key: Option<KeyEpoch>,
    },
    /// Original associated action, with its exact wire protection class.
    Action {
        /// Non-reusable serial of the station's management slot.
        serial: NonZeroU64,
        /// Original approved action class.
        class: ActionClass,
        /// Selected programming epoch, absent for clear management.
        key: Option<KeyEpoch>,
    },
}

/// Wire identity of an original host-owned terminal management frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Termination {
    /// Actual on-air subtype (never inferred from an incoming frame).
    pub kind: wire::DisconnectKind,
    /// Original local reason code.
    pub reason: u16,
}

impl Termination {
    /// Resolve terminal TX from the exact retained retirement. A firmware
    /// SME has a different command owner and cannot send a host frame here.
    ///
    /// # Errors
    /// Foreign or nontransmitting retirement, or firmware-owned SME.
    pub fn from_drain(station: &mlme::Station, ticket: mlme::Ticket) -> Result<Self, Error> {
        let mlme::Work::Drain(_, retirement) = station.driver_work(ticket).map_err(Error::Mlme)?
        else {
            // Recover only joins existing physical owners; an expired
            // drain must not start another transmission.
            return Err(Error::Phase);
        };
        let request = station.request(ticket.connection()).ok_or(Error::Stale)?;
        if !retirement.transmit || request.authentication == mlme::AuthOwner::Firmware {
            return Err(Error::Phase);
        }
        let (kind, reason) = match retirement.cause {
            mlme::Cause::Local(kind, reason) => (kind, reason),
            // Internal local failure/roam has no externally supplied IEEE
            // reason code. Announce departure from the current peer.
            _ => (wire::DisconnectKind::Deauthentication, 3),
        };
        Ok(Self { kind, reason })
    }

    /// Select the real programmed pairwise epoch for robust termination.
    /// Before any PTK publication, clear deauthentication is permitted.
    /// A removed, uncertain or leased table must never downgrade a
    /// previously established PMF connection to plaintext.
    ///
    /// # Errors
    /// Foreign or unstable key owner, missing required epoch, or an
    /// ambiguous hardware selection (no qualified default key index).
    pub fn pairwise<K>(
        pmf: bool,
        peer: NonZeroU64,
        keys: &rx_security::Keys<K>,
    ) -> Result<Option<KeyEpoch>, Error> {
        if keys.scope() != (Scope::Pairwise { peer })
            || keys.receive_only()
            || keys.software_tx()
            || !keys.stable()
        {
            return Err(Error::Protection);
        }
        if !pmf {
            return Ok(None);
        }
        let mut epochs = (0..4).filter_map(|index| keys.epoch(index));
        let epoch = epochs.next();
        if epochs.next().is_some()
            || epoch.is_some_and(|epoch| epoch.algorithm() == rx_security::Algorithm::Tkip)
            || (epoch.is_none() && keys.has_programmed())
        {
            return Err(Error::Protection);
        }
        Ok(epoch)
    }
}

impl Receipt {
    /// Bind an original terminal TX to the actual retained primary link.
    /// The caller qualifies negotiated PMF and the current hardware key
    /// epoch from its original security owner.
    ///
    /// # Errors
    /// Stale drain/link or a foreign/invalid pairwise key epoch.
    pub fn termination(
        binding: Binding,
        station: &mlme::Station,
        ticket: mlme::Ticket,
        key: Option<KeyEpoch>,
    ) -> Result<Self, Error> {
        let original = station.request(ticket.connection()).ok_or(Error::Stale)?;
        if binding.rx().connection != ticket.connection()
            || binding.rx().id != original.target.primary()
            || Binding::new(binding.source(), binding.source().interface(), station).ok()
                != Some(binding)
        {
            return Err(Error::Stale);
        }
        Self::check_key(binding, key)?;
        Ok(Self {
            binding,
            purpose: Purpose::Termination {
                ticket,
                frame: Termination::from_drain(station, ticket)?,
                key,
            },
        })
    }

    /// Validate the complete original optional terminal IE stream and
    /// return the native packet extent, including the fixed reason code.
    ///
    /// # Errors
    /// Malformed IE stream or a packet outside the native TXD byte count.
    pub fn termination_extent(ies: &[u8]) -> Result<u16, Error> {
        for element in Elements::new(ies) {
            element.map_err(|_| Error::Frame)?;
        }
        let length = 26usize.checked_add(ies.len()).ok_or(Error::Frame)?;
        let max = crate::descriptor::TX_POINTER_SEGMENTS
            * usize::from(crate::descriptor::TX_POINTER_LEN_MAX);
        if length > max {
            return Err(Error::Frame);
        }
        let count = length
            .checked_add(crate::mac_tx::BYTES)
            .ok_or(Error::Frame)?;
        u16::try_from(count).map_err(|_| Error::Frame)?;
        u16::try_from(length).map_err(|_| Error::Frame)
    }

    /// Encode the exact link-local terminal frame. The hardware supplies
    /// sequence, IV and authentication tag for the retained pairwise key.
    ///
    /// # Errors
    /// Not a terminal receipt or wrong frame storage extent.
    pub fn write_termination(self, ies: &[u8], output: &mut [u8]) -> Result<(), Error> {
        let Purpose::Termination { frame, key, .. } = self.purpose else {
            return Err(Error::Phase);
        };
        if output.len() != usize::from(Self::termination_extent(ies)?) {
            return Err(Error::Frame);
        }
        let link = self.binding.source().link();
        wire::write_header(
            output,
            frame.kind.subtype(),
            link.addresses.local,
            link.addresses.peer,
        )
        .map_err(|_| Error::Frame)?;
        output[1] |= u8::from(key.is_some()) << 6;
        output[24..26].copy_from_slice(&frame.reason.to_le_bytes());
        output[26..].copy_from_slice(ies);
        Ok(())
    }

    fn check_key(binding: Binding, key: Option<KeyEpoch>) -> Result<(), Error> {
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
        Ok(())
    }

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
            Purpose::Action { key, .. } | Purpose::Termination { key, .. } => key,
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
        let kind = match self.purpose {
            Purpose::Mlme(_, kind) => kind,
            Purpose::Termination { frame, .. } => {
                if header.control.subtype() != frame.kind.subtype()
                    || body.get(..2) != Some(frame.reason.to_le_bytes().as_slice())
                {
                    return Err(Error::Frame);
                }
                Self::termination_extent(body.get(2..).ok_or(Error::Frame)?)?;
                return Ok(());
            }
            Purpose::Action { class, key, .. } => {
                class.check_key(key)?;
                if header.control.subtype() != 13 || ActionClass::parse(body)? != class {
                    return Err(Error::Frame);
                }
                return Ok(());
            }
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
            Purpose::Action { class, key, .. } => {
                if binding != self.binding
                    || Binding::new(binding.source(), binding.source().interface(), station).ok()
                        != Some(binding)
                    || station.admission(binding.rx()) == mlme::Admission::Closed
                {
                    return Err(Error::Stale);
                }
                class.check_key(key)?;
                Self::check_key(binding, key)?;
            }
            Purpose::Termination { ticket, key, .. } => {
                if Self::termination(binding, station, ticket, key)? != self {
                    return Err(Error::Stale);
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

/// One active management exchange, including the original receipts of
/// timed-out attempts. Each physical packet retains its own DMA mapping,
/// firmware token and status PID until its actual completion.
#[derive(Debug, Default)]
pub struct Slot {
    pending: Option<(Receipt, Phase)>,
    superseded: [Option<Receipt>; mlme::policy::MAX_TRIES as usize - 1],
    serial: u64,
    terminal: Option<(mlme::Ticket, bool)>,
}

impl Slot {
    /// Whether the original physical packet has not yet retired.
    #[must_use = "join physical ownership before retiring the connection"]
    pub fn occupied(&self) -> bool {
        self.pending.is_some() || self.superseded.iter().any(Option::is_some)
    }

    /// Only a new attempt of the same exchange may overtake an armed
    /// frame. Wait for older attempts before starting a different exchange.
    #[must_use = "retain blocked work for the physical completion wake"]
    pub fn blocks(&self, work: mlme::Work) -> bool {
        if !self.occupied() {
            return false;
        }
        let (mlme::Work::SendAuthentication(next)
        | mlme::Work::SendExternalAuthentication(_, next)
        | mlme::Work::RetrySplitAuthentication(_, _, next)
        | mlme::Work::SendAssociation(next, _)) = work
        else {
            return false;
        };
        let Some((receipt, Phase::Armed)) = self.pending else {
            return true;
        };
        let Purpose::Mlme(old, kind) = receipt.purpose else {
            return true;
        };
        if old.connection() != next.connection()
            || old == next
            || self.superseded.iter().all(Option::is_some)
        {
            return true;
        }
        match (kind, work) {
            (Transmission::OpenAuthentication, mlme::Work::SendAuthentication(_)) => false,
            (Transmission::Association { previous }, mlme::Work::SendAssociation(_, ap)) => {
                previous != ap
            }
            (
                Transmission::SplitAuthentication { exchange, .. },
                mlme::Work::RetrySplitAuthentication(current, previous, _),
            ) => exchange != current || old != previous,
            _ => true,
        }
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

    /// Reserve the original terminal frame exactly once per drain.
    /// A completed or never-visible-canceled attempt cannot be replayed.
    ///
    /// # Errors
    /// Stale or already joined terminal ticket, occupied slot or bad frame.
    pub fn reserve_termination(
        &mut self,
        receipt: Receipt,
        binding: Binding,
        station: &mlme::Station,
        bytes: &[u8],
        ies: &[u8],
    ) -> Result<(), Error> {
        let Purpose::Termination { ticket, .. } = receipt.purpose else {
            return Err(Error::Phase);
        };
        if self.terminal_result(ticket).is_some() {
            return Err(Error::Stale);
        }
        if Frame::parse(bytes)
            .map_err(|_| Error::Frame)?
            .body()
            .get(2..)
            != Some(ies)
        {
            return Err(Error::Frame);
        }
        self.reserve_checked(receipt, binding, station, bytes)
    }

    /// Return the original terminal TX result, not a physical WCID fence.
    /// False means the original packet returned without a positive ACK,
    /// including definitive private cancellation.
    #[must_use = "join terminal TX before physical peer retirement"]
    pub fn terminal_result(&self, ticket: mlme::Ticket) -> Option<bool> {
        self.terminal
            .filter(|(original, _)| *original == ticket)
            .map(|(_, acked)| acked)
    }

    fn reserve_checked(
        &mut self,
        receipt: Receipt,
        binding: Binding,
        station: &mlme::Station,
        bytes: &[u8],
    ) -> Result<(), Error> {
        if let Purpose::Action { serial, .. } = receipt.purpose
            && self.serial.checked_add(1) != Some(serial.get())
        {
            return Err(Error::Stale);
        }
        receipt.check(binding, station)?;
        receipt.check_frame(bytes)?;
        if self.occupied() {
            let Some((original, Phase::Armed)) = self.pending else {
                return Err(Error::Busy);
            };
            let (Purpose::Mlme(old, kind), Purpose::Mlme(next, retry)) =
                (original.purpose, receipt.purpose)
            else {
                return Err(Error::Busy);
            };
            if original.binding != binding
                || kind != retry
                || old == next
                || station.transmission(old).is_ok()
            {
                return Err(Error::Busy);
            }
            let slot = self
                .superseded
                .iter_mut()
                .find(|r| r.is_none())
                .ok_or(Error::Busy)?;
            *slot = Some(original);
        }
        if let Purpose::Action { serial, .. } = receipt.purpose {
            self.serial = serial.get();
        }
        self.pending = Some((receipt, Phase::Private));
        Ok(())
    }

    /// Reserve an independent supported associated action. The original
    /// protocol owner supplies the exact body; the same physical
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
            purpose: Purpose::Action {
                serial,
                class: ActionClass::parse(body)?,
                key,
            },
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
        if let Some(slot) = self.superseded.iter_mut().find(|r| **r == Some(receipt)) {
            *slot = None;
            return Ok(());
        }
        if let Purpose::Termination { ticket, .. } = receipt.purpose {
            self.terminal = Some((ticket, acked));
        }
        self.pending = None;
        Ok(())
    }

    /// Check terminal evidence before committing the original MLME state.
    /// # Errors
    /// Foreign or positive never-armed receipt.
    pub fn check_finish(&self, receipt: Receipt, acked: bool) -> Result<(), Error> {
        if self.superseded.contains(&Some(receipt)) {
            return Ok(());
        }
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
