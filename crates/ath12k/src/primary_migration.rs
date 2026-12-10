// SPDX-License-Identifier: GPL-2.0-only
//! Qualcomm primary UMAC migration wire records and per-MLD transaction.
//!
//! The existing peer registry owns identities. The actual TX/RX, REO, TQM,
//! crypto and PPE producers own their drains. Neither a WMI completion nor
//! an HTT response proves a physical producer fence. The old primary remains
//! the committed logical route until all independent evidence is joined.
use crate::{
    peer::{self, HARDWARE_LINKS, MigrationMembers, Registry, Resolved, StationId},
    platform_lifecycle::Quiesced,
    transport::{BootIdentity, VifTarget},
    wmi::{Message, Tag, Tlv, Tlvs},
};
use core::num::{NonZeroU16, NonZeroU64};
use wireless_mac80211::telemetry::Stamp;

/// Migration validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Malformed or unsupported wire record.
    Wire,
    /// Invalid extent or output capacity.
    Length,
    /// Wrong peer, boot, VDEV or operation generation.
    Identity,
    /// Missing separately qualified protocol or topology binding.
    Unsupported,
    /// Operation cannot proceed in its present state.
    State,
    /// Repeated or contradictory evidence.
    Duplicate,
    /// An original event arrived after its producer barrier was recorded.
    FenceViolation,
    /// Deadline elapsed.
    Timeout,
    /// Clock domain or elapsed time is ambiguous.
    Clock,
    /// Actual live peer lookup failed.
    Peer(peer::Error),
}

impl From<peer::Error> for Error {
    fn from(error: peer::Error) -> Self {
        Self::Peer(error)
    }
}

/// One native WMI command entry. The hardware link identifier is not
/// the logical or IEEE link index.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    /// Raw multi-link peer ID, without the HTT lookup namespace bit.
    pub mld: u16,
    /// Target hardware link ID.
    pub hardware_link: u16,
}

/// Encode command 0x4800b with fixed tag 0x4a3 and array tag 18.
///
/// The caller chooses complete batches within the negotiated total WMI
/// message limit (including the four-byte WMI message header). On failure
/// the output is unchanged. No ownership changes occur here.
///
/// # Errors
/// Empty/duplicate peer list, unrepresentable fields or insufficient extent.
pub fn command(
    vdev: u8,
    entries: &[Entry],
    max_message: usize,
    out: &mut [u8],
) -> Result<usize, Error> {
    let array_bytes = entries.len().checked_mul(8).ok_or(Error::Length)?;
    let len = array_bytes.checked_add(16).ok_or(Error::Length)?;
    let array_len = u16::try_from(array_bytes).map_err(|_| Error::Length)?;
    if entries.is_empty() || len > max_message || len > out.len() {
        return Err(Error::Length);
    }
    let mut seen = [0u64; 64];
    for entry in entries {
        if entry.mld >= 4096 {
            return Err(Error::Identity);
        }
        let word = &mut seen[usize::from(entry.mld / 64)];
        let bit = 1u64 << (entry.mld % 64);
        if *word & bit != 0 {
            return Err(Error::Duplicate);
        }
        *word |= bit;
    }
    for (dst, word) in out[..16].as_chunks_mut::<4>().0.iter_mut().zip([
        0x4800b_u32,
        0x04a3_0004,
        u32::from(vdev),
        0x0012_0000 | u32::from(array_len),
    ]) {
        *dst = word.to_le_bytes();
    }
    for (dst, entry) in out[16..len].as_chunks_mut::<8>().0.iter_mut().zip(entries) {
        dst[..4].copy_from_slice(&0x04a4_0004_u32.to_le_bytes());
        dst[4..6].copy_from_slice(&entry.mld.to_le_bytes());
        dst[6..8].copy_from_slice(&entry.hardware_link.to_le_bytes());
    }
    Ok(len)
}

fn fixed(tlv: Tlv<'_>, tag: Tag) -> Result<u32, Error> {
    if tlv.tag != tag {
        return Err(Error::Wire);
    }
    let bytes = <&[u8; 4]>::try_from(tlv.value).map_err(|_| Error::Length)?;
    Ok(u32::from_le_bytes(*bytes))
}

/// One original WMI completion entry. Status zero is the success reported
/// by the stock host handler. The high byte is preserved without meaning.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Status {
    /// Multi-link peer ID.
    pub mld: u16,
    /// Original firmware status byte.
    pub code: u8,
    /// Unqualified final byte.
    pub extension: u8,
}

fn status(tlv: Tlv<'_>) -> Result<Status, Error> {
    let [lo, hi, code, extension] = fixed(tlv, Tag(0x4a6))?.to_le_bytes();
    let mld = u16::from_le_bytes([lo, hi]);
    if mld >= 4096 {
        return Err(Error::Wire);
    }
    Ok(Status {
        mld,
        code,
        extension,
    })
}

/// Complete validated WMI migration event, 0x48009.
#[derive(Clone, Copy, Debug)]
pub struct Completion<'a> {
    /// Original firmware VDEV.
    pub vdev: u8,
    entries: Tlvs<'a>,
}

impl<'a> Completion<'a> {
    /// Decode the fixed record and all nested entries before exposing them.
    ///
    /// # Errors
    /// Invalid message, malformed records, empty or duplicate peer list.
    pub fn parse(msg: Message<'a>) -> Result<Self, Error> {
        if msg.header.id.get() != 0x48009 {
            return Err(Error::Wire);
        }
        let mut tlvs = msg.tlvs.iter();
        let vdev = u8::try_from(fixed(tlvs.next().ok_or(Error::Wire)?, Tag(0x4a5))?)
            .map_err(|_| Error::Wire)?;
        let array = tlvs.next().ok_or(Error::Wire)?;
        if array.tag != Tag::ARRAY_STRUCT || array.value.is_empty() || tlvs.next().is_some() {
            return Err(Error::Wire);
        }
        let entries = array.nested().map_err(|_| Error::Wire)?;
        let mut seen = [0u64; 64];
        for record in entries.iter() {
            let s = status(record)?;
            let index = usize::from(s.mld / 64);
            let bit = 1u64 << (s.mld % 64);
            if seen[index] & bit != 0 {
                return Err(Error::Duplicate);
            }
            seen[index] |= bit;
        }
        Ok(Self { vdev, entries })
    }

    /// Retain the original peer statuses in wire order.
    pub fn entries(self) -> impl Iterator<Item = Status> + 'a {
        self.entries.iter().filter_map(|tlv| status(tlv).ok())
    }

    /// Capture each entry against the original peer registry at ordered
    /// firmware reception. A foreign entry does not suppress valid entries
    /// in the same WMI batch. The caller retains the resulting owned event,
    /// not the raw MLD ID, across deferred dispatch.
    pub fn capture(
        self,
        registry: &mut Registry<'_>,
        vif: VifTarget,
        at: Stamp,
        mut visit: impl FnMut(Result<CapturedEvent, Error>),
    ) {
        for status in self.entries() {
            let result = (|| {
                if u32::from(self.vdev) != vif.vdev {
                    return Err(Error::Identity);
                }
                let (station, generation, binding) = registry
                    .migration_ingress(status.mld)
                    .map_err(|_| Error::Identity)?;
                if vif != binding.completion {
                    return Err(Error::Identity);
                }
                registry.retain_migration_event(station, generation, vif.radio.boot)?;
                Ok(CapturedEvent {
                    ticket: Ticket {
                        station,
                        generation,
                    },
                    boot: vif.radio.boot,
                    at,
                    payload: EventPayload::Completion(status),
                })
            })();
            visit(result);
        }
    }
}

/// HTT T2H primary peer migration indication (type 0x37).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Indication {
    /// Chip selector used for the destination `SoC` lookup.
    pub destination_chip: u8,
    /// Other raw four-bit selector; semantics not yet qualified.
    pub selector: u8,
    /// Original 16-bit VDEV field.
    pub vdev: u16,
    /// Destination link peer ID in the selected `SoC`.
    pub peer: u16,
    /// Raw multi-link peer ID, without lookup namespace bit.
    pub mld: u16,
}

impl Indication {
    /// Parse the eight-byte indication, excluding HTC framing.
    ///
    /// # Errors
    /// Wrong type, extent or unrepresentable MLD ID.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let &[kind, selectors, v0, v1, p0, p1, m0, m1] =
            <&[u8; 8]>::try_from(bytes).map_err(|_| Error::Length)?;
        let mld = u16::from_le_bytes([m0, m1]);
        if kind != 0x37 || mld >= 4096 {
            return Err(Error::Wire);
        }
        Ok(Self {
            destination_chip: selectors & 15,
            selector: selectors >> 4,
            vdev: u16::from_le_bytes([v0, v1]),
            peer: u16::from_le_bytes([p0, p1]),
            mld,
        })
    }

    /// Capture this indication before releasing original ordered ingress
    /// serialization. The supplied boot is the actual receiving transport.
    ///
    /// # Errors
    /// No matching active migration or incorrect original ingress binding.
    pub fn capture(
        self,
        registry: &mut Registry<'_>,
        boot: BootIdentity,
        at: Stamp,
    ) -> Result<CapturedEvent, Error> {
        let (station, generation, binding) = registry
            .migration_ingress(self.mld)
            .map_err(|_| Error::Identity)?;
        if boot != binding.htt_boot || self != binding.indication {
            return Err(Error::Identity);
        }
        registry.retain_migration_event(station, generation, boot)?;
        Ok(CapturedEvent {
            ticket: Ticket {
                station,
                generation,
            },
            boot,
            at,
            payload: EventPayload::Indication(self),
        })
    }

    /// Encode the separate HTT H2T response (type 0x24). The original
    /// indication's fields are echoed; PPE source information is optional.
    /// No response can by itself authorize a route or prove a DMA fence.
    ///
    /// # Errors
    /// Invalid selector or raw MLD field.
    pub fn response(self, code: u8, ppe: Option<NonZeroU16>) -> Result<[u8; 12], Error> {
        if self.destination_chip >= 16 || self.selector >= 16 || self.mld >= 4096 {
            return Err(Error::Wire);
        }
        let ppe = ppe.map_or(0, NonZeroU16::get);
        let [v0, v1] = self.vdev.to_le_bytes();
        let [p0, p1] = self.peer.to_le_bytes();
        let [m0, m1] = self.mld.to_le_bytes();
        let [s0, s1] = ppe.to_le_bytes();
        Ok([
            0x24,
            self.destination_chip | (self.selector << 4),
            v0,
            v1,
            p0,
            p1,
            m0,
            m1,
            code,
            s0,
            s1,
            u8::from(ppe != 0),
        ])
    }
}

/// Additional binding from actual target firmware and topology evidence.
///
/// The generic peer registry does not know WMI event routing or the chip
/// selector namespace. The adapter supplies the qualified exact values,
/// not a guessed mapping from Linux or group device indices. This module
/// does not discover/advertise a migration service bit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    /// Exact VDEV on which the WMI completion is expected.
    pub completion: VifTarget,
    /// Exact boot whose HTT endpoint produces the indication.
    pub htt_boot: BootIdentity,
    /// Expected complete indication for the original destination.
    pub indication: Indication,
}

/// Original migration operation lifetime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    station: StationId,
    generation: NonZeroU64,
}

impl Ticket {
    /// Exact station incarnation to which an owned ingress event belongs.
    #[must_use = "retain the original station incarnation"]
    pub const fn station(self) -> StationId {
        self.station
    }
}

#[derive(Debug)]
enum EventPayload {
    Completion(Status),
    Indication(Indication),
}

/// Original ordered ingress evidence, owned independently of the receive
/// DMA buffer.
///
/// Fields are private so deferred work cannot retag an event
/// with a later station or migration generation. The registry retains one
/// outstanding ingress count until delivery or complete physical reset.
#[derive(Debug)]
#[must_use = "retain the original event until delivery or physical reset"]
pub struct CapturedEvent {
    ticket: Ticket,
    boot: BootIdentity,
    at: Stamp,
    payload: EventPayload,
}

impl CapturedEvent {
    /// Exact transaction captured at ingress, including station incarnation.
    #[must_use = "correlate delivery with the original migration ticket"]
    pub const fn ticket(&self) -> Ticket {
        self.ticket
    }
}

/// Independently held producer barriers. The adapter must keep each
/// recorded producer fenced until commit, rollback or reset retirement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Producer {
    /// Host TX admission, all original pending packet owners and completions.
    Tx,
    /// RX admission and original mapped receive/descriptor owners.
    Rx,
    /// REO queue lookup and command/status retirement.
    Reo,
    /// TQM queues and firmware migration synchronization.
    Tqm,
    /// PPE direct-switch/AST producers or verified inactive PPE.
    Ppe,
    /// Crypto/key operations and pending hardware access.
    Crypto,
    /// Peer routing and deferred host routing readers.
    Routing,
    /// Ordered firmware WMI/HTT ingress for the original boot and all
    /// affected deferred event readers.
    Events,
}

const DATA_FENCES: u8 = 0x7f;
const ALL_FENCES: u8 = 0xff;

/// Evidence of an actual held producer barrier, supplied by its adapter.
/// A logical command acknowledgement is never a producer receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FenceReceipt {
    /// Exact original transaction.
    pub ticket: Ticket,
    /// Original participating link snapshot, including physical boot.
    pub route: Resolved,
    /// Independently drained producer.
    pub producer: Producer,
}

/// Logical phase; a failed/uncertain published migration cannot reopen
/// admission by merely discarding the transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// No outstanding transaction.
    Idle,
    /// Admission closed, WMI not yet published.
    Prepared,
    /// WMI published, awaiting independent evidence.
    Published,
    /// Failed, cancelled, or uncertain; requires explicit restore or reset.
    Recovery,
    /// Original peers retired after a physical reset fence.
    Retired,
}

/// Original response bytes and private publication identity.
#[derive(Debug, Eq, PartialEq)]
pub struct PreparedResponse {
    ticket: Ticket,
    boot: BootIdentity,
    bytes: [u8; 12],
}

impl PreparedResponse {
    /// Destination boot and exact bytes for the negotiated HTT service.
    /// The destination is independent of the indication's ingress boot.
    #[must_use = "publish this exact response on its original destination boot"]
    pub const fn frame(&self) -> (BootIdentity, &[u8; 12]) {
        (self.boot, &self.bytes)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ResponseState {
    Idle,
    Prepared([u8; 12]),
    Published,
}

#[derive(Debug)]
struct Pending {
    ticket: Ticket,
    old: Resolved,
    new: Resolved,
    started: Stamp,
    timeout_ns: NonZeroU64,
    deadline_error: Option<Error>,
    phase: Phase,
    indication: Option<Indication>,
    status: Option<Status>,
    response: ResponseState,
    members: MigrationMembers,
    fences: [u8; HARDWARE_LINKS],
    reset_required: bool,
}

impl Pending {
    fn live(&self, registry: &Registry<'_>) -> Result<(), Error> {
        registry.migration_live(self.ticket.station, self.ticket.generation)?;
        for route in [self.old, self.new] {
            if registry.migration_route(self.ticket.station, self.ticket.generation, route.link)?
                != route
            {
                return Err(Error::Identity);
            }
        }
        Ok(())
    }

    fn expired(&mut self, now: Stamp) -> Result<(), Error> {
        // A later timestamp must not revive an expired preparation or
        // erase an ambiguous deadline. An unpublished command may still
        // be withdrawn; a transport acceptance must enter recovery.
        if self.deadline_error.is_none() {
            self.deadline_error = match now.elapsed_ns(self.started) {
                Some(age) if age < self.timeout_ns.get() => None,
                Some(_) => Some(Error::Timeout),
                None => Some(Error::Clock),
            };
        }
        if let Some(error) = self.deadline_error {
            if self.phase != Phase::Prepared {
                self.phase = Phase::Recovery;
            }
            return Err(error);
        }
        Ok(())
    }

    fn all_fenced(&self, required: u8) -> bool {
        self.fences.iter().enumerate().all(|(index, fence)| {
            self.members.links & (1u16 << index) == 0 || fence & required == required
        })
    }

    fn data_fenced(&self) -> bool {
        self.all_fenced(DATA_FENCES)
    }

    fn fenced(&self) -> bool {
        self.all_fenced(ALL_FENCES)
    }
}

/// Per-MLD migration transaction owner, serialized with the actual peer
/// registry and routing/publication gates. This is not a second peer table.
#[derive(Debug)]
pub struct Owner {
    station: Option<StationId>,
    pending: Option<Pending>,
}

impl Owner {
    /// Bind an independently established primary in the original peer
    /// registry. The registry retains the committed route and serializes
    /// migration even if several callers refer to the same station.
    ///
    /// # Errors
    /// The original link is no longer live, associated or multi-link,
    /// or the registry already owns a different primary or migration.
    pub fn new(registry: &mut Registry<'_>, primary: Resolved) -> Result<Self, Error> {
        registry.bind_primary(primary)?;
        Ok(Self {
            station: Some(primary.station),
            pending: None,
        })
    }

    /// Current transaction phase of this handle; admission is always read
    /// from the shared registry, including migrations held by another handle.
    #[must_use = "preserve migration admission and recovery state"]
    pub const fn phase(&self) -> Phase {
        match &self.pending {
            Some(p) => p.phase,
            None if self.station.is_some() => Phase::Idle,
            None => Phase::Retired,
        }
    }

    /// Current admitted primary, only when no migration is outstanding.
    /// The actual routing owner must use this gate under its serialization.
    #[must_use = "do not admit packets during migration or recovery"]
    pub fn admitted(&self, registry: &Registry<'_>) -> Option<Resolved> {
        registry.primary_route(self.station?).ok()
    }

    /// Close logical admission and reserve one exact destination.
    ///
    /// Validate both links against the original registry before preparing
    /// the command. The separately qualified binding is required even if
    /// the firmware supports ordinary MLO association.
    ///
    /// # Errors
    /// Busy, stale or incompatible links, missing binding or exhausted serial.
    pub fn begin(
        &mut self,
        registry: &mut Registry<'_>,
        new: Resolved,
        binding: Binding,
        started: Stamp,
        timeout_ns: NonZeroU64,
    ) -> Result<Ticket, Error> {
        if self.pending.is_some() {
            return Err(Error::State);
        }
        let old = registry.primary_route(self.station.ok_or(Error::State)?)?;
        let mld = old.mld.ok_or(Error::Identity)?;
        if new.station != old.station
            || new.mld != Some(mld)
            || old.link == new.link
            || old.spec.hardware_link == new.spec.hardware_link
        {
            return Err(Error::Identity);
        }
        let destination_peer = new.peer.peer;
        let mut completion_bound = false;
        let mut htt_bound = false;
        registry.visit_live_links(old.station, |route| {
            completion_bound |= route.spec.vif == binding.completion;
            htt_bound |= route.boot == binding.htt_boot;
        })?;
        if !completion_bound
            || !htt_bound
            || binding.indication.peer != destination_peer
            || binding.indication.mld != mld
            || binding.indication.destination_chip >= 16
            || binding.indication.selector >= 16
            || u8::try_from(old.spec.vif.vdev).is_err()
            || u8::try_from(binding.completion.vdev).is_err()
        {
            return Err(Error::Unsupported);
        }
        let (generation, members) = registry.reserve_migration(old, new, binding)?;
        let ticket = Ticket {
            station: old.station,
            generation,
        };
        let pending = Pending {
            ticket,
            old,
            new,
            started,
            timeout_ns,
            deadline_error: None,
            phase: Phase::Prepared,
            indication: None,
            status: None,
            response: ResponseState::Idle,
            members,
            fences: [0; HARDWARE_LINKS],
            reset_required: false,
        };
        self.pending = Some(pending);
        Ok(ticket)
    }

    fn pending(&mut self, ticket: Ticket) -> Result<&mut Pending, Error> {
        self.pending
            .as_mut()
            .filter(|p| p.ticket == ticket)
            .ok_or(Error::Identity)
    }

    /// Encode the original one-peer command and return its exact original
    /// primary VDEV (including boot and PDEV) and byte count. The adapter
    /// must select that VDEV's WMI service, not the destination radio.
    /// Does not publish it.
    ///
    /// # Errors
    /// Stale ticket, wrong phase or short buffer.
    pub fn encode(
        &mut self,
        ticket: Ticket,
        registry: &Registry<'_>,
        now: Stamp,
        max_message: usize,
        out: &mut [u8],
    ) -> Result<(VifTarget, usize), Error> {
        let p = self.pending(ticket)?;
        if p.phase != Phase::Prepared {
            return Err(Error::State);
        }
        p.expired(now)?;
        if let Err(error) = p.live(registry) {
            p.phase = Phase::Recovery;
            return Err(error);
        }
        let len = command(
            u8::try_from(p.old.spec.vif.vdev).map_err(|_| Error::Identity)?,
            &[Entry {
                mld: p.old.mld.ok_or(Error::Identity)?,
                hardware_link: u16::from(p.new.spec.hardware_link),
            }],
            max_message,
            out,
        )?;
        Ok((p.old.spec.vif, len))
    }

    /// Record actual WMI publication, after transport acceptance.
    ///
    /// # Errors
    /// Wrong ticket/phase or elapsed deadline.
    pub fn published(
        &mut self,
        ticket: Ticket,
        registry: &mut Registry<'_>,
        now: Stamp,
    ) -> Result<(), Error> {
        let p = self.pending(ticket)?;
        if p.phase != Phase::Prepared {
            return Err(Error::State);
        }
        // Publication already happened. Arm ingress under the same registry
        // serialization as the doorbell; a deferred event captured earlier
        // must never become valid merely because delivery was delayed.
        p.phase = Phase::Published;
        if let Err(error) = registry.arm_migration_ingress(ticket.station, ticket.generation) {
            p.phase = Phase::Recovery;
            return Err(error.into());
        }
        if let Err(e) = p.expired(now) {
            p.phase = Phase::Recovery;
            return Err(e);
        }
        Ok(())
    }

    /// Withdraw a command proven never to have been published. All original
    /// participants must remain live. Restore any adapter-local admission
    /// gates under the exclusive registry borrow before reopening lookup.
    ///
    /// # Errors
    /// Stale ticket, published command, changed topology or failed restoration.
    pub fn withdraw(
        &mut self,
        ticket: Ticket,
        registry: &mut Registry<'_>,
        restore: impl FnOnce(Resolved) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let p = self.pending(ticket)?;
        if p.phase != Phase::Prepared {
            return Err(Error::State);
        }
        let publication = match registry.finish_migration(ticket.station, ticket.generation, p.old)
        {
            Ok(publication) => publication,
            Err(error) => {
                p.phase = Phase::Recovery;
                return Err(error.into());
            }
        };
        if let Err(error) = restore(p.old) {
            p.phase = Phase::Recovery;
            return Err(error);
        }
        publication.commit();
        self.pending = None;
        Ok(())
    }

    /// Retain an uncertain publication, cancellation, peer removal or
    /// failed hardware operation for explicit recovery. Never free owners.
    ///
    /// # Errors
    /// Stale ticket.
    pub fn abort(&mut self, ticket: Ticket, registry: &mut Registry<'_>) -> Result<(), Error> {
        self.pending(ticket)?.phase = Phase::Recovery;
        // Publication may have occurred. Retain the original ingress
        // binding so a later event can disprove a recorded recovery fence.
        registry.arm_migration_ingress(ticket.station, ticket.generation)?;
        Ok(())
    }

    /// Advance the logical deadline even when no further events arrive.
    /// The caller retains the old and new producer owners on timeout.
    ///
    /// # Errors
    /// Stale ticket, ambiguous clock or expired deadline.
    pub fn expire(&mut self, ticket: Ticket, now: Stamp) -> Result<(), Error> {
        self.pending(ticket)?.expired(now)
    }

    /// Original completion observation, independent of producer retirement.
    ///
    /// # Errors
    /// Foreign ticket.
    pub fn status(&mut self, ticket: Ticket) -> Result<Option<Status>, Error> {
        Ok(self.pending(ticket)?.status)
    }

    /// Deliver an owned event captured by the original ordered ingress.
    /// The caller holds the shared registry lock through capture and/or
    /// dispatch; queued evidence retains the original generation and time.
    /// A foreign or stale owner leaves the original event in the input slot.
    /// Once the registry consumes its ownership, the slot becomes empty
    /// even if the event proves a protocol or fence failure.
    ///
    /// # Errors
    /// Stale transaction, premature or post-fence event, duplicate evidence,
    /// invalid phase or elapsed/ambiguous deadline.
    pub fn deliver(
        &mut self,
        registry: &mut Registry<'_>,
        event: &mut Option<CapturedEvent>,
    ) -> Result<(), Error> {
        let original = event.as_ref().ok_or(Error::State)?;
        let p = self.pending(original.ticket)?;
        let fault = registry.consume_migration_event(
            original.ticket.station,
            original.ticket.generation,
            original.boot,
        )?;
        let event = event.take().ok_or(Error::State)?;
        if fault {
            // A correlated event before publication or after a held ingress
            // barrier disproves ordered event retirement, even if dispatch
            // was deferred. The registry already retains the fault.
            p.phase = Phase::Recovery;
            p.reset_required = true;
            return Err(Error::FenceViolation);
        }
        if p.phase != Phase::Published {
            return Err(Error::State);
        }
        p.expired(event.at)?;
        match event.payload {
            EventPayload::Indication(indication) => {
                if p.indication.is_some() {
                    return Err(Error::Duplicate);
                }
                p.indication = Some(indication);
            }
            EventPayload::Completion(status) => {
                if let Some(original) = p.status {
                    // Conflicting terminal results make actual firmware
                    // ownership uncertain, even after an initial success.
                    if original.code != status.code {
                        p.phase = Phase::Recovery;
                    }
                    return Err(Error::Duplicate);
                }
                p.status = Some(status);
                if status.code != 0 {
                    p.phase = Phase::Recovery;
                }
            }
        }
        Ok(())
    }

    /// Record one actual producer barrier held by the original adapter.
    /// No domain may be substituted for another, including event ingress.
    ///
    /// # Errors
    /// Stale ticket/route, duplicate domain or unpublished transaction.
    pub fn fenced(
        &mut self,
        registry: &mut Registry<'_>,
        receipt: FenceReceipt,
    ) -> Result<(), Error> {
        let p = self.pending(receipt.ticket)?;
        if p.phase == Phase::Prepared {
            return Err(Error::State);
        }
        let route = registry.migration_identity(
            receipt.ticket.station,
            receipt.ticket.generation,
            receipt.route.link,
        )?;
        let index = usize::from(route.spec.hardware_link);
        if receipt.route != route || p.members.links & (1u16 << index) == 0 {
            return Err(Error::Identity);
        }
        // Final event drain cannot precede original response publication and
        // the WMI result unless recovery owns the whole operation.
        if receipt.producer == Producer::Events
            && p.phase != Phase::Recovery
            && (p.response != ResponseState::Published || p.status.is_none())
        {
            return Err(Error::State);
        }
        let bit = 1u8 << (receipt.producer as u8);
        if p.fences[index] & bit != 0 {
            return Err(Error::Duplicate);
        }
        if receipt.producer == Producer::Events {
            registry.hold_migration_events(
                receipt.ticket.station,
                receipt.ticket.generation,
                route.spec.device,
            )?;
        }
        p.fences[index] |= bit;
        Ok(())
    }

    /// Prepare a successful HTT response only after all data-path barriers.
    /// Caller publishes it using the actual transport; this is not a fence.
    ///
    /// # Errors
    /// Missing indication, producer barrier or live peer, stale/time failure.
    pub fn response(
        &mut self,
        ticket: Ticket,
        registry: &Registry<'_>,
        ppe: Option<NonZeroU16>,
        now: Stamp,
    ) -> Result<PreparedResponse, Error> {
        let p = self.pending(ticket)?;
        if p.phase != Phase::Published || p.response != ResponseState::Idle || !p.data_fenced() {
            return Err(Error::State);
        }
        p.expired(now)?;
        if let Err(error) = p.live(registry) {
            p.phase = Phase::Recovery;
            return Err(error);
        }
        let bytes = p.indication.ok_or(Error::State)?.response(0, ppe)?;
        p.response = ResponseState::Prepared(bytes);
        Ok(PreparedResponse {
            ticket,
            boot: p.new.boot,
            bytes,
        })
    }

    /// Join actual successful response publication using its original
    /// prepared receipt. The original destination transport must have
    /// accepted the exact frame returned by `PreparedResponse::frame`.
    ///
    /// # Errors
    /// Foreign or already consumed preparation, or wrong phase.
    pub fn response_published(
        &mut self,
        receipt: &mut Option<PreparedResponse>,
    ) -> Result<(), Error> {
        let response = receipt.as_ref().ok_or(Error::State)?;
        let p = self.pending(response.ticket)?;
        if p.phase != Phase::Published || p.response != ResponseState::Prepared(response.bytes) {
            return Err(Error::State);
        }
        p.response = ResponseState::Published;
        *receipt = None;
        Ok(())
    }

    /// Cancel a response proven never published by the transport.
    /// Ambiguous publication instead requires abort and recovery.
    ///
    /// # Errors
    /// Foreign preparation or wrong phase.
    pub fn response_cancel(&mut self, receipt: &mut Option<PreparedResponse>) -> Result<(), Error> {
        let response = receipt.as_ref().ok_or(Error::State)?;
        let p = self.pending(response.ticket)?;
        if p.phase != Phase::Published || p.response != ResponseState::Prepared(response.bytes) {
            return Err(Error::State);
        }
        p.response = ResponseState::Idle;
        *receipt = None;
        Ok(())
    }

    /// Commit the new primary only after success, response publication,
    /// all old/new producer and event barriers, and live identity revalidation.
    /// Caller atomically installs the actual routing and reopens admission.
    ///
    /// # Errors
    /// Incomplete or stale evidence, expired deadline, failed peer lookup.
    pub fn commit(
        &mut self,
        ticket: Ticket,
        registry: &mut Registry<'_>,
        now: Stamp,
        install: impl FnOnce(Resolved) -> Result<(), Error>,
    ) -> Result<Resolved, Error> {
        let p = self.pending(ticket)?;
        if p.phase != Phase::Published
            || !p.fenced()
            || p.response != ResponseState::Published
            || p.status.is_none_or(|s| s.code != 0)
        {
            return Err(Error::State);
        }
        p.expired(now)?;
        if let Err(e) = p.live(registry) {
            p.phase = Phase::Recovery;
            return Err(e);
        }
        let new = p.new;
        let publication = match registry.finish_migration(ticket.station, ticket.generation, new) {
            Ok(publication) => publication,
            Err(error) => {
                p.phase = Phase::Recovery;
                return Err(error.into());
            }
        };
        if let Err(error) = install(new) {
            p.phase = Phase::Recovery;
            return Err(error);
        }
        publication.commit();
        self.pending = None;
        Ok(new)
    }

    /// Complete a separately verified hardware restore to the original
    /// route. A failed firmware status alone is not restoration evidence.
    /// The adapter must actually reinstall the original peer/TID/crypto/
    /// routing state while both producer barriers remain held.
    ///
    /// # Errors
    /// Wrong phase, incomplete barrier or stale original link.
    pub fn restored(
        &mut self,
        ticket: Ticket,
        registry: &mut Registry<'_>,
        restore: impl FnOnce(Resolved) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let p = self.pending(ticket)?;
        if p.phase != Phase::Recovery || !p.fenced() || p.reset_required {
            return Err(Error::State);
        }
        p.live(registry)?;
        let publication = registry.finish_migration(ticket.station, ticket.generation, p.old)?;
        restore(p.old)?;
        publication.commit();
        self.pending = None;
        Ok(())
    }

    /// Retire the migration and its logical route after a real physical
    /// fence covering every original participating boot. Actual packet owners are still
    /// retired by their respective producers, not by this state machine.
    ///
    /// # Errors
    /// Stale ticket or incomplete physical producer fence.
    pub fn retire(
        &mut self,
        ticket: Ticket,
        registry: &mut Registry<'_>,
        proof: &Quiesced,
    ) -> Result<(), Error> {
        let p = self.pending(ticket)?;
        if p.members
            .boots
            .iter()
            .flatten()
            .any(|boot| !proof.contains(*boot))
        {
            return Err(Error::Identity);
        }
        registry.retire_migration(ticket.station, ticket.generation, proof)?;
        self.station = None;
        self.pending = None;
        Ok(())
    }
}
