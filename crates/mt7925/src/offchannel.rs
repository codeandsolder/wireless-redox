// SPDX-License-Identifier: GPL-2.0-only
//! Device-wide immediate scan and channel-privilege ownership.
//!
//! Reserve before publication, retain early events until the matching
//! command result, and distinguish command acceptance from RF permission.
//! Timeout and cancellation are not fences. The platform must stop
//! autonomous RF activity, drain old events and finish off-channel TX.

use crate::{
    capability::Capabilities,
    control::ChannelContext,
    mcu::Command,
    regulatory::{Access, Permit, Regulatory},
    roc::{self, Grant, Purpose},
    scan, scheduled,
    session::{Epoch, Event},
    station::{Kind, Outcome, Phase, Registry},
    status::Station,
};

/// Exact original host reservation, independent of wrapping wire tokens.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    epoch: Epoch,
    serial: u64,
}
impl Ticket {
    /// Original device boot epoch.
    #[must_use = "preserve the device epoch"]
    pub const fn epoch(self) -> Epoch {
        self.epoch
    }
}

/// Encoded command reservation, borrowing no output storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Prepared {
    /// Original operation identity.
    pub ticket: Ticket,
    /// Firmware command to submit.
    pub command: Command,
    /// Exact initialized payload extent.
    pub len: usize,
}

/// Lane validation or state transition failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Another operation still owns the radio.
    Busy,
    /// Wrong or retired ticket.
    Stale,
    /// Operation or completion invalid in the current phase.
    State,
    /// Invalid BSS incarnation or device epoch.
    Target,
    /// Serial or deadline exhausted.
    Exhausted,
    /// Scan protocol failure.
    Scan(scan::Error),
    /// ROC protocol failure.
    Roc(roc::Error),
    /// Output storage too short.
    Output,
}
impl From<scan::Error> for Error {
    fn from(error: scan::Error) -> Self {
        Self::Scan(error)
    }
}
impl From<roc::Error> for Error {
    fn from(error: roc::Error) -> Self {
        Self::Roc(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    Starting,
    Configured,
    Enabling,
    Running,
    Stopping,
    StoppingConfigured,
    Draining,
    Faulted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Scan {
    station: Station,
    bss: u8,
    wire_sequence: u8,
    permit: Permit,
    done: bool,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Scheduled {
    station: Station,
    permit: Permit,
    pending: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Granted {
    grant: Grant,
    expires_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Operation {
    Scan(Scan),
    Scheduled(Scheduled),
    Roc(roc::Prepared),
}

#[derive(Debug, Eq, PartialEq)]
struct Active {
    ticket: Ticket,
    stage: Stage,
    operation: Operation,
    deadline_ms: u64,
    grants: [Option<Granted>; roc::MAX_LINKS],
    abort_required: bool,
}

impl Active {
    const fn terminal(&self) -> bool {
        matches!(&self.operation, Operation::Scan(scan) if scan.done)
    }
    fn observed(&self) -> bool {
        self.terminal()
            || self.abort_required
            || self.grants.iter().any(Option::is_some)
            || matches!(&self.operation, Operation::Scheduled(scan) if scan.pending)
    }
    fn current(&self, regulatory: &Regulatory) -> bool {
        match &self.operation {
            Operation::Scan(scan) => regulatory.current(scan.permit),
            Operation::Scheduled(scan) => regulatory.current(scan.permit),
            Operation::Roc(request) => request.current(regulatory),
        }
    }
    fn observe(&mut self, request: &roc::Prepared, grant: Grant, now_ms: u64) {
        if grant.token != request.token {
            return;
        }
        let Some((index, target)) = request.targets.iter().enumerate().find_map(|(i, target)| {
            target
                .filter(|target| target.bss == grant.bss)
                .map(|target| (i, target))
        }) else {
            self.abort_required = true;
            return;
        };
        if grant.subordinate != (index != 0)
            || grant.status != 0
            || grant.primary != target.primary
            || grant.band != target.band
            || grant.width != target.width
            || grant.center != target.center
            || grant.center2 != 0
            || grant.sco != target.sco
            || grant.request_type != request.request_type
            || grant.radio > 3
            || grant.duration_ms == 0
        {
            self.abort_required = true;
            return;
        }
        if let Some(previous) = self.grants[index] {
            // Duplicate notification cannot renew channel privilege.
            self.abort_required |= previous.grant != grant;
            return;
        }
        if now_ms >= self.deadline_ms && !self.complete(request) {
            self.abort_required = true;
            return;
        }
        if request.purpose == Purpose::Str
            && self.grants.iter().flatten().any(|old| {
                old.grant.radio == grant.radio
                    && (old.grant.band != grant.band
                        || old.grant.primary != grant.primary
                        || old.grant.width != grant.width
                        || old.grant.center != grant.center)
            })
        {
            // Different channel geometries cannot simultaneously own one radio.
            self.abort_required = true;
            return;
        }
        let duration = grant.duration_ms.min(request.duration_ms);
        let Some(expires_ms) = now_ms.checked_add(u64::from(duration)) else {
            self.abort_required = true;
            return;
        };
        self.grants[index] = Some(Granted { grant, expires_ms });
    }

    fn complete(&self, request: &roc::Prepared) -> bool {
        request
            .targets
            .iter()
            .zip(self.grants)
            .all(|(target, grant)| target.is_none() || grant.is_some())
    }

    fn expired(&self, now_ms: u64) -> bool {
        self.grants
            .iter()
            .flatten()
            .any(|grant| now_ms >= grant.expires_ms)
    }
}

/// Current operation progress evaluated against RF policy and monotonic time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// No operation owns the lane.
    Idle,
    /// Start command result is outstanding.
    Starting(Ticket),
    /// Scheduled configuration accepted; global enable has not been published.
    Configured(Ticket),
    /// Scheduled global enable command outstanding.
    Enabling(Ticket),
    /// Firmware-owned recurring scan is active.
    Scheduled(Ticket),
    /// Accepted immediate scan has not reported completion.
    Scanning(Ticket),
    /// Accepted ROC request still awaits one or more grants.
    AwaitGrant(Ticket),
    /// All original grants are live and policy remains current.
    Granted(Ticket),
    /// Timeout, rejected grant or revoked RF policy requires abort.
    StopRequired(Ticket),
    /// Stop command result is outstanding.
    Stopping(Ticket),
    /// Firmware terminal evidence exists; external fence still required.
    Draining(Ticket),
    /// Ambiguous command or impossible ordering requires recovery.
    Faulted(Ticket),
}

/// Terminal operation result, published only after the external drain fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Termination {
    /// Immediate scan completed naturally.
    ScanComplete,
    /// Scan was canceled or completed after its deadline.
    ScanAborted,
    /// Scheduled scan disabled and drained.
    ScheduledStopped,
    /// Channel privilege released.
    RocReleased,
}

/// One live link privilege, returned only while the whole operation is
/// granted. Recheck under the lane owner immediately before publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lease {
    /// Original operation.
    pub ticket: Ticket,
    /// Exact interface incarnation.
    pub station: Station,
    /// Assigned concurrent radio index.
    pub radio: u8,
    /// Original channel geometry.
    pub channel: ChannelContext,
    /// Absolute monotonic expiry in milliseconds.
    pub expires_ms: u64,
    /// Whether this operation permits TX under the retained RF permit.
    pub transmit: bool,
}

/// Notification sideband. Firmware country hints are observations only,
/// not an instruction to bypass the host regulatory source.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Notice {
    /// First observed terminal record for the retained immediate scan.
    /// This is a worker wakeup, not publication or a release fence.
    pub immediate: Option<Ticket>,
    /// Unsolicited country hint, including original third byte.
    pub country: Option<[u8; 3]>,
    /// An admitted scheduled-result notification is pending for this ticket.
    /// Take it from the owner under the current policy before delivery.
    pub scheduled: Option<Ticket>,
}

/// Immediate scan target and bounded host timeout.
#[derive(Clone, Copy, Debug)]
pub struct ScanTarget {
    /// Active interface owning the request.
    pub station: Station,
    /// Concurrent firmware radio index.
    pub radio: u8,
    /// Absolute monotonic operation deadline in milliseconds.
    pub deadline_ms: u64,
}

/// Exact interface and radio for a recurring scan.
#[derive(Clone, Copy, Debug)]
pub struct ScheduledTarget {
    /// Active interface incarnation.
    pub station: Station,
    /// Firmware radio index.
    pub radio: u8,
}

/// Serialized per-device off-channel lane.
#[derive(Debug)]
pub struct Owner {
    epoch: Epoch,
    serial: u64,
    active: Option<Active>,
}

impl Owner {
    /// Empty owner for a newly fenced boot epoch.
    #[must_use = "retain one device-wide off-channel owner"]
    pub const fn new(epoch: Epoch) -> Self {
        Self {
            epoch,
            serial: 0,
            active: None,
        }
    }

    /// Original device epoch.
    #[must_use = "do not rebind the lane across reset"]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    fn next(&self) -> Result<Ticket, Error> {
        if self.active.is_some() {
            return Err(Error::Busy);
        }
        Ok(Ticket {
            epoch: self.epoch,
            serial: self.serial.checked_add(1).ok_or(Error::Exhausted)?,
        })
    }

    fn install(
        &mut self,
        ticket: Ticket,
        operation: &Operation,
        deadline_ms: u64,
        command: Command,
        len: usize,
    ) -> Prepared {
        self.serial = ticket.serial;
        self.active = Some(Active {
            ticket,
            stage: Stage::Starting,
            operation: operation.clone(),
            deadline_ms,
            grants: [None; roc::MAX_LINKS],
            abort_required: false,
        });
        Prepared {
            ticket,
            command,
            len,
        }
    }

    fn scan_target(
        &self,
        registry: &Registry,
        station: Station,
        channels: &[Permit],
    ) -> Result<(u8, Permit), Error> {
        if station.epoch != self.epoch {
            return Err(Error::Target);
        }
        let record = registry.record(station).map_err(|_| Error::Target)?;
        let Kind::Interface { bss } = record.kind else {
            return Err(Error::Target);
        };
        if record.phase != Phase::Active {
            return Err(Error::Target);
        }
        let permit = channels
            .first()
            .copied()
            .ok_or(Error::Scan(scan::Error::Geometry))?;
        if permit.generation().epoch() != self.epoch {
            return Err(Error::Target);
        }
        Ok((bss, permit))
    }

    /// Reserve an immediate scan on an active interface.
    ///
    /// # Errors
    /// Busy lane, invalid BSS/permissions/geometry, or insufficient output.
    pub fn prepare_scan(
        &mut self,
        registry: &Registry,
        regulatory: &Regulatory,
        target: ScanTarget,
        request: &scan::Request<'_>,
        now_ms: u64,
        output: &mut [u8],
    ) -> Result<Prepared, Error> {
        let ticket = self.next()?;
        if target.deadline_ms <= now_ms {
            return Err(Error::Target);
        }
        let station = target.station;
        let (bss, permit) = self.scan_target(registry, station, request.channels)?;
        let sequence = ticket.serial.to_le_bytes()[0] & 127;
        let len = request.encode(regulatory, bss, target.radio, sequence, output)?;
        Ok(self.install(
            ticket,
            &Operation::Scan(Scan {
                station,
                bss,
                wire_sequence: sequence | target.radio << 7,
                permit,
                done: false,
            }),
            target.deadline_ms,
            scan::COMMAND,
            len,
        ))
    }

    /// Reserve the lane and encode a recurring scan configuration.
    /// No result is published until the separate global enable succeeds.
    ///
    /// # Errors
    /// Busy lane, invalid interface or policy, or short output.
    pub fn prepare_scheduled(
        &mut self,
        registry: &Registry,
        regulatory: &Regulatory,
        target: ScheduledTarget,
        request: &scheduled::Request<'_>,
        output: &mut [u8],
    ) -> Result<Prepared, Error> {
        let ticket = self.next()?;
        let station = target.station;
        let (bss, permit) = self.scan_target(registry, station, request.channels)?;
        let sequence = ticket.serial.to_le_bytes()[0] & 127;
        let len = request.encode(regulatory, bss, target.radio, sequence, output)?;
        Ok(self.install(
            ticket,
            &Operation::Scheduled(Scheduled {
                station,
                permit,
                pending: false,
            }),
            0,
            scan::COMMAND,
            len,
        ))
    }

    /// Encode global enable for the exact accepted configuration. Recheck
    /// policy after the first command and retain ownership on failure.
    ///
    /// # Errors
    /// Stale ticket, wrong phase, revoked policy or short output.
    pub fn prepare_enable(
        &mut self,
        ticket: Ticket,
        registry: &Registry,
        regulatory: &Regulatory,
        output: &mut [u8],
    ) -> Result<Prepared, Error> {
        let active = self.exact_mut(ticket)?;
        if active.stage != Stage::Configured || active.abort_required {
            return Err(Error::State);
        }
        if !active.current(regulatory) {
            return Err(Error::Scan(scan::Error::Denied));
        }
        let Operation::Scheduled(scan) = &active.operation else {
            return Err(Error::State);
        };
        if registry
            .record(scan.station)
            .ok()
            .is_none_or(|record| record.phase != Phase::Active)
        {
            return Err(Error::Target);
        }
        let bytes = scheduled::enable(true);
        output
            .get_mut(..bytes.len())
            .ok_or(Error::Output)?
            .copy_from_slice(&bytes);
        active.stage = Stage::Enabling;
        Ok(Prepared {
            ticket,
            command: scan::COMMAND,
            len: bytes.len(),
        })
    }

    /// Record the separate enable result. An unpublished enable leaves
    /// the accepted configuration owned and retryable; ambiguity faults.
    ///
    /// # Errors
    /// Wrong ticket or phase.
    pub fn enable_result(&mut self, ticket: Ticket, outcome: Outcome) -> Result<(), Error> {
        let active = self.exact_mut(ticket)?;
        if active.stage != Stage::Enabling {
            return Err(Error::State);
        }
        active.stage = match outcome {
            Outcome::Accepted => Stage::Running,
            Outcome::Unpublished if !active.observed() => Stage::Configured,
            _ => Stage::Faulted,
        };
        Ok(())
    }

    /// Consume one coalesced scheduled result for the exact live ticket.
    /// Early results remain pending until enable succeeds; stopping or
    /// policy revocation suppresses delivery.
    #[must_use = "deliver only the admitted original scheduled result"]
    pub fn take_scheduled(
        &mut self,
        registry: &Registry,
        regulatory: &Regulatory,
        ticket: Ticket,
    ) -> bool {
        let Ok(active) = self.exact_mut(ticket) else {
            return false;
        };
        if active.stage != Stage::Running || active.abort_required || !active.current(regulatory) {
            return false;
        }
        let Operation::Scheduled(scan) = &mut active.operation else {
            return false;
        };
        if registry
            .record(scan.station)
            .ok()
            .is_none_or(|record| record.phase != Phase::Active)
        {
            return false;
        }
        core::mem::take(&mut scan.pending)
    }

    /// Reserve a single- or multi-link privilege request, retaining all
    /// original link incarnations and permissions until an abort fence.
    ///
    /// # Errors
    /// Busy lane, wrong epoch, invalid request or insufficient output.
    pub fn prepare_roc(
        &mut self,
        registry: &Registry,
        regulatory: &Regulatory,
        caps: Capabilities,
        request: &roc::Request<'_>,
        now_ms: u64,
        output: &mut [u8],
    ) -> Result<Prepared, Error> {
        let ticket = self.next()?;
        if request
            .links
            .iter()
            .any(|link| link.station.epoch != self.epoch)
        {
            return Err(Error::Target);
        }
        let prepared =
            request.prepare(registry, regulatory, caps, ticket.serial.to_le_bytes()[0])?;
        let deadline = now_ms
            .checked_add(roc::GRANT_WAIT_MS)
            .ok_or(Error::Exhausted)?;
        let len = prepared.encode(output)?;
        Ok(self.install(
            ticket,
            &Operation::Roc(prepared),
            deadline,
            roc::COMMAND,
            len,
        ))
    }

    fn exact_mut(&mut self, ticket: Ticket) -> Result<&mut Active, Error> {
        self.active
            .as_mut()
            .filter(|active| active.ticket == ticket)
            .ok_or(Error::Stale)
    }

    /// Record the matching start result. Early events are retained but
    /// never publish a grant before successful command completion.
    ///
    /// # Errors
    /// Wrong ticket or phase.
    pub fn start_result(&mut self, ticket: Ticket, outcome: Outcome) -> Result<(), Error> {
        let active = self.exact_mut(ticket)?;
        if active.stage != Stage::Starting {
            return Err(Error::State);
        }
        match outcome {
            Outcome::Accepted => {
                active.stage = if matches!(active.operation, Operation::Scheduled(_)) {
                    if active.abort_required {
                        Stage::Faulted
                    } else {
                        Stage::Configured
                    }
                } else if active.terminal() {
                    Stage::Draining
                } else {
                    Stage::Running
                }
            }
            Outcome::Unpublished if !active.observed() => self.active = None,
            _ => active.stage = Stage::Faulted,
        }
        Ok(())
    }

    /// Ingest a complete unsolicited event, preserving early scan
    /// completion and per-link grants. Unknown events are left to their
    /// own dispatcher; no country hint is applied as regulatory policy.
    ///
    /// # Errors
    /// Wrong epoch or malformed relevant event.
    pub fn event(&mut self, epoch: Epoch, event: Event<'_>, now_ms: u64) -> Result<Notice, Error> {
        if epoch != self.epoch {
            return Err(Error::Target);
        }
        if !event.unified() {
            return Ok(Notice::default());
        }
        match event.id {
            scan::EVENT => {
                let completion = scan::completion(event.payload)?;
                if completion.immediate.is_some()
                    && matches!(
                        self.active.as_ref().map(|active| &active.operation),
                        Some(Operation::Scan(_))
                    )
                    && event.ring != crate::pci::RingKind::RxMcu
                {
                    return Err(Error::Target);
                }
                let mut immediate = None;
                if let Some(done) = completion.immediate
                    && let Some(active) = &mut self.active
                    && let Operation::Scan(scan) = &mut active.operation
                    && done.sequence == scan.wire_sequence
                    && matches!(
                        active.stage,
                        Stage::Starting | Stage::Running | Stage::Stopping
                    )
                {
                    if !scan.done {
                        immediate = Some(active.ticket);
                    }
                    scan.done = true;
                    active.abort_required |= now_ms >= active.deadline_ms;
                    if active.stage == Stage::Running {
                        active.stage = Stage::Draining;
                    }
                }
                let mut scheduled = None;
                if completion.scheduled
                    && let Some(active) = &mut self.active
                    && let Operation::Scheduled(scan) = &mut active.operation
                {
                    match active.stage {
                        Stage::Starting | Stage::Configured => {
                            active.abort_required = true;
                            if active.stage == Stage::Configured {
                                active.stage = Stage::Faulted;
                            }
                        }
                        Stage::Enabling | Stage::Running if !active.abort_required => {
                            scan.pending = true;
                            if active.stage == Stage::Running {
                                scheduled = Some(active.ticket);
                            }
                        }
                        _ => {}
                    }
                }
                Ok(Notice {
                    immediate,
                    country: completion.country,
                    scheduled,
                })
            }
            roc::EVENT => {
                let grants = roc::grants(event.payload)?;
                if let Some(active) = &mut self.active
                    && let Operation::Roc(request) = active.operation.clone()
                    && matches!(active.stage, Stage::Starting | Stage::Running)
                {
                    for grant in grants.iter() {
                        active.observe(&request, grant, now_ms);
                    }
                }
                Ok(Notice::default())
            }
            _ => Ok(Notice::default()),
        }
    }

    /// Determine progress and whether the operation must be aborted.
    #[must_use = "drive the timeout and stop/fence lifecycle"]
    pub fn progress(&self, regulatory: &Regulatory, now_ms: u64) -> Progress {
        let Some(active) = self.active.as_ref() else {
            return Progress::Idle;
        };
        let ticket = active.ticket;
        match active.stage {
            Stage::Starting => Progress::Starting(ticket),
            Stage::Configured if active.abort_required || !active.current(regulatory) => {
                Progress::StopRequired(ticket)
            }
            Stage::Configured => Progress::Configured(ticket),
            Stage::Enabling => Progress::Enabling(ticket),
            Stage::Stopping | Stage::StoppingConfigured => Progress::Stopping(ticket),
            Stage::Draining => Progress::Draining(ticket),
            Stage::Faulted => Progress::Faulted(ticket),
            Stage::Running => {
                if !active.current(regulatory) {
                    return Progress::StopRequired(ticket);
                }
                match &active.operation {
                    Operation::Scan(_) if active.abort_required || now_ms >= active.deadline_ms => {
                        Progress::StopRequired(ticket)
                    }
                    Operation::Scan(_) => Progress::Scanning(ticket),
                    Operation::Scheduled(_) if active.abort_required => {
                        Progress::StopRequired(ticket)
                    }
                    Operation::Scheduled(_) => Progress::Scheduled(ticket),
                    Operation::Roc(_) if active.abort_required || active.expired(now_ms) => {
                        Progress::StopRequired(ticket)
                    }
                    Operation::Roc(request) if active.complete(request) => {
                        Progress::Granted(ticket)
                    }
                    Operation::Roc(_) if now_ms >= active.deadline_ms => {
                        Progress::StopRequired(ticket)
                    }
                    Operation::Roc(_) => Progress::AwaitGrant(ticket),
                }
            }
        }
    }

    /// Next absolute monotonic deadline for the host timeout worker.
    ///
    /// Before all ROC grants arrive, use the earlier of the grant wait
    /// and any already granted interval. A completed grant group instead
    /// expires at its earliest grant deadline.
    #[must_use = "schedule the next off-channel timeout"]
    pub fn next_deadline_ms(&self) -> Option<u64> {
        let active = self.active.as_ref()?;
        if matches!(active.operation, Operation::Scheduled(_))
            || !matches!(active.stage, Stage::Starting | Stage::Running)
        {
            return None;
        }
        let expiry = active
            .grants
            .iter()
            .flatten()
            .map(|grant| grant.expires_ms)
            .min();
        if let Operation::Roc(request) = &active.operation
            && active.complete(request)
        {
            return expiry;
        }
        Some(expiry.map_or(active.deadline_ms, |expiry| expiry.min(active.deadline_ms)))
    }

    /// Resolve a current privilege only once every original link is
    /// granted. The entire group expires at its earliest grant deadline.
    #[must_use = "never transmit using an absent or expired lease"]
    pub fn lease(
        &self,
        registry: &Registry,
        regulatory: &Regulatory,
        ticket: Ticket,
        station: Station,
        now_ms: u64,
    ) -> Option<Lease> {
        if self.progress(regulatory, now_ms) != Progress::Granted(ticket) {
            return None;
        }
        let active = self.active.as_ref()?;
        let Operation::Roc(request) = &active.operation else {
            return None;
        };
        if request.stations().any(|station| {
            registry
                .record(station)
                .ok()
                .is_none_or(|record| record.phase != Phase::Active)
        }) {
            return None;
        }
        let (index, target) = request.targets.iter().enumerate().find_map(|(i, target)| {
            target
                .filter(|target| target.link.station == station)
                .map(|target| (i, target))
        })?;
        let grant = active.grants[index]?;
        let expires_ms = active
            .grants
            .iter()
            .flatten()
            .map(|grant| grant.expires_ms)
            .min()?;
        Some(Lease {
            ticket,
            station,
            radio: grant.grant.radio,
            channel: target.link.permit.channel(),
            expires_ms,
            transmit: !matches!(request.purpose, Purpose::Listen | Purpose::Cac)
                && target.link.permit.access() >= Access::Client,
        })
    }

    /// Whether the immediate scan retains the original device lane.
    #[must_use = "prevent BSS mutation until the immediate scan is fenced"]
    pub fn immediate_scan_retained(&self) -> bool {
        self.active
            .as_ref()
            .is_some_and(|active| matches!(active.operation, Operation::Scan(_)))
    }

    /// Whether an interface incarnation still belongs to the lane.
    /// The platform must stop and fence before removing any such BSS.
    #[must_use = "retain original BSS ownership through stop/fence"]
    pub fn references(&self, station: Station) -> bool {
        self.active
            .as_ref()
            .is_some_and(|active| match &active.operation {
                Operation::Scan(scan) => scan.station == station,
                Operation::Scheduled(scan) => scan.station == station,
                Operation::Roc(request) => request.stations().any(|target| target == station),
            })
    }

    /// Encode the stop command for the original operation, retaining its
    /// ownership until the matching result and external fence.
    ///
    /// # Errors
    /// Wrong ticket/phase or insufficient output.
    pub fn prepare_stop(&mut self, ticket: Ticket, output: &mut [u8]) -> Result<Prepared, Error> {
        let active = self.exact_mut(ticket)?;
        if !matches!(active.stage, Stage::Running | Stage::Configured) {
            return Err(Error::State);
        }
        let (command, len) = match &active.operation {
            Operation::Scan(scan) => {
                let bytes = scan::cancel(scan.bss, scan.wire_sequence & 127)?;
                output
                    .get_mut(..bytes.len())
                    .ok_or(Error::Output)?
                    .copy_from_slice(&bytes);
                (scan::COMMAND, bytes.len())
            }
            Operation::Scheduled(_) => {
                let bytes = scheduled::enable(false);
                output
                    .get_mut(..bytes.len())
                    .ok_or(Error::Output)?
                    .copy_from_slice(&bytes);
                (scan::COMMAND, bytes.len())
            }
            Operation::Roc(request) => {
                let bytes = request.abort();
                output
                    .get_mut(..bytes.len())
                    .ok_or(Error::Output)?
                    .copy_from_slice(&bytes);
                (roc::COMMAND, bytes.len())
            }
        };
        active.abort_required = true;
        active.stage = if active.stage == Stage::Configured {
            Stage::StoppingConfigured
        } else {
            Stage::Stopping
        };
        Ok(Prepared {
            ticket,
            command,
            len,
        })
    }

    /// Record the exact stop result. Unpublished commands may be retried;
    /// ambiguous failures cannot reopen RF admission.
    ///
    /// # Errors
    /// Wrong ticket or phase.
    pub fn stop_result(&mut self, ticket: Ticket, outcome: Outcome) -> Result<(), Error> {
        let active = self.exact_mut(ticket)?;
        if !matches!(active.stage, Stage::Stopping | Stage::StoppingConfigured) {
            return Err(Error::State);
        }
        active.stage = match outcome {
            Outcome::Accepted => Stage::Draining,
            Outcome::Unpublished if active.terminal() => Stage::Draining,
            Outcome::Unpublished if active.stage == Stage::StoppingConfigured => Stage::Configured,
            Outcome::Unpublished => Stage::Running,
            Outcome::Failed => Stage::Faulted,
        };
        Ok(())
    }

    /// Resolve the exact wire identity only after the scan reaches its
    /// terminal-evidence stage. Never use a stale or non-scan ticket
    /// to qualify firmware cleanup.
    ///
    /// # Errors
    /// Wrong ticket, operation or phase.
    pub fn scan_retirement_sequence(&self, ticket: Ticket) -> Result<u8, Error> {
        let active = self
            .active
            .as_ref()
            .filter(|active| active.ticket == ticket)
            .ok_or(Error::Stale)?;
        if active.stage != Stage::Draining {
            return Err(Error::State);
        }
        let Operation::Scan(scan) = &active.operation else {
            return Err(Error::State);
        };
        Ok(scan.wire_sequence)
    }

    /// Retire the original operation after the platform has established
    /// that autonomous RF work stopped, drained all prior notifications
    /// and retired off-channel TX. Never substitute command ACK alone.
    ///
    /// # Errors
    /// Wrong ticket or missing terminal evidence.
    pub fn release_after_fence(&mut self, ticket: Ticket) -> Result<Termination, Error> {
        let active = self.exact_mut(ticket)?;
        if active.stage != Stage::Draining {
            return Err(Error::State);
        }
        let termination = match &active.operation {
            Operation::Scan(scan) if scan.done && !active.abort_required => {
                Termination::ScanComplete
            }
            Operation::Scan(_) => Termination::ScanAborted,
            Operation::Scheduled(_) => Termination::ScheduledStopped,
            Operation::Roc(_) => Termination::RocReleased,
        };
        self.active = None;
        Ok(termination)
    }
}
