// SPDX-License-Identifier: GPL-2.0-only
// Derived from Linux net/mac80211/agg-tx.c (backports 7.2).
// Copyright 2003 Jouni Malinen
// Copyright 2002-2005 Instant802 Networks, Inc.
// Copyright 2005-2006 Devicescape Software, Inc.
// Copyright 2006-2007 Jiri Benc
// Copyright 2007 Michael Wu
// Copyright 2007-2010 Intel Corporation
// Copyright 2015-2017 Intel Deutschland GmbH
// Copyright 2018-2026 Intel Corporation
//! Peer/TID transmit Block Ack ownership.
//!
//! The peer owner serializes events
//! and executes returned effects in order, outside hot-path locks. The TXQ
//! retains packets and sequence assignment; a fence joins outstanding dequeue
//! paths before reading the starting sequence or stopping the driver. No
//! packet copy or separate aggregation queue is needed. The device owns MPDU
//! packing and retries. All callback identities must survive deferred work.

use crate::rx_ba::AggregationMode;
use core::num::{NonZeroU16, NonZeroU64};
use wireless_ieee80211::{
    block_ack::{
        Action, AddRequest, AddResponse, Delete, DeleteParameters, Encoding, Error as WireError,
        Extension, Parameters, Policy,
    },
    frame::Frame,
    qos::{AckPolicy, Tid},
    sequence::{Sequence, SequenceControl},
};

const RESPONSE_MS: u64 = 1000;
const RETRY_MS: u64 = 15_000;
const MAX_RETRIES: u8 = 15;
const BURST_RETRIES: u8 = 3;

/// Which layer negotiates transmit BA; receive BA is independent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Owner {
    /// Host negotiates; driver assembles aggregates (MT7925).
    Host,
    /// Firmware negotiates and aggregates without host BA actions (ath12k).
    Firmware,
    /// No transmit aggregation support.
    Disabled,
}

/// Effective link capabilities after intersecting local and peer support.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capabilities {
    /// Negotiation owner.
    pub owner: Owner,
    /// Highest common aggregation mode.
    pub mode: AggregationMode,
    /// Maximum number of MPDUs the driver can actually aggregate.
    pub max_subframes: NonZeroU16,
    /// True to advertise actual hardware bounds even to legacy HT peers.
    pub strict: bool,
    /// Whether A-MSDU within A-MPDU is supported.
    pub amsdu: bool,
    /// Negotiated BA action encoding.
    pub encoding: Encoding,
}

impl Capabilities {
    /// Advertised window, including Linux's non-strict HT interoperability
    /// exception. Actual enabled window is always bounded by hardware.
    #[must_use = "use this width in the ADDBA request"]
    pub fn advertised_window(self) -> u16 {
        if self.mode == AggregationMode::HtOrS1g && !self.strict {
            self.mode.max_window()
        } else {
            self.max_subframes.get().min(self.mode.max_window())
        }
    }
}

/// Identity of one negotiation, not a recycled peer address or dialog token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionId {
    domain: NonZeroU64,
    tid: Tid,
    generation: u64,
}

impl SessionId {
    /// Unique peer lifetime shared by its admitted links.
    #[must_use = "route callbacks to their exact peer lifetime"]
    pub const fn domain(self) -> NonZeroU64 {
        self.domain
    }
    /// Traffic identifier.
    #[must_use = "route callbacks to their exact TID"]
    pub const fn tid(self) -> Tid {
        self.tid
    }
}

/// Owned request fields, independent of packet allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    id: SessionId,
    caps: Capabilities,
    token: u8,
    start: Sequence,
    timeout_tu: u16,
}

impl Request {
    /// Dialog token echoed by a peer response.
    #[must_use = "match the response to this request"]
    pub const fn dialog_token(self) -> u8 {
        self.token
    }
    /// Sequence sampled after fencing legacy TX dequeue.
    #[must_use = "the driver and peer must agree on the start sequence"]
    pub const fn start(self) -> Sequence {
        self.start
    }
    /// Encode the request, including the HE/EHT extension as appropriate.
    ///
    /// # Errors
    /// Output is too short or the wire codec rejects a field.
    pub fn write_body(self, output: &mut [u8]) -> Result<&mut [u8], WireError> {
        let width = self.caps.advertised_window();
        let parameters = Parameters::new(
            self.id.tid,
            Policy::Immediate,
            self.caps.amsdu,
            width & 1023,
        )
        .ok_or(WireError::Truncated)?;
        let extension = if self.caps.mode.has_extension() {
            Some(
                Extension::new(true, 0, (width >> 10).to_le_bytes()[0])
                    .ok_or(WireError::Truncated)?
                    .to_element(),
            )
        } else {
            None
        };
        Action::AddRequest(AddRequest {
            encoding: self.caps.encoding,
            dialog_token: self.token,
            parameters,
            timeout_tu: self.timeout_tu,
            start: SequenceControl::new(self.start, 0).ok_or(WireError::Truncated)?,
            elements: extension.as_ref().map_or(&[][..], <[u8; 3]>::as_slice),
        })
        .write_body(output)
    }
}

/// Accepted peer response, still not operational until driver enable succeeds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Agreement {
    /// Initial sequence shared with the peer and driver.
    pub start: Sequence,
    /// Effective transmit window, never wider than local hardware.
    pub window: NonZeroU16,
    /// Both sides permit A-MSDU.
    pub amsdu: bool,
    /// Negotiated inactivity duration in 1024 microsecond units; zero disables.
    pub timeout_tu: u16,
}

impl Agreement {
    fn inactivity_ms(self) -> Option<NonZeroU64> {
        NonZeroU64::new((u64::from(self.timeout_tu) * 1024).div_ceil(1000))
    }
}

/// Driver result of initial TX aggregation preparation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartResult {
    /// Driver refused and retained no aggregation resources.
    Rejected,
    /// Driver ready; send request immediately.
    Ready,
    /// Send request now, but wait for an independent readiness callback.
    Pending,
    /// Wait for readiness before sending request.
    DelayRequest,
}

/// Why admission is being withdrawn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopReason {
    /// Peer declined or malformed its response; no DELBA required on rejection.
    Declined,
    /// Local request, timeout or setup failure after an ADDBA was sent.
    Local,
    /// Peer recipient sent DELBA; do not echo it.
    Peer,
    /// Link is being destroyed; discard queued traffic and never reopen TX.
    Destroy,
}

/// Driver retirement operation. Flush cannot be completed by an older Continue callback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StopMode {
    /// Retire aggregation and continue with legacy TX.
    Continue,
    /// Destroy the peer and flush outstanding packets.
    Flush,
    /// Escalate a previously issued Continue into a peer-destruction flush.
    FlushContinue,
}

/// Owned DELBA action to send after driver retirement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Delba {
    tid: Tid,
    encoding: Encoding,
}

impl Delba {
    /// Encode an originator DELBA with reason `QSTA_NOT_USE` (37).
    ///
    /// # Errors
    /// Output cannot hold the action body.
    pub fn write_body(self, output: &mut [u8]) -> Result<&mut [u8], WireError> {
        Action::Delete(Delete {
            encoding: self.encoding,
            parameters: DeleteParameters::new(self.tid, true),
            reason: 37,
            remainder: &[],
        })
        .write_body(output)
    }
}

/// Work for the serialized adapter. No effect means no external state change.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Effect {
    /// No work.
    None,
    /// Stop new dequeue, join outstanding TX paths before invoking start.
    FenceStart(SessionId),
    /// Start the driver with the fenced sequence; driver may adjust it.
    StartDriver(SessionId, Sequence),
    /// Send management action outside the stopped data TXQ.
    SendRequest(SessionId, Request),
    /// Program negotiated limits; do not resume until acknowledged.
    EnableDriver(SessionId, Agreement),
    /// Stop admitting aggregated traffic; join all prior TX submissions and
    /// outstanding setup effects before invoking stop.
    FenceStop(SessionId),
    /// Retire driver state; wait for matching completion or proven recovery.
    StopDriver(SessionId, StopMode),
    /// Wake the same FIFO, preserving packet ownership and ordering. If a
    /// DELBA is present send it through management TX before resuming data.
    Resume(Option<Delba>),
    /// Enable aggregate dequeue on the existing FIFO.
    Operational,
    /// Permanently close the FIFO; its owner must retire queued packets.
    Closed,
}

/// Result of classifying a data packet in the current TID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TxDisposition {
    /// No BA; use ordinary TX.
    Legacy,
    /// Keep ownership in the TXQ without assigning a new sequence.
    Held,
    /// Driver may aggregate a qualifying MPDU using these limits.
    Aggregate(SessionId, Agreement),
    /// Driver/firmware independently owns negotiation and aggregation.
    Firmware,
    /// Link retired; return or discard the packet through its owner.
    Closed,
}

/// Rejected event; no state or queue ownership has changed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Reserved/non-data TID or host negotiation unsupported.
    Unsupported,
    /// Peer/interface policy currently blocks BA (including unauthorized MFP).
    Blocked,
    /// A session already exists or this link has been destroyed.
    Busy,
    /// Linux retry burst/total limit reached.
    RetryLimited,
    /// Stale identity or callback for the wrong transition.
    Stale,
    /// Response is for another TID, token or action encoding.
    WrongResponse,
    /// Response has malformed optional elements.
    Malformed(WireError),
    /// Generation space exhausted; retire the link instead of reusing identity.
    Exhausted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Stop {
    reason: StopReason,
    driver_owned: bool,
    sent: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Idle,
    StartFence(u16, u8),
    DriverStart(Request, u64),
    Negotiating {
        request: Request,
        ready: bool,
        sent: bool,
        accepted: Option<Agreement>,
        deadline: u64,
    },
    Enable(Agreement, u64),
    Active(Agreement, u64),
    StopFence(Stop),
    StopDriver(Stop, StopMode),
    Closed,
}

/// Dialog token allocator for the entire peer, shared by every TID.
#[derive(Debug, Default)]
pub struct DialogTokens(u8);

impl DialogTokens {
    const fn next(&mut self) -> u8 {
        self.0 = self.0.wrapping_add(1);
        self.0
    }
}

/// One caller-owned peer/TID state.
///
/// Time is monotonic milliseconds modulo
/// 2^64; all time intervals are shorter than half the clock range. Every
/// instance must have a unique (peer lifetime, TID) until all old producers
/// are joined. Dialog tokens wrap on air; wire responses cannot carry a host
/// generation, so dispatch must also validate the current peer and link.
#[derive(Debug)]
pub struct Session {
    id: SessionId,
    caps: Capabilities,
    phase: Phase,
    attempts: u8,
    last_request: u64,
}

const fn due(now: u64, deadline: u64) -> bool {
    now.wrapping_sub(deadline) < 1_u64 << 63
}

impl Session {
    /// Construct a fresh domain. The caller supplies a non-reused peer lifetime.
    #[must_use = "retain the session for the entire peer lifetime"]
    pub const fn new(domain: NonZeroU64, tid: Tid, caps: Capabilities) -> Self {
        Self {
            id: SessionId {
                domain,
                tid,
                generation: 0,
            },
            caps,
            phase: Phase::Idle,
            attempts: 0,
            last_request: 0,
        }
    }

    /// Start negotiation if the caller's role, peer authorization, reserved
    /// TID and current BA admission policy permit it. Do not start host BA on
    /// firmware-managed links.
    ///
    /// # Errors
    /// Unsupported, blocked, busy, retry-limited or generation exhausted.
    pub fn begin(
        &mut self,
        admitted: bool,
        timeout_tu: u16,
        now: u64,
        tokens: &mut DialogTokens,
    ) -> Result<Effect, Error> {
        if self.caps.owner != Owner::Host || self.id.tid.get() >= 8 {
            return Err(Error::Unsupported);
        }
        if !admitted {
            return Err(Error::Blocked);
        }
        if self.attempts > MAX_RETRIES
            || (self.attempts > BURST_RETRIES
                && !due(now, self.last_request.wrapping_add(RETRY_MS)))
        {
            return Err(Error::RetryLimited);
        }
        if self.phase != Phase::Idle {
            return Err(Error::Busy);
        }
        self.id.generation = self.id.generation.checked_add(1).ok_or(Error::Exhausted)?;
        self.phase = Phase::StartFence(timeout_tu, tokens.next());
        Ok(Effect::FenceStart(self.id))
    }

    fn check(&self, id: SessionId) -> Result<(), Error> {
        if self.id == id {
            Ok(())
        } else {
            Err(Error::Stale)
        }
    }

    /// Complete start fence with the next unassigned sequence from the TXQ.
    ///
    /// # Errors
    /// Identity or state is stale.
    pub fn start_fenced(
        &mut self,
        id: SessionId,
        sequence: Sequence,
        now: u64,
    ) -> Result<Effect, Error> {
        self.check(id)?;
        let Phase::StartFence(timeout_tu, token) = self.phase else {
            return Err(Error::Stale);
        };
        self.phase = Phase::DriverStart(
            Request {
                id,
                caps: self.caps,
                token,
                start: sequence,
                timeout_tu,
            },
            now.wrapping_add(RESPONSE_MS),
        );
        Ok(Effect::StartDriver(id, sequence))
    }

    const fn send(&mut self, request: Request, now: u64) -> Effect {
        self.attempts += 1;
        self.last_request = now;
        Effect::SendRequest(self.id, request)
    }

    /// Apply driver preparation result and actual starting sequence. If sending
    /// the returned request fails, initiate local stop; the response watchdog
    /// also guarantees it cannot wait indefinitely.
    ///
    /// # Errors
    /// Identity or state is stale.
    pub fn driver_started(
        &mut self,
        id: SessionId,
        result: StartResult,
        sequence: Sequence,
        now: u64,
    ) -> Result<Effect, Error> {
        self.check(id)?;
        let Phase::DriverStart(mut request, _) = self.phase else {
            return Err(Error::Stale);
        };
        if result == StartResult::Rejected {
            self.phase = Phase::Idle;
            return Ok(Effect::Resume(None));
        }
        request.start = sequence;
        let ready = result == StartResult::Ready;
        let sent = result != StartResult::DelayRequest;
        self.phase = Phase::Negotiating {
            request,
            ready,
            sent,
            accepted: None,
            deadline: now.wrapping_add(RESPONSE_MS),
        };
        Ok(if sent {
            self.send(request, now)
        } else {
            Effect::None
        })
    }

    /// Driver asynchronous readiness (both immediate-send and delayed-send flows).
    ///
    /// # Errors
    /// Identity/state is stale, including duplicate readiness callbacks.
    pub fn driver_ready(&mut self, id: SessionId, now: u64) -> Result<Effect, Error> {
        self.check(id)?;
        let Phase::Negotiating {
            request,
            ready: false,
            sent,
            accepted,
            deadline,
            ..
        } = self.phase
        else {
            return Err(Error::Stale);
        };
        if let Some(agreement) = accepted {
            return Ok(self.enable(agreement, now));
        }
        // Readiness does not extend an existing peer response deadline.
        self.phase = Phase::Negotiating {
            request,
            ready: true,
            sent: true,
            accepted: None,
            deadline: if sent {
                deadline
            } else {
                now.wrapping_add(RESPONSE_MS)
            },
        };
        Ok(if sent {
            Effect::None
        } else {
            self.send(request, now)
        })
    }

    const fn enable(&mut self, agreement: Agreement, now: u64) -> Effect {
        self.phase = Phase::Enable(agreement, now.wrapping_add(RESPONSE_MS));
        Effect::EnableDriver(self.id, agreement)
    }

    /// Apply a response already authenticated and routed to this peer/link.
    /// A wrong token, malformed IE or duplicate cannot cancel a valid timer
    /// or affect A-MSDU eligibility. The air token alone is not a lifetime ID.
    ///
    /// # Errors
    /// Wrong identity, transition, token, TID, encoding or malformed elements.
    pub fn response(
        &mut self,
        id: SessionId,
        response: AddResponse<'_>,
        now: u64,
    ) -> Result<Effect, Error> {
        self.check(id)?;
        let Phase::Negotiating {
            request,
            ready,
            sent: true,
            accepted: None,
            ..
        } = self.phase
        else {
            return Err(Error::Stale);
        };
        if response.dialog_token != request.token
            || response.parameters.tid() != id.tid
            || response.encoding != self.caps.encoding
        {
            return Err(Error::WrongResponse);
        }
        if response.status != 0 {
            return Ok(self.stop(StopReason::Declined));
        }
        let ext = Extension::parse(response.elements).map_err(Error::Malformed)?;
        let width = response
            .parameters
            .buffer_size(if self.caps.mode.extended_window() {
                ext
            } else {
                None
            });
        let Some(window) = NonZeroU16::new(
            width
                .min(self.caps.max_subframes.get())
                .min(self.caps.mode.max_window()),
        ) else {
            return Ok(self.stop(StopReason::Declined));
        };
        if response.parameters.policy() != Policy::Immediate {
            return Ok(self.stop(StopReason::Local));
        }
        let agreement = Agreement {
            start: request.start,
            window,
            amsdu: self.caps.amsdu && response.parameters.amsdu(),
            timeout_tu: response.timeout_tu,
        };
        self.attempts = 0;
        if ready {
            return Ok(self.enable(agreement, now));
        }
        self.phase = Phase::Negotiating {
            request,
            ready,
            sent: true,
            accepted: Some(agreement),
            deadline: now.wrapping_add(RESPONSE_MS),
        };
        Ok(Effect::None)
    }

    /// Acknowledge programming of the operational agreement. Failure retains
    /// ownership until a stop fence and driver retirement have completed.
    ///
    /// # Errors
    /// Stale callback.
    pub fn driver_enabled(
        &mut self,
        id: SessionId,
        success: bool,
        now: u64,
    ) -> Result<Effect, Error> {
        self.check(id)?;
        let Phase::Enable(agreement, _) = self.phase else {
            return Err(Error::Stale);
        };
        if !success {
            return Ok(self.stop(StopReason::Local));
        }
        self.phase = Phase::Active(agreement, now);
        Ok(Effect::Operational)
    }

    /// Classify data under the TXQ lock. Management negotiation bypasses this
    /// data queue. The caller's eligible flag excludes fragments, multicast,
    /// non-QoS traffic and incompatible ack/encryption policy.
    #[must_use = "obey queue admission and actual aggregation ownership"]
    pub const fn disposition(&self, eligible: bool) -> TxDisposition {
        match self.phase {
            Phase::Idle
                if matches!(self.caps.owner, Owner::Firmware)
                    && eligible
                    && self.id.tid.get() < 8 =>
            {
                TxDisposition::Firmware
            }
            Phase::Active(agreement, _) if eligible => TxDisposition::Aggregate(self.id, agreement),
            Phase::Idle | Phase::Active(..) => TxDisposition::Legacy,
            Phase::Closed => TxDisposition::Closed,
            _ => TxDisposition::Held,
        }
    }

    /// Classify a checked 802.11 data frame before sequence assignment.
    ///
    /// The caller also establishes peer/key admission and excludes injected or
    /// otherwise incompatible packets through `permitted`. Hardware Ethernet
    /// encapsulation uses the equivalent metadata with [`Self::disposition`].
    #[must_use = "use the disposition before dequeuing a packet"]
    pub fn frame_disposition(&self, frame: Frame<'_>, permitted: bool) -> TxDisposition {
        let eligible = permitted
            && frame.control().qos_data()
            && frame.control().subtype() & 4 == 0
            && !frame.control().more_fragments()
            && frame
                .sequence_control()
                .is_some_and(|seq| seq.fragment() == 0)
            && frame
                .addresses()
                .is_some_and(|addresses| addresses.receiver[0] & 1 == 0)
            && frame.qos_control().is_some_and(|qos| {
                qos.tid() == self.id.tid
                    && matches!(qos.ack_policy(), AckPolicy::Normal | AckPolicy::BlockAck)
            });
        self.disposition(eligible)
    }

    /// Refresh inactivity after actual TX in this agreement, not enqueue.
    ///
    /// # Errors
    /// Stale callback or inactive agreement.
    pub fn activity(&mut self, id: SessionId, now: u64) -> Result<(), Error> {
        self.check(id)?;
        let Phase::Active(agreement, last_tx) = self.phase else {
            return Err(Error::Stale);
        };
        if due(now, last_tx) {
            self.phase = Phase::Active(agreement, now);
        }
        Ok(())
    }

    /// Current host BA negotiation/agreement identity, even with no timer
    /// or queued traffic. Route recipient DELBA using the original peer/link.
    #[must_use = "route RX actions to the exact agreement"]
    pub const fn current(&self) -> Option<SessionId> {
        match self.phase {
            Phase::Idle | Phase::Closed => None,
            _ => Some(self.id),
        }
    }

    /// Next timer deadline and generation; schedule none during stop/idle.
    #[must_use = "schedule or cancel the timer"]
    pub fn deadline(&self) -> Option<(SessionId, u64)> {
        let deadline = match self.phase {
            Phase::DriverStart(_, deadline)
            | Phase::Negotiating { deadline, .. }
            | Phase::Enable(_, deadline) => deadline,
            Phase::Active(agreement, last_tx) => {
                last_tx.wrapping_add(agreement.inactivity_ms()?.get())
            }
            _ => return None,
        };
        Some((self.id, deadline))
    }

    /// Recheck deadline under serialization; a refreshed timer or stale
    /// generation cannot retire a different agreement.
    #[must_use = "execute the returned stop effect"]
    pub fn expire(&mut self, id: SessionId, now: u64) -> Effect {
        if self
            .deadline()
            .is_some_and(|(current, deadline)| current == id && due(now, deadline))
        {
            self.stop(StopReason::Local)
        } else {
            Effect::None
        }
    }

    /// Apply a recipient DELBA; an originator DELBA belongs to RX BA instead.
    ///
    /// # Errors
    /// Wrong lifetime, TID, encoding or direction.
    pub fn peer_delete(&mut self, id: SessionId, delete: Delete<'_>) -> Result<Effect, Error> {
        self.check(id)?;
        if delete.parameters.tid() != id.tid
            || delete.parameters.initiator()
            || delete.encoding != self.caps.encoding
        {
            return Err(Error::WrongResponse);
        }
        Ok(self.stop(StopReason::Peer))
    }

    /// Immediately withdraw aggregation admission. Repeated stop is harmless;
    /// destruction supersedes a pending ordinary stop and cannot reopen TX.
    #[must_use = "execute the returned fence or flush effect"]
    pub fn stop(&mut self, reason: StopReason) -> Effect {
        let destroy = reason == StopReason::Destroy;
        let (driver_owned, sent) = match self.phase {
            Phase::Idle if destroy => (false, false),
            Phase::StartFence(..) => (false, false),
            Phase::DriverStart(..) => (true, false),
            Phase::Negotiating { sent, .. } => (true, sent),
            Phase::Enable(..) | Phase::Active(..) => (true, true),
            Phase::StopFence(mut stop) => {
                if destroy {
                    stop.reason = reason;
                    self.phase = Phase::StopFence(stop);
                }
                return Effect::None;
            }
            Phase::StopDriver(mut stop, StopMode::Continue) if destroy => {
                stop.reason = reason;
                self.phase = Phase::StopDriver(stop, StopMode::FlushContinue);
                return Effect::StopDriver(self.id, StopMode::FlushContinue);
            }
            Phase::Idle | Phase::Closed | Phase::StopDriver(..) => return Effect::None,
        };
        self.phase = Phase::StopFence(Stop {
            reason,
            driver_owned,
            sent,
        });
        Effect::FenceStop(self.id)
    }

    /// Join old TX and setup paths. Driver stop must only be invoked after
    /// this fence, not concurrently with previous enable/start work.
    ///
    /// # Errors
    /// Stale fence completion.
    pub fn stop_fenced(&mut self, id: SessionId) -> Result<Effect, Error> {
        self.check(id)?;
        let Phase::StopFence(stop) = self.phase else {
            return Err(Error::Stale);
        };
        if !stop.driver_owned {
            return Ok(self.finish(stop));
        }
        let mode = if stop.reason == StopReason::Destroy {
            StopMode::Flush
        } else {
            StopMode::Continue
        };
        self.phase = Phase::StopDriver(stop, mode);
        Ok(Effect::StopDriver(id, mode))
    }

    /// Complete retirement after actual driver drain or externally proven
    /// recovery. Failed stop must not call this method; the FIFO stays held.
    ///
    /// # Errors
    /// Stale or superseded completion.
    pub fn driver_stopped(&mut self, id: SessionId, completed: StopMode) -> Result<Effect, Error> {
        self.check(id)?;
        let Phase::StopDriver(stop, mode) = self.phase else {
            return Err(Error::Stale);
        };
        if mode != completed {
            return Err(Error::Stale);
        }
        Ok(self.finish(stop))
    }

    fn finish(&mut self, stop: Stop) -> Effect {
        if stop.reason == StopReason::Destroy {
            self.phase = Phase::Closed;
            Effect::Closed
        } else {
            self.phase = Phase::Idle;
            Effect::Resume(
                (stop.sent && stop.reason == StopReason::Local).then_some(Delba {
                    tid: self.id.tid,
                    encoding: self.caps.encoding,
                }),
            )
        }
    }
}
