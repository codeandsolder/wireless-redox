// SPDX-License-Identifier: GPL-2.0-only
// Derived from Linux net/mac80211/agg-rx.c; see docs/reference.md.
// Copyright 2003 Jouni Malinen
// Copyright 2002-2005, Instant802 Networks, Inc.
// Copyright 2005-2006, Devicescape Software, Inc.
// Copyright 2006-2007 Jiri Benc
// Copyright 2007 Michael Wu
// Copyright 2007-2010 Intel Corporation
// Copyright 2015-2017 Intel Deutschland GmbH
// Copyright 2018-2026 Intel Corporation
//! Receive Block Ack agreement negotiation and software session lifetime.
//!
//! The caller owns the peer and serializes agreement changes. A successful
//! negotiation is a proposal, not a notification that hardware has accepted
//! it. Publish the software session and send the success response only after
//! storage and driver/firmware setup succeed. Stop admission, synchronize
//! callbacks and retire the previous session before installing a replacement.

use core::{
    num::{NonZeroU16, NonZeroU32, NonZeroU64},
    ops::DerefMut,
};
use wireless_ieee80211::{
    block_ack::{
        Action, AddRequest, AddResponse, Encoding, Error, Extension, Parameters, Policy, TidRequest,
    },
    qos::Tid,
    sequence::Sequence,
};

use crate::reorder::{
    ConfigurationError, Event, PacketChain, Received, ReorderBuffer, Slot, Start,
};

/// Highest mutually supported receive aggregation mode. The EHT limit also
/// applies to multi-link peers; those peers require immediate Block Ack.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AggregationMode {
    /// HT or S1G aggregation, up to 64 sequence slots.
    HtOrS1g,
    /// HE aggregation, up to 256 sequence slots.
    He,
    /// EHT aggregation, up to 1024 sequence slots.
    Eht,
    /// Multi-link aggregation with immediate Block Ack policy.
    MultiLink,
}

impl AggregationMode {
    pub(crate) const fn max_window(self) -> u16 {
        match self {
            Self::HtOrS1g => 64,
            Self::He => 256,
            Self::Eht | Self::MultiLink => 1024,
        }
    }

    pub(crate) const fn has_extension(self) -> bool {
        !matches!(self, Self::HtOrS1g)
    }

    pub(crate) const fn extended_window(self) -> bool {
        matches!(self, Self::Eht | Self::MultiLink)
    }
}

/// Effective local/peer limits, after capability intersection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capabilities {
    /// None means this peer cannot establish an aggregation agreement.
    pub mode: Option<AggregationMode>,
    /// Effective receiver window bound after local and peer capability intersection.
    pub max_window: NonZeroU16,
    /// False while suspending, removing a peer, or otherwise blocking BA.
    pub admit: bool,
    /// Whether the receiver supports delayed Block Ack policy.
    pub delayed_policy: bool,
    /// Negotiated encoding of the Block Ack action exchange.
    pub encoding: Encoding,
    /// Whether the receiver accepts aggregated MSDUs within the agreement.
    pub receive_amsdu: bool,
}

/// Rejection reason, including the status to put on the air.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reject {
    /// Requested traffic identifier is unsupported for aggregation.
    UnsupportedTid,
    /// Request does not belong to the selected receive traffic domain.
    WrongTrafficDomain,
    /// Peer has no mutually supported aggregation mode.
    UnsupportedMode,
    /// Current peer or interface state prevents new receive agreements.
    AdmissionBlocked,
    /// Receiver requires NDP Block Ack but the request uses another encoding.
    NdpRequired,
    /// Request and supported Block Ack action encodings do not match.
    UnsupportedEncoding,
    /// Requested acknowledgement policy is unsupported.
    InvalidPolicy,
    /// Window encoding or requested size is invalid.
    InvalidWindow,
    /// Malformed Block Ack extension element.
    MalformedExtension(Error),
    /// Repeated dialog token specifies a different inactivity timeout.
    TimeoutChanged,
}

impl Reject {
    /// IEEE status code for the rejection response.
    #[must_use = "send the protocol status instead of exposing an internal reason code"]
    pub const fn status(self) -> u16 {
        match self {
            Self::InvalidPolicy | Self::InvalidWindow | Self::MalformedExtension(_) => 38,
            Self::NdpRequired => 109,
            _ => 37,
        }
    }
}

/// Immutable parameters of a negotiated receive agreement. Only a successful
/// capability check can construct an agreement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Agreement {
    start: Sequence,
    window: NonZeroU16,
    timeout_tu: u16,
    dialog_token: u8,
    encoding: Encoding,
    response: Parameters,
    extension: Option<Extension>,
    amsdu: bool,
}

impl Agreement {
    /// Traffic identifier of this receive agreement.
    #[must_use = "the traffic domain identifies the peer's receive agreement"]
    pub const fn tid(self) -> Tid {
        self.response.tid()
    }

    /// Negotiated nonzero sequence-window width.
    #[must_use = "the negotiated window controls storage allocation"]
    pub const fn window(self) -> NonZeroU16 {
        self.window
    }

    /// Starting sequence advertised by the originator.
    #[must_use = "the starting sequence initializes the receive window"]
    pub const fn start(self) -> Sequence {
        self.start
    }

    /// Immediate or delayed acknowledgement policy of the agreement.
    #[must_use = "the negotiated policy controls acknowledgement handling"]
    pub const fn policy(self) -> Policy {
        self.response.policy()
    }

    /// Both originator request and receiver capabilities permit A-MSDUs.
    #[must_use = "both sides must permit aggregation of MSDUs"]
    pub const fn amsdu(self) -> bool {
        self.amsdu
    }

    /// Negotiated inactivity duration in 1024-microsecond time units.
    #[must_use = "the negotiated inactivity timeout is measured in time units"]
    pub const fn timeout_tu(self) -> u16 {
        self.timeout_tu
    }

    /// Convert inactivity to caller clock ticks, rounding up. Zero TU
    /// disables the inactivity timer, not the receive reorder timer.
    #[must_use = "schedule the inactivity timer independently of the reorder timer"]
    pub fn inactivity_ticks(self, ticks_per_second: NonZeroU32) -> Option<NonZeroU64> {
        NonZeroU64::new(
            (u64::from(self.timeout_tu) * 1024 * u64::from(ticks_per_second.get()))
                .div_ceil(1_000_000),
        )
    }

    /// Encoding negotiated with the peer for subsequent action frames.
    #[must_use = "subsequent BA actions must use the negotiated encoding"]
    pub const fn encoding(self) -> Encoding {
        self.encoding
    }

    /// Encode the success response into caller-provided storage.
    ///
    /// The advertised receiver A-MSDU capability is independent of whether
    /// the request allowed it; the actual agreement intersects the two.
    ///
    /// # Errors
    /// Returns an error without writing if the complete response does not fit.
    pub fn write_response(self, output: &mut [u8]) -> Result<&mut [u8], Error> {
        let extension = self.extension.map(Extension::to_element);
        let elements = extension.as_ref().map_or(&[][..], <[u8; 3]>::as_slice);
        Action::AddResponse(AddResponse {
            encoding: self.encoding,
            dialog_token: self.dialog_token,
            status: 0,
            parameters: self.response,
            timeout_tu: self.timeout_tu,
            elements,
        })
        .write_body(output)
    }
}

/// A negotiation does not mutate live receive state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// Prepare and publish a new receive agreement.
    Install(Agreement),
    /// Retire the existing agreement and install the new one.
    Replace(Agreement),
    /// Resend the existing agreement without changing its live state.
    Repeat(Agreement),
}

/// Evaluate an ADDBA request and any existing agreement for its TID.
///
/// Duplicate dialog tokens retain the actual installed agreement. A changed
/// inactivity timeout with the same token is declined. A different token
/// requests replacement, which the caller must perform transactionally.
///
/// # Errors
/// Returns the rejection reason for unsupported or invalid negotiation.
pub fn negotiate(
    request: AddRequest<'_>,
    caps: Capabilities,
    existing: Option<Agreement>,
) -> Result<Decision, Reject> {
    let tid = request.parameters.tid();
    if tid.get() >= 8 {
        return Err(Reject::UnsupportedTid);
    }
    if existing.is_some_and(|agreement| agreement.tid() != tid) {
        return Err(Reject::WrongTrafficDomain);
    }
    if caps.encoding != request.encoding {
        return Err(if caps.encoding == Encoding::Ndp {
            Reject::NdpRequired
        } else {
            Reject::UnsupportedEncoding
        });
    }
    let mode = caps.mode.ok_or(Reject::UnsupportedMode)?;
    if !caps.admit {
        return Err(Reject::AdmissionBlocked);
    }
    let policy = request.parameters.policy();
    if policy == Policy::Delayed && (!caps.delayed_policy || mode == AggregationMode::MultiLink) {
        return Err(Reject::InvalidPolicy);
    }
    let extension = if mode.has_extension() {
        Extension::parse(request.elements).map_err(Reject::MalformedExtension)?
    } else {
        None
    };
    let requested = request.parameters.buffer_size(if mode.extended_window() {
        extension
    } else {
        None
    });
    let maximum = mode.max_window();
    if requested > maximum {
        return Err(Reject::InvalidWindow);
    }
    let width = if requested == 0 { maximum } else { requested };
    let window = NonZeroU16::new(width.min(caps.max_window.get())).ok_or(Reject::InvalidWindow)?;

    if let Some(active) = existing
        && active.dialog_token == request.dialog_token
    {
        if active.timeout_tu != request.timeout_tu {
            return Err(Reject::TimeoutChanged);
        }
        return Ok(Decision::Repeat(active));
    }

    let response = Parameters::new(tid, policy, caps.receive_amsdu, window.get() & 1023)
        .ok_or(Reject::InvalidWindow)?;
    let response_extension = if mode.has_extension() {
        // Linux advertises no fragmentation, intersected with the peer's
        // extension when it supplied nonzero capability data.
        let no_frag =
            extension.is_none_or(|ext| ext.to_element()[2] == 0 || ext.no_fragmentation());
        let high = (window.get() >> 10).to_le_bytes()[0];
        Some(Extension::new(no_frag, 0, high).ok_or(Reject::InvalidWindow)?)
    } else {
        None
    };
    let agreement = Agreement {
        start: request.start.sequence(),
        window,
        timeout_tu: request.timeout_tu,
        dialog_token: request.dialog_token,
        encoding: caps.encoding,
        response,
        extension: response_extension,
        amsdu: request.parameters.amsdu() && caps.receive_amsdu,
    };
    Ok(if existing.is_some() {
        Decision::Replace(agreement)
    } else {
        Decision::Install(agreement)
    })
}

/// Invalid software session storage or clock configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionError {
    /// Storage length does not equal the negotiated receive window.
    WrongStorageWidth,
    /// Receive-window initialization rejected storage or timeout.
    Reorder(ConfigurationError),
}

/// Receive agreement with its exclusive software packet storage and two
/// independent timers. Hardware reorder offload is a different ownership
/// path and must not allocate a software window.
#[derive(Debug)]
pub struct SoftwareSession<P, S> {
    agreement: Agreement,
    reorder: ReorderBuffer<P, S>,
    inactivity: Option<NonZeroU64>,
    last_rx: u64,
}

impl<P, S: DerefMut<Target = [Slot<P>]>> SoftwareSession<P, S> {
    /// Prepare a session before publishing it. Clock ticks are monotonic,
    /// wrap modulo 2^64, and elapsed intervals must be below half-range.
    /// The reorder timeout is HZ/10 ticks, as in Linux.
    ///
    /// # Errors
    /// Rejects storage that does not match the negotiated window or contains
    /// retained packet owners.
    pub fn new(
        agreement: Agreement,
        storage: S,
        ticks_per_second: NonZeroU32,
        now: u64,
    ) -> Result<Self, SessionError> {
        if storage.len() != usize::from(agreement.window.get()) {
            return Err(SessionError::WrongStorageWidth);
        }
        let reorder = ReorderBuffer::new(
            storage,
            Start::Negotiated(agreement.start),
            u64::from(ticks_per_second.get() / 10),
        )
        .map_err(SessionError::Reorder)?;
        Ok(Self {
            agreement,
            reorder,
            inactivity: agreement.inactivity_ticks(ticks_per_second),
            last_rx: now,
        })
    }

    /// Start the inactivity interval when the prepared agreement is published,
    /// not while firmware setup is still in flight.
    pub const fn restart_inactivity(&mut self, now: u64) {
        self.last_rx = now;
    }

    /// Immutable agreement backing this installed session.
    #[must_use = "the installed agreement is the source of retransmitted responses"]
    pub const fn agreement(&self) -> Agreement {
        self.agreement
    }

    /// Absolute wrapping inactivity deadline, or none when disabled.
    #[must_use = "schedule or cancel the inactivity timer"]
    pub fn inactivity_deadline(&self) -> Option<u64> {
        self.inactivity
            .map(|interval| self.last_rx.wrapping_add(interval.get()))
    }

    /// Recheck after a timer fires: a concurrent receive may have extended
    /// the deadline before the callback acquired the session lock.
    #[must_use = "an expired agreement must be removed by its peer owner"]
    pub fn inactivity_expired(&self, now: u64) -> bool {
        let age = now.wrapping_sub(self.last_rx);
        self.inactivity
            .is_some_and(|interval| age >= interval.get() && age < 1_u64 << 63)
    }

    /// Earliest buffered-gap expiration independent of inactivity.
    #[must_use = "schedule or cancel the separate gap reorder timer"]
    pub fn reorder_deadline(&self) -> Option<u64> {
        self.reorder.deadline()
    }

    /// Receive a packet already classified into this peer and TID.
    pub fn receive(&mut self, packet: Received<P>, now: u64, emit: impl FnMut(Event<P>))
    where
        P: PacketChain,
    {
        self.last_rx = now;
        self.reorder.receive(packet, now, emit);
    }

    /// Receive a complete MPDU assembled before reorder and replay admission.
    pub fn receive_complete(
        &mut self,
        sequence: Sequence,
        packet: P,
        now: u64,
        emit: impl FnMut(Event<P>),
    ) {
        self.last_rx = now;
        self.reorder.receive_complete(sequence, packet, now, emit);
    }

    /// Apply a BAR for this agreement, extending inactivity even when the
    /// requested sequence does not advance the receive window.
    /// Returns false for a different traffic domain, without changing state.
    #[must_use = "a BAR for another TID must be dispatched to its agreement"]
    pub fn bar(&mut self, request: TidRequest, now: u64, emit: impl FnMut(Event<P>)) -> bool {
        if request.tid != self.agreement.tid() {
            return false;
        }
        self.last_rx = now;
        self.reorder.bar(request.start.sequence(), emit);
        true
    }

    /// Apply the gap timeout under the session owner's serialization.
    pub fn release(&mut self, now: u64, emit: impl FnMut(Event<P>)) {
        self.reorder.release(now, emit);
    }

    /// Apply hardware filtering, not evidence of new receive activity.
    pub fn mark_filtered(
        &mut self,
        start: Sequence,
        received_mpdus: u32,
        bitmap: &[u64],
        now: u64,
        emit: impl FnMut(Event<P>),
    ) {
        self.reorder
            .mark_filtered(start, received_mpdus, bitmap, now, emit);
    }

    /// Consume the session after stopping admission and synchronizing timers.
    #[must_use = "return the empty storage to the owner"]
    pub fn teardown(self, emit: impl FnMut(Event<P>)) -> S {
        self.reorder.teardown(emit)
    }
}
