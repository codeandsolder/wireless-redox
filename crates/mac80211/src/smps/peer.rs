// SPDX-License-Identifier: GPL-2.0-only
//! Peer TX limits, independent of local physical chain state.
use crate::telemetry::Stamp;

use super::{Capabilities, Error, Identity, Mode, Signal, Smps, Streams, Width};

/// Admitted original peer notification. MLME/PMF and RX ordering are qualified
/// by the caller before submitting this report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerReport {
    /// Exact peer and link incarnation.
    pub identity: Identity,
    /// Strictly increasing original receive serial, not a wire sequence number.
    pub serial: u64,
    /// Original receive timestamp.
    pub stamp: Stamp,
    /// Admitted notification.
    pub signal: Signal,
}

/// Current limit for a specific PPDU; not a TX or RF grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxLimit {
    /// Exact peer/link owner.
    pub identity: Identity,
    /// Peer mode revision.
    pub revision: u64,
    /// PPDU width qualified by the caller.
    pub width: Width,
    /// Maximum local TX NSS to this peer.
    pub nss: Streams,
    /// LDPC is not prohibited by the peer mode.
    pub ldpc_allowed: bool,
    /// HE trigger and extended-range operation limits, when negotiated.
    pub he: Option<HeLimit>,
}

/// Independent HE transmit and trigger limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeLimit {
    /// Peer transmit NSTS limit for trigger selection.
    pub trigger_nsts: Streams,
    /// UL MU data operation allowed by peer mode.
    pub ul_mu_data: bool,
    /// Non-data UL MU operation allowed by peer mode.
    pub ul_mu_non_data: bool,
    /// Extended-range SU is not prohibited by the peer mode.
    pub er_su_allowed: bool,
}

/// One peer-link's advertised limits. Serialize with actual TX publication.
#[derive(Debug)]
pub struct Peer {
    identity: Identity,
    capabilities: Capabilities,
    mode: Mode,
    revision: u64,
    last: Stamp,
    closed: bool,
}

impl Peer {
    /// Initialize from admitted association capabilities and mode.
    ///
    /// # Errors
    /// Invalid identity or mode.
    pub fn new(
        identity: Identity,
        capabilities: Capabilities,
        mode: Mode,
        now: Stamp,
    ) -> Result<Self, Error> {
        if !identity.valid(true) || !capabilities.supports(mode) {
            return Err(Error::Unsupported);
        }
        Ok(Self {
            identity,
            capabilities,
            mode,
            revision: 0,
            last: now,
            closed: false,
        })
    }

    /// Exact peer and link incarnation.
    #[must_use = "qualify the original notification and TX publication"]
    pub const fn identity(&self) -> Identity {
        self.identity
    }

    /// Accept an ordered notification, returning a one-shot sounding hint.
    ///
    /// # Errors
    /// Closed, foreign, stale, unsupported or clock-invalid report.
    pub fn report(&mut self, report: PeerReport) -> Result<bool, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if report.identity != self.identity {
            return Err(Error::Stale);
        }
        if report.serial <= self.revision {
            return Err(Error::Stale);
        }
        if report.stamp.elapsed_ns(self.last).is_none() {
            return Err(Error::Time);
        }
        let mode = self.capabilities.update(self.mode, report.signal)?;
        self.mode = mode;
        self.revision = report.serial;
        self.last = report.stamp;
        Ok(matches!(report.signal, Signal::He(he) if he.resound))
    }

    /// Derive the current peer limit. Dynamic wake must cover the actual PPDU,
    /// not merely indicate a configured RTS threshold.
    #[must_use = "use the qualified result rather than the unvalidated input"]
    pub fn limit(&self, width: Width, local_tx: Streams, dynamic_wake: bool) -> Option<TxLimit> {
        if self.closed {
            return None;
        }
        let supported = self.capabilities.receive(self.mode, width)?.min(local_tx);
        let nss = if self.mode.smps == Smps::Dynamic && !dynamic_wake {
            Streams::new(1)?
        } else {
            supported
        };
        let he = self.mode.he.and_then(|he| {
            Some(HeLimit {
                trigger_nsts: self.capabilities.transmit(self.mode, width)?,
                ul_mu_data: !he.ul_mu_disable && !he.ul_mu_data_disable,
                ul_mu_non_data: !he.ul_mu_disable,
                er_su_allowed: !he.er_su_disable,
            })
        });
        Some(TxLimit {
            identity: self.identity,
            revision: self.revision,
            width,
            nss,
            ldpc_allowed: !self.mode.no_ldpc,
            he,
        })
    }

    /// Revalidate the exact limit against current peer mode and actual
    /// local TX-chain and dynamic-wake evidence before physical publication.
    #[must_use = "reject an obsolete rate or trigger limit"]
    pub fn current(&self, limit: TxLimit, local_tx: Streams, dynamic_wake: bool) -> bool {
        self.limit(limit.width, local_tx, dynamic_wake) == Some(limit)
    }

    /// Close before retiring the exact peer/link.
    pub const fn close(&mut self) {
        self.closed = true;
    }
}
