// SPDX-License-Identifier: GPL-2.0-only
//! Process-context AP transaction over the original RF and MAC owners.
//! The caller serializes the shared registry, RF grant, link and this
//! transaction through each advance. Ingress callbacks queue receipts;
//! they never acquire the process locks or wait for firmware here.

use core::borrow::Borrow;
use kernel::prelude::*;
use wireless_ath12k::{
    ap_control::{self, Step, TemplateSource, Transaction},
    htc_ingress,
    transport::{self, ApPowerStep, RetirementError},
    vdev::{Command, Receipt, Ticket},
    wmi_vdev::{ApEdca, Start, StartProfile},
};
use wireless_cfg80211::{
    dispatch,
    inventory::{Physical, ProfileSource, Registry},
    regulatory::{self as rf, Grant, PolicyProvider},
    runtime::ap::{Binding, StartBinding},
};
use wireless_mac80211::ap::{
    BeaconTemplate,
    lifecycle::{ApLink, Retained, Ticket as SharedTicket},
};

use super::{hif_start::Runtime, htc, monitor_control::now_ms, regulatory_control};

const RESPONSE_MS: u64 = 5_000;
const RETRY_MS: u64 = 10;

/// Heap-backed immutable bytes retained by the shared AP link.
#[derive(Debug)]
pub(crate) struct TemplateBytes {
    head: KVVec<u8>,
    tail: KVVec<u8>,
    wmm: wireless_mac80211::tx_scheduler::Wmm,
}

impl TemplateBytes {
    pub(crate) fn new(frame: BeaconTemplate<'_>) -> Result<Self> {
        Self::copy_with(frame, |_, _| Ok(()))
    }

    /// Edit only an unpublished private copy. The resulting immutable owner
    /// is retained by the original AP lifecycle; active storage is never
    /// exposed for mutation.
    pub(crate) fn copy_with<E: From<Error>>(
        frame: BeaconTemplate<'_>,
        edit: impl FnOnce(&mut [u8], &mut [u8]) -> core::result::Result<(), E>,
    ) -> core::result::Result<Self, E> {
        let mut head = KVVec::new();
        let mut tail = KVVec::new();
        head.extend_from_slice(frame.head(), GFP_KERNEL)
            .map_err(|error| E::from(error.into()))?;
        tail.extend_from_slice(frame.tail(), GFP_KERNEL)
            .map_err(|error| E::from(error.into()))?;
        edit(head.as_mut_slice(), tail.as_mut_slice())?;
        let wmm = BeaconTemplate::new(&head, &tail)
            .and_then(BeaconTemplate::wmm)
            .map_err(|_| E::from(EINVAL))?;
        Ok(Self { head, tail, wmm })
    }
}

impl TemplateBytes {
    pub(crate) const fn wmm(&self) -> wireless_mac80211::tx_scheduler::Wmm {
        self.wmm
    }
}

impl TemplateSource for TemplateBytes {
    fn beacon(&self) -> core::result::Result<BeaconTemplate<'_>, wireless_mac80211::ap::Error> {
        BeaconTemplate::new(&self.head, &self.tail)
    }
}

/// The live authorities borrowed under the owning frontend serialization.
pub(crate) struct Authority<'a, 'i, 'r, I, R> {
    pub registry: &'a mut Registry<'i, I>,
    pub rf: &'a mut rf::Owner<'r, R>,
    pub firmware: &'a regulatory_control::Owner,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Progress {
    Again,
    Wait { retry_ms: u64 },
    Response { deadline_ms: u64 },
    // Before VDEV_DOWN: retire original host peer and key producers.
    Drain,
    Complete,
}

pub(crate) enum Failure {
    Kernel(Error),
    State(ap_control::Error),
    Dispatch(dispatch::Error),
    Prepare(htc::PrepareError),
    Publish(htc::PublishError),
    Ingress(htc_ingress::Error),
    Retirement(transport::Error),
    Timeout(Ticket),
}

impl core::fmt::Debug for Failure {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Kernel(error) => formatter.debug_tuple("Kernel").field(error).finish(),
            Self::State(error) => formatter.debug_tuple("State").field(error).finish(),
            Self::Dispatch(error) => formatter.debug_tuple("Dispatch").field(error).finish(),
            Self::Prepare(error) => formatter.debug_tuple("Prepare").field(error).finish(),
            Self::Publish(error) => formatter.debug_tuple("Publish").field(error).finish(),
            Self::Ingress(error) => formatter.debug_tuple("Ingress").field(error).finish(),
            Self::Retirement(error) => formatter.debug_tuple("Retirement").field(error).finish(),
            Self::Timeout(error) => formatter.debug_tuple("Timeout").field(error).finish(),
        }
    }
}

fn retry() -> Progress {
    Progress::Wait {
        retry_ms: now_ms().saturating_add(RETRY_MS),
    }
}

#[derive(Clone, Copy)]
struct Qualified {
    profile: StartProfile,
    wmm: Option<ApEdca>,
}

#[derive(Clone, Copy)]
enum WmmSetup {
    Idle,
    Mapped(ApEdca),
    Published(ApEdca),
}

/// Retain until shared operation completion or fenced group recovery.
#[must_use = "retain through the original AP transaction"]
pub(crate) struct Owner {
    binding: Binding,
    start: Option<StartBinding>,
    physical: Physical,
    provision: super::data_vdev::Binding,
    self_peer: super::data_peer::ApSelf,
    transaction: Transaction,
    mapped: Option<htc::Pending>,
    unmapped: Option<RetirementError>,
    profile: Option<StartProfile>,
    power_next: Option<ApPowerStep>,
    power_profile: Option<StartProfile>,
    wmm: WmmSetup,
    deadline: Option<u64>,
}

impl Owner {
    // Keep the transaction owner allocation in its own bounded call
    // frame. Initialize the large retained owner directly on the heap,
    // rather than copying a full stack temporary into its allocation.
    #[inline(never)]
    pub(crate) fn new<C, T>(
        binding: Binding,
        provision: super::data_vdev::Binding,
        self_peer: super::data_peer::ApSelf,
        link: &ApLink<C, T>,
        ticket: SharedTicket,
        start: Option<StartBinding>,
    ) -> core::result::Result<KBox<Self>, Failure> {
        if (ticket.operation() == wireless_mac80211::ap::lifecycle::Operation::Start)
            != start.is_some()
            || start.is_some_and(|start| start.binding() != binding || start.ticket() != ticket)
            || binding.native() != link.identity()
            || binding.inventory() != provision.link()
            || !self_peer.matches(provision)
            || provision.role() != wireless_cfg80211::inventory::capability::Role::Ap
        {
            return Err(Failure::State(ap_control::Error::Stale));
        }
        let transaction =
            Transaction::new(provision.target(), link, ticket).map_err(Failure::State)?;
        KBox::new_uninit(GFP_KERNEL)
            .map_err(|error| Failure::Kernel(error.into()))?
            .write_init(try_init!(Self {
                binding,
                start,
                physical: provision.physical(),
                provision,
                self_peer,
                transaction,
                mapped: None,
                unmapped: None,
                profile: None,
                power_next: Some(ApPowerStep::TxChains),
                power_profile: None,
                wmm: WmmSetup::Idle,
                deadline: None,
            } ? Failure))
    }

    fn check_boot<P: htc::Protocol>(
        &self,
        runtime: &Runtime<'_, P>,
    ) -> core::result::Result<(), Failure> {
        if runtime.controller.boot() != self.transaction.target().radio.boot {
            return Err(Failure::Kernel(EINVAL));
        }
        Ok(())
    }

    #[inline(never)]
    fn qualify<P: htc::Protocol, I: ProfileSource, R: PolicyProvider, C: Borrow<Grant>, T>(
        &self,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        link: &ApLink<C, T>,
    ) -> core::result::Result<Option<Qualified>, Failure> {
        if !matches!(
            self.transaction.step(),
            Step::Start | Step::Beacon | Step::Up | Step::HeBlockAck
        ) && !(self.transaction.step() == Step::Complete
            && self.transaction.operation() != wireless_mac80211::ap::lifecycle::Operation::Stop)
        {
            return Ok(None);
        }
        if runtime
            .controller
            .radio_ready()
            .map_err(Failure::Ingress)?
            .map(|ready| ready.radio())
            != Some(self.transaction.target().radio)
        {
            return Err(Failure::Kernel(EINVAL));
        }
        self.provision
            .configured(runtime, authority.registry)
            .map_err(Failure::Kernel)?;
        self.self_peer.validate(runtime).map_err(Failure::Kernel)?;
        let grant = match self.start {
            Some(start) => start.validate(authority.registry, authority.rf, link, now_ms()),
            None => self
                .binding
                .validate(authority.registry, authority.rf, link, now_ms()),
        }
        .map_err(Failure::Dispatch)?;
        if grant.context.id.radio() != self.physical {
            return Err(Failure::Kernel(EINVAL));
        }
        let wmm = ApEdca::for_admission(&grant.admission, grant.request.phy)
            .map_err(|_| Failure::State(ap_control::Error::Unsupported))?;
        if let WmmSetup::Mapped(expected) | WmmSetup::Published(expected) = self.wmm
            && wmm != Some(expected)
        {
            return Err(Failure::State(ap_control::Error::Stale));
        }
        let profile = authority
            .firmware
            .ap_tuning(runtime, grant)
            .map_err(Failure::Kernel)?
            .profile;
        if self.transaction.step() != Step::Start
            && runtime
                .controller
                .vdev_started(self.transaction.target())
                .map_err(Failure::Prepare)?
                != Some(profile)
        {
            return Err(Failure::Kernel(EINVAL));
        }
        Ok(Some(Qualified { profile, wmm }))
    }

    fn cancel_unmapped<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
    ) -> core::result::Result<(), Failure> {
        if let Some(retirement) = self.unmapped.take() {
            match runtime.controller.cancel_unmapped(retirement.reservation) {
                Ok(_) => {}
                Err(error) => {
                    let reason = error.reason;
                    self.unmapped = Some(error);
                    return Err(Failure::Retirement(reason));
                }
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn advance_power<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
        profile: StartProfile,
    ) -> core::result::Result<Option<Progress>, Failure> {
        if self
            .power_profile
            .is_some_and(|expected| expected != profile)
        {
            return Err(Failure::Kernel(EINVAL));
        }
        let Some(step) = self.power_next else {
            return Ok(None);
        };
        // The already qualified board profile determines the supported PDEV
        // sequence; an unsupported band must fail before any VDEV start.
        if let Some(pending) = self.mapped.as_mut() {
            if !runtime
                .controller
                .publish(runtime.hif, pending)
                .map_err(Failure::Publish)?
            {
                return Ok(Some(retry()));
            }
            // These are ordered CE publications. SET_PARAM has no reply;
            // retain the independent VDEV/regulatory profile checks.
            self.mapped = None;
            self.power_next = step.next();
            return Ok(Some(Progress::Again));
        }
        let pending = runtime
            .controller
            .prepare_ap_power(self.transaction.target(), profile, step);
        let progress = self.retain_setup(pending)?;
        if self.mapped.is_some() {
            self.power_profile = Some(profile);
        }
        Ok(Some(progress))
    }

    #[inline(never)]
    fn advance_wmm<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
        edca: ApEdca,
    ) -> core::result::Result<Option<Progress>, Failure> {
        match self.wmm {
            WmmSetup::Idle => {
                if self.mapped.is_some() {
                    return Err(Failure::State(ap_control::Error::Stale));
                }
                let pending = runtime
                    .controller
                    .prepare_ap_wmm(self.transaction.target(), edca);
                let progress = self.retain_setup(pending)?;
                if self.mapped.is_some() {
                    self.wmm = WmmSetup::Mapped(edca);
                }
                Ok(Some(progress))
            }
            WmmSetup::Mapped(_) => {
                let pending = self.mapped.as_mut().ok_or(Failure::Kernel(EINVAL))?;
                if pending.ticket().is_some() {
                    return Err(Failure::State(ap_control::Error::Stale));
                }
                if !runtime
                    .controller
                    .publish(runtime.hif, pending)
                    .map_err(Failure::Publish)?
                {
                    return Ok(Some(retry()));
                }
                // Firmware has no WMM reply. Publish before preparing START
                // on the same WMI endpoint and keep the live grant checks.
                self.mapped = None;
                self.wmm = WmmSetup::Published(edca);
                Ok(Some(Progress::Again))
            }
            WmmSetup::Published(_) => Ok(None),
        }
    }

    fn retain_setup(
        &mut self,
        pending: core::result::Result<htc::Pending, htc::PrepareError>,
    ) -> core::result::Result<Progress, Failure> {
        match pending {
            Ok(pending) => {
                self.mapped = Some(pending);
                Ok(Progress::Again)
            }
            Err(htc::PrepareError::Mapping {
                reason, retirement, ..
            }) => {
                self.unmapped = retirement;
                Err(Failure::Kernel(reason))
            }
            Err(htc::PrepareError::Ingress(htc_ingress::Error::Transport(
                transport::Error::NoCredits { .. },
            ))) => Ok(retry()),
            Err(error) => Err(Failure::Prepare(error)),
        }
    }

    #[inline(never)]
    fn prepare<P: htc::Protocol, C, T: TemplateSource>(
        &mut self,
        runtime: &Runtime<'_, P>,
        link: &ApLink<C, T>,
        mut start: Option<Start<'_>>,
        tim: &[u8],
        scratch: &mut [u8],
        profile: Option<StartProfile>,
    ) -> core::result::Result<Progress, Failure> {
        if self.transaction.step() == Step::Start {
            let start = start.as_mut().ok_or(Failure::Kernel(EINVAL))?;
            let profile = profile.ok_or(Failure::Kernel(EINVAL))?;
            let ready = runtime
                .controller
                .radio_ready()
                .map_err(Failure::Ingress)?
                .ok_or(Failure::Kernel(EINVAL))?;
            self.transaction
                .configure_native_start(&ready, profile)
                .map_err(Failure::State)?;
            start.channel = profile.channel;
            start.streams = profile.streams;
            start.he_ops = profile.he_ops;
            start.cac_duration_ms = profile.cac_duration_ms;
            start.regdomain = profile.regdomain;
            start.punct_bitmap = profile.punct_bitmap;
            if start.mbssid.flags != 1 || start.mbssid.transmitting_vdev != 0 {
                return Err(Failure::State(ap_control::Error::Unsupported));
            }
        }
        let command = self
            .transaction
            .command(link, start, tim)
            .map_err(Failure::State)?;
        let result = match command {
            Command::Beacon(template) => runtime.controller.prepare_beacon(template, scratch),
            other => runtime.controller.prepare_vdev(other),
        };
        match result {
            Ok(pending) => {
                self.mapped = Some(pending);
                self.profile = profile;
                let Some(htc::Ticket::Vdev(ticket)) =
                    self.mapped.as_ref().and_then(htc::Pending::ticket)
                else {
                    return Err(Failure::Kernel(EINVAL));
                };
                self.transaction.prepared(ticket).map_err(Failure::State)?;
                Ok(Progress::Again)
            }
            Err(htc::PrepareError::Mapping {
                reason, retirement, ..
            }) => {
                self.unmapped = retirement;
                Err(Failure::Kernel(reason))
            }
            Err(htc::PrepareError::Ingress(htc_ingress::Error::Transport(
                transport::Error::NoCredits { .. }
                | transport::Error::DependentPeers
                | transport::Error::ManagementTx(wireless_ath12k::mgmt_tx::Error::PendingVif)
                | transport::Error::Vdev(wireless_ath12k::vdev::Error::Busy),
            ))) => Ok(retry()),
            Err(error) => Err(Failure::Prepare(error)),
        }
    }

    fn publish<P: htc::Protocol, C, T>(
        &mut self,
        runtime: &Runtime<'_, P>,
        link: &mut ApLink<C, T>,
        profile: Option<StartProfile>,
    ) -> core::result::Result<Progress, Failure> {
        if profile != self.profile {
            return Err(Failure::Kernel(EINVAL));
        }
        let pending = self.mapped.as_mut().ok_or(Failure::Kernel(EINVAL))?;
        let Some(htc::Ticket::Vdev(ticket)) = pending.ticket() else {
            return Err(Failure::Kernel(EINVAL));
        };
        if !runtime
            .controller
            .publish(runtime.hif, pending)
            .map_err(Failure::Publish)?
        {
            return Ok(retry());
        }
        // The serialized shared ticket and original reservation cannot
        // change across the doorbell. A failure here requires recovery.
        self.transaction
            .published(link, ticket)
            .map_err(Failure::State)?;
        self.mapped = None;
        self.deadline = self
            .transaction
            .awaiting()
            .map(|_| now_ms().saturating_add(RESPONSE_MS));
        Ok(Progress::Again)
    }

    /// Drive exactly one dependent operation without waiting under a lock.
    /// All RF-producing steps revalidate the original grant and programmed
    /// firmware profile, including when a mapped command is retried.
    pub(crate) fn advance<
        P: htc::Protocol,
        I: ProfileSource,
        R: PolicyProvider,
        C: Borrow<Grant>,
        T: TemplateSource,
    >(
        &mut self,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        link: &mut ApLink<C, T>,
        start: Option<Start<'_>>,
        tim: &[u8],
        scratch: &mut [u8],
    ) -> core::result::Result<Progress, Failure> {
        self.check_boot(runtime)?;
        self.transaction.validate(link).map_err(Failure::State)?;
        if self.unmapped.is_some() {
            self.cancel_unmapped(runtime)?;
            return Ok(Progress::Again);
        }
        if let Some(ticket) = self.transaction.awaiting() {
            let deadline = self.deadline.ok_or(Failure::Kernel(EINVAL))?;
            if now_ms() < deadline {
                return Ok(Progress::Response {
                    deadline_ms: deadline,
                });
            }
            if runtime
                .controller
                .vdev_timeout_if_pending(ticket)
                .map_err(Failure::Ingress)?
            {
                return Err(Failure::Timeout(ticket));
            }
            // Ingress won the race. Only its queued exact receipt can
            // progress the transaction; the frontend must never lose it.
            return Ok(retry());
        }
        match self.transaction.step() {
            Step::Drain => return Ok(Progress::Drain),
            Step::Complete => return Ok(Progress::Complete),
            Step::Faulted => return Err(Failure::State(ap_control::Error::Firmware)),
            _ => {}
        }
        let qualified = self.qualify(runtime, authority, link)?;
        if self.transaction.step() == Step::Start {
            let Qualified { profile, wmm } = qualified.ok_or(Failure::Kernel(EINVAL))?;
            if let Some(progress) = self.advance_power(runtime, profile)? {
                return Ok(progress);
            }
            if let Some(edca) = wmm
                && let Some(progress) = self.advance_wmm(runtime, edca)?
            {
                return Ok(progress);
            }
        }
        let profile = qualified.map(|qualified| qualified.profile);
        if self.mapped.is_some() {
            self.publish(runtime, link, profile)
        } else {
            self.prepare(runtime, link, start, tim, scratch, profile)
        }
    }

    /// Deliver the original ordered receipt from process-context ingress.
    pub(crate) fn receive(&mut self, receipt: Receipt) -> core::result::Result<(), Failure> {
        self.transaction.receive(receipt).map_err(Failure::State)?;
        self.deadline = None;
        Ok(())
    }

    /// # Safety
    /// All original remote peer, key, packet and host beacon consumers are
    /// stopped and drained before publishing VDEV_DOWN.
    pub(crate) unsafe fn drained(&mut self) -> core::result::Result<(), Failure> {
        self.transaction.drained().map_err(Failure::State)
    }

    pub(crate) fn complete<
        P: htc::Protocol,
        I: ProfileSource,
        R: PolicyProvider,
        C: Borrow<Grant>,
        T,
    >(
        &self,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        link: &mut ApLink<C, T>,
    ) -> core::result::Result<Retained<C, T>, Failure> {
        self.check_boot(runtime)?;
        if self.transaction.step() != Step::Complete {
            return Err(Failure::State(ap_control::Error::Busy));
        }
        self.qualify(runtime, authority, link)?;
        // The firmware START receipt, beacon publication and VDEV_UP have
        // all joined. Commit discovery and the original shared AP data
        // gate together under the same Core transaction.
        let ticket = self
            .transaction
            .completion_ticket(link)
            .map_err(Failure::State)?;
        if ticket.operation() == wireless_mac80211::ap::lifecycle::Operation::Stop {
            return self
                .binding
                .complete_stop(authority.registry, link, ticket)
                .map_err(Failure::Dispatch);
        }
        if let Some(start) = self.start {
            return start
                .complete(authority.registry, authority.rf, link, now_ms())
                .map_err(Failure::Dispatch);
        }
        self.transaction.complete(link).map_err(Failure::State)
    }

    /// Cancel retained unpublished work. Stop teardown or published hardware
    /// work faults the shared operation and retains its owners;
    /// the frontend must schedule whole-group recovery.
    pub(crate) fn abort<P: htc::Protocol, I: ProfileSource, C, T>(
        &mut self,
        runtime: &Runtime<'_, P>,
        registry: &mut Registry<'_, I>,
        link: &mut ApLink<C, T>,
    ) -> core::result::Result<Retained<C, T>, Failure> {
        self.check_boot(runtime)?;
        self.cancel_unmapped(runtime)?;
        if let Some(pending) = self.mapped.as_mut() {
            let ticket = match pending.ticket() {
                Some(htc::Ticket::Vdev(ticket)) => Some(ticket),
                None if matches!(self.wmm, WmmSetup::Mapped(_))
                    || (self.power_profile.is_some() && self.power_next.is_some()) =>
                {
                    None
                }
                _ => return Err(Failure::Kernel(EINVAL)),
            };
            runtime
                .controller
                .cancel(pending)
                .map_err(Failure::Publish)?;
            if let Some(ticket) = ticket {
                self.transaction.cancelled(ticket).map_err(Failure::State)?;
            }
            self.mapped = None;
        }
        self.transaction.validate(link).map_err(Failure::State)?;
        if let Some(start) = self.start
            && link.pending_operation() == Some((start.ticket(), false))
        {
            start.rollback(registry, link).map_err(Failure::Dispatch)?;
        }
        // Published failures retain the staged inventory until group
        // closure and real physical recovery.
        self.transaction.fail(link).map_err(Failure::State)
    }
}
