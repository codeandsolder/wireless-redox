// SPDX-License-Identifier: GPL-2.0-only
//! Process-context data VDEV provision and retirement for the shared stack.
//!
//! The frontend serializes the original inventory link, channel, peer and
//! packet owners. No step waits for CE or firmware while holding a lock.

use kernel::prelude::*;
use wireless_ath12k::{
    data_vdev::{Action, Config, Session},
    transport::{self, RetirementError, VifTarget},
    vdev::{Operation, Ticket},
    wmi_vdev::{DataFormat, Kind},
};
use wireless_cfg80211::inventory::{
    Activation, LinkId, LinkNumber, Namespace, Physical, ProfileSource, Registry, Selector,
    capability::Role,
};

use super::{hif_start::Runtime, htc, monitor_control::now_ms};

const RESPONSE_MS: u64 = 5_000;
const RETRY_MS: u64 = 10;

/// Shared inventory identity bound to one original physical VDEV.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Binding {
    namespace: Namespace,
    activation: Activation,
    link: LinkId,
    physical: Physical,
    target: VifTarget,
    config: Config,
    role: Role,
    address: [u8; 6],
}

impl Binding {
    pub(crate) const fn activation(self) -> Activation {
        self.activation
    }

    pub(crate) const fn target(self) -> VifTarget {
        self.target
    }

    pub(crate) const fn link(self) -> LinkId {
        self.link
    }

    pub(crate) const fn address(self) -> [u8; 6] {
        self.address
    }

    pub(crate) const fn role(self) -> Role {
        self.role
    }

    pub(crate) const fn physical(self) -> Physical {
        self.physical
    }

    pub(crate) fn validate<P: ProfileSource>(&self, registry: &Registry<'_, P>) -> Result {
        let interface = self.activation.interface();
        let view = registry
            .resolve(
                self.namespace,
                Selector {
                    wdev: Some(interface.wire().get()),
                    ..Selector::default()
                },
            )
            .map_err(|_| ENODEV)?;
        let link = registry.live_link(self.link).map_err(|_| ENODEV)?;
        if view.id != interface
            || view.spec.role != self.role
            || registry.running(interface).map_err(|_| ENODEV)? != self.activation
            || self.link.interface() != interface
            || link.radio != self.physical
            || link.address != self.address
        {
            return Err(EINVAL);
        }
        Ok(())
    }

    /// Check the exact published creation and framing, not a local intent.
    pub(crate) fn configured<P: htc::Protocol, I: ProfileSource>(
        &self,
        runtime: &Runtime<'_, P>,
        registry: &Registry<'_, I>,
    ) -> Result {
        self.validate(registry)?;
        let snapshot = runtime
            .controller
            .vdev_snapshot(self.target)
            .map_err(|_| EIO)?;
        if snapshot.target != self.target || !self.config.matches(&snapshot) {
            return Err(EBUSY);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Progress {
    Again,
    Wait { retry_ms: u64 },
    Response { deadline_ms: u64 },
    Configured,
    Stop,
    Drain,
    Retire,
    Retired,
}

fn retry() -> Progress {
    Progress::Wait {
        retry_ms: now_ms().saturating_add(RETRY_MS),
    }
}

#[must_use = "retain through original VDEV retirement or fenced recovery"]
pub(crate) struct Owner {
    binding: Binding,
    session: Session,
    mapped: Option<htc::Pending>,
    unmapped: Option<RetirementError>,
    awaiting: Option<(Ticket, u64)>,
    drained: bool,
    retired: bool,
}

impl Owner {
    /// Reserve a VDEV for a published shared single-link AP/STA interface.
    /// The caller maps the shared physical radio to this original HIF and
    /// keeps the inventory serialized through creation and publication.
    #[inline(never)]
    pub(crate) fn reserve<P: htc::Protocol, I: ProfileSource>(
        runtime: &Runtime<'_, P>,
        registry: &Registry<'_, I>,
        namespace: Namespace,
        activation: Activation,
        link: LinkId,
        physical: Physical,
        tx: DataFormat,
        rts_threshold: u32,
    ) -> Result<KBox<Self>> {
        let interface = activation.interface();
        let view = registry
            .resolve(
                namespace,
                Selector {
                    wdev: Some(interface.wire().get()),
                    ..Selector::default()
                },
            )
            .map_err(|_| ENODEV)?;
        let spec = registry.live_link(link).map_err(|_| ENODEV)?;
        if view.id != interface
            || registry.running(interface).map_err(|_| ENODEV)? != activation
            || link.interface() != interface
            || link.number() != LinkNumber::Legacy
            || spec.radio != physical
        {
            return Err(EINVAL);
        }
        let kind = match view.spec.role {
            Role::Ap => Kind::Ap,
            Role::Station => Kind::Station,
            _ => return Err(ENOTSUPP),
        };
        let ready = runtime
            .controller
            .radio_ready()
            .map_err(|_| EIO)?
            .ok_or(ENODEV)?;
        let config =
            Config::new(ready.plan(), kind, spec.address, tx, rts_threshold).map_err(|_| EINVAL)?;
        let storage = KBox::new_uninit(GFP_KERNEL)?;
        let target = runtime.controller.allocate_vdev().map_err(|_| EIO)?;
        // Allocation uses the same immutable acknowledged boot/radio plan.
        // On inconsistency the entire boot must be recovered, not reused.
        let session = Session::new(target, config).map_err(|_| EIO)?;
        Ok(storage.write(Self {
            binding: Binding {
                namespace,
                activation,
                link,
                physical,
                target,
                config,
                role: view.spec.role,
                address: spec.address,
            },
            session,
            mapped: None,
            unmapped: None,
            awaiting: None,
            drained: false,
            retired: false,
        }))
    }

    pub(crate) const fn binding(&self) -> Binding {
        self.binding
    }

    /// Close shared admission first, then cancel/retire this physical owner.
    pub(crate) const fn close(&mut self) {
        self.session.close();
    }

    fn check_boot<P: htc::Protocol>(&self, runtime: &Runtime<'_, P>) -> Result {
        if runtime.controller.boot() != self.session.target().radio.boot {
            return Err(EINVAL);
        }
        Ok(())
    }

    fn cancel_unmapped<P: htc::Protocol>(&mut self, runtime: &Runtime<'_, P>) -> Result {
        if let Some(retirement) = self.unmapped.take()
            && let Err(failed) = runtime.controller.cancel_unmapped(retirement.reservation)
        {
            self.unmapped = Some(failed);
            return Err(EIO);
        }
        Ok(())
    }

    fn publish<P: htc::Protocol>(&mut self, runtime: &Runtime<'_, P>) -> Result<Progress> {
        let mapped = self.mapped.as_mut().ok_or(EINVAL)?;
        let Some(htc::Ticket::Vdev(ticket)) = mapped.ticket() else {
            return Err(EINVAL);
        };
        let deletion = ticket.operation() == Operation::Delete;
        if self.session.closing() && !deletion {
            runtime.controller.cancel(mapped).map_err(|_| EIO)?;
            self.mapped = None;
            return Ok(Progress::Again);
        }
        if !runtime
            .controller
            .publish(runtime.hif, mapped)
            .map_err(|_| EIO)?
        {
            return Ok(retry());
        }
        self.mapped = None;
        self.awaiting = deletion.then(|| (ticket, now_ms().saturating_add(RESPONSE_MS)));
        Ok(Progress::Again)
    }

    pub(crate) fn advance<P: htc::Protocol, I: ProfileSource>(
        &mut self,
        runtime: &Runtime<'_, P>,
        registry: &Registry<'_, I>,
    ) -> Result<Progress> {
        self.check_boot(runtime)?;
        if self.retired {
            return Ok(Progress::Retired);
        }
        if !self.session.closing() {
            self.binding.validate(registry)?;
        }
        if self.unmapped.is_some() {
            self.cancel_unmapped(runtime)?;
            return Ok(Progress::Again);
        }
        if self.mapped.is_some() {
            return self.publish(runtime);
        }
        self.advance_session(runtime)
    }

    // A mapped command can enter synchronous CE validation. It no longer
    // needs the snapshot and preparation scratch from the previous step.
    #[inline(never)]
    fn advance_session<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
    ) -> Result<Progress> {
        let snapshot = runtime
            .controller
            .vdev_snapshot(self.session.target())
            .map_err(|_| EIO)?;
        if let Some((ticket, deadline_ms)) = self.awaiting {
            if snapshot.awaiting == Some(ticket) {
                if now_ms() < deadline_ms {
                    return Ok(Progress::Response { deadline_ms });
                }
                if runtime
                    .controller
                    .vdev_timeout_if_pending(ticket)
                    .map_err(|_| EIO)?
                {
                    return Err(ETIMEDOUT);
                }
                return Ok(Progress::Again);
            }
            self.awaiting = None;
        }
        match self
            .session
            .next(&snapshot, self.drained)
            .map_err(|_| EIO)?
        {
            Action::Wait => Ok(retry()),
            Action::Configured => Ok(Progress::Configured),
            Action::Stop => Ok(Progress::Stop),
            Action::Drain => Ok(Progress::Drain),
            Action::Retire => Ok(Progress::Retire),
            Action::Command(command) => match runtime.controller.prepare_vdev(command) {
                Ok(pending) => {
                    self.mapped = Some(pending);
                    Ok(Progress::Again)
                }
                Err(htc::PrepareError::Mapping {
                    reason, retirement, ..
                }) => {
                    self.unmapped = retirement;
                    Err(reason)
                }
                Err(htc::PrepareError::Ingress(
                    wireless_ath12k::htc_ingress::Error::Transport(
                        transport::Error::NoCredits { .. }
                        | transport::Error::DependentPeers
                        | transport::Error::ManagementTx(wireless_ath12k::mgmt_tx::Error::PendingVif)
                        | transport::Error::Vdev(wireless_ath12k::vdev::Error::Busy),
                    ),
                )) => Ok(retry()),
                Err(_) => Err(EIO),
            },
        }
    }

    /// Acknowledge dependent channel/peer/key/packet drainage before deletion.
    ///
    /// # Safety
    /// Shared admission is closed and all dependent producers have joined.
    /// No new dependent owner may appear after this proof.
    pub(crate) unsafe fn drained<P: htc::Protocol>(&mut self, runtime: &Runtime<'_, P>) -> Result {
        self.check_boot(runtime)?;
        let snapshot = runtime
            .controller
            .vdev_snapshot(self.session.target())
            .map_err(|_| EIO)?;
        if self.mapped.is_some()
            || self.unmapped.is_some()
            || self.awaiting.is_some()
            || self.session.next(&snapshot, false).map_err(|_| EIO)? != Action::Drain
        {
            return Err(EBUSY);
        }
        self.drained = true;
        Ok(())
    }

    /// Release only after terminal firmware state and ordered ingress drainage.
    ///
    /// # Safety
    /// Original DMA, WMI events and deferred readers have all drained.
    pub(crate) unsafe fn release_drained<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
    ) -> Result {
        self.check_boot(runtime)?;
        if self.retired {
            return Ok(());
        }
        let snapshot = runtime
            .controller
            .vdev_snapshot(self.session.target())
            .map_err(|_| EIO)?;
        if self.mapped.is_some()
            || self.unmapped.is_some()
            || self.awaiting.is_some()
            || self
                .session
                .next(&snapshot, self.drained)
                .map_err(|_| EIO)?
                != Action::Retire
        {
            return Err(EBUSY);
        }
        runtime
            .controller
            .release_vdev_drained(self.session.target())
            .map_err(|_| EIO)?;
        self.retired = true;
        Ok(())
    }

    /// Release process ownership only with original fenced group proof.
    pub(crate) fn retire_fenced(
        &mut self,
        proof: &wireless_ath12k::platform_lifecycle::DevicesDrained<'_>,
    ) -> Result {
        if !proof.quiesced().contains(self.session.target().radio.boot) {
            return Err(EINVAL);
        }
        self.mapped = None;
        self.unmapped = None;
        self.awaiting = None;
        self.retired = true;
        Ok(())
    }
}
