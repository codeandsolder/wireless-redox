// SPDX-License-Identifier: GPL-2.0-only
//! The original HIF's coherent UMAC recovery mailbox and command lane.
//! Private registration can roll back. After arming, the original mailbox
//! and notification survive every uncertain publication until GroupDrained.

use super::{Failure, Owner, Stage, htc, service::Hif};
use crate::{wave7_umac_mailbox as mailbox, wlfw_group::Kick};
use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::{
    data_vdev,
    htt::umac_recovery::{Setup, Start},
    platform_lifecycle::GroupDrained,
    transport::{RetirementError, VifTarget},
    vdev, wmi_vdev,
};

type Outcome<T> = core::result::Result<T, Failure>;

enum Mailbox {
    Private(mailbox::Registered),
    Armed(mailbox::Armed),
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Command {
    Setup(Setup),
    Start(Start),
}

impl Command {
    fn prepare<P: htc::Protocol>(
        self,
        controller: &htc::Controller<P>,
    ) -> core::result::Result<Option<htc::Pending>, htc::PrepareError> {
        match self {
            Self::Setup(setup) => controller.prepare_umac_recovery_setup(setup),
            Self::Start(start) => controller.prepare_umac_recovery_start(start),
        }
    }

    fn published<P: htc::Protocol>(self, controller: &htc::Controller<P>) -> Outcome<bool> {
        match self {
            Self::Setup(setup) => {
                match controller
                    .published_umac_recovery_setup()
                    .map_err(Failure::Ingress)?
                {
                    Some(current) if current == setup => Ok(true),
                    Some(_) => Err(EINVAL.into()),
                    None => Ok(false),
                }
            }
            Self::Start(start) => {
                match controller
                    .published_umac_recovery_start()
                    .map_err(Failure::Ingress)?
                {
                    Some(current) if current == start => Ok(true),
                    Some(current) if current.serial() >= start.serial() => Err(EINVAL.into()),
                    _ => Ok(false),
                }
            }
        }
    }
}

struct Pending {
    command: Command,
    frame: htc::Pending,
}

/// Exactly one original HIF member's mailbox, IRQ and unpublished command.
/// An ambiguous mapping or doorbell retains the original owner for retirement.
pub(super) struct Member {
    mailbox: Option<Mailbox>,
    pending: Option<Pending>,
    unmapped: Option<RetirementError>,
    test_pending: Option<htc::Pending>,
    test_target: Option<VifTarget>,
    test_created: bool,
    test_published: bool,
}

impl Member {
    fn new(private: mailbox::Registered) -> Result<KBox<Self>> {
        Ok(KBox::new(
            Self {
                mailbox: Some(Mailbox::Private(private)),
                pending: None,
                unmapped: None,
                test_pending: None,
                test_target: None,
                test_created: false,
                test_published: false,
            },
            GFP_KERNEL,
        )?)
    }

    fn private(&self) -> bool {
        matches!(self.mailbox, Some(Mailbox::Private(_)))
    }

    fn armed(&mut self) -> Result<&mut mailbox::Armed> {
        match self.mailbox.as_mut() {
            Some(Mailbox::Armed(armed)) => Ok(armed),
            _ => Err(EBUSY),
        }
    }

    /// # Safety
    /// The original pair owner installed its process consumer, qualified
    /// the physical source and established the original PCIe root is powered.
    unsafe fn activate<P: htc::Protocol>(&mut self, controller: &htc::Controller<P>) -> Result {
        let Some(Mailbox::Private(private)) = self.mailbox.as_ref() else {
            return Err(EBUSY);
        };
        controller.attach_recovery_wake(private.wake())?;
        let Some(Mailbox::Private(private)) = self.mailbox.take() else {
            return Err(EINVAL);
        };
        self.mailbox = Some(Mailbox::Armed(private.arm()));
        // SAFETY: inherited original group route/consumer contract.
        unsafe { self.armed()?.start_notification() }
    }

    #[inline(never)]
    fn publish<P: htc::Protocol>(
        &mut self,
        controller: &htc::Controller<P>,
        hif: &Hif<htc::Controller<P>>,
        command: Command,
    ) -> Outcome<bool> {
        if self.unmapped.is_some() {
            return Err(EIO.into());
        }
        if command.published(controller)? {
            if self.pending.is_some() {
                return Err(EINVAL.into());
            }
            return Ok(true);
        }
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.command != command)
        {
            return Err(EBUSY.into());
        }
        if self.pending.is_none() {
            let frame = match command.prepare(controller) {
                Ok(Some(frame)) => frame,
                Ok(None) => return Ok(false),
                Err(htc::PrepareError::Mapping {
                    reason,
                    retirement: Some(retirement),
                    ..
                }) => {
                    self.unmapped = Some(retirement);
                    return Err(reason.into());
                }
                Err(error) => return Err(Failure::Prepare(error)),
            };
            self.pending = Some(Pending { command, frame });
        }
        let pending = self.pending.as_mut().ok_or(EINVAL)?;
        if !controller
            .publish(hif, &mut pending.frame)
            .map_err(Failure::Publish)?
        {
            // The ring did not transfer this mapping/reservation. Resume
            // this exact frame on an actual CE reclamation or credit wake.
            return Ok(false);
        }
        drop(self.pending.take());
        if !command.published(controller)? {
            return Err(EIO.into());
        }
        Ok(true)
    }

    // The discovery image advertises no interface modes. Reserve one
    // original firmware ID for this boot and issue CREATE only. No channel,
    // START, UP, peer, beacon or RF permission belongs to this trial.
    #[inline(never)]
    fn prepare_test_create<P: htc::Protocol>(
        controller: &htc::Controller<P>,
        target: VifTarget,
    ) -> Outcome<core::result::Result<Option<htc::Pending>, htc::PrepareError>> {
        let ready = controller
            .radio_ready()
            .map_err(Failure::Ingress)?
            .ok_or(ENODEV)?;
        let plan = ready.plan();
        let config = data_vdev::Config::new(
            plan,
            wmi_vdev::Kind::Ap,
            ready.mac(),
            plan.resources().decap().into(),
            u32::MAX,
        )
        .map_err(|_| EINVAL)?;
        let session = data_vdev::Session::new(target, config).map_err(|_| EINVAL)?;
        let snapshot = controller.vdev_snapshot(target).map_err(Failure::Prepare)?;
        let data_vdev::Action::Command(command @ vdev::Command::Create(_)) =
            session.next(&snapshot, false).map_err(|_| EINVAL)?
        else {
            return Err(EINVAL.into());
        };
        Ok(controller.prepare_vdev(command).map(Some))
    }

    #[inline(never)]
    fn trigger_test<P: htc::Protocol>(
        &mut self,
        controller: &htc::Controller<P>,
        hif: &Hif<htc::Controller<P>>,
    ) -> Outcome<()> {
        if self.test_published {
            return Ok(());
        }
        if self.unmapped.is_some() || self.pending.is_some() {
            return Err(EBUSY.into());
        }
        let target = match self.test_target {
            Some(target) => target,
            None => {
                let target = controller.allocate_vdev().map_err(Failure::Prepare)?;
                self.test_target = Some(target);
                target
            }
        };
        // At most two publications. Each blocked CE transfer retains the
        // exact mapping and resumes at its original stage on the next wake.
        loop {
            if self.test_pending.is_none() {
                let prepared = if self.test_created {
                    controller.prepare_umac_recovery_test(target)
                } else {
                    Self::prepare_test_create(controller, target)?
                };
                match prepared {
                    Ok(Some(frame)) => self.test_pending = Some(frame),
                    Ok(None) => return Ok(()),
                    Err(htc::PrepareError::Mapping {
                        reason,
                        retirement: Some(retirement),
                        ..
                    }) => {
                        self.unmapped = Some(retirement);
                        return Err(reason.into());
                    }
                    Err(error) => return Err(Failure::Prepare(error)),
                }
            }
            if !controller
                .publish(hif, self.test_pending.as_mut().ok_or(EINVAL)?)
                .map_err(Failure::Publish)?
            {
                return Ok(());
            }
            drop(self.test_pending.take());
            if self.test_created {
                self.test_published = true;
                pr_info!(
                    "Wave7 live UMAC qualification: original QCN6432 reset request published\n"
                );
                return Ok(());
            }
            self.test_created = true;
            pr_info!(
                "Wave7 live UMAC qualification: off-air CREATE published vdev={}\n",
                target.vdev
            );
        }
    }

    pub(super) fn close(&mut self) {
        if let Ok(armed) = self.armed() {
            armed.close();
        }
    }

    pub(super) fn join(&mut self) -> Result {
        if let Ok(armed) = self.armed() {
            armed.join()?;
        }
        Ok(())
    }

    /// Only after original CE/device DMA fencing. Even a failed
    /// cancellation belongs to the dead transport, never a successor.
    pub(super) fn drain<P: htc::Protocol>(&mut self, controller: &htc::Controller<P>) {
        if let Some(pending) = &mut self.pending
            && pending.frame.pending()
        {
            let _ = controller.cancel(&mut pending.frame);
        }
        drop(self.pending.take());
        if let Some(pending) = &mut self.test_pending
            && pending.pending()
        {
            let _ = controller.cancel(pending);
        }
        drop(self.test_pending.take());
        if let Some(retirement) = self.unmapped.take()
            && let Err(retirement) = controller.cancel_unmapped(retirement.reservation)
        {
            self.unmapped = Some(retirement);
        }
    }

    pub(super) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if self.pending.is_some() || self.test_pending.is_some() {
            return Err(EBUSY);
        }
        if let Some(Mailbox::Armed(armed)) = self.mailbox.take()
            && let Err(armed) = armed.release(proof)
        {
            self.mailbox = Some(Mailbox::Armed(armed));
            return Err(EBUSY);
        }
        drop(self.unmapped.take());
        Ok(())
    }
}

impl<P: htc::Protocol> Owner<P> {
    /// Preflight the original live HIF and retain a private, initially
    /// masked registration. Absence of the firmware service is explicit.
    /// The pair coordinator must preflight both members before activation.
    #[inline(never)]
    pub(crate) fn prepare_recovery(&self, wake: Arc<dyn Kick>) -> Outcome<bool> {
        let mut state = self.0.state.lock();
        if state.stage != Stage::Runtime || state.closed || !state.controller.group_open() {
            return Err(ENODEV.into());
        }
        if state.recovery.is_some() {
            return Err(EBUSY.into());
        }
        if !state
            .controller
            .supports_umac_recovery()
            .map_err(Failure::Ingress)?
        {
            return Ok(false);
        }
        // Both admission and private mailbox installation share the HIF
        // lock with TX-monitor creation. Do not race another DMA owner.
        let dp = state.datapath.as_ref().ok_or(EINVAL)?;
        if dp.tx_monitor.is_some() || dp.runtime.as_ref().ok_or(EINVAL)?.has_ppe() {
            return Err(EBUSY.into());
        }
        let interrupts = state.interrupts.as_ref().ok_or(EINVAL)?;
        let private = self
            .0
            .resources
            .with(|resources| mailbox::Prepared::allocate(resources, interrupts)?.register(wake))?;
        state.recovery = Some(Member::new(private)?);
        Ok(true)
    }

    /// Drop only an original private registration after failed paired
    /// preflight. Exposed owners require the original GroupDrained proof.
    pub(crate) fn discard_private_recovery(&self) -> Result {
        let mut state = self.0.state.lock();
        if !state.recovery.as_ref().is_some_and(|owner| owner.private()) {
            return Err(EBUSY);
        }
        drop(state.recovery.take());
        Ok(())
    }

    /// # Safety
    /// Both original physical routes and their powered sources have been
    /// qualified. The serialized paired process consumer is installed.
    pub(crate) unsafe fn activate_recovery(&self) -> Result {
        let mut state = self.0.state.lock();
        if state.stage != Stage::Runtime || state.closed || !state.controller.group_open() {
            return Err(ENODEV);
        }
        let super::State {
            recovery,
            controller,
            ..
        } = &mut **state;
        // SAFETY: inherited physical route and original pair contract.
        unsafe { recovery.as_mut().ok_or(EINVAL)?.activate(controller) }
    }

    /// Progress the unique setup through original HTC/CE publication.
    /// None means actual resource backpressure, not firmware acceptance.
    #[inline(never)]
    pub(crate) fn publish_recovery_setup(&self) -> Outcome<Option<Setup>> {
        let mut state = self.0.state.lock();
        if state.stage != Stage::Runtime || state.closed || !state.controller.group_open() {
            return Err(ENODEV.into());
        }
        let super::State {
            recovery,
            controller,
            hif,
            ..
        } = &mut **state;
        let owner = recovery.as_mut().ok_or(EINVAL)?;
        let setup = owner.armed()?.setup();
        let command = Command::Setup(setup);
        // No unexpected notification may precede the initial publication.
        if !command.published(controller)? {
            owner.armed()?.setup_for_publish()?;
        }
        let published = owner.publish(controller, hif.as_ref().ok_or(EINVAL)?, command)?;
        Ok(published.then_some(setup))
    }

    /// Publish or continue the exact paired start on its original HIF.
    /// A retained frame cannot be replaced by a newer serial.
    #[inline(never)]
    pub(crate) fn publish_recovery_start(&self, start: Start) -> Outcome<bool> {
        let mut state = self.0.state.lock();
        if state.stage != Stage::Runtime || state.closed || !state.controller.group_open() {
            return Err(ENODEV.into());
        }
        let super::State {
            recovery,
            controller,
            hif,
            ..
        } = &mut **state;
        let owner = recovery.as_mut().ok_or(EINVAL)?;
        if owner.armed()?.setup() != start.setup()
            || !Command::Setup(start.setup()).published(controller)?
        {
            return Err(EINVAL.into());
        }
        owner.publish(
            controller,
            hif.as_ref().ok_or(EINVAL)?,
            Command::Start(start),
        )
    }

    /// Controlled diagnostic only: the original member retains its mapped
    /// request through CE backpressure and never publishes it twice.
    #[inline(never)]
    pub(crate) fn trigger_recovery_test(&self) -> Outcome<()> {
        let mut state = self.0.state.lock();
        if state.stage != Stage::Runtime || state.closed || !state.controller.group_open() {
            return Err(ENODEV.into());
        }
        let super::State {
            recovery,
            controller,
            hif,
            ..
        } = &mut **state;
        recovery
            .as_mut()
            .ok_or(EINVAL)?
            .trigger_test(controller, hif.as_ref().ok_or(EINVAL)?)
    }

    /// Borrow the exact original live mailbox under the HIF mutex.
    /// Only the serialized paired process consumer may call this, with
    /// no other HIF mutex held. The original source rearm is explicit.
    pub(crate) fn with_recovery_mailbox<R>(
        &self,
        setup: Setup,
        operation: impl FnOnce(&mut mailbox::Armed) -> Result<R>,
    ) -> Result<R> {
        let mut state = self.0.state.lock();
        if state.stage != Stage::Runtime || state.closed || !state.controller.group_open() {
            return Err(ENODEV);
        }
        let super::State {
            recovery,
            controller,
            ..
        } = &mut **state;
        if controller
            .published_umac_recovery_setup()
            .map_err(|_| EIO)?
            != Some(setup)
        {
            return Err(EINVAL);
        }
        let armed = recovery.as_mut().ok_or(EINVAL)?.armed()?;
        if armed.setup() != setup {
            return Err(EINVAL);
        }
        operation(armed)
    }
}
