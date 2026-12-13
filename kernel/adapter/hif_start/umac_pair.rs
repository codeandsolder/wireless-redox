// SPDX-License-Identifier: GPL-2.0-only
//! Paired runtime recovery on the original HIF and powered UserPD owners.
//! Only the group worker may advance this cursor. The physical stage
//! implementation must restore the retained datapath, not fake completion.

use super::{Owner as Hif, Stage as HifStage, htc};
use crate::{
    datapath::{self, RadioOf},
    remoteproc::UserPd,
    wlfw_group::{Group, Kick},
};
use core::num::NonZeroU64;
use kernel::{
    prelude::*,
    sync::Arc,
    time::{ClockSource, Monotonic},
};
use wireless_ath12k::{
    ce_hw::Chip,
    htt::umac_host::{self, Operations, Sequence},
    htt::umac_recovery::{
        Acknowledgement, Completed, Observation, Pair, PairFailure, PairOps, PairProgress, Setup,
        Stage, StagePermit, Start,
    },
    platform_lifecycle::RuntimeRecovery,
};

#[derive(Debug)]
pub(crate) enum OperationError {
    Kernel(Error),
    Hif(super::Failure),
}

impl From<Error> for OperationError {
    fn from(error: Error) -> Self {
        Self::Kernel(error)
    }
}

#[derive(Debug)]
pub(crate) enum Failure {
    Operation(OperationError),
    Protocol(PairFailure<OperationError>),
    SetupTimeout(u64),
    Clock,
    State,
}

fn now_ns() -> Result<u64> {
    u64::try_from(Monotonic::ktime_get()).map_err(|_| EIO)
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Operation(error.into())
    }
}

/// Physical member references for one serialized pass. These are borrowed
/// from the original group owner, never reacquired from a device number.
pub(crate) struct Members<'a, P: htc::Protocol> {
    hifs: &'a [Hif<P>; 2],
    firmware: [&'a UserPd; 2],
    wake: &'a Arc<dyn Kick>,
    gate: &'a mut RuntimeRecovery,
}

impl<P: htc::Protocol> Members<'_, P> {
    fn index(&self, setup: Setup) -> Result<usize> {
        self.hifs
            .iter()
            .position(|hif| {
                hif.boot() == setup.boot() && hif.0.resources.chip() == setup.route().chip()
            })
            .ok_or(EINVAL)
    }

    /// Original HIF and peer, selected only by the issued stage permit.
    pub(crate) fn stage(&self, permit: &StagePermit) -> Result<[&Hif<P>; 2]> {
        let index = self.index(permit.setup())?;
        if self.index(permit.peer())? != 1 - index {
            return Err(EINVAL);
        }
        Ok([&self.hifs[index], &self.hifs[1 - index]])
    }

    /// Wake the original paired recovery worker after an asynchronous join.
    pub(crate) fn wake(&self) -> &Arc<dyn Kick> {
        self.wake
    }

    /// Execute bounded MMIO/CE work under both original powered locks.
    /// No synchronous callback join, firmware wait or remoteproc reentry.
    pub(crate) fn powered<T>(&self, action: impl FnOnce() -> Result<T>) -> Result<T> {
        self.firmware[0].with_powered_group(self.firmware[1], action)
    }

    fn radios(&self) -> Result<[Arc<RadioOf<P>>; 2]> {
        fn radio<P: htc::Protocol>(hif: &Hif<P>) -> Result<Arc<RadioOf<P>>> {
            let state = hif.0.state.lock();
            if state.stage != HifStage::Runtime || state.closed || !state.controller.group_open() {
                return Err(ENODEV);
            }
            state
                .datapath
                .as_ref()
                .and_then(|dp| dp.runtime.as_ref())
                .and_then(|runtime| runtime.radio())
                .cloned()
                .ok_or(ENODEV)
        }
        Ok([radio(&self.hifs[0])?, radio(&self.hifs[1])?])
    }

    fn runtime<T>(
        &self,
        index: usize,
        action: impl FnOnce(&mut datapath::Runtime<P>) -> Result<T>,
    ) -> Result<T> {
        let mut state = self.hifs.get(index).ok_or(EINVAL)?.0.state.lock();
        if state.stage != HifStage::Runtime || state.closed || !state.controller.group_open() {
            return Err(ENODEV);
        }
        action(state.datapath.as_mut().ok_or(ENODEV)?.runtime_mut()?)
    }

    /// Pause the original shared packet producers and both local producers
    /// before masking either NAPI service. Retain the returned owner across
    /// asynchronous pre-reset and post-reset stages. CE/HTT and WLFW remain
    /// available to the original recovery worker.
    #[inline(never)]
    pub(crate) fn pause_datapath(&self, permit: &StagePermit) -> Result<KBox<DatapathPause>> {
        let member = self.index(permit.setup())?;
        if self.index(permit.peer())? != 1 - member
            || permit.stage() != Stage::PreReset
            || *self.gate != RuntimeRecovery::Paused
        {
            return Err(EINVAL);
        }
        if now_ns()? >= permit.deadline_ns() {
            return Err(ETIMEDOUT);
        }
        let storage = KBox::new_uninit(GFP_KERNEL)?;
        let radios = self.radios()?;
        let setups = if member == 0 {
            [permit.setup(), permit.peer()]
        } else {
            [permit.peer(), permit.setup()]
        };
        let pause = datapath::ProducerPause::new([&radios[0], &radios[1]], self.wake.clone())?;
        let owner = storage.write(DatapathPause {
            setups,
            serial: permit.serial(),
            pause,
            joined: [false; 2],
            resumed: false,
        });
        // Both admission gates are already closed before masking either
        // service. Failure abandons the pause and retains all DMA owners.
        for index in 0..2 {
            owner.check(self, permit, Stage::PreReset)?;
            self.runtime(index, datapath::Runtime::pause_napi)?;
        }
        Ok(owner)
    }

    fn mailbox<T>(
        &self,
        setup: Setup,
        action: impl FnOnce(&mut crate::wave7_umac_mailbox::Armed) -> Result<T>,
    ) -> Result<T> {
        let member = self.index(setup)?;
        self.powered(|| self.hifs[member].with_recovery_mailbox(setup, action))
    }
}

/// Same-boot software exclusion for the original two radios. This owner
/// does not retire packet/cookie/link/REO owners or authorize ring reset by
/// itself. The retained physical and external producer owners remain
/// independently required before the host may ACK a firmware stage.
pub(crate) struct DatapathPause {
    setups: [Setup; 2],
    serial: NonZeroU64,
    pause: datapath::ProducerPause,
    joined: [bool; 2],
    resumed: bool,
}

impl DatapathPause {
    fn check<P: htc::Protocol>(
        &self,
        members: &Members<'_, P>,
        permit: &StagePermit,
        stage: Stage,
    ) -> Result<[Arc<RadioOf<P>>; 2]> {
        let index = members.index(permit.setup())?;
        let gate = if self.resumed && stage == Stage::PostResetComplete {
            RuntimeRecovery::Restored
        } else {
            RuntimeRecovery::Paused
        };
        if *members.gate != gate
            || permit.stage() != stage
            || permit.serial() != self.serial
            || self.setups[index] != permit.setup()
            || self.setups[1 - index] != permit.peer()
        {
            return Err(EINVAL);
        }
        if now_ns()? >= permit.deadline_ns() {
            return Err(ETIMEDOUT);
        }
        let radios = members.radios()?;
        if !self.pause.matches([&radios[0], &radios[1]]) {
            return Err(EINVAL);
        }
        Ok(radios)
    }

    /// Lend the actual original mapping and software producer pause to a
    /// bounded external recovery service. Both firmware owners are powered
    /// throughout the borrow. No independent pause may be substituted.
    /// A pre-reset pass may still own staged producer leases; later stages
    /// require the exact original pause to have drained. This is not a
    /// physical exclusion proof. The callback must not reenter power or
    /// resource locks, wait on the group worker, or retain the mapping.
    #[inline(never)]
    pub(crate) fn with_mapping<P: htc::Protocol, T>(
        &self,
        members: &Members<'_, P>,
        permit: &StagePermit,
        setup: Setup,
        action: impl FnOnce(&crate::ce::Mapping, &datapath::ProducerPause) -> Result<T>,
    ) -> Result<T> {
        self.check(members, permit, permit.stage())?;
        if self.joined != [true; 2]
            || self.resumed
            || (permit.stage() != Stage::PreReset && !self.pause.drained())
        {
            return Err(EBUSY);
        }
        if setup != permit.setup() && setup != permit.peer() {
            return Err(EINVAL);
        }
        let hif = &members.hifs[members.index(setup)?];
        let result = members.powered(|| {
            hif.0
                .resources
                .with(|armed| action(armed.fixed_mapping()?, &self.pause))
        })?;
        if now_ns()? >= permit.deadline_ns() {
            return Err(ETIMEDOUT);
        }
        Ok(result)
    }

    /// Join the original IRQ/NAPI/delayed-process callbacks once. Pending
    /// software leases (including prepared TX) wake the original pair
    /// worker on their final return. No polling of producer counters.
    #[inline(never)]
    pub(crate) fn join<P: htc::Protocol>(
        &mut self,
        members: &Members<'_, P>,
        permit: &StagePermit,
    ) -> Result<bool> {
        self.check(members, permit, Stage::PreReset)?;
        for index in 0..2 {
            if !self.joined[index] {
                members.runtime(index, datapath::Runtime::join_pause_napi)?;
                self.joined[index] = true;
                if now_ns()? >= permit.deadline_ns() {
                    return Err(ETIMEDOUT);
                }
            }
        }
        Ok(self.pause.drained())
    }

    /// Same original software producer exclusion remains held across the
    /// physical post-reset-start restore. No terminal DMA proof implied.
    pub(crate) fn joined<P: htc::Protocol>(
        &self,
        members: &Members<'_, P>,
        permit: &StagePermit,
    ) -> Result<bool> {
        self.check(members, permit, Stage::PostResetStart)?;
        Ok(self.joined.into_iter().all(core::convert::identity) && self.pause.drained())
    }

    /// Disable every original UMAC ring under both retained
    /// powered locks, with the original coherent writeback table.
    #[inline(never)]
    fn disable_rings<P: htc::Protocol>(
        &self,
        members: &Members<'_, P>,
        permit: &StagePermit,
    ) -> Result<u64> {
        let radios = self.check(members, permit, Stage::PostResetStart)?;
        if self.joined != [true; 2] || !self.pause.drained() {
            return Err(EBUSY);
        }
        let hif = members.stage(permit)?[0];
        members.powered(|| {
            let state = hif.0.state.lock();
            let pointers = state.storage.read.as_deref().ok_or(ENODEV)?;
            hif.0.resources.with(|armed| {
                self.pause.disable_rings(
                    [&radios[0], &radios[1]],
                    permit,
                    armed.fixed_mapping()?,
                    pointers,
                )
            })
        })
    }

    /// Rebuild all original UMAC rings after paired reconciliation.
    ///
    /// # Safety
    /// Both physical members' descriptor reconciliation and idle barrier
    /// have completed for this permit's serial.
    #[inline(never)]
    unsafe fn restore_rings<P: htc::Protocol>(
        &self,
        members: &Members<'_, P>,
        permit: &StagePermit,
        group_ready_ns: u64,
    ) -> Result {
        let radios = self.check(members, permit, Stage::PostResetStart)?;
        if self.joined != [true; 2] || !self.pause.drained() {
            return Err(EBUSY);
        }
        let hif = members.stage(permit)?[0];
        members.powered(|| {
            let state = hif.0.state.lock();
            let pointers = state.storage.read.as_deref().ok_or(ENODEV)?;
            hif.0.resources.with(|armed| {
                // SAFETY: caller holds paired idle and reconciliation evidence.
                unsafe {
                    self.pause.restore_rings(
                        [&radios[0], &radios[1]],
                        permit,
                        group_ready_ns,
                        armed.fixed_mapping()?,
                        pointers,
                    )
                }
            })
        })
    }

    /// Verify both original global datapath configurations while all host
    /// admission remains paused. Do not repair a missing firmware restore
    /// by overwriting active mappings or reinitializing the lookup tables.
    #[inline(never)]
    fn verify_retained_pair<P: htc::Protocol>(
        &self,
        members: &Members<'_, P>,
        permit: &StagePermit,
    ) -> Result {
        self.check(members, permit, Stage::PostResetComplete)?;
        if self.joined != [true; 2] || !self.pause.drained() {
            return Err(EBUSY);
        }
        members.powered(|| {
            for setup in [permit.setup(), permit.peer()] {
                if now_ns()? >= permit.deadline_ns() {
                    return Err(ETIMEDOUT);
                }
                let hif = &members.hifs[members.index(setup)?];
                let state = hif.0.state.lock();
                if state.stage != HifStage::Runtime
                    || state.closed
                    || !state.controller.group_open()
                {
                    return Err(ENODEV);
                }
                let dp = state.datapath.as_ref().ok_or(ENODEV)?;
                let lookup = dp
                    .hardware
                    .as_ref()
                    .and_then(|hardware| hardware.lookup.as_deref())
                    .ok_or(ENODEV)?;
                let umac = dp.umac.as_ref().ok_or(ENODEV)?;
                hif.0.resources.with(|armed| {
                    let mapping = armed.fixed_mapping()?;
                    umac.verify_recovered(permit, setup, mapping)?;
                    lookup.verify_recovered(permit, setup, mapping)
                })?;
            }
            if now_ns()? >= permit.deadline_ns() {
                return Err(ETIMEDOUT);
            }
            Ok(())
        })
    }

    /// Reopen original admission and rearm both NAPI owners after the
    /// real group-wide restore. This is not a terminal isolation receipt.
    ///
    /// # Safety
    /// Both original members and every external producer have completed
    /// physical reconstruction and packet/peer reconciliation, and both
    /// post-reset-complete requests are pending. No producer may still
    /// require the upper runtime gate for a synchronous join.
    #[inline(never)]
    pub(crate) unsafe fn resume<P: htc::Protocol>(
        &mut self,
        members: &mut Members<'_, P>,
        permit: &StagePermit,
    ) -> Result {
        let radios = self.check(members, permit, Stage::PostResetComplete)?;
        if self.resumed {
            return Ok(());
        }
        if !self.joined.into_iter().all(core::convert::identity) || !self.pause.drained() {
            return Err(EBUSY);
        }
        // SAFETY: inherited original group-wide restore contract.
        unsafe { self.pause.resume([&radios[0], &radios[1]])? };
        let result = (|| {
            for index in 0..2 {
                if now_ns()? >= permit.deadline_ns() {
                    return Err(ETIMEDOUT);
                }
                // SAFETY: both original packet admissions and all retained
                // physical resources were restored before this rearm.
                members.runtime(index, |runtime| unsafe { runtime.resume_pause_napi() })?;
            }
            members.gate.restored().map_err(|_| EBUSY)
        })();
        if result.is_err() {
            self.pause.close();
        } else {
            self.resumed = true;
        }
        result
    }
}

pub(crate) use wireless_ath12k::htt::umac_host::Progress as HostProgress;

/// Recovery operations of the actual protocol retained by the original
/// HIF. Peer and REO ownership must not be delegated to an arbitrary
/// external physical-service implementation.
pub(crate) trait RecoveryProtocol: htc::Protocol + Sized {
    /// Reconcile the exact original upper command owner synchronously.
    fn reconcile_reo(
        &self,
        permit: &StagePermit,
        receipt: &wireless_ath12k::reo::RecoveryAbort<wireless_ath12k::reo::Ticket>,
    ) -> Result;

    /// Restore a bounded portion of the original peer/TID inventory.
    ///
    /// # Safety
    /// Both physical producer exclusions and upper command admission
    /// remain held; both original REO namespaces are reconciled. The
    /// caller holds the powered original HIF runtime, not Core.
    unsafe fn restore_peers(
        &self,
        runtime: &super::Runtime<'_, Self>,
        permit: &StagePermit,
    ) -> Result<bool>;
}

/// The retained physical and external producer owners, not a notification
/// handler. The pair itself owns software exclusion, NAPI join, the shared
/// ring-disable barrier and service readmission.
///
/// # Safety
/// Every completion must describe the exact permit's operation on the
/// original member. Pending operations retain partial progress and arrange
/// the actual notification or absolute monotonic wake. No allocation may
/// be freed on the strength of a same-boot stage. Callbacks run under the
/// group runtime gate; no reentry or synchronous wait for that gate.
pub(crate) unsafe trait HostStages<P: htc::Protocol> {
    /// Stop/join external producers and reconcile host-owned staged work.
    /// Both local NAPI services are already joined; producer admission is
    /// closed but leases may still need returning by this operation.
    fn pre_reset(
        &mut self,
        permit: &StagePermit,
        members: &Members<'_, P>,
        pause: &DatapathPause,
    ) -> Result<HostProgress<()>>;

    /// Establish actual firmware and external producer exclusion after
    /// both original host-managed UMAC rings have stopped and settled.
    /// In particular the original common RXDMA ring and both coherent
    /// pointer slots are not covered by host MMIO disable. Both members
    /// must pass before any still-published TX owner is transferred.
    fn exclude(
        &mut self,
        permit: &StagePermit,
        members: &Members<'_, P>,
        pause: &DatapathPause,
        group_ready_ns: u64,
    ) -> Result<HostProgress<()>>;

    /// Read back both independently held physical producer exclusions
    /// under the original powered group ownership. No stop, retry or
    /// reacquisition is allowed here. The proof must remain valid across
    /// asynchronous packet retirement and host-ring reconstruction.
    fn verify_excluded(
        &mut self,
        permit: &StagePermit,
        members: &Members<'_, P>,
        pause: &DatapathPause,
        group_ready_ns: u64,
    ) -> Result;

    /// Join original upper terminal accounting, packet and link
    /// references after both native TX pools have transferred all old
    /// owners. Do not seal the original frontend or destroy peer state.
    /// No ring is reconstructed until both reconciliations finish.
    /// Return pending with a real wake instead of blocking on the
    /// original group gate while the terminal worker needs that gate.
    fn reconcile(
        &mut self,
        permit: &StagePermit,
        members: &Members<'_, P>,
        pause: &DatapathPause,
        group_ready_ns: u64,
    ) -> Result<HostProgress<()>>;

    /// Reconstruct and prime external service rings only after BOTH native
    /// ring namespaces and old shared RX references are reconciled. The
    /// preceding reconcile callback must join the external TX cohort
    /// without rebuilding its rings. A pending result retains the same
    /// external owner and arranges its next bounded pass.
    fn repopulate(
        &mut self,
        permit: &StagePermit,
        members: &Members<'_, P>,
        pause: &DatapathPause,
    ) -> Result<HostProgress<()>>;

    /// Finish restoring the external host services. Both members' rings
    /// have been restored; ordinary runtime and packet admission remain
    /// closed until both operations finish.
    fn complete(
        &mut self,
        permit: &StagePermit,
        members: &Members<'_, P>,
        pause: &DatapathPause,
    ) -> Result<HostProgress<()>>;

    /// Reopen original upper software admissions only after both firmware
    /// members consume their final ACKs. Never reenter the group gate.
    fn recovered(&mut self, completed: Completed, members: &Members<'_, P>) -> Result;
}

/// Native host-only datapath composition. The original firmware performs
/// the LMAC reset between PreReset and PostResetStart; its pending paired
/// stage holds that protocol until the host ACK. Unlike terminal shutdown,
/// this never requires or grants an interconnect retirement fence.
/// Additional direct-switch and diagnostic TX monitor owners require their
/// own retained recovery implementation before this composition is used.
pub(crate) struct NativeHost;

impl NativeHost {
    fn no_external<P: htc::Protocol>(hif: &Hif<P>) -> Result {
        let state = hif.0.state.lock();
        if state.stage != HifStage::Runtime || state.closed || !state.controller.group_open() {
            return Err(ENODEV);
        }
        let dp = state.datapath.as_ref().ok_or(ENODEV)?;
        let runtime = dp.runtime.as_ref().ok_or(ENODEV)?;
        if runtime.has_ppe() || dp.tx_monitor.is_some() {
            return Err(EBUSY);
        }
        Ok(())
    }

    pub(crate) fn preflight<P: htc::Protocol>(hifs: &[Hif<P>; 2]) -> Result {
        for hif in hifs {
            Self::no_external(hif)?;
        }
        Ok(())
    }

    // Both firmware requests stay pending until both host members finish.
    // This is the same-boot firmware producer contract, not a proof of
    // arbitrary bus-master isolation. Never synthesize the request or ACK.
    #[inline(never)]
    fn held<P: htc::Protocol>(members: &Members<'_, P>, permit: &StagePermit) -> Result {
        use wireless_ath12k::htt::umac_recovery::State;
        Self::preflight(members.hifs)?;
        members.powered(|| {
            for setup in [permit.setup(), permit.peer()] {
                let hif = &members.hifs[members.index(setup)?];
                let observation =
                    hif.with_recovery_mailbox(setup, |mailbox| mailbox.observe(setup))?;
                if observation.state() != State::Pending(permit.stage()) {
                    return Err(EBUSY);
                }
            }
            Ok(())
        })
    }
}

// SAFETY: the native-only composition retains firmware-managed LMAC
// storage and uses the original paired reset requests. The existing
// HostBackend owns every native TX/RX/REO ring and producer reconciliation.
// This backend is selected explicitly for physical qualification; it must
// not be used as terminal DMA retirement or for an external engine.
unsafe impl<P: htc::Protocol> HostStages<P> for NativeHost {
    fn pre_reset(
        &mut self,
        permit: &StagePermit,
        members: &Members<'_, P>,
        _: &DatapathPause,
    ) -> Result<HostProgress<()>> {
        Self::held(members, permit)?;
        Ok(HostProgress::Complete(()))
    }

    fn exclude(
        &mut self,
        permit: &StagePermit,
        members: &Members<'_, P>,
        pause: &DatapathPause,
        ready: u64,
    ) -> Result<HostProgress<()>> {
        self.verify_excluded(permit, members, pause, ready)?;
        // Observe the actual host ring idle bits before transferring any
        // published packet, not only later during ring reconstruction.
        let hif = members.stage(permit)?[0];
        let idle = members.powered(|| {
            let state = hif.0.state.lock();
            let inventory = state
                .datapath
                .as_ref()
                .and_then(|dp| dp.umac.as_ref())
                .ok_or(ENODEV)?;
            hif.0
                .resources
                .with(|armed| inventory.reset_rings_idle(armed.fixed_mapping()?))
        })?;
        if !idle {
            return Ok(HostProgress::WakeAt(now_ns()?.saturating_add(100_000)));
        }
        Ok(HostProgress::Complete(()))
    }

    fn verify_excluded(
        &mut self,
        permit: &StagePermit,
        members: &Members<'_, P>,
        _: &DatapathPause,
        ready: u64,
    ) -> Result {
        if permit.stage() != Stage::PostResetStart || now_ns()? < ready {
            return Err(EBUSY);
        }
        Self::held(members, permit)
    }

    fn reconcile(
        &mut self,
        permit: &StagePermit,
        members: &Members<'_, P>,
        _: &DatapathPause,
        _: u64,
    ) -> Result<HostProgress<()>> {
        Self::held(members, permit)?;
        Ok(HostProgress::Complete(()))
    }

    fn repopulate(
        &mut self,
        permit: &StagePermit,
        members: &Members<'_, P>,
        _: &DatapathPause,
    ) -> Result<HostProgress<()>> {
        Self::held(members, permit)?;
        Ok(HostProgress::Complete(()))
    }

    fn complete(
        &mut self,
        permit: &StagePermit,
        members: &Members<'_, P>,
        _: &DatapathPause,
    ) -> Result<HostProgress<()>> {
        Self::held(members, permit)?;
        Ok(HostProgress::Complete(()))
    }

    fn recovered(&mut self, _: Completed, members: &Members<'_, P>) -> Result {
        Self::preflight(members.hifs)
    }
}

#[derive(Default)]
struct PhysicalState {
    pause: Option<KBox<DatapathPause>>,
    reo_resumed: [bool; 2],
    refill_repopulated: [bool; 2],
}

#[derive(Default)]
struct HostState {
    sequence: Sequence,
    physical: PhysicalState,
}

impl HostState {
    #[inline(never)]
    fn advance<P: RecoveryProtocol>(
        &mut self,
        host: &mut dyn HostStages<P>,
        permit: &StagePermit,
        members: &mut Members<'_, P>,
        wake: &mut Option<u64>,
    ) -> Result<bool> {
        members.stage(permit)?;
        if let Some(pause) = &self.physical.pause {
            pause.check(members, permit, permit.stage())?;
        }
        let mut ops = HostBackend {
            physical: &mut self.physical,
            host,
            members,
        };
        let progress = self
            .sequence
            .advance(permit, &mut ops)
            .map_err(|error| match error {
                umac_host::Error::Backend(error) => error,
                umac_host::Error::Deadline => ETIMEDOUT,
                umac_host::Error::Authority => EINVAL,
                umac_host::Error::Clock | umac_host::Error::Faulted => EIO,
            })?;
        if let Some(next) = progress.wake_ns {
            *wake = Some(wake.map_or(next, |old| old.min(next)));
        }
        Ok(progress.complete)
    }

    #[inline(never)]
    fn verify_ready<P: RecoveryProtocol>(
        &mut self,
        host: &mut dyn HostStages<P>,
        permit: &StagePermit,
        members: &mut Members<'_, P>,
    ) -> Result {
        members.stage(permit)?;
        self.physical
            .pause
            .as_ref()
            .ok_or(EINVAL)?
            .check(members, permit, permit.stage())?;
        let mut ops = HostBackend {
            physical: &mut self.physical,
            host,
            members,
        };
        self.sequence
            .verify_ready(permit, &mut ops)
            .map_err(|error| match error {
                umac_host::Error::Backend(error) => error,
                umac_host::Error::Deadline => ETIMEDOUT,
                umac_host::Error::Authority => EINVAL,
                umac_host::Error::Clock | umac_host::Error::Faulted => EIO,
            })
    }

    fn recovered(&mut self, completed: Completed) -> Result {
        let pause = self.physical.pause.as_ref().ok_or(EINVAL)?;
        if !pause.resumed || !completed.contains(pause.setups[0], pause.setups[1], pause.serial) {
            return Err(EINVAL);
        }
        self.sequence.recovered().map_err(|_| EINVAL)
    }

    fn invalidate(&mut self) {
        self.sequence.invalidate();
        if let Some(pause) = self.physical.pause.as_mut() {
            pause.pause.close();
        }
    }
}

struct HostBackend<'a, 'b, P: htc::Protocol> {
    physical: &'a mut PhysicalState,
    host: &'a mut dyn HostStages<P>,
    members: &'a mut Members<'b, P>,
}

impl<P: RecoveryProtocol> Operations for HostBackend<'_, '_, P> {
    type Error = Error;

    fn now_ns(&mut self) -> Result<u64> {
        now_ns()
    }

    fn join(&mut self, permit: &StagePermit) -> Result {
        if self.physical.pause.is_some() {
            return Err(EBUSY);
        }
        self.physical.pause = Some(self.members.pause_datapath(permit)?);
        self.physical
            .pause
            .as_mut()
            .ok_or(EINVAL)?
            .join(self.members, permit)?;
        Ok(())
    }

    fn pre_reset(&mut self, permit: &StagePermit) -> Result<HostProgress<()>> {
        let pause = self.physical.pause.as_ref().ok_or(EINVAL)?;
        let radios = pause.check(self.members, permit, Stage::PreReset)?;
        if !pause
            .pause
            .join_upper([&radios[0], &radios[1]], permit, self.members.wake)?
        {
            return Ok(HostProgress::AwaitEvent);
        }
        self.host.pre_reset(permit, self.members, pause)
    }

    fn drained(&mut self, permit: &StagePermit) -> Result<bool> {
        self.physical
            .pause
            .as_mut()
            .ok_or(EINVAL)?
            .join(self.members, permit)
    }

    fn disable(&mut self, permit: &StagePermit) -> Result<HostProgress<u64>> {
        let pause = self.physical.pause.as_ref().ok_or(EINVAL)?;
        if !pause.joined(self.members, permit)? {
            return Err(EBUSY);
        }
        Ok(HostProgress::Complete(
            pause.disable_rings(self.members, permit)?,
        ))
    }

    #[inline(never)]
    fn retire_detached(&mut self, permit: &StagePermit) -> Result<HostProgress<()>> {
        let pause = self.physical.pause.as_ref().ok_or(EINVAL)?;
        let radios = pause.check(self.members, permit, Stage::PostResetStart)?;
        for _ in 0..16 {
            if now_ns()? >= permit.deadline_ns() {
                return Err(ETIMEDOUT);
            }
            if !pause
                .pause
                .retire_detached_tx([&radios[0], &radios[1]], permit)?
            {
                return Ok(HostProgress::Complete(()));
            }
        }
        Ok(HostProgress::WakeAt(now_ns()?))
    }

    fn exclude(&mut self, permit: &StagePermit, ready: u64) -> Result<HostProgress<()>> {
        let pause = self.physical.pause.as_ref().ok_or(EINVAL)?;
        pause.check(self.members, permit, Stage::PostResetStart)?;
        self.host.exclude(permit, self.members, pause, ready)
    }

    fn verify_excluded(&mut self, permit: &StagePermit, ready: u64) -> Result {
        let pause = self.physical.pause.as_ref().ok_or(EINVAL)?;
        pause.check(self.members, permit, Stage::PostResetStart)?;
        self.host
            .verify_excluded(permit, self.members, pause, ready)
    }

    #[inline(never)]
    fn retire_published(&mut self, permit: &StagePermit) -> Result<HostProgress<()>> {
        let pause = self.physical.pause.as_ref().ok_or(EINVAL)?;
        let radios = pause.check(self.members, permit, Stage::PostResetStart)?;
        if now_ns()? >= permit.deadline_ns() {
            return Err(ETIMEDOUT);
        }
        // SAFETY: the sequence holds both exact physical exclusion
        // receipts, both disables/settle and detached owner transfers.
        if unsafe {
            pause
                .pause
                .retire_published_tx([&radios[0], &radios[1]], permit)
        }? {
            Ok(HostProgress::Complete(()))
        } else {
            Ok(HostProgress::WakeAt(now_ns()?))
        }
    }

    fn reconcile(&mut self, permit: &StagePermit, ready: u64) -> Result<HostProgress<()>> {
        let pause = self.physical.pause.as_ref().ok_or(EINVAL)?;
        let radios = pause.check(self.members, permit, Stage::PostResetStart)?;
        if !pause
            .pause
            .join_recovery_tx([&radios[0], &radios[1]], permit, self.members.wake)?
        {
            return Ok(HostProgress::AwaitEvent);
        }
        self.host.reconcile(permit, self.members, pause, ready)
    }

    fn reconcile_local(&mut self, permit: &StagePermit) -> Result {
        let pause = self.physical.pause.as_ref().ok_or(EINVAL)?;
        let radios = pause.check(self.members, permit, Stage::PostResetStart)?;
        // SAFETY: the sequence holds both exact shared packet and upper
        // link reconciliation completions and the common settle barrier.
        unsafe {
            pause
                .pause
                .reconcile_destinations([&radios[0], &radios[1]], permit)
        }
    }

    fn restore(&mut self, permit: &StagePermit, ready: u64) -> Result<HostProgress<()>> {
        let pause = self.physical.pause.as_ref().ok_or(EINVAL)?;
        // SAFETY: both physical disables, the common settled time, both
        // packet/link inventories and both local destinations reconciled.
        unsafe { pause.restore_rings(self.members, permit, ready)? };
        Ok(HostProgress::Complete(()))
    }

    fn repopulate(&mut self, permit: &StagePermit) -> Result<HostProgress<()>> {
        let index = self.members.index(permit.setup())?;
        let pause = self.physical.pause.as_ref().ok_or(EINVAL)?;
        let radios = pause.check(self.members, permit, Stage::PostResetStart)?;
        if !self.physical.refill_repopulated[index] {
            self.members.powered(|| {
                // SAFETY: both original packet/reference reconciliations and
                // both physical restores completed in the paired sequence.
                unsafe {
                    pause
                        .pause
                        .repopulate_refill([&radios[0], &radios[1]], permit)
                }
            })?;
            self.physical.refill_repopulated[index] = true;
        }
        // Both shared RX owner reconciliations and original host ring
        // restorations already passed. External recovery can now rebase
        // its original rings without repeating native refill publication.
        self.host.repopulate(permit, self.members, pause)
    }

    #[inline(never)]
    fn reconcile_reo(&mut self, permit: &StagePermit) -> Result<HostProgress<()>> {
        let pause = self.physical.pause.as_ref().ok_or(EINVAL)?;
        let radios = pause.check(self.members, permit, Stage::PostResetStart)?;
        let mut command = pause.pause.reo_recovery([&radios[0], &radios[1]], permit)?;
        // Bound one worker pass without polling for already available
        // tickets. Retain the original slot until upper handling succeeds.
        for _ in 0..16 {
            if now_ns()? >= permit.deadline_ns() {
                return Err(ETIMEDOUT);
            }
            let Some(receipt) = command.next()? else {
                break;
            };
            let hif = self.members.stage(permit)?[0];
            // No completion-ring lock remains held after next(). Route
            // to the protocol already bound to this exact HIF, not an
            // external stage callback or a separately looked-up member.
            hif.with_runtime(|runtime| {
                runtime
                    .controller
                    .protocol()
                    .reconcile_reo(permit, &receipt)
            })?;
            command.acknowledge(&receipt)?;
        }
        if command.reconciled()? {
            Ok(HostProgress::Complete(()))
        } else {
            Ok(HostProgress::WakeAt(now_ns()?))
        }
    }

    fn restore_peers(&mut self, permit: &StagePermit) -> Result<HostProgress<()>> {
        let pause = self.physical.pause.as_ref().ok_or(EINVAL)?;
        pause.check(self.members, permit, Stage::PostResetStart)?;
        let hif = self.members.stage(permit)?[0];
        let done = self.members.powered(|| {
            hif.with_runtime(|runtime| {
                // SAFETY: the sequence holds both exact physical and
                // upper exclusions, and both REO reconciliation receipts.
                unsafe {
                    runtime
                        .controller
                        .protocol()
                        .restore_peers(&runtime, permit)
                }
            })
        })?;
        Ok(if done {
            HostProgress::Complete(())
        } else {
            HostProgress::WakeAt(now_ns()?)
        })
    }

    fn verify_retained(&mut self, permit: &StagePermit) -> Result {
        self.physical
            .pause
            .as_ref()
            .ok_or(EINVAL)?
            .verify_retained_pair(self.members, permit)
    }

    fn complete(&mut self, permit: &StagePermit) -> Result<HostProgress<()>> {
        let index = self.members.index(permit.setup())?;
        if !self.physical.reo_resumed[index] {
            let pause = self.physical.pause.as_ref().ok_or(EINVAL)?;
            let radios = pause.check(self.members, permit, Stage::PostResetComplete)?;
            pause.pause.resume_reo([&radios[0], &radios[1]], permit)?;
            self.physical.reo_resumed[index] = true;
        }
        let pause = self.physical.pause.as_ref().ok_or(EINVAL)?;
        pause.check(self.members, permit, Stage::PostResetComplete)?;
        self.host.complete(permit, self.members, pause)
    }

    fn resume(&mut self, permit: &StagePermit) -> Result {
        let pause = self.physical.pause.as_mut().ok_or(EINVAL)?;
        // SAFETY: the sequence checked both original physical and
        // external completions, with both NAPI owners joined.
        unsafe { pause.resume(self.members, permit) }
    }
}

struct Ops<'a, P: htc::Protocol> {
    members: Members<'a, P>,
    host: &'a mut dyn HostStages<P>,
    state: &'a mut HostState,
    host_wake: Option<u64>,
}

impl<P: RecoveryProtocol> PairOps for Ops<'_, P> {
    type Error = OperationError;

    fn now_ns(&mut self) -> core::result::Result<u64, OperationError> {
        Ok(now_ns()?)
    }

    #[inline(never)]
    fn observe(
        &mut self,
        setup: Setup,
    ) -> core::result::Result<Option<Observation>, OperationError> {
        Ok(self.members.mailbox(setup, |mailbox| {
            let observation = match mailbox.observe(setup) {
                Ok(observation) => observation,
                // No write has occurred; keep the original interrupt
                // masked and ask the same worker to sample again.
                Err(EAGAIN) => return Ok(None),
                Err(error) => return Err(error),
            };
            if mailbox.notification_pending() {
                // SAFETY: the original paired power locks and serialized
                // process consumer are held. Source clear precedes ACK.
                unsafe { mailbox.rearm_notification()? };
            }
            Ok(Some(observation))
        })?)
    }

    #[inline(never)]
    fn consume_initiation(
        &mut self,
        observation: Observation,
    ) -> core::result::Result<(), OperationError> {
        // A matched original initiation starts upper exclusion before
        // either start command reaches CE, even under CE backpressure.
        self.members.gate.pause().map_err(|_| EBUSY)?;
        Ok(self.members.mailbox(observation.setup(), |mailbox| {
            mailbox.consume_initiation(observation)
        })?)
    }

    #[inline(never)]
    fn publish_start(&mut self, start: Start) -> core::result::Result<bool, OperationError> {
        let index = self.members.index(start.setup())?;
        self.members
            .powered(|| Ok(self.members.hifs[index].publish_recovery_start(start)))?
            .map_err(OperationError::Hif)
    }

    #[inline(never)]
    fn host_stage(&mut self, permit: &StagePermit) -> core::result::Result<bool, OperationError> {
        self.members.stage(permit)?;
        // Host joins may sleep. Do not retain either powered or HIF
        // mutex across them; physical substeps borrow powered() explicitly.
        Ok(self
            .state
            .advance(self.host, permit, &mut self.members, &mut self.host_wake)?)
    }

    fn verify_host_ready(
        &mut self,
        permit: &StagePermit,
    ) -> core::result::Result<(), OperationError> {
        Ok(self
            .state
            .verify_ready(self.host, permit, &mut self.members)?)
    }

    #[inline(never)]
    fn acknowledge(&mut self, ack: Acknowledgement) -> core::result::Result<(), OperationError> {
        Ok(self
            .members
            .mailbox(ack.setup(), |mailbox| mailbox.acknowledge(ack))?)
    }
}

#[derive(Debug)]
enum Phase {
    Private,
    Publishing {
        deadline_ns: u64,
        setups: [Option<Setup>; 2],
    },
    Live(Pair),
    Faulted,
}

/// Actual progress and next wake for the original group work item.
/// None means an idle pair waiting solely for its real notification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Progress {
    pub(crate) event: Event,
    pub(crate) next_ns: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Event {
    SetupPending,
    PairReady,
    Recovery(PairProgress),
}

/// One boot-local paired owner. The HIFs retain the actual original DMA
/// and IRQ allocation; this owner retains the exact setup and progress.
pub(crate) struct Owner<P: htc::Protocol> {
    hifs: [Hif<P>; 2],
    group: Group,
    wake: Arc<dyn Kick>,
    phase: Phase,
    host_state: HostState,
    budget_ns: NonZeroU64,
    resample_ns: NonZeroU64,
    last_ns: Option<u64>,
}

impl<P: htc::Protocol> Owner<P> {
    /// Preflight both actual live HIFs before arming either registration.
    /// Unsupported firmware leaves no private mailbox or IRQ registration.
    /// The caller is the original group worker, outside WLFW runtime locks.
    #[inline(never)]
    pub(crate) fn prepare(
        hifs: [Hif<P>; 2],
        group: &Group,
        wake: Arc<dyn Kick>,
        budget_ns: NonZeroU64,
        resample_ns: NonZeroU64,
    ) -> core::result::Result<Option<KBox<Self>>, Failure> {
        if hifs[0].boot() == hifs[1].boot()
            || hifs[0].0.resources.chip() != Chip::Ipq5332
            || hifs[1].0.resources.chip() != Chip::Qcn6432
            || group.inventory().boots().iter().flatten().count() != 2
            || hifs
                .iter()
                .any(|hif| !hif.uses_group(group) || !group.inventory().contains(hif.boot()))
        {
            return Err(EINVAL.into());
        }
        // Allocation must precede any registration, even private ones.
        let storage = KBox::new_uninit(GFP_KERNEL).map_err(Error::from)?;
        let supported = group
            .recovery_runtime(
                hifs[0].boot(),
                |_| -> core::result::Result<bool, OperationError> {
                    if !hifs[0]
                        .prepare_recovery(wake.clone())
                        .map_err(OperationError::Hif)?
                    {
                        return Ok(false);
                    }
                    match hifs[1]
                        .prepare_recovery(wake.clone())
                        .map_err(OperationError::Hif)
                    {
                        Ok(true) => Ok(true),
                        result => {
                            hifs[0].discard_private_recovery()?;
                            result
                        }
                    }
                },
            )?
            .map_err(Failure::Operation)?;
        if !supported {
            return Ok(None);
        }
        Ok(Some(storage.write(Self {
            hifs,
            group: group.clone(),
            wake,
            phase: Phase::Private,
            host_state: HostState::default(),
            budget_ns,
            resample_ns,
            last_ns: None,
        })))
    }

    fn check_firmware(&self, firmware: [&UserPd; 2]) -> Result {
        for (hif, firmware) in self.hifs.iter().zip(firmware) {
            if hif.boot() != firmware.boot()
                || !hif
                    .0
                    .resources
                    .with(|resources| Ok(resources.device().raw() == firmware.device().raw()))?
            {
                return Err(EINVAL);
            }
        }
        Ok(())
    }

    /// Cancel only still-private registrations before any activation.
    pub(crate) fn discard_private(&mut self) -> Result {
        if !matches!(self.phase, Phase::Private) {
            return Err(EBUSY);
        }
        self.phase = Phase::Faulted;
        self.group.recovery_runtime(self.hifs[0].boot(), |_| {
            self.hifs[0].discard_private_recovery()?;
            self.hifs[1].discard_private_recovery()
        })?
    }

    /// Activate both original dedicated notifications before setup.
    ///
    /// # Safety
    /// The real physical routes have been qualified and this original
    /// pair worker is installed in the callback join/retirement graph.
    /// A failed partial activation requires original group retirement.
    #[inline(never)]
    pub(crate) unsafe fn activate(
        &mut self,
        firmware: [&UserPd; 2],
    ) -> core::result::Result<(), Failure> {
        if !matches!(self.phase, Phase::Private) {
            return Err(Failure::State);
        }
        self.check_firmware(firmware)?;
        let now = now_ns()?;
        let deadline_ns = now
            .checked_add(self.budget_ns.get())
            .ok_or(Failure::Clock)?;
        self.phase = Phase::Faulted;
        let group = self.group.clone();
        group.recovery_runtime(self.hifs[0].boot(), |_| {
            firmware[0].with_powered_group(firmware[1], || {
                // SAFETY: inherited original qualified-route and joined
                // process consumer contract, under both powered locks.
                unsafe {
                    self.hifs[0].activate_recovery()?;
                    self.hifs[1].activate_recovery()
                }
            })
        })??;
        self.last_ns = Some(now);
        self.phase = Phase::Publishing {
            deadline_ns,
            setups: [None; 2],
        };
        Ok(())
    }

    /// Permanently refuse new pair work. The original HIF close/join
    /// still owns callback synchronization and fenced allocation release.
    pub(crate) fn invalidate(&mut self) {
        self.phase = Phase::Faulted;
        self.host_state.invalidate();
    }

    /// Advance the exact original members from the group worker. Pending
    /// CE and host operations use their own wakeups, not recurring polls.
    #[inline(never)]
    pub(crate) fn advance(
        &mut self,
        firmware: [&UserPd; 2],
        host: &mut dyn HostStages<P>,
    ) -> core::result::Result<Progress, Failure>
    where
        P: RecoveryProtocol,
    {
        let group = self.group.clone();
        let result = group
            .recovery_runtime(self.hifs[0].boot(), |gate| {
                let now = now_ns()?;
                if self.last_ns.is_some_and(|last| now < last) {
                    return Err(Failure::Clock);
                }
                self.check_firmware(firmware)?;
                self.last_ns = Some(now);
                self.step(firmware, host, gate)
            })
            .map_err(Failure::from)
            .and_then(core::convert::identity);
        if result.is_err() {
            self.invalidate();
        }
        result
    }

    #[inline(never)]
    fn step(
        &mut self,
        firmware: [&UserPd; 2],
        host: &mut dyn HostStages<P>,
        gate: &mut RuntimeRecovery,
    ) -> core::result::Result<Progress, Failure>
    where
        P: RecoveryProtocol,
    {
        match &mut self.phase {
            Phase::Publishing {
                deadline_ns,
                setups,
            } => {
                if now_ns()? >= *deadline_ns {
                    return Err(Failure::SetupTimeout(*deadline_ns));
                }
                for (hif, setup) in self.hifs.iter().zip(setups.iter_mut()) {
                    if setup.is_none() {
                        if now_ns()? >= *deadline_ns {
                            return Err(Failure::SetupTimeout(*deadline_ns));
                        }
                        *setup = firmware[0]
                            .with_powered_group(firmware[1], || Ok(hif.publish_recovery_setup()))?
                            .map_err(|error| Failure::Operation(OperationError::Hif(error)))?;
                    }
                }
                let now = now_ns()?;
                if now >= *deadline_ns {
                    return Err(Failure::SetupTimeout(*deadline_ns));
                }
                let [Some(a), Some(b)] = *setups else {
                    return Ok(Progress {
                        event: Event::SetupPending,
                        next_ns: Some(*deadline_ns),
                    });
                };
                self.phase = Phase::Live(Pair::new(a, b, self.budget_ns).map_err(|_| EINVAL)?);
                Ok(Progress {
                    event: Event::PairReady,
                    next_ns: Some(now),
                })
            }
            Phase::Live(pair) => {
                let progress = Self::advance_live(
                    pair,
                    Ops {
                        members: Members {
                            hifs: &self.hifs,
                            firmware,
                            wake: &self.wake,
                            gate,
                        },
                        host,
                        state: &mut self.host_state,
                        host_wake: None,
                    },
                    self.resample_ns,
                )?;
                if cfg!(wireless_redox_live_umac_test)
                    && progress.event == Event::Recovery(PairProgress::Pending)
                    && progress.next_ns.is_none()
                    && gate.open()
                {
                    firmware[0]
                        .with_powered_group(firmware[1], || {
                            Ok(self.hifs[1].trigger_recovery_test())
                        })?
                        .map_err(|error| Failure::Operation(OperationError::Hif(error)))?;
                }
                Ok(progress)
            }
            Phase::Private | Phase::Faulted => Err(Failure::State),
        }
    }
    #[inline(never)]
    fn advance_live(
        pair: &mut Pair,
        mut ops: Ops<'_, P>,
        resample_ns: NonZeroU64,
    ) -> core::result::Result<Progress, Failure>
    where
        P: RecoveryProtocol,
    {
        let event = pair.advance(&mut ops).map_err(Failure::Protocol)?;
        let host_wake = ops.host_wake;
        if let PairProgress::Recovered(completed) = event {
            ops.state.recovered(completed)?;
            ops.host.recovered(completed, &ops.members)?;
            ops.members.gate.complete().map_err(|_| Failure::State)?;
            let pause = ops.state.physical.pause.as_ref().ok_or(EINVAL)?;
            let radios = ops.members.radios()?;
            pause
                .pause
                .resume_upper([&radios[0], &radios[1]], completed)?;
            ops.state.physical = PhysicalState::default();
        }
        let deadline = pair.deadline_ns();
        let now = now_ns()?;
        let next_ns = if event == PairProgress::Pending {
            let observation = pair
                .needs_observation_retry()
                .then(|| now.saturating_add(resample_ns.get()));
            [deadline, observation, host_wake]
                .into_iter()
                .flatten()
                .min()
        } else {
            // Advance after transitions without relying on a
            // fresh interrupt that may already have arrived.
            Some(now)
        };
        Ok(Progress {
            event: Event::Recovery(event),
            next_ns,
        })
    }
}
