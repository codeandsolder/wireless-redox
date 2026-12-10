// SPDX-License-Identifier: GPL-2.0-only
//! Original Wave7 boot ingress before any wireless interface is installed.
//! The HIF retains negotiated service, regulatory and PHY events. There is
//! no data publication authority until an actual interface owner exists.

use core::{
    convert::Infallible,
    num::NonZeroU64,
    sync::atomic::{AtomicBool, Ordering},
};
use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
};
use wireless_ath12k::{
    cookie, dp_service, htc_ingress, monitor_output, monitor_status,
    platform_lifecycle::Quiesced,
    reo, rx_compact, rx_fragment, rx_link, rx_msdu, rx_poll,
    transport::{BootIdentity, VifTarget},
    wbm,
};

use super::{
    ath12k_production::FaultSignal, completions, datapath, htc, napi, packets::RxPacket,
    streaming::CpuPacket, tx_skb, wave7_services::BootRadio,
};

#[path = "wave7_protocol/calibration.rs"]
mod calibration;

/// One original boot's shared admission and final logical retirement.
/// No boot-local reference is retained by a successor's persistent owner.
#[pin_data]
pub(crate) struct Member {
    physical: BootRadio,
    fault: Arc<dyn FaultSignal>,
    retired: AtomicBool,
    #[pin]
    calibration: Mutex<calibration::State>,
}

impl Member {
    pub(crate) fn new(physical: BootRadio, fault: Arc<dyn FaultSignal>) -> Result<Arc<Self>> {
        Ok(Arc::pin_init(
            pin_init!(Self {
                physical,
                fault,
                retired: AtomicBool::new(false),
                calibration <- kernel::new_mutex!(calibration::State::new(), "wave7-calibration-qualification"),
            }),
            GFP_KERNEL,
        )?)
    }

    pub(crate) const fn boot(&self) -> BootIdentity {
        self.physical.boot()
    }

    pub(crate) const fn radio(&self) -> NonZeroU64 {
        self.physical.radio()
    }

    /// The original boot-local RF history checkout route. The discovery
    /// frontend does not open it; qualified control code uses this owner.
    pub(crate) fn physical(&self) -> &BootRadio {
        &self.physical
    }

    pub(crate) fn open(&self) -> bool {
        self.physical.admission().is_open()
    }

    pub(crate) fn retired(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }

    pub(crate) fn retire(&self, proof: &Quiesced) -> Result {
        if self.open() || !proof.contains(self.boot()) {
            return Err(EINVAL);
        }
        self.physical.returned()?;
        self.retired.store(true, Ordering::Release);
        Ok(())
    }

    pub(super) fn calibration_runtime(
        &self,
        hif: &super::hif_start::Owner<Protocol>,
        image: &wireless_ath12k::diagnostic_catalog::LoadedImage,
    ) -> Result<bool> {
        hif.with_runtime(|runtime| self.calibration.lock().advance(runtime, image))
    }

    pub(super) fn calibration_deadline(&self) -> Option<u64> {
        self.calibration.lock().deadline()
    }

    pub(super) fn join_calibration(&self) -> Result {
        self.calibration.lock().join()
    }

    fn fail(&self) {
        self.fault.failed(self.boot());
    }

    fn halt(&self) {
        self.fault.halt(self.boot());
    }
}

/// Actual original callback route. The initial discovery frontend does
/// not have any interface or packet producer, represented by uninhabited
/// TX metadata rather than a pretend successful terminal consumer.
#[derive(Clone)]
pub(crate) struct Protocol(pub(crate) Arc<Member>);

impl Protocol {
    fn impossible(owner: tx_skb::Owner<Infallible>) -> ! {
        match tx_skb::charge(&owner).context {}
    }
}

impl htc::Protocol for Protocol {
    type Metadata = Infallible;
    type Sink = Self;

    fn datapath_sink(&self, boot: BootIdentity) -> Result<Self> {
        if boot != self.0.boot() || !self.0.open() {
            return Err(ENODEV);
        }
        Ok(self.clone())
    }

    fn receive(&self, boot: BootIdentity, event: htc_ingress::Event, packet: CpuPacket) {
        use htc_ingress::Event;
        if boot != self.0.boot() {
            self.0.halt();
            return;
        }
        if cfg!(wireless_redox_calibration_qualification)
            && self.0.open()
            && matches!(
                event,
                Event::RawHtt(_)
                    | Event::Service {
                        service: wireless_ath12k::htc::Service::HTT,
                        ..
                    }
            )
        {
            if let Err(reason) = self.0.calibration.lock().observe(boot, event, &packet) {
                pr_warn!(
                    "Wave7 calibration ingress observation failed: {:?} {:?}\n",
                    boot,
                    reason
                );
            }
        }
        match event {
            // The original transport consumes these startup, service
            // and regulatory records before this callback. No second
            // firmware state or scan-list authority is created here.
            Event::ReadyRetained
            | Event::Credits
            | Event::Connected { .. }
            | Event::Control(_)
            | Event::Service { .. }
            | Event::RawHtt(_)
            | Event::Regulatory { .. }
            | Event::CalibrationVersion { .. }
            | Event::Discard
            | Event::ManagementRx { .. } => (),
            // No radar detector or role was enabled by this frontend.
            // Retire instead of acknowledging an unmatched observation
            // or retrying it on a fresh boot with no RF history update.
            Event::Radar { .. }
            | Event::Scan { .. }
            | Event::Key { .. }
            | Event::ManagementTx { .. }
            | Event::BeaconStatus { .. }
            | Event::Vdev { .. }
            | Event::Peer { .. } => {
                pr_err!("Wave7 unowned runtime event: {:?} {:?}\n", boot, event);
                self.0.halt();
            }
        }
    }

    fn management_retired(&self, _retired: htc::management::Retired) {
        // This is a CPU-owned original MPDU. No management command can
        // be submitted by the discovery frontend.
        pr_err!(
            "Wave7 unexpected management retirement: {:?}\n",
            self.0.boot()
        );
        self.0.halt();
    }

    fn rejected(&self, boot: BootIdentity, reason: htc_ingress::Error) {
        if boot != self.0.boot() || reason == htc_ingress::Error::WrongBoot {
            self.0.halt();
        }
    }

    fn fault(&self, boot: BootIdentity, reason: htc::Fault) {
        pr_err!("Wave7 HTC fault: {:?} {:?}\n", boot, reason);
        if boot == self.0.boot() {
            self.0.fail();
        } else {
            self.0.halt();
        }
    }

    fn monitor_drain(&self, target: VifTarget) {
        pr_err!("Wave7 unexpected monitor retirement: {:?}\n", target);
        self.0.halt();
    }
}

impl datapath::Sink<tx_skb::Owner<Infallible>> for Protocol {
    fn tx_eligible(&self, _: &tx_skb::Owner<Infallible>) -> bool {
        false
    }

    fn tx_retired(&self, result: completions::TxResult<tx_skb::Owner<Infallible>>) {
        match result {
            Ok(retired) => Self::impossible(retired.owner),
            Err(reason) => {
                pr_err!("Wave7 unowned TX completion: {:?}\n", reason);
                self.0.halt();
            }
        }
    }

    fn tx_notification(&self, _: wbm::Completion) {}

    fn tx_invalid(&self, _: wbm::Completion, reason: cookie::Error) {
        pr_err!("Wave7 invalid TX cookie: {:?}\n", reason);
        self.0.halt();
    }

    fn tx_aborted(&self, owner: tx_skb::Owner<Infallible>, _: &Quiesced) {
        Self::impossible(owner)
    }

    // No endpoint or activation exists. The original RX poll owns and
    // releases the borrowed CPU packet after this call.
    fn rx(&self, _: rx_msdu::Packet<'_, RxPacket>, _: rx_compact::Metadata) {}
    fn rx_rejected(&self, reason: rx_poll::Failure<Error>) {
        if matches!(
            reason,
            rx_poll::Failure::Claim(_)
                | rx_poll::Failure::Synchronize(_)
                | rx_poll::Failure::OccupiedAssembler
        ) {
            pr_err!("Wave7 RX ownership failure: {:?}\n", reason);
            self.0.fail();
        }
    }

    fn fragment(&self, input: rx_fragment::Input<RxPacket>) -> Option<rx_link::ReturnRequest> {
        // No collector can hold this fragment. Retire the CPU-owned buffer
        // before returning its exact coherent link to the original idle ring.
        drop(input.buffer);
        Some(input.link.return_idle())
    }

    fn exception_invalid(&self) {}

    fn reo(
        &self,
        result: core::result::Result<reo::Completion<reo::Ticket>, completions::StatusFailure>,
    ) {
        match result {
            Ok(completion) => pr_err!("Wave7 unowned REO completion: {:?}\n", completion),
            Err(completions::StatusFailure::Wire(reason)) => {
                pr_err!("Wave7 invalid REO status: {:?}\n", reason);
            }
            Err(completions::StatusFailure::Owner(reason)) => {
                pr_err!("Wave7 invalid REO owner: {:?}\n", reason);
            }
        }
        self.0.halt();
    }

    fn reo_aborted(&self, _: reo::Aborted<reo::Ticket>) {
        self.0.halt();
    }

    fn monitor_policy(&self) -> monitor_output::Policy {
        monitor_output::Policy::default()
    }
    fn monitor(&self, _: monitor_status::Delivery<'_>) {}
    fn process(&self, _: dp_service::Group) -> napi::Process {
        napi::Process::Ready
    }

    fn ring_fault(&self, work: dp_service::Work, fault: completions::ReadFault) {
        pr_err!("Wave7 ring fault: {:?} {:?}\n", work, fault);
        self.0.fail();
    }

    fn fault(&self, group: u8, reason: datapath::Fault) {
        pr_err!(
            "Wave7 datapath fault: {:?} {:?} {:?}\n",
            self.0.boot(),
            group,
            reason
        );
        self.0.fail();
    }

    fn drain(&self, proof: &Quiesced) -> Result {
        // This sink retains no CPU buffers, REO commands or endpoints.
        // The group owner marks retirement only after all physical owners
        // (including this exact callback route) have joined and drained.
        if self.0.open() || !proof.contains(self.0.boot()) {
            return Err(EINVAL);
        }
        Ok(())
    }
}
