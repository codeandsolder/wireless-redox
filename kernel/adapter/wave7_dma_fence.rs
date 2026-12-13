// SPDX-License-Identifier: GPL-2.0-only
//! Wave7 reset readback. A snapshot of reset requests is diagnostic evidence,
//! not authorization to release a DMA allocation. In particular it cannot
//! prove that a posted write has reached memory.

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(C)]
pub(crate) struct GccRegisters {
    pub(crate) q6_bcr: u32,
    pub(crate) wcss_bcr: u32,
    pub(crate) ce_bcr: u32,
    pub(crate) wcss_axim: u32,
    pub(crate) wcss_axis: u32,
    pub(crate) ce_axi: u32,
    pub(crate) ce_ahb: u32,
    pub(crate) wcss_axi: u32,
    pub(crate) wcssaon: u32,
    pub(crate) master_bridge: u32,
    pub(crate) slave_bridge: u32,
    pub(crate) pcie_bcr: u32,
    pub(crate) pcie_ahb: u32,
    pub(crate) pcie_aux: u32,
    pub(crate) pcie_axi_m: u32,
    pub(crate) pcie_axi_s: u32,
    pub(crate) pcie_axi_s_bridge: u32,
    pub(crate) pcie_link_down: u32,
    pub(crate) pcie_sticky: u32,
    pub(crate) q6_axim: u32,
    pub(crate) q6_axis: u32,
    pub(crate) q6_ahb: u32,
    pub(crate) q6_ahb_s: u32,
    pub(crate) q6ss_atbm: u32,
    pub(crate) q6_tsctr: u32,
    pub(crate) q6ss_pclkdbg: u32,
    pub(crate) wcss_ecahb: u32,
    pub(crate) q6ss_trig: u32,
}

/// Readback of one reset request, not the associated hardware completion.
/// GCC branch enable bits must not be interpreted as reset requests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Reset {
    Q6,
    Wcss,
    Ce,
    WcssAxiMaster,
    WcssAxiSlave,
    WcssAxiMasterClock,
    WcssAxiSlaveClock,
    WcssAon,
    WcssMasterBridgeClock,
    WcssSlaveBridgeClock,
    Pcie,
    PcieAhbClock,
    PcieAuxClock,
    PcieAxiMasterClock,
    PcieAxiSlaveClock,
    PcieAxiSlaveBridgeClock,
    PcieLinkDown,
    PciePipeSticky,
    PcieCoreSticky,
    PcieAxiSlaveSticky,
    PcieAxiMasterSticky,
}

impl GccRegisters {
    pub(crate) const fn asserted(self, reset: Reset) -> Option<bool> {
        let (word, bit) = match reset {
            Reset::Q6 => (self.q6_bcr, 0),
            Reset::Wcss => (self.wcss_bcr, 0),
            Reset::Ce => (self.ce_bcr, 0),
            Reset::WcssAxiMaster => (self.wcss_axi, 3),
            Reset::WcssAxiSlave => (self.wcss_axi, 2),
            Reset::WcssAxiMasterClock => (self.wcss_axim, 2),
            Reset::WcssAxiSlaveClock => (self.wcss_axis, 2),
            Reset::WcssAon => (self.wcssaon, 0),
            Reset::WcssMasterBridgeClock => (self.master_bridge, 2),
            Reset::WcssSlaveBridgeClock => (self.slave_bridge, 2),
            Reset::Pcie => (self.pcie_bcr, 0),
            Reset::PcieAhbClock => (self.pcie_ahb, 2),
            Reset::PcieAuxClock => (self.pcie_aux, 2),
            Reset::PcieAxiMasterClock => (self.pcie_axi_m, 2),
            Reset::PcieAxiSlaveClock => (self.pcie_axi_s, 2),
            Reset::PcieAxiSlaveBridgeClock => (self.pcie_axi_s_bridge, 2),
            Reset::PcieLinkDown => (self.pcie_link_down, 0),
            Reset::PciePipeSticky => (self.pcie_sticky, 0),
            Reset::PcieCoreSticky => (self.pcie_sticky, 1),
            Reset::PcieAxiSlaveSticky => (self.pcie_sticky, 2),
            Reset::PcieAxiMasterSticky => (self.pcie_sticky, 3),
        };
        if word == u32::MAX {
            None
        } else {
            Some(word & (1 << bit) != 0)
        }
    }
}

/// Observed root-port state, not endpoint isolation or a DMA fence.
/// The flush-mode fields come from the upstream Qualcomm root-port
/// recovery interface and still require Wave7 hardware qualification.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(C)]
pub(crate) struct ParfRegisters {
    pub(crate) sys_ctrl: u32,
    pub(crate) pm_status: u32,
    pub(crate) wr_addr_halt: u32,
    pub(crate) ltssm: u32,
    pub(crate) int_status: u32,
    pub(crate) status: u32,
    pub(crate) link_status: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PciePhase {
    Linked,
    Transition,
    DownNoFlush,
    DownFlushPending,
    DownFlushComplete,
}

impl ParfRegisters {
    pub(crate) const fn phase(self) -> Option<PciePhase> {
        if self.sys_ctrl == u32::MAX
            || self.pm_status == u32::MAX
            || self.wr_addr_halt == u32::MAX
            || self.ltssm == u32::MAX
            || self.int_status == u32::MAX
            || self.status == u32::MAX
            || self.link_status >= 0xffff
        {
            return None;
        }
        // Stock Q6 root firmware polls PARF+0x24 bit 30 during link training.
        // PCIe DLLLA is the independent standard Link Status indication.
        let firmware_ready = self.pm_status & (1 << 30) != 0;
        let dll_active = self.link_status & (1 << 13) != 0;
        let training = self.link_status & (1 << 11) != 0;
        let flush_mode = self.ltssm & (1 << 11) != 0;
        if training || firmware_ready != dll_active || (dll_active && flush_mode) {
            Some(PciePhase::Transition)
        } else if dll_active {
            Some(PciePhase::Linked)
        } else if !flush_mode {
            Some(PciePhase::DownNoFlush)
        } else if self.status & (1 << 8) != 0 {
            Some(PciePhase::DownFlushComplete)
        } else {
            Some(PciePhase::DownFlushPending)
        }
    }

    /// The stock init table programs this field to 30. It is an address
    /// threshold, not a count of remaining transactions.
    pub(crate) const fn write_halt_threshold(self) -> u8 {
        (self.wr_addr_halt & 0x3f) as u8
    }

    /// Was a low-to-high completion edge sampled during an observed
    /// link-down flush? A linked or no-flush sample is not a pending flush.
    /// The caller must correlate the same epoch.
    /// This does not prove that the endpoint is held isolated, that no
    /// intervening link reset occurred, or that integrated WCSS is drained.
    pub(crate) const fn completion_rise_since(self, before: Self) -> bool {
        matches!(before.phase(), Some(PciePhase::DownFlushPending))
            && before.status & (1 << 8) == 0
            && matches!(self.phase(), Some(PciePhase::DownFlushComplete))
    }
}

#[cfg(not(test))]
mod linux {
    use super::GccRegisters;
    use crate::{platform_resources::Owner, remoteproc::UserPd};
    use kernel::prelude::*;
    use wireless_ath12k::{
        ce_hw::{Chip, halt, observation},
        dp_hw,
        firmware_boot::Off,
        qrtr::Instance,
        transport::BootIdentity,
    };

    unsafe extern "C" {
        fn wireless_redox_wave7_gcc_snapshot(out: *mut GccRegisters) -> core::ffi::c_int;
    }

    /// The caller holds the original group serialization, outside the
    /// remoteproc and clock-provider locks. Record the two original boot
    /// identities alongside the sequential observations.
    #[derive(Debug)]
    pub(crate) struct Observation<T> {
        pub(crate) ahb: BootIdentity,
        pub(crate) hybrid: BootIdentity,
        pub(crate) registers: T,
    }

    fn validate_group(ahb: &UserPd, hybrid: &UserPd) -> Result {
        if ahb.instance() != Instance::wave7(Chip::Ipq5332, 1).map_err(|_| EINVAL)?
            || hybrid.instance() != Instance::wave7(Chip::Qcn6432, 2).map_err(|_| EINVAL)?
            || ahb.boot().device == hybrid.boot().device
            || !ahb.same_root(hybrid)
        {
            return Err(EINVAL);
        }

        Ok(())
    }

    /// Observe the original powered device's complete CE inventory.
    ///
    /// Run under the group recovery serialization, before stopping
    /// firmware. Do not call on a crashed or offline device. Neither a
    /// successful readback nor all CE acknowledgements authorize freeing
    /// any DMA allocation.
    pub(crate) fn observe_powered_ce(
        owner: &Owner,
        firmware: &UserPd,
    ) -> Result<observation::Observation> {
        validate_powered_member(owner, firmware)?;
        let observed =
            firmware.with_powered(|| owner.with(|armed| armed.fixed_mapping()?.observe_ce()))?;
        if observed.boot() != owner.boot() || observed.chip() != owner.chip() {
            return Err(EINVAL);
        }
        Ok(observed)
    }

    /// Common UMAC observation at the original powered recovery stage.
    /// This does not cover firmware-owned LMAC or interconnect queues.
    pub(crate) fn observe_powered_umac(
        owner: &Owner,
        firmware: &UserPd,
    ) -> Result<dp_hw::observation::Observation> {
        validate_powered_member(owner, firmware)?;
        let observed =
            firmware.with_powered(|| owner.with(|armed| armed.fixed_mapping()?.observe_umac()))?;
        if observed.boot() != owner.boot() {
            return Err(EINVAL);
        }
        Ok(observed)
    }

    /// Read both ordinary UMAC idle controllers under the original group
    /// transition locks. No aggregate sample authorizes DMA retirement.
    pub(crate) fn observe_group_umac_idle(
        owners: [&Owner; 2],
        firmware: [&UserPd; 2],
    ) -> Result<[dp_hw::observation::IdleObservation; 2]> {
        validate_group(firmware[0], firmware[1])?;
        for (owner, member) in owners.into_iter().zip(firmware) {
            validate_powered_member(owner, member)?;
        }
        firmware[0].with_powered_group(firmware[1], || {
            let first = owners[0].with(|armed| armed.fixed_mapping()?.observe_umac_idle())?;
            let second = owners[1].with(|armed| armed.fixed_mapping()?.observe_umac_idle())?;
            if first.boot() != owners[0].boot() || second.boot() != owners[1].boot() {
                return Err(EINVAL);
            }
            Ok([first, second])
        })
    }

    /// Exact block idle diagnostics for the original powered group.
    pub(crate) fn observe_group_umac_block_idle(
        owners: [&Owner; 2],
        firmware: [&UserPd; 2],
    ) -> Result<[dp_hw::observation::BlockIdleObservation; 2]> {
        validate_group(firmware[0], firmware[1])?;
        for (owner, member) in owners.into_iter().zip(firmware) {
            validate_powered_member(owner, member)?;
        }
        firmware[0].with_powered_group(firmware[1], || {
            let first = owners[0].with(|armed| armed.fixed_mapping()?.observe_umac_block_idle())?;
            let second =
                owners[1].with(|armed| armed.fixed_mapping()?.observe_umac_block_idle())?;
            if first.boot() != owners[0].boot()
                || first.chip() != owners[0].chip()
                || second.boot() != owners[1].boot()
                || second.chip() != owners[1].chip()
            {
                return Err(EINVAL);
            }
            Ok([first, second])
        })
    }

    /// Whole-cache block readbacks on both original powered radios.
    pub(crate) fn observe_group_reo_cache_block(
        owners: [&Owner; 2],
        firmware: [&UserPd; 2],
    ) -> Result<[dp_hw::observation::ReoCacheBlock; 2]> {
        validate_group(firmware[0], firmware[1])?;
        for (owner, member) in owners.into_iter().zip(firmware) {
            validate_powered_member(owner, member)?;
        }
        firmware[0].with_powered_group(firmware[1], || {
            let first = owners[0].with(|armed| armed.fixed_mapping()?.observe_reo_cache_block())?;
            let second =
                owners[1].with(|armed| armed.fixed_mapping()?.observe_reo_cache_block())?;
            if first.boot() != owners[0].boot() || second.boot() != owners[1].boot() {
                return Err(EINVAL);
            }
            Ok([first, second])
        })
    }

    /// Firmware-owned inter-radio WBM inventory, not a drain witness.
    pub(crate) fn observe_powered_wbm(
        owner: &Owner,
        firmware: &UserPd,
    ) -> Result<dp_hw::wbm::Observation> {
        validate_powered_member(owner, firmware)?;
        let observed =
            firmware.with_powered(|| owner.with(|armed| armed.fixed_mapping()?.observe_wbm()))?;
        if observed.boot() != owner.boot() {
            return Err(EINVAL);
        }
        Ok(observed)
    }

    /// Correlate both original WBM inventories with all three processor
    /// transition locks held. The caller has joined the group producers.
    /// This establishes numeric extent correspondence, not DMA isolation.
    pub(crate) fn observe_group_wbm(
        owners: [&Owner; 2],
        firmware: [&UserPd; 2],
        out: &mut Option<dp_hw::wbm::GroupProgress>,
    ) -> Result {
        *out = None;
        validate_group(firmware[0], firmware[1])?;
        for (owner, member) in owners.into_iter().zip(firmware) {
            validate_powered_member(owner, member)?;
        }
        let boots = [owners[0].boot(), owners[1].boot()];
        firmware[0].with_powered_group(firmware[1], || {
            let first = owners[0].with(|armed| armed.fixed_mapping()?.observe_wbm_progress())?;
            let second = owners[1].with(|armed| armed.fixed_mapping()?.observe_wbm_progress())?;
            correlate_wbm_progress(boots, &first, &second, out)
        })
    }

    // Keep correlation and the processor-lock callback in separate frames.
    #[inline(never)]
    fn correlate_wbm_progress(
        boots: [wireless_ath12k::transport::BootIdentity; 2],
        first: &dp_hw::wbm::Progress,
        second: &dp_hw::wbm::Progress,
        out: &mut Option<dp_hw::wbm::GroupProgress>,
    ) -> Result {
        *out = Some(
            dp_hw::wbm::GroupProgress::correlate(boots, [*first, *second]).map_err(|_| EINVAL)?,
        );
        Ok(())
    }

    /// Sample and correlate original TQM peer geometry under the paired
    /// powered transition locks. No idle or retirement token is produced.
    pub(crate) fn observe_group_tqm(
        owners: [&Owner; 2],
        firmware: [&UserPd; 2],
        out: &mut Option<[dp_hw::peer::Inventory<4>; 2]>,
    ) -> Result {
        *out = None;
        validate_group(firmware[0], firmware[1])?;
        for (owner, member) in owners.into_iter().zip(firmware) {
            validate_powered_member(owner, member)?;
        }
        let boots = [owners[0].boot(), owners[1].boot()];
        firmware[0].with_powered_group(firmware[1], || {
            let first = owners[0].with(|armed| armed.fixed_mapping()?.observe_tqm())?;
            let second = owners[1].with(|armed| armed.fixed_mapping()?.observe_tqm())?;
            dp_hw::peer::Inventory::<4>::correlate(boots, [&first, &second]).map_err(|_| EINVAL)?;
            *out = Some([first, second]);
            Ok(())
        })
    }

    /// Sample both prefetch gates under the original powered group locks.
    /// Can be called before OFF to establish the hold, then after OFF to
    /// recheck it. This is separate from the independent fabric fence.
    pub(crate) fn observe_group_tqm_prefetch(
        owners: [&Owner; 2],
        firmware: [&UserPd; 2],
    ) -> Result<[dp_hw::tqm::Observation; 2]> {
        validate_group(firmware[0], firmware[1])?;
        for (owner, member) in owners.into_iter().zip(firmware) {
            validate_powered_member(owner, member)?;
        }
        firmware[0].with_powered_group(firmware[1], || {
            let first = owners[0].with(|armed| armed.fixed_mapping()?.observe_tqm_prefetch())?;
            let second = owners[1].with(|armed| armed.fixed_mapping()?.observe_tqm_prefetch())?;
            Ok([first, second])
        })
    }

    /// Read both cache experiment inventories under original powered group
    /// locks. Neither the sampled DONE bit nor cache selection is a fence.
    pub(crate) fn observe_group_tqm_cache(
        owners: [&Owner; 2],
        firmware: [&UserPd; 2],
    ) -> Result<[dp_hw::tqm::CacheObservation; 2]> {
        validate_group(firmware[0], firmware[1])?;
        for (owner, member) in owners.into_iter().zip(firmware) {
            validate_powered_member(owner, member)?;
        }
        firmware[0].with_powered_group(firmware[1], || {
            let first = owners[0].with(|armed| armed.fixed_mapping()?.observe_tqm_cache())?;
            let second = owners[1].with(|armed| armed.fixed_mapping()?.observe_tqm_cache())?;
            if first.boot() != owners[0].boot() || second.boot() != owners[1].boot() {
                return Err(EINVAL);
            }
            Ok([first, second])
        })
    }

    /// Reobserve both original host-accessible peer gate samples under powered group locks.
    /// The RXDMA producer state is not host-accessible.
    pub(crate) fn observe_group_peer_admission(
        owners: [&Owner; 2],
        firmware: [&UserPd; 2],
        family: wireless_ath12k::qmi::diagnostic::PeerMlo,
    ) -> Result<dp_hw::peer::admission::fetch::HostObservation> {
        validate_group(firmware[0], firmware[1])?;
        for (owner, member) in owners.into_iter().zip(firmware) {
            validate_powered_member(owner, member)?;
        }
        firmware[0].with_powered_group(firmware[1], || {
            let first = owners[0]
                .with(|armed| armed.fixed_mapping()?.observe_peer_mlo_admission(family))?;
            let second = owners[1]
                .with(|armed| armed.fixed_mapping()?.observe_peer_mlo_admission(family))?;
            Ok(([first.0, second.0], [first.1, second.1]))
        })
    }

    /// Preserve original REO MLO input routes even if the corresponding
    /// remote RXDMA producers have not yet been resolved.
    pub(crate) fn observe_powered_reo_inputs(
        owner: &Owner,
        firmware: &UserPd,
    ) -> Result<dp_hw::peer::Inventory<2>> {
        validate_powered_member(owner, firmware)?;
        let observed = firmware
            .with_powered(|| owner.with(|armed| armed.fixed_mapping()?.observe_reo_inputs()))?;
        if observed.boot != owner.boot() {
            return Err(EINVAL);
        }
        observed.validate_local().map_err(|_| EINVAL)?;
        Ok(observed)
    }

    fn validate_powered_member(owner: &Owner, firmware: &UserPd) -> Result {
        let chip = owner.chip();
        let pd = match chip {
            Chip::Ipq5332 => 1,
            Chip::Qcn6432 => 2,
        };
        if owner.boot() != firmware.boot()
            || firmware.instance() != Instance::wave7(chip, pd).map_err(|_| EINVAL)?
        {
            return Err(EINVAL);
        }
        Ok(())
    }

    struct MloIo<'a>([&'a Owner; 2]);

    impl dp_hw::wbm::admission::Io for MloIo<'_> {
        type Error = Error;

        fn sample(&mut self, member: usize) -> Result<dp_hw::wbm::Progress> {
            self.0
                .get(member)
                .ok_or(EINVAL)?
                .with(|armed| armed.fixed_mapping()?.observe_wbm_progress())
        }

        fn clear(
            &mut self,
            member: usize,
            register: wireless_ath12k::srng_hw::Register,
            mask: u32,
            expected: u32,
        ) -> Result<u32> {
            self.0.get(member).ok_or(EINVAL)?.with(|armed| {
                armed
                    .fixed_mapping()?
                    .clear_mlo_bits(register, mask, expected)
            })
        }
    }

    impl dp_hw::wbm::parser::Io for MloIo<'_> {
        type Error = Error;

        fn sample(&mut self, member: usize) -> Result<dp_hw::wbm::ParserCache> {
            self.0
                .get(member)
                .ok_or(EINVAL)?
                .with(|armed| armed.fixed_mapping()?.observe_parser_cache())
        }

        fn request(&mut self, member: usize) -> Result {
            self.0
                .get(member)
                .ok_or(EINVAL)?
                .with(|armed| armed.fixed_mapping()?.request_parser_cache())
        }
    }

    impl dp_hw::general_stop::Io for MloIo<'_> {
        type Error = Error;

        fn sample(&mut self, member: usize) -> Result<dp_hw::general_stop::Sample> {
            self.0
                .get(member)
                .ok_or(EINVAL)?
                .with(|armed| armed.fixed_mapping()?.observe_general_stop())
        }

        fn clear(
            &mut self,
            member: usize,
            gate: dp_hw::general_stop::Gate,
            expected: u32,
        ) -> Result<u32> {
            self.0
                .get(member)
                .ok_or(EINVAL)?
                .with(|armed| armed.fixed_mapping()?.clear_general_stop(gate, expected))
        }
    }

    impl dp_hw::idle_trial::Io for MloIo<'_> {
        type Error = Error;

        fn now(&mut self) -> Result<u64> {
            use kernel::time::{ClockSource, Monotonic};
            u64::try_from(Monotonic::ktime_get()).map_err(|_| EIO)
        }

        fn sample(&mut self, member: usize) -> Result<dp_hw::idle_trial::Sample> {
            self.0
                .get(member)
                .ok_or(EINVAL)?
                .with(|armed| armed.fixed_mapping()?.observe_umac_idle_trial())
        }

        fn block_sample(
            &mut self,
            member: usize,
        ) -> Result<dp_hw::observation::BlockIdleObservation> {
            self.0
                .get(member)
                .ok_or(EINVAL)?
                .with(|armed| armed.fixed_mapping()?.observe_umac_block_idle())
        }

        fn change(
            &mut self,
            member: usize,
            original: dp_hw::idle_trial::Baseline,
            asserted: bool,
            deadline: u64,
        ) -> Result {
            self.0.get(member).ok_or(EINVAL)?.with(|armed| {
                armed
                    .fixed_mapping()?
                    .change_umac_idle_request(original, asserted, deadline)
            })
        }
    }

    fn parser_error(error: dp_hw::wbm::parser::Error<Error>) -> Error {
        use dp_hw::wbm::parser::Error as ParserError;
        match error {
            ParserError::Access(error) => error,
            ParserError::Foreign => EINVAL,
            ParserError::Changed | ParserError::Lost => EBUSY,
            ParserError::Timeout => ETIMEDOUT,
        }
    }

    fn admission_error(error: dp_hw::wbm::admission::Error<Error>) -> Error {
        use dp_hw::wbm::admission::Error as GateError;
        match error {
            GateError::Access(error) => error,
            GateError::Topology(_) | GateError::Changed => EINVAL,
            GateError::Busy | GateError::Reenabled => EBUSY,
            GateError::Readback => EIO,
        }
    }

    /// The original powered CE halt owner, retained across failed polls
    /// and retries. This owns a clone of the existing platform resource
    /// owner, not a second set of MMIO mappings or DMA allocations.
    pub(crate) struct PoweredCe {
        owner: Owner,
        session: halt::Session,
        tcl: dp_hw::tcl_halt::Session,
        rx: dp_hw::rx_gate::Session,
    }

    impl PoweredCe {
        pub(crate) fn new(owner: &Owner) -> Self {
            Self {
                owner: owner.clone(),
                session: halt::Session::new(owner.boot(), owner.chip()),
                tcl: dp_hw::tcl_halt::Session::new(owner.boot(), owner.chip()),
                rx: dp_hw::rx_gate::Session::new(owner.boot(), owner.chip()),
            }
        }

        /// Halt both physical CE inventories in one original powered epoch.
        /// Requires actual OFF acknowledgements on both members and the
        /// group producer-join barrier. No allocation release is permitted.
        pub(crate) fn halt_group(
            &mut self,
            peer: &mut Self,
            firmware: [&UserPd; 2],
            off: [Off; 2],
        ) -> Result {
            validate_group(firmware[0], firmware[1])?;
            for ((session, member), acknowledgement) in
                [&*self, &*peer].into_iter().zip(firmware).zip(off)
            {
                validate_powered_member(&session.owner, member)?;
                if acknowledgement.identity().boot != session.owner.boot()
                    || acknowledgement.chip() != session.owner.chip()
                {
                    return Err(EINVAL);
                }
            }

            firmware[0].with_powered_group(firmware[1], || {
                self.owner.with(|armed| {
                    armed
                        .fixed_mapping()?
                        .prepare_ce_after_off(&mut self.session)
                })?;
                peer.owner.with(|armed| {
                    armed
                        .fixed_mapping()?
                        .prepare_ce_after_off(&mut peer.session)
                })?;
                self.owner
                    .with(|armed| armed.fixed_mapping()?.halt_ce_after_off(&mut self.session))?;
                peer.owner
                    .with(|armed| armed.fixed_mapping()?.halt_ce_after_off(&mut peer.session))?;
                self.owner
                    .with(|armed| armed.fixed_mapping()?.verify_ce_held(&mut self.session))?;
                peer.owner
                    .with(|armed| armed.fixed_mapping()?.verify_ce_held(&mut peer.session))
            })
        }

        /// Hold both original common UMAC host source inventories after the
        /// group CE barrier. The recovery owner retains the original stop
        /// plans across retries and joins both producer sets before entry.
        /// This is a local SRNG stage, not a group DMA-release proof.
        pub(crate) fn halt_host_sources_group(
            &mut self,
            peer: &mut Self,
            firmware: [&UserPd; 2],
            stops: [&mut dp_hw::HostSourceStop; 2],
        ) -> Result {
            validate_group(firmware[0], firmware[1])?;
            let [first, second] = stops;
            for ((session, member), stop) in [&*self, &*peer]
                .into_iter()
                .zip(firmware)
                .zip([&*first, &*second])
            {
                validate_powered_member(&session.owner, member)?;
                if stop.boot() != session.owner.boot() {
                    return Err(EINVAL);
                }
            }

            firmware[0].with_powered_group(firmware[1], || {
                self.owner
                    .with(|armed| armed.fixed_mapping()?.verify_ce_held(&mut self.session))?;
                peer.owner
                    .with(|armed| armed.fixed_mapping()?.verify_ce_held(&mut peer.session))?;
                self.owner
                    .with(|armed| armed.fixed_mapping()?.prepare_host_ring_stop(first))?;
                peer.owner
                    .with(|armed| armed.fixed_mapping()?.prepare_host_ring_stop(second))?;
                self.owner
                    .with(|armed| armed.fixed_mapping()?.halt_host_rings(first))?;
                peer.owner
                    .with(|armed| armed.fixed_mapping()?.halt_host_rings(second))?;
                self.owner.with(|armed| {
                    let mapping = armed.fixed_mapping()?;
                    mapping.verify_ce_held(&mut self.session)?;
                    mapping.verify_host_rings_held(first)
                })?;
                peer.owner.with(|armed| {
                    let mapping = armed.fixed_mapping()?;
                    mapping.verify_ce_held(&mut peer.session)?;
                    mapping.verify_host_rings_held(second)
                })
            })
        }

        /// Hold both chip-specific TCL common consumer stops after the
        /// paired local source barrier. Preflight both before asserting
        /// either request, then recheck the original local and aggregate
        /// states together. This does not authorize DMA reclamation.
        pub(crate) fn halt_tcl_group(
            &mut self,
            peer: &mut Self,
            firmware: [&UserPd; 2],
            stops: [&dp_hw::HostSourceStop; 2],
        ) -> Result {
            validate_group(firmware[0], firmware[1])?;
            for ((session, member), stop) in [&*self, &*peer].into_iter().zip(firmware).zip(stops) {
                validate_powered_member(&session.owner, member)?;
                if stop.boot() != session.owner.boot() {
                    return Err(EINVAL);
                }
            }

            firmware[0].with_powered_group(firmware[1], || {
                for (member, stop) in [&mut *self, &mut *peer].into_iter().zip(stops) {
                    member.owner.with(|armed| {
                        let mapping = armed.fixed_mapping()?;
                        mapping.verify_ce_held(&mut member.session)?;
                        mapping.verify_host_rings_held(stop)?;
                        mapping.with_tcl_halt(&mut member.tcl, |session, io| session.prepare(io))
                    })?;
                }
                for member in [&mut *self, &mut *peer] {
                    member.owner.with(|armed| {
                        armed
                            .fixed_mapping()?
                            .with_tcl_halt(&mut member.tcl, |session, io| session.request(io))
                    })?;
                }
                for member in [&mut *self, &mut *peer] {
                    member.owner.with(|armed| {
                        armed
                            .fixed_mapping()?
                            .with_tcl_halt(&mut member.tcl, |session, io| session.wait_held(io))
                    })?;
                }
                for (member, stop) in [&mut *self, &mut *peer].into_iter().zip(stops) {
                    member.owner.with(|armed| {
                        let mapping = armed.fixed_mapping()?;
                        mapping.verify_ce_held(&mut member.session)?;
                        mapping.verify_host_rings_held(stop)?;
                        mapping
                            .with_tcl_halt(&mut member.tcl, |session, io| session.verify_held(io))
                    })?;
                }
                Ok(())
            })
        }

        /// Hold both members' original RXDMA0 receive gates in firmware
        /// order, after the paired CE, host-source and TCL barriers. Every
        /// stage reaches its local readback on both members before the
        /// next stage; no firmware-owned allocation is retired here.
        pub(crate) fn halt_receive_group(
            &mut self,
            peer: &mut Self,
            firmware: [&UserPd; 2],
            stops: [&dp_hw::HostSourceStop; 2],
        ) -> Result {
            validate_group(firmware[0], firmware[1])?;
            for ((session, member), stop) in [&*self, &*peer].into_iter().zip(firmware).zip(stops) {
                validate_powered_member(&session.owner, member)?;
                if stop.boot() != session.owner.boot() {
                    return Err(EINVAL);
                }
            }

            firmware[0].with_powered_group(firmware[1], || {
                for (member, stop) in [&mut *self, &mut *peer].into_iter().zip(stops) {
                    member.owner.with(|armed| {
                        let mapping = armed.fixed_mapping()?;
                        mapping.verify_ce_held(&mut member.session)?;
                        mapping.verify_host_rings_held(stop)?;
                        mapping.with_tcl_halt(&mut member.tcl, |session, io| {
                            session.verify_held(io)
                        })?;
                        mapping.with_rx_gate(&mut member.rx, |session, io| session.prepare(io))
                    })?;
                }
                for stage in dp_hw::rx_gate::Stage::ALL {
                    for member in [&mut *self, &mut *peer] {
                        member.owner.with(|armed| {
                            armed
                                .fixed_mapping()?
                                .with_rx_gate(&mut member.rx, |session, io| session.stop(io, stage))
                        })?;
                    }
                    for member in [&mut *self, &mut *peer] {
                        member.owner.with(|armed| {
                            armed
                                .fixed_mapping()?
                                .with_rx_gate(&mut member.rx, |session, io| {
                                    session.verify_through(io, stage)
                                })
                        })?;
                    }
                }
                for (member, stop) in [&mut *self, &mut *peer].into_iter().zip(stops) {
                    member.owner.with(|armed| {
                        let mapping = armed.fixed_mapping()?;
                        mapping.verify_ce_held(&mut member.session)?;
                        mapping.verify_host_rings_held(stop)?;
                        mapping.with_tcl_halt(&mut member.tcl, |session, io| {
                            session.verify_held(io)
                        })?;
                        mapping.with_rx_gate(&mut member.rx, |session, io| session.verify_held(io))
                    })?;
                }
                Ok(())
            })
        }

        fn verify_receive_held(&mut self, stop: &dp_hw::HostSourceStop) -> Result {
            self.owner.with(|armed| {
                let mapping = armed.fixed_mapping()?;
                mapping.verify_ce_held(&mut self.session)?;
                mapping.verify_host_rings_held(stop)?;
                mapping.with_tcl_halt(&mut self.tcl, |session, io| session.verify_held(io))?;
                mapping.with_rx_gate(&mut self.rx, |session, io| session.verify_held(io))
            })
        }

        /// Close both members' MLO output gates, then input gates and local
        /// SRNG requests while preserving all peer routes and ring storage.
        /// The group recovery owner retains the same admission session
        /// across failed operations. This is not a local-idle witness.
        pub(crate) fn close_mlo_admission_group(
            &mut self,
            peer: &mut Self,
            firmware: [&UserPd; 2],
            stops: [&dp_hw::HostSourceStop; 2],
            admission: &mut dp_hw::wbm::admission::Session,
        ) -> Result {
            validate_group(firmware[0], firmware[1])?;
            if admission.boots() != [self.owner.boot(), peer.owner.boot()] {
                return Err(EINVAL);
            }
            for ((session, member), stop) in [&*self, &*peer].into_iter().zip(firmware).zip(stops) {
                validate_powered_member(&session.owner, member)?;
                if stop.boot() != session.owner.boot() {
                    return Err(EINVAL);
                }
            }
            firmware[0].with_powered_group(firmware[1], || {
                self.verify_receive_held(stops[0])?;
                peer.verify_receive_held(stops[1])?;
                admission
                    .close(&mut MloIo([&self.owner, &peer.owner]))
                    .map_err(admission_error)?;
                self.verify_receive_held(stops[0])?;
                peer.verify_receive_held(stops[1])?;
                admission
                    .verify_closed(&mut MloIo([&self.owner, &peer.owner]))
                    .map_err(admission_error)
            })
        }

        /// Advance only one ordinary parser-cache request under the
        /// original powered pair. Verify every earlier local gate on
        /// both chips, before and after the operation.
        #[inline(never)]
        pub(crate) fn parser_step_group(
            &mut self,
            peer: &mut Self,
            firmware: [&UserPd; 2],
            stops: [&dp_hw::HostSourceStop; 2],
            admission: &mut dp_hw::wbm::admission::Session,
            parser: &mut dp_hw::wbm::parser::Session,
            deadline_ns: u64,
        ) -> Result<dp_hw::wbm::parser::Progress> {
            use kernel::time::{ClockSource, Monotonic};
            validate_group(firmware[0], firmware[1])?;
            let boots = [self.owner.boot(), peer.owner.boot()];
            if admission.boots() != boots || parser.boots() != boots {
                return Err(EINVAL);
            }
            for ((session, member), stop) in [&*self, &*peer].into_iter().zip(firmware).zip(stops) {
                validate_powered_member(&session.owner, member)?;
                if stop.boot() != session.owner.boot() {
                    return Err(EINVAL);
                }
            }
            firmware[0].with_powered_group(firmware[1], || {
                self.verify_receive_held(stops[0])?;
                peer.verify_receive_held(stops[1])?;
                admission
                    .verify_closed(&mut MloIo([&self.owner, &peer.owner]))
                    .map_err(admission_error)?;
                let now = u64::try_from(Monotonic::ktime_get()).map_err(|_| EIO)?;
                let progress = parser
                    .advance(&mut MloIo([&self.owner, &peer.owner]), now, deadline_ns)
                    .map_err(parser_error)?;
                self.verify_receive_held(stops[0])?;
                peer.verify_receive_held(stops[1])?;
                admission
                    .verify_closed(&mut MloIo([&self.owner, &peer.owner]))
                    .map_err(admission_error)?;
                if matches!(progress, dp_hw::wbm::parser::Progress::Held(_)) {
                    return Ok(dp_hw::wbm::parser::Progress::Held(
                        parser
                            .verify(&mut MloIo([&self.owner, &peer.owner]))
                            .map_err(parser_error)?,
                    ));
                }
                Ok(progress)
            })
        }

        /// Stop both original completion inventories only after all earlier
        /// producer gates and the parser cache flush are held. Neither member
        /// may write until both have established exact empty, idle geometry.
        #[inline(never)]
        pub(crate) fn halt_host_destinations_group(
            &mut self,
            peer: &mut Self,
            firmware: [&UserPd; 2],
            stops: [&dp_hw::HostSourceStop; 2],
            destinations: [&mut dp_hw::HostDestinationStop; 2],
            admission: &mut dp_hw::wbm::admission::Session,
            parser: &mut dp_hw::wbm::parser::Session,
        ) -> Result {
            validate_group(firmware[0], firmware[1])?;
            let boots = [self.owner.boot(), peer.owner.boot()];
            let [first, second] = destinations;
            if admission.boots() != boots
                || parser.boots() != boots
                || [first.boot(), second.boot()] != boots
            {
                return Err(EINVAL);
            }
            validate_powered_member(&self.owner, firmware[0])?;
            validate_powered_member(&peer.owner, firmware[1])?;
            firmware[0].with_powered_group(firmware[1], || {
                self.verify_receive_held(stops[0])?;
                peer.verify_receive_held(stops[1])?;
                admission
                    .verify_closed(&mut MloIo([&self.owner, &peer.owner]))
                    .map_err(admission_error)?;
                parser
                    .verify(&mut MloIo([&self.owner, &peer.owner]))
                    .map_err(parser_error)?;
                self.owner
                    .with(|armed| armed.fixed_mapping()?.prepare_host_ring_stop(first))?;
                peer.owner
                    .with(|armed| armed.fixed_mapping()?.prepare_host_ring_stop(second))?;
                self.owner
                    .with(|armed| armed.fixed_mapping()?.halt_host_rings(first))?;
                peer.owner
                    .with(|armed| armed.fixed_mapping()?.halt_host_rings(second))?;
                self.verify_receive_held(stops[0])?;
                peer.verify_receive_held(stops[1])?;
                admission
                    .verify_closed(&mut MloIo([&self.owner, &peer.owner]))
                    .map_err(admission_error)?;
                parser
                    .verify(&mut MloIo([&self.owner, &peer.owner]))
                    .map_err(parser_error)?;
                self.owner
                    .with(|armed| armed.fixed_mapping()?.verify_host_rings_held(first))?;
                peer.owner
                    .with(|armed| armed.fixed_mapping()?.verify_host_rings_held(second))
            })
        }

        /// Apply the firmware's additional WBM/REO general gates after
        /// both original host completion inventories are stopped.
        #[inline(never)]
        pub(crate) fn halt_general_group(
            &mut self,
            peer: &mut Self,
            firmware: [&UserPd; 2],
            stops: [&dp_hw::HostSourceStop; 2],
            destinations: [&dp_hw::HostDestinationStop; 2],
            admission: &mut dp_hw::wbm::admission::Session,
            parser: &mut dp_hw::wbm::parser::Session,
            general: &mut dp_hw::general_stop::Session,
        ) -> Result {
            validate_group(firmware[0], firmware[1])?;
            let boots = [self.owner.boot(), peer.owner.boot()];
            if general.boots() != boots
                || admission.boots() != boots
                || parser.boots() != boots
                || destinations.map(dp_hw::HostDestinationStop::boot) != boots
            {
                return Err(EINVAL);
            }
            validate_powered_member(&self.owner, firmware[0])?;
            validate_powered_member(&peer.owner, firmware[1])?;
            firmware[0].with_powered_group(firmware[1], || {
                self.verify_receive_held(stops[0])?;
                peer.verify_receive_held(stops[1])?;
                let mut io = MloIo([&self.owner, &peer.owner]);
                admission.verify_closed(&mut io).map_err(admission_error)?;
                parser.verify(&mut io).map_err(parser_error)?;
                self.owner.with(|armed| {
                    armed
                        .fixed_mapping()?
                        .verify_host_rings_held(destinations[0])
                })?;
                peer.owner.with(|armed| {
                    armed
                        .fixed_mapping()?
                        .verify_host_rings_held(destinations[1])
                })?;
                let result = general.close(&mut io);
                pr_info!(
                    "Wave7 general stop: original={:?} expected={:?} result={:?}\n",
                    general.original(),
                    general.expected(),
                    result
                );
                result.map_err(|_| EIO)?;
                self.verify_receive_held(stops[0])?;
                peer.verify_receive_held(stops[1])?;
                let mut io = MloIo([&self.owner, &peer.owner]);
                admission.verify_closed(&mut io).map_err(admission_error)?;
                parser.verify(&mut io).map_err(parser_error)?;
                self.owner.with(|armed| {
                    armed
                        .fixed_mapping()?
                        .verify_host_rings_held(destinations[0])
                })?;
                peer.owner.with(|armed| {
                    armed
                        .fixed_mapping()?
                        .verify_host_rings_held(destinations[1])
                })?;
                general.verify(&mut io).map_err(|_| EIO)
            })
        }

        /// One bounded idle diagnostic pass, with all earlier local gates
        /// and the original parser completion verified under the same
        /// powered pair lock before and after the operation.
        #[inline(never)]
        pub(crate) fn idle_step_group(
            &mut self,
            peer: &mut Self,
            firmware: [&UserPd; 2],
            stops: [&dp_hw::HostSourceStop; 2],
            destinations: [&dp_hw::HostDestinationStop; 2],
            admission: &mut dp_hw::wbm::admission::Session,
            parser: &mut dp_hw::wbm::parser::Session,
            general: &mut dp_hw::general_stop::Session,
            idle: &mut dp_hw::idle_trial::Session<Error>,
        ) -> Result<dp_hw::idle_trial::Progress> {
            validate_group(firmware[0], firmware[1])?;
            let boots = [self.owner.boot(), peer.owner.boot()];
            if admission.boots() != boots
                || parser.boots() != boots
                || idle.boots() != boots
                || general.boots() != boots
                || destinations.map(dp_hw::HostDestinationStop::boot) != boots
            {
                return Err(EINVAL);
            }
            for ((session, member), stop) in [&*self, &*peer].into_iter().zip(firmware).zip(stops) {
                validate_powered_member(&session.owner, member)?;
                if stop.boot() != session.owner.boot() {
                    return Err(EINVAL);
                }
            }
            firmware[0].with_powered_group(firmware[1], || {
                self.verify_receive_held(stops[0])?;
                peer.verify_receive_held(stops[1])?;
                admission
                    .verify_closed(&mut MloIo([&self.owner, &peer.owner]))
                    .map_err(admission_error)?;
                parser
                    .verify(&mut MloIo([&self.owner, &peer.owner]))
                    .map_err(parser_error)?;
                self.owner.with(|armed| {
                    armed
                        .fixed_mapping()?
                        .verify_host_rings_held(destinations[0])
                })?;
                peer.owner.with(|armed| {
                    armed
                        .fixed_mapping()?
                        .verify_host_rings_held(destinations[1])
                })?;
                general
                    .verify(&mut MloIo([&self.owner, &peer.owner]))
                    .map_err(|_| EIO)?;
                let progress = idle.advance(&mut MloIo([&self.owner, &peer.owner]));
                self.verify_receive_held(stops[0])?;
                peer.verify_receive_held(stops[1])?;
                admission
                    .verify_closed(&mut MloIo([&self.owner, &peer.owner]))
                    .map_err(admission_error)?;
                parser
                    .verify(&mut MloIo([&self.owner, &peer.owner]))
                    .map_err(parser_error)?;
                self.owner.with(|armed| {
                    armed
                        .fixed_mapping()?
                        .verify_host_rings_held(destinations[0])
                })?;
                peer.owner.with(|armed| {
                    armed
                        .fixed_mapping()?
                        .verify_host_rings_held(destinations[1])
                })?;
                general
                    .verify(&mut MloIo([&self.owner, &peer.owner]))
                    .map_err(|_| EIO)?;
                Ok(progress)
            })
        }

        /// Halt the host CE directions while the original firmware remains
        /// powered, after its correlated OFF acknowledgement and all producer
        /// joins. The group owner still owes the independent interconnect fence.
        pub(crate) fn halt(&mut self, firmware: &UserPd, off: Off) -> Result {
            validate_powered_member(&self.owner, firmware)?;
            if off.identity().boot != self.owner.boot() || off.chip() != self.owner.chip() {
                return Err(EINVAL);
            }
            firmware.with_powered(|| {
                self.owner
                    .with(|armed| armed.fixed_mapping()?.halt_ce_after_off(&mut self.session))
            })
        }
    }

    pub(crate) fn observe(ahb: &UserPd, hybrid: &UserPd) -> Result<Observation<GccRegisters>> {
        validate_group(ahb, hybrid)?;
        let mut gcc = GccRegisters::default();
        // SAFETY: the C helper writes exactly one C-layout value on success.
        kernel::error::to_result(unsafe { wireless_redox_wave7_gcc_snapshot(&mut gcc) })?;
        Ok(Observation {
            ahb: ahb.boot(),
            hybrid: hybrid.boot(),
            registers: gcc,
        })
    }
}

#[cfg(not(test))]
pub(crate) use linux::{
    Observation, PoweredCe, observe, observe_group_peer_admission, observe_group_reo_cache_block,
    observe_group_tqm, observe_group_tqm_cache, observe_group_tqm_prefetch,
    observe_group_umac_block_idle, observe_group_umac_idle, observe_group_wbm, observe_powered_ce,
    observe_powered_reo_inputs, observe_powered_umac, observe_powered_wbm,
};

#[cfg(test)]
mod tests {
    use super::*;

    const RESETS: [Reset; 21] = [
        Reset::Q6,
        Reset::Wcss,
        Reset::Ce,
        Reset::WcssAxiMaster,
        Reset::WcssAxiSlave,
        Reset::WcssAxiMasterClock,
        Reset::WcssAxiSlaveClock,
        Reset::WcssAon,
        Reset::WcssMasterBridgeClock,
        Reset::WcssSlaveBridgeClock,
        Reset::Pcie,
        Reset::PcieAhbClock,
        Reset::PcieAuxClock,
        Reset::PcieAxiMasterClock,
        Reset::PcieAxiSlaveClock,
        Reset::PcieAxiSlaveBridgeClock,
        Reset::PcieLinkDown,
        Reset::PciePipeSticky,
        Reset::PcieCoreSticky,
        Reset::PcieAxiSlaveSticky,
        Reset::PcieAxiMasterSticky,
    ];

    #[test]
    fn captured_running_board_has_no_asserted_resets() {
        let running = GccRegisters {
            wcss_axim: 1,
            wcss_axis: 1,
            ce_axi: 0x4221,
            ce_ahb: 1,
            master_bridge: 1,
            slave_bridge: 1,
            pcie_axi_m: 1,
            pcie_axi_s: 0x4221,
            pcie_axi_s_bridge: 1,
            ..Default::default()
        };
        assert!(
            RESETS
                .iter()
                .all(|reset| running.asserted(*reset) == Some(false))
        );
    }

    #[test]
    fn absent_reset_word_is_not_an_asserted_reset() {
        let registers = GccRegisters {
            q6_bcr: u32::MAX,
            pcie_sticky: u32::MAX,
            ..Default::default()
        };
        assert_eq!(registers.asserted(Reset::Q6), None);
        assert_eq!(registers.asserted(Reset::PcieCoreSticky), None);
        assert_eq!(registers.asserted(Reset::Wcss), Some(false));
    }

    #[test]
    fn bridge_and_sticky_requests_are_independent() {
        let registers = GccRegisters {
            wcss_axi: 8,
            wcss_axis: 5,
            pcie_sticky: 6,
            pcie_axi_m: 5,
            ..Default::default()
        };
        let observed: Vec<_> = RESETS
            .into_iter()
            .filter(|reset| registers.asserted(*reset) == Some(true))
            .collect();
        assert_eq!(
            observed,
            [
                Reset::WcssAxiMaster,
                Reset::WcssAxiSlaveClock,
                Reset::PcieAxiMasterClock,
                Reset::PcieCoreSticky,
                Reset::PcieAxiSlaveSticky,
            ]
        );
    }

    #[test]
    fn unrelated_status_and_clock_enable_bits_do_not_assert_reset() {
        let registers = GccRegisters {
            q6_bcr: 0xffff_fffe,
            wcss_bcr: 0xffff_fffe,
            ce_bcr: 0xffff_fffe,
            wcss_axim: 0xffff_fffb,
            wcss_axis: 0xffff_fffb,
            ce_axi: u32::MAX,
            ce_ahb: u32::MAX,
            wcss_axi: 0xffff_fff3,
            wcssaon: 0xffff_fffe,
            master_bridge: 0xffff_fffb,
            slave_bridge: 0xffff_fffb,
            pcie_bcr: 0xffff_fffe,
            pcie_ahb: 0xffff_fffb,
            pcie_aux: 0xffff_fffb,
            pcie_axi_m: 0xffff_fffb,
            pcie_axi_s: 0xffff_fffb,
            pcie_axi_s_bridge: 0xffff_fffb,
            pcie_link_down: 0xffff_fffe,
            pcie_sticky: 0xffff_fff0,
            ..Default::default()
        };
        assert!(
            RESETS
                .iter()
                .all(|reset| registers.asserted(*reset) == Some(false))
        );
    }

    #[test]
    fn pcie_link_down_flush_is_distinct_from_address_threshold() {
        let linked = ParfRegisters {
            pm_status: 0x4000_0000,
            wr_addr_halt: 30,
            ltssm: 0x111,
            link_status: 0x2023,
            ..Default::default()
        };
        let pending = ParfRegisters {
            ltssm: 0x900,
            pm_status: 0,
            link_status: 0,
            int_status: 2,
            ..linked
        };
        let complete = ParfRegisters {
            status: 0x100,
            ..pending
        };
        assert_eq!(linked.phase(), Some(PciePhase::Linked));
        assert_eq!(pending.phase(), Some(PciePhase::DownFlushPending));
        assert_eq!(complete.phase(), Some(PciePhase::DownFlushComplete));
        assert_eq!(complete.write_halt_threshold(), 30);
        assert!(!complete.completion_rise_since(linked));
        assert!(complete.completion_rise_since(pending));
        assert!(!complete.completion_rise_since(complete));
        let cleared = ParfRegisters {
            ltssm: 0x100,
            ..complete
        };
        assert_eq!(cleared.phase(), Some(PciePhase::DownNoFlush));
        assert!(!cleared.completion_rise_since(pending));
        assert!(!complete.completion_rise_since(cleared));
        let no_flush = ParfRegisters {
            status: 0,
            ..cleared
        };
        assert!(!complete.completion_rise_since(no_flush));
    }

    #[test]
    fn training_and_disagreeing_link_indications_are_not_completion() {
        let pending = ParfRegisters {
            ltssm: 0x800,
            ..Default::default()
        };
        for observation in [
            ParfRegisters {
                link_status: 0x800,
                status: 0x100,
                ..pending
            },
            ParfRegisters {
                pm_status: 0x40000000,
                status: 0x100,
                ..pending
            },
            ParfRegisters {
                link_status: 0x2000,
                status: 0x100,
                ..pending
            },
            ParfRegisters {
                pm_status: 0x40000000,
                link_status: 0x2000,
                status: 0x100,
                ..pending
            },
        ] {
            assert_eq!(observation.phase(), Some(PciePhase::Transition));
            assert!(!observation.completion_rise_since(pending));
        }
    }

    #[test]
    fn absent_register_reads_are_never_completion() {
        let pending = ParfRegisters {
            ltssm: 0x800,
            ..Default::default()
        };
        let complete = ParfRegisters {
            status: 0x100,
            ..pending
        };
        for invalid in [
            ParfRegisters {
                sys_ctrl: u32::MAX,
                ..complete
            },
            ParfRegisters {
                pm_status: u32::MAX,
                ..complete
            },
            ParfRegisters {
                wr_addr_halt: u32::MAX,
                ..complete
            },
            ParfRegisters {
                ltssm: u32::MAX,
                ..complete
            },
            ParfRegisters {
                int_status: u32::MAX,
                ..complete
            },
            ParfRegisters {
                status: u32::MAX,
                ..complete
            },
            ParfRegisters {
                link_status: 0xffff,
                ..complete
            },
        ] {
            assert_eq!(invalid.phase(), None);
            assert!(!invalid.completion_rise_since(pending));
            assert!(!complete.completion_rise_since(invalid));
        }
    }
}
