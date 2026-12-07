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
    pub(crate) pcie_axi_m: u32,
    pub(crate) pcie_axi_s: u32,
    pub(crate) pcie_axi_s_bridge: u32,
    pub(crate) pcie_link_down: u32,
    pub(crate) pcie_sticky: u32,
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
    pub(crate) const fn asserted(self, reset: Reset) -> bool {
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
            Reset::PcieAxiMasterClock => (self.pcie_axi_m, 2),
            Reset::PcieAxiSlaveClock => (self.pcie_axi_s, 2),
            Reset::PcieAxiSlaveBridgeClock => (self.pcie_axi_s_bridge, 2),
            Reset::PcieLinkDown => (self.pcie_link_down, 0),
            Reset::PciePipeSticky => (self.pcie_sticky, 0),
            Reset::PcieCoreSticky => (self.pcie_sticky, 1),
            Reset::PcieAxiSlaveSticky => (self.pcie_sticky, 2),
            Reset::PcieAxiMasterSticky => (self.pcie_sticky, 3),
        };
        word & (1 << bit) != 0
    }
}

#[cfg(not(test))]
/// Raw request and acknowledgement words from the WCSS bridge controller.
/// A matching request/acknowledgement alone is not a DMA-drain proof.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(C)]
pub(crate) struct BridgeRegisters {
    pub(crate) master_request: u32,
    pub(crate) master_ack: u32,
    pub(crate) slave_request: u32,
    pub(crate) slave_ack: u32,
}

#[cfg(not(test))]
mod linux {
    use super::{BridgeRegisters, GccRegisters};
    use crate::remoteproc::UserPd;
    use kernel::prelude::*;
    use wireless_ath12k::{ce_hw::Chip, qrtr::Instance, transport::BootIdentity};

    unsafe extern "C" {
        fn wireless_redox_wave7_gcc_snapshot(out: *mut GccRegisters) -> core::ffi::c_int;
        fn wireless_redox_wave7_bridge_snapshot(out: *mut BridgeRegisters) -> core::ffi::c_int;
    }

    /// The caller holds the original group serialization, outside the
    /// remoteproc and clock-provider locks. Record the two original boot
    /// identities alongside the sequential observations.
    #[derive(Debug)]
    pub(crate) struct Snapshot {
        pub(crate) ahb: BootIdentity,
        pub(crate) hybrid: BootIdentity,
        pub(crate) gcc: GccRegisters,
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

    pub(crate) fn observe(ahb: &UserPd, hybrid: &UserPd) -> Result<Snapshot> {
        validate_group(ahb, hybrid)?;
        let mut gcc = GccRegisters::default();
        // SAFETY: the C helper writes exactly one C-layout value on success.
        kernel::error::to_result(unsafe { wireless_redox_wave7_gcc_snapshot(&mut gcc) })?;
        Ok(Snapshot {
            ahb: ahb.boot(),
            hybrid: hybrid.boot(),
            gcc,
        })
    }

    /// # Safety
    /// The caller must establish that AP access to the WCSS TCSR bridge
    /// registers is valid in the current power state and serialize both
    /// UserPDs. Do not invoke this during an unqualified transition.
    pub(crate) unsafe fn observe_bridge(ahb: &UserPd, hybrid: &UserPd) -> Result<BridgeRegisters> {
        validate_group(ahb, hybrid)?;
        let mut bridge = BridgeRegisters::default();
        // SAFETY: the caller establishes access and the output is valid.
        kernel::error::to_result(unsafe { wireless_redox_wave7_bridge_snapshot(&mut bridge) })?;
        Ok(bridge)
    }
}

#[cfg(not(test))]
pub(crate) use linux::{Snapshot, observe, observe_bridge};

#[cfg(test)]
mod tests {
    use super::*;

    const RESETS: [Reset; 19] = [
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
        assert!(RESETS.iter().all(|reset| !running.asserted(*reset)));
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
            .filter(|reset| registers.asserted(*reset))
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
            pcie_axi_m: 0xffff_fffb,
            pcie_axi_s: 0xffff_fffb,
            pcie_axi_s_bridge: 0xffff_fffb,
            pcie_link_down: 0xffff_fffe,
            pcie_sticky: 0xffff_fff0,
        };
        assert!(RESETS.iter().all(|reset| !registers.asserted(*reset)));
    }
}
