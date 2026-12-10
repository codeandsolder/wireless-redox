// SPDX-License-Identifier: GPL-2.0-only
//! Sleepable TWT firmware transactions on the original PCI Port.
//!
//! The shared TWT authority remains the agreement owner. This adapter does
//! not advertise capabilities or infer installed state from a result ACK.
//! The caller owns management action routing and independent physical proof.

use kernel::{
    prelude::*,
    time::{ClockSource, Monotonic},
};
use wireless_mac80211::{
    clock_correlation::Domain,
    twt::{Authority, Slot},
};
use wireless_mt7925::{
    dma_link,
    twt_dialog::{Acknowledged, ExchangeFailure, Prepared, TsfBinding, clock::Observation},
};

use crate::mt7925_driver::{Frontend, Port};

type FirmwareError = ExchangeFailure<dma_link::Error<Error, Error>>;

#[derive(Debug)]
pub(crate) enum Failure {
    Kernel(Error),
    Firmware(FirmwareError),
    Ownership(wireless_mt7925::twt_dialog::Error),
}

/// Read an original BSS TSF without assigning it a host clock epoch.
/// The binding retains the acknowledged BASIC hardware-BSSID selector.
/// Port and station-operation ownership serialize the actual
/// BSS through command publication, response and the final identity check.
pub(crate) fn read_tsf<P: Frontend>(
    port: &Port<P>,
    binding: TsfBinding,
    host: Domain,
) -> core::result::Result<Observation, Failure> {
    if host.clock.hz.get() != 1_000_000_000 {
        return Err(Failure::Kernel(EINVAL));
    }
    port.with_live(|live| {
        live.stations.serialize_tx(|| {
            live.stations
                .encode(|registry| binding.validate(registry))
                .map_err(Failure::Ownership)?;
            let report = live
                .engine
                .command(|transport| {
                    binding.observe(
                        transport,
                        host,
                        || Monotonic::ktime_get() as u64,
                        |doorbell| {
                            live.stations.encode(|registry| {
                                binding
                                    .validate(registry)
                                    .map_err(|_| dma_link::Error::Platform(EINVAL))?;
                                doorbell.commit();
                                Ok(())
                            })
                        },
                    )
                })
                .map_err(Failure::Kernel)?
                .map_err(Failure::Firmware)?;
            live.stations
                .encode(|registry| binding.validate(registry))
                .map_err(Failure::Ownership)?;
            Ok(report)
        })
    })
    .map_err(Failure::Kernel)?
}

/// Execute a previously prepared shared TWT action under its exclusive
/// authority owner, outside Core and RTNL. The borrowed authority must
/// not be needed by firmware RX callbacks. Never submit the same action
/// concurrently using a second owner. The original shared ticket is marked
/// uncertain for every possibly published outcome (including a result ACK);
/// a known-unpublished failure leaves the ticket available for the same
/// owner's retry. Definitive installation/cleanup remains a separate join.
pub(crate) fn submit<P: Frontend, S: AsRef<[Slot]> + AsMut<[Slot]>>(
    port: &Port<P>,
    authority: &mut Authority<S>,
    prepared: Prepared,
) -> core::result::Result<Acknowledged, Failure> {
    port.with_live(|live| {
        live.stations.serialize_tx(|| {
            live.stations
                .encode(|registry| prepared.validate(authority, registry))
                .map_err(Failure::Ownership)?;
            let result = live
                .engine
                .command(|transport| {
                    prepared
                        .exchange(authority, transport, |authority, doorbell| {
                            live.stations.encode(|registry| {
                                prepared
                                    .validate(authority, registry)
                                    .map_err(|_| dma_link::Error::Platform(EINVAL))?;
                                doorbell.commit();
                                Ok(())
                            })
                        })
                        .map_err(Failure::Firmware)
                })
                .map_err(Failure::Kernel)?;
            result
        })
    })
    .map_err(Failure::Kernel)?
}

/// Read the guarded diagnostic BSS row under the original boot and station
/// owner. This raw observation is deliberately separate from MCU exchange,
/// installation completion and the clock/service-window proof.
#[inline(never)]
pub(crate) fn read_diagnostic<P: Frontend>(
    port: &Port<P>,
    binding: TsfBinding,
    layout: wireless_mt7925::twt_dialog::diagnostic::Layout,
) -> core::result::Result<wireless_mt7925::twt_dialog::diagnostic::Observation, Failure> {
    use crate::mt7925_irq::ControlPlane;
    use wireless_mt7925::{boot, boot::Control, mmio::Address};

    port.with_live(|live| {
        if !live.context.ready_for(layout.epoch()) {
            return Err(Failure::Kernel(ENODEV));
        }
        live.stations.serialize_tx(|| {
            live.stations
                .encode(|registry| binding.validate(registry))
                .map_err(Failure::Ownership)?;
            let sample = ControlPlane::port(&live.context.control)
                .transaction(|regs, _| {
                    layout.observe(binding, |address| {
                        regs.read(Address::Physical(address))
                            .map_err(boot::Error::Register)
                    })
                })
                .map_err(|_| Failure::Kernel(EIO))?;
            live.stations
                .encode(|registry| binding.validate(registry))
                .map_err(Failure::Ownership)?;
            Ok(sample)
        })
    })
    .map_err(Failure::Kernel)?
}
