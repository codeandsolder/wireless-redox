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
use wireless_mac80211::{clock_correlation::Domain, twt};
use wireless_mt7925::{
    dma_link,
    twt_dialog::{
        Acknowledged, CommandGate, CommandJoin, ExchangeFailure, Prepared, TsfBinding,
        clock::Observation,
    },
};

use crate::{
    mt7925_association::Producer,
    mt7925_driver::{DeviceRetirement, Frontend, Port},
    mt7925_station::Stations,
};

use crate::wireless_core::Arena;
use core::num::{NonZeroU8, NonZeroU64};
use wireless_mac80211::{telemetry::Clock, twt::Slot};
use wireless_mt7925::twt_dialog::{
    TABLE_COUNT,
    owner::{Owner, ReceiptSlot},
};

/// Original device-wide table and its heap-backed protocol receipts.
/// Store this in the existing Core frontend; no independent lock or queue.
pub(crate) type Agreements = Owner<Arena<Slot>, Arena<ReceiptSlot>>;

/// Allocate both original-slot-indexed stores before publication.
/// The caller provides a qualified table capacity and unique device epoch.
pub(crate) fn allocate(boot: wireless_mt7925::session::Epoch, epoch: NonZeroU64, clock: Clock, capacity: NonZeroU8) -> Result<Agreements> {
    if capacity.get() > TABLE_COUNT {
        return Err(EINVAL);
    }
    let count = usize::from(capacity.get());
    Owner::new(
        boot,
        epoch,
        clock,
        Arena::allocate(count, || Slot::EMPTY)?,
        Arena::allocate(count, || ReceiptSlot::EMPTY)?,
    )
    .map_err(|_| EINVAL)
}

/// Retire the exact original device-wide agreement owner after the
/// enclosing frontend has joined its original interfaces, associations,
/// callbacks and status owners. A closed Port or MCU ACK is insufficient.
pub(crate) fn retire<P: Frontend>(
    owner: &mut Agreements,
    port: &Port<P>,
    retired: &DeviceRetirement<'_, P>,
) -> Result {
    if !retired.matches(port) || retired.epoch() != owner.boot() {
        return Err(EINVAL);
    }
    owner.retire_boot(retired.epoch()).map_err(|_| EBUSY)
}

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

/// Execute the original guarded TWT action without borrowing the authority
/// across the sleepable MCU wait. The station/Core owner supplies short
/// publication and terminal-join callbacks, not a second agreement lock.
/// Enter the native association producer before Core, and let the caller
/// borrow the station registry only inside that existing lock order.
/// No association or Core gate is held across the response wait.
/// Every possibly published outcome remains uncertain until independent
/// physical installation or cleanup evidence resolves the exact ticket.
pub(crate) fn submit<P: Frontend>(
    port: &Port<P>,
    prepared: Prepared,
    publish: impl FnOnce(
        &Stations<P::Account, P::Status>,
        &Producer<'_, P::Account, P::Status, P::Receive>,
        &mut CommandGate<'_, '_>,
    ) -> Result,
    join: impl FnOnce(CommandJoin) -> core::result::Result<(), twt::Error>,
) -> core::result::Result<Acknowledged, Failure> {
    port.with_live(|live| {
        live.stations.serialize_tx(|| {
            live.engine
                .command(|transport| {
                    prepared.exchange(
                        transport,
                        |gate| {
                            live.association.with_producer(|producer| {
                                publish(live.stations, &producer, gate)
                                    .map_err(dma_link::Error::Platform)
                            })
                        },
                        join,
                    )
                })
                .map_err(Failure::Kernel)?
                .map_err(Failure::Firmware)
        })
    })
    .map_err(Failure::Kernel)?
}

// The common original station and control owner bracket. A callback can
// only read physical addresses, not reconstruct an association or table
// receipt outside the live Port. Keep the concrete entry points below.
fn read_guarded<P: Frontend, T>(
    port: &Port<P>,
    layout: wireless_mt7925::twt_dialog::diagnostic::Layout,
    validate: impl Fn(&wireless_mt7925::station::Registry) -> core::result::Result<(), wireless_mt7925::twt_dialog::Error>,
    observe: impl FnOnce(&mut dyn FnMut(u32) -> core::result::Result<u32, wireless_mt7925::boot::Error<Error>>) -> core::result::Result<T, wireless_mt7925::boot::Error<Error>>,
) -> core::result::Result<T, Failure> {
    use crate::mt7925_irq::ControlPlane;
    use wireless_mt7925::{boot, boot::Control, mmio::Address};

    port.with_live(|live| {
        if !live.context.ready_for(layout.epoch()) {
            return Err(Failure::Kernel(ENODEV));
        }
        live.stations.serialize_tx(|| {
            live.stations
                .encode(|registry| validate(registry))
                .map_err(Failure::Ownership)?;
            // Each register read holds the remap/IRQ-save lock only for
            // that access, not an entire autonomous firmware heap scan.
            let mut control = ControlPlane::port(&live.context.control);
            let sample = observe(&mut |address| {
                control.transaction(|regs, _| {
                    regs.read(Address::Physical(address)).map_err(boot::Error::Register)
                })
            }).map_err(|_| Failure::Kernel(EIO))?;
            live.stations
                .encode(|registry| validate(registry))
                .map_err(Failure::Ownership)?;
            Ok(sample)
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
    read_guarded(port, layout, |registry| binding.validate(registry), |read| layout.observe(binding, read))
}

/// Read one exact global scheduler row for standalone layout qualification.
#[inline(never)]
pub(crate) fn read_table<P: Frontend>(
    port: &Port<P>,
    binding: TsfBinding,
    layout: wireless_mt7925::twt_dialog::diagnostic::Layout,
    index: u8,
) -> core::result::Result<wireless_mt7925::twt_dialog::diagnostic::Observation<wireless_mt7925::twt_dialog::diagnostic::TableSample>, Failure> {
    read_guarded(port, layout, |registry| binding.validate(registry), |read| layout.observe_table(binding, index, read))
}

/// Obtain fresh evidence for the original joined publication. The Core
/// owner releases its borrow before this sleepable Port operation and
/// rejoins the same ticket afterwards.
#[inline(never)]
pub(crate) fn read_published_table<P: Frontend>(
    port: &Port<P>,
    layout: wireless_mt7925::twt_dialog::diagnostic::Layout,
    publication: &wireless_mt7925::twt_dialog::diagnostic::Publication,
) -> core::result::Result<wireless_mt7925::twt_dialog::diagnostic::Observation<wireless_mt7925::twt_dialog::diagnostic::PublishedSample>, Failure> {
    read_guarded(port, layout, |registry| publication.validate(registry), |read| layout.observe_publication(publication, read))
}

/// Read scheduler context and both heaps for the exact joined operation.
#[inline(never)]
pub(crate) fn read_published_scheduler<'a, P: Frontend>(
    port: &Port<P>,
    layout: wireless_mt7925::twt_dialog::diagnostic::Layout,
    publication: &wireless_mt7925::twt_dialog::diagnostic::Publication,
    scratch: &'a mut wireless_mt7925::twt_dialog::diagnostic::scheduler::Scratch,
) -> core::result::Result<wireless_mt7925::twt_dialog::diagnostic::Observation<wireless_mt7925::twt_dialog::diagnostic::scheduler::PublishedSample<'a>>, Failure> {
    read_guarded(port, layout, |registry| publication.validate(registry), |read| layout.observe_published_scheduler(publication, scratch, read))
}

/// Standalone physical qualification of row/context/heap layout.
#[inline(never)]
pub(crate) fn read_scheduler<'a, P: Frontend>(
    port: &Port<P>,
    binding: TsfBinding,
    layout: wireless_mt7925::twt_dialog::diagnostic::Layout,
    index: u8,
    scratch: &'a mut wireless_mt7925::twt_dialog::diagnostic::scheduler::Scratch,
) -> core::result::Result<wireless_mt7925::twt_dialog::diagnostic::Observation<wireless_mt7925::twt_dialog::diagnostic::scheduler::Sample<'a>>, Failure> {
    read_guarded(port, layout, |registry| binding.validate(registry), |read| layout.observe_scheduler(binding, index, scratch, read))
}
