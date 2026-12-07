// SPDX-License-Identifier: GPL-2.0-only
//! Compile the complete shared-radio/PCI producer with actual portable
//! owner types. The diagnostic module neither registers this driver nor
//! creates a physical device; these function pointers force code generation.

use core::num::NonZeroUsize;
use kernel::{device::Core as DeviceCore, pci, prelude::*, sync::Arc};
use wireless_cfg80211::{
    dispatch,
    endpoint::Activation,
    inventory::{Registry, WiphyId},
    regulatory as rf,
    runtime::station::{self, LinkBinding, TxLink},
};
use wireless_mac80211::{
    mlme,
    runtime::tx::{Peer, Reserved, Route},
    tx_scheduler::{Ac, Cancel},
};
use wireless_mt7925::{session::Epoch, tx, tx_admission::InterfaceRoute};

use super::{
    host_skb::HostSkb,
    lifecycle_check::Diagnostic,
    mt7925_device,
    mt7925_driver::{Frontend, Port},
    mt7925_netdev::scheduled::{
        Account, Policy, Proofs,
        pump::{self, Clock, Doorbell, Link, Pick},
        terminal,
    },
    mt7925_station::Stations,
    mt7925_wiphy::Published,
    netdev::{Submission, Transmit},
    production_core::Core,
    streaming::CpuPacket,
    wireless_core::{Radio, Rf},
};

type Status = Arc<terminal::Deferred<super::lifecycle_check::TerminalDiagnostic>>;
struct PciFrontend(Status);

// SAFETY: this is a compile-only frontend, not registered or probed.
// It supplies the same native owner types as the production pump.
unsafe impl Frontend for PciFrontend {
    type Account = Account;
    type Status = Status;
    type Events = Diagnostic;
    type Receive = Diagnostic;
    type Other = Diagnostic;
    type Recovery = Diagnostic;

    fn prepare(_: &pci::Device<DeviceCore>, _: Epoch) -> Result<Self> {
        Ok(Self(terminal::Deferred::allocate(
            super::lifecycle_check::TerminalDiagnostic,
        )?))
    }

    fn limits(&self) -> mt7925_device::Limits {
        Diagnostic.limits()
    }

    fn status(&self) -> Status {
        self.0.clone()
    }

    fn recovery(&self) -> Diagnostic {
        Diagnostic
    }

    fn callbacks(
        &mut self,
        _: &Arc<Stations<Account, Status>>,
    ) -> Result<(Diagnostic, Diagnostic, [Diagnostic; 2])> {
        Ok((Diagnostic, Diagnostic, [Diagnostic, Diagnostic]))
    }

    fn publish(&mut self, _: Arc<Port<Self>>) -> Result {
        Err(ENOTSUPP)
    }

    fn unpublish(&mut self) -> Result {
        Ok(())
    }

    fn retire_frontend(&mut self) -> Result {
        terminal::Deferred::seal_join(&self.0)
    }
}

/// Actual shared owner types, supplied by a caller in the code-generation
/// fixture. These are not a second set of owners in the production path.
struct Shared {
    epoch: Epoch,
    rf: Rf<rf::Policy<'static>>,
    radio: Radio<CpuPacket>,
    peer: Peer<wireless_mac80211::runtime::tx::key::HardwareKeys>,
    station: mlme::Station,
    binding: LinkBinding,
    activation: Activation<InterfaceRoute>,
    data: Route,
    control: Route,
    policy: Policy,
    proofs: Arc<Proofs>,
}

fn link<'a>(
    binding: LinkBinding,
    peer: &'a Peer<wireless_mac80211::runtime::tx::key::HardwareKeys>,
    station: &'a mlme::Station,
    native: InterfaceRoute,
    policy: Policy,
    proofs: &Arc<Proofs>,
) -> Link<'a, wireless_mac80211::runtime::tx::key::HardwareKeys> {
    Link {
        shared: TxLink {
            binding,
            peer,
            station,
        },
        native,
        policy,
        proofs: proofs.clone(),
    }
}

impl pump::Owner<PciFrontend> for Shared {
    fn epoch(&self) -> Epoch {
        self.epoch
    }

    fn enqueue(
        &mut self,
        registry: &mut Registry<'_, Published>,
        activation: Activation<InterfaceRoute>,
        packet: CpuPacket,
        clock: Clock,
    ) -> core::result::Result<(), station::Rejected<CpuPacket>> {
        let route = if packet
            .ethernet_header()
            .is_some_and(|h| h.protocol == self.peer.policy().ethertype)
        {
            self.control
        } else {
            self.data
        };
        let link = TxLink {
            binding: self.binding,
            peer: &self.peer,
            station: &self.station,
        };
        pump::enqueue(
            registry,
            &mut self.rf.owner(),
            &mut self.radio,
            &link,
            (activation, self.activation),
            route,
            packet,
            clock,
        )
    }

    fn select(
        &mut self,
        registry: &mut Registry<'_, Published>,
        ac: Ac,
        clock: Clock,
        slot: &mut pump::Slot,
    ) -> Pick {
        let (peer, station) = (&self.peer, &self.station);
        let (binding, native, policy, proofs) = (
            self.binding,
            self.activation.route(),
            self.policy,
            &self.proofs,
        );
        pump::select(
            registry,
            &mut self.rf.owner(),
            &mut self.radio,
            ac,
            clock,
            slot,
            |route| {
                if route.owner() != peer.owner() {
                    return Err(dispatch::Error::STALE);
                }
                Ok(link(binding, peer, station, native, policy, proofs))
            },
            |packet| u32::try_from(packet.bytes().len()).unwrap_or(u32::MAX),
        )
    }

    fn publish(
        &mut self,
        registry: &mut Registry<'_, Published>,
        doorbell: Doorbell<'_, '_, PciFrontend>,
    ) -> core::result::Result<usize, tx::Error<Error>> {
        let (peer, station) = (&self.peer, &self.station);
        doorbell.publish(registry, &mut self.rf.owner(), &mut self.radio, |route| {
            if route.owner() != peer.owner() {
                return Err(dispatch::Error::STALE);
            }
            Ok((peer, station))
        })
    }

    fn cancel(
        &mut self,
        _: &mut Registry<'_, Published>,
        reserved: &mut Option<Reserved<CpuPacket>>,
        clock: Clock,
    ) -> Result {
        // This fixture never admits live traffic or control-port cookies.
        // Production transfers a returned terminal owner to its status work.
        self.radio
            .cancel_reserved(reserved, Cancel::Return, clock.us)
            .map(|_| ())
            .map_err(|_| EIO)
    }
}

type Pump = pump::Pump<PciFrontend, Shared, (), super::lifecycle_check::TerminalDiagnostic>;
type Endpoint =
    pump::EndpointTx<PciFrontend, Shared, (), super::lifecycle_check::TerminalDiagnostic>;

#[used]
static ALLOCATE: fn(
    Core<Published, Shared, ()>,
    WiphyId,
    Arc<Port<PciFrontend>>,
    Status,
    NonZeroUsize,
) -> Result<Arc<Pump>> = Pump::allocate;
#[used]
static KICK: fn(&Arc<Pump>) = Pump::kick;
#[used]
static CLOSE: fn(&Arc<Pump>) -> Result = Pump::close_join;
#[used]
static SUBMIT: fn(&Endpoint, Activation<InterfaceRoute>, HostSkb) -> Submission = Endpoint::submit;
