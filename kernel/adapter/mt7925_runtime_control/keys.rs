// SPDX-License-Identifier: GPL-2.0-only
//! Native station key commands. Management integrity keys are programmed
//! only in the existing host replay owner, never as firmware data keys.

use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::{
    dispatch::{self, keys, replies},
    inventory::{Activation, InterfaceId, ProfileSource},
    runtime::production::Response,
};
use wireless_mac80211::{
    rx_fragments::PacketNumber,
    rx_security::{Algorithm, BipAlgorithm, Install, Outcome, Scope},
};
use wireless_mt7925::management_rx;

use crate::{
    mt7925_association::Material,
    mt7925_driver::{Frontend, Live, Port},
    mt7925_netdev::scheduled::{Account, terminal},
    mt7925_production::Device,
    production_core::Core,
};

use super::integrity::{Integrity, Prepared};
type DResult<T> = dispatch::Result<T>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct KeyRoute {
    pub(crate) interface: InterfaceId,
    pub(crate) activation: Activation,
    pub(crate) scope: keys::Scope,
    pub(crate) binding: management_rx::Binding,
    pub(crate) index: u8,
}

impl KeyRoute {
    fn native_scope(self) -> Scope {
        let link = self.binding.source().link();
        match self.scope {
            keys::Scope::Pairwise(_) => Scope::Pairwise { peer: link.peer },
            keys::Scope::Group { .. } => Scope::Group {
                peer: link.peer,
                link: link.lifetime,
            },
        }
    }
}

fn errno(error: Error) -> dispatch::Error {
    dispatch::Error::platform(error.to_errno())
}

fn algorithm(cipher: u32) -> DResult<BipAlgorithm> {
    match cipher {
        0x000f_ac06 => Ok(BipAlgorithm::Cmac128),
        0x000f_ac0b => Ok(BipAlgorithm::Gmac128),
        0x000f_ac0c => Ok(BipAlgorithm::Gmac256),
        0x000f_ac0d => Ok(BipAlgorithm::Cmac256),
        _ => Err(dispatch::Error::INVALID),
    }
}

fn selector(algorithm: BipAlgorithm) -> u32 {
    match algorithm {
        BipAlgorithm::Cmac128 => 0x000f_ac06,
        BipAlgorithm::Gmac128 => 0x000f_ac0b,
        BipAlgorithm::Gmac256 => 0x000f_ac0c,
        BipAlgorithm::Cmac256 => 0x000f_ac0d,
    }
}

fn data_algorithm(cipher: u32) -> DResult<Algorithm> {
    match cipher {
        0x000f_ac02 => Ok(Algorithm::Tkip),
        0x000f_ac04 => Ok(Algorithm::Ccmp128),
        0x000f_ac08 => Ok(Algorithm::Gcmp128),
        0x000f_ac09 => Ok(Algorithm::Gcmp256),
        0x000f_ac0a => Ok(Algorithm::Ccmp256),
        _ => Err(dispatch::Error::INVALID),
    }
}

fn data_selector(algorithm: Algorithm) -> u32 {
    match algorithm {
        Algorithm::Tkip => 0x000f_ac02,
        Algorithm::Ccmp128 => 0x000f_ac04,
        Algorithm::Gcmp128 => 0x000f_ac08,
        Algorithm::Gcmp256 => 0x000f_ac09,
        Algorithm::Ccmp256 => 0x000f_ac0a,
    }
}

pub(crate) fn supported_cipher(cipher: u32) -> bool {
    algorithm(cipher).is_ok() || data_algorithm(cipher).is_ok()
}

/// Retain original material securely for out-of-Core transform creation.
pub(crate) enum Action {
    Install {
        algorithm: BipAlgorithm,
        initial: Option<PacketNumber>,
        material: Material,
    },
    DataInstall {
        algorithm: Algorithm,
        initial: Option<PacketNumber>,
        material: Material,
    },
    DataGet,
    Delete,
    Get,
}

impl Action {
    pub(crate) fn prepare(key: keys::Key<'_>) -> DResult<Self> {
        match key.action {
            keys::Action::Install(install) => {
                if install.vlan.is_some() || install.receive_only {
                    return Err(dispatch::Error::INVALID);
                }
                let initial = install
                    .sequence
                    .map(|seq| {
                        let bytes: [u8; 6] =
                            seq.try_into().map_err(|_| dispatch::Error::INVALID)?;
                        Ok::<_, dispatch::Error>(PacketNumber::from_le_octets(bytes))
                    })
                    .transpose()?;
                let material = Material::new(install.material.bytes()).map_err(errno)?;
                if key.index < 4 {
                    Ok(Self::DataInstall {
                        algorithm: data_algorithm(install.cipher)?,
                        initial,
                        material,
                    })
                } else {
                    Ok(Self::Install {
                        algorithm: algorithm(install.cipher)?,
                        initial,
                        material,
                    })
                }
            }
            keys::Action::Get => Ok(if key.index < 4 {
                Self::DataGet
            } else {
                Self::Get
            }),
            keys::Action::Delete if key.index >= 4 => Ok(Self::Delete),
            // Station RX-only integrity keys never authorize group TX.
            _ => Err(dispatch::Error::UNSUPPORTED),
        }
    }

    fn prepare_crypto(self) -> DResult<Operation> {
        match self {
            Self::Install {
                algorithm,
                initial,
                material,
            } => Ok(Operation::Install {
                initial,
                key: Prepared::new(algorithm, material.as_ref()).map_err(errno)?,
            }),
            Self::Delete => Ok(Operation::Delete),
            Self::Get => Ok(Operation::Get),
            _ => Err(dispatch::Error::UNSUPPORTED),
        }
    }
}

enum Operation {
    Install {
        initial: Option<PacketNumber>,
        key: Prepared,
    },
    Delete,
    Get,
}

enum ResultValue {
    Ack,
    Snapshot {
        cipher: u32,
        sequence: Option<[u8; 6]>,
    },
}

impl Operation {
    fn execute(self, owner: &mut Integrity, index: u8) -> DResult<ResultValue> {
        match self {
            Self::Install { initial, key } => {
                owner.install(index, initial, key).map_err(errno)?;
                Ok(ResultValue::Ack)
            }
            Self::Delete => {
                owner.remove_index(index).map_err(errno)?;
                Ok(ResultValue::Ack)
            }
            Self::Get => {
                let (algorithm, floor) = owner.snapshot(index).map_err(errno)?;
                let sequence = floor.get().to_le_bytes();
                Ok(ResultValue::Snapshot {
                    cipher: selector(algorithm),
                    sequence: Some([
                        sequence[0],
                        sequence[1],
                        sequence[2],
                        sequence[3],
                        sequence[4],
                        sequence[5],
                    ]),
                })
            }
        }
    }
}

pub(crate) struct Completion {
    pub(crate) route: KeyRoute,
    result: DResult<ResultValue>,
}

impl Completion {
    /// Called only after joining the retained command on its original
    /// frontend; the response never contains key material.
    pub(crate) fn response(
        self,
        view: wireless_cfg80211::inventory::InterfaceView,
        output: replies::Encoding<'_>,
    ) -> DResult<Response> {
        match self.result? {
            ResultValue::Ack => Ok(Response::Ack),
            ResultValue::Snapshot { cipher, sequence } => Ok(Response::Reply(
                replies::KeyState {
                    interface: view,
                    index: self.route.index,
                    peer: match self.route.scope {
                        keys::Scope::Pairwise(peer) => Some(peer),
                        _ => None,
                    },
                    link: match self.route.scope {
                        keys::Scope::Group { link, .. } => link.number(),
                        _ => None,
                    },
                    cipher: Some(cipher),
                    sequence: sequence.as_ref().map(|value| &value[..]),
                }
                .encode(output)?,
            )),
        }
    }
}

/// One accepted original key command. Port -> association -> Core ->
/// native replay owner is the same order used by management RX.
pub(crate) struct Work<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    pub(crate) port: Arc<Port<P>>,
    pub(crate) core: Core<I, F, G>,
    pub(crate) project: fn(&mut F) -> DResult<&mut Device<P, I, F, G, S>>,
    pub(crate) route: KeyRoute,
    pub(crate) action: Action,
}

impl<P, I, F, G, S> Work<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    #[inline(never)]
    pub(crate) fn execute(self) -> Completion {
        let Self {
            port,
            core,
            project,
            route,
            action,
        } = self;
        let result = match action {
            Action::DataInstall {
                algorithm,
                initial,
                material,
            } => port
                .with_live(|live| {
                    Self::install_data(live, &core, project, route, algorithm, initial, material)
                })
                .map_err(errno)
                .and_then(|result| result),
            Action::DataGet => port
                .with_live(|live| {
                    live.association.with_producer(|producer| {
                        core.live(route.interface.wiphy(), |frontend, registry| {
                            (project)(frontend)?.data.check_key(registry, route)?;
                            producer
                                .data_key(route.binding.source(), route.native_scope(), |table| {
                                    let epoch = table
                                        .epoch(route.index)
                                        .ok_or(dispatch::Error::NO_ENTRY)?;
                                    // Hardware owns TX PN; an RX replay floor is not the TX sequence.
                                    Ok(ResultValue::Snapshot {
                                        cipher: data_selector(epoch.algorithm()),
                                        sequence: None,
                                    })
                                })
                                .map_err(errno)?
                        })?
                    })
                })
                .map_err(errno)
                .and_then(|result| result),
            action => action.prepare_crypto().and_then(|operation| {
                port.with_live(|live| {
                    live.association.with_producer(|producer| {
                        core.live(route.interface.wiphy(), |frontend, registry| {
                            (project)(frontend)?.data.check_key(registry, route)?;
                            producer
                                .integrity(route.binding.source(), |owner| {
                                    operation.execute(owner, route.index)
                                })
                                .map_err(errno)?
                        })?
                    })
                })
                .map_err(errno)?
            }),
        };
        Completion { route, result }
    }

    /// The exclusive table, not a second key copy, crosses the MCU wait.
    /// No association gate or Core lock is held during firmware I/O.
    #[inline(never)]
    fn install_data(
        live: Live<'_, P>,
        core: &Core<I, F, G>,
        project: fn(&mut F) -> DResult<&mut Device<P, I, F, G, S>>,
        route: KeyRoute,
        algorithm: Algorithm,
        initial: Option<PacketNumber>,
        material: Material,
    ) -> DResult<ResultValue> {
        let scope = route.native_scope();
        let mut proposed = Some(material);
        let mut retired = None;
        let mut bindings =
            KVVec::with_capacity(wireless_mac80211::mlme::topology::LINK_COUNT, GFP_KERNEL)
                .map_err(|_| dispatch::Error::NO_MEMORY)?;
        let lease = live.association.with_producer(|producer| {
            core.live(route.interface.wiphy(), |frontend, registry| {
                let data = &mut (project)(frontend)?.data;
                data.data_key_bindings(registry, route, &mut bindings)?;
                // An identical reinstall succeeds without resetting hardware PN.
                let install = producer
                    .data_key(route.binding.source(), scope, |table| {
                        if !table.has_programmed() {
                            return Ok(Some(wireless_mt7925::key::Admission::Initial));
                        }
                        if table.epoch(route.index).is_some() {
                            match table.stage(
                                route.index,
                                algorithm,
                                initial,
                                &mut proposed,
                                &mut retired,
                            ) {
                                Ok(Install::Existing(_)) => return Ok(None),
                                Err(wireless_mac80211::rx_security::Error::RetireRequired) => {}
                                _ => return Err(dispatch::Error::UNSUPPORTED),
                            }
                        }
                        let current = table
                            .current_receive_group()
                            .filter(|key| key.index != route.index)
                            .ok_or(dispatch::Error::UNSUPPORTED)?;
                        if table.epoch(current.index).map(|key| key.algorithm()) != Some(algorithm) {
                            return Err(dispatch::Error::UNSUPPORTED);
                        }
                        Ok(Some(wireless_mt7925::key::Admission::Rotate(current)))
                    })
                    .map_err(errno)??;
                let Some(admission) = install else {
                    return Ok(None);
                };
                let tx = data.station_mut(route.interface)?.peer_mut()?;
                producer
                    .take_active_key(scope, admission, tx)
                    .map(Some)
                    .map_err(|_| dispatch::Error::BUSY)
            })?
        })?;
        let Some(mut lease) = lease else {
            return Ok(ResultValue::Ack);
        };
        if let wireless_mt7925::key::Admission::Rotate(current) = lease.admission() {
            if lease.keys().end_receive_group_overlap(current).is_err() {
                if live.association.restore_key(lease).is_err() {
                    live.netdev_fault();
                }
                return Err(dispatch::Error::STALE);
            }
        }
        let mut fault = false;
        let result =
            match lease
                .keys()
                .stage(route.index, algorithm, initial, &mut proposed, &mut retired)
            {
                Ok(Install::Program(operation)) => {
                    match live.program_association_key(&mut lease, operation, &bindings) {
                        Ok(()) => Ok(ResultValue::Ack),
                        Err(error) => {
                            // Only an unclaimed pending install can be rejected here.
                            // Batch::execute finalizes claimed operations itself.
                            let table = lease.keys();
                            if table.programming(operation).is_ok()
                                && table.finish_install(operation, Outcome::Rejected).is_err()
                            {
                                fault = true;
                            }
                            if !table.stable()
                                || table.phase(operation.identity())
                                    != Ok(wireless_mac80211::rx_security::Phase::Retryable)
                            {
                                fault = true;
                            }
                            pr_warn!("mt7925: data key programming failed: {:?}\n", error);
                            Err(dispatch::Error::PROTOCOL)
                        }
                    }
                }
                _ => Err(dispatch::Error::INVALID),
            };
        if live.association.restore_key(lease).is_err() {
            live.netdev_fault();
            return Err(dispatch::Error::STALE);
        }
        if fault {
            live.netdev_fault();
            return Err(dispatch::Error::PROTOCOL);
        }
        if matches!(scope, Scope::Pairwise { .. }) {
            live.association.with_producer(|producer| {
                core.live(route.interface.wiphy(), |frontend, registry| {
                    let data = &mut (project)(frontend)?.data;
                    data.check_key(registry, route)?;
                    producer
                        .refresh_tx_keys(data.station_mut(route.interface)?.peer_mut()?)
                        .map_err(|_| dispatch::Error::STALE)
                })?
            })?;
        }
        result
    }
}
