// SPDX-License-Identifier: GPL-2.0-only
//! Native station key commands. Management integrity keys are programmed
//! only in the existing host replay owner, never as firmware data keys.

use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::{
    dispatch::{self, LinkTarget, keys, replies},
    inventory::{Activation, InterfaceId, ProfileSource},
    runtime::production::Response,
};
use wireless_mac80211::{rx_fragments::PacketNumber, rx_security::BipAlgorithm};
use wireless_mt7925::management_rx;

use crate::{
    mt7925_association::Material,
    mt7925_driver::{Frontend, Port},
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
    pub(crate) link: LinkTarget,
    pub(crate) binding: management_rx::Binding,
    pub(crate) index: u8,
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

pub(crate) fn supported_cipher(cipher: u32) -> bool {
    algorithm(cipher).is_ok()
}

/// Retain original material securely for out-of-Core transform creation.
pub(crate) enum Action {
    Install {
        algorithm: BipAlgorithm,
        initial: Option<PacketNumber>,
        material: Material,
    },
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
                let algorithm = algorithm(install.cipher)?;
                let initial = install
                    .sequence
                    .map(|seq| {
                        let bytes: [u8; 6] =
                            seq.try_into().map_err(|_| dispatch::Error::INVALID)?;
                        Ok::<_, dispatch::Error>(PacketNumber::from_le_octets(bytes))
                    })
                    .transpose()?;
                Ok(Self::Install {
                    algorithm,
                    initial,
                    material: Material::new(install.material.bytes()).map_err(errno)?,
                })
            }
            keys::Action::Get => Ok(Self::Get),
            keys::Action::Delete => Ok(Self::Delete),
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
    Snapshot { cipher: u32, sequence: [u8; 6] },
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
                    sequence: [
                        sequence[0],
                        sequence[1],
                        sequence[2],
                        sequence[3],
                        sequence[4],
                        sequence[5],
                    ],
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
                    peer: None,
                    link: self.route.link.number(),
                    cipher: Some(cipher),
                    sequence: Some(&sequence),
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
        let result = action.prepare_crypto().and_then(|operation| {
            port.with_live(|live| {
                live.association.with_producer(|producer| {
                    core.live(route.interface.wiphy(), |frontend, registry| {
                        (project)(frontend)?.data.check_integrity(registry, route)?;
                        producer
                            .integrity(route.binding.source(), |owner| {
                                operation.execute(owner, route.index)
                            })
                            .map_err(errno)?
                    })?
                })
            })
            .map_err(errno)?
        });
        Completion { route, result }
    }
}
