// SPDX-License-Identifier: GPL-2.0-only
//! Host-owned management integrity keys for the exact native RX link.
//! The firmware data key owner never programs these keys: the original
//! MMIE must survive native reception and the shared BIP engine is the
//! sole authenticator and replay owner. No duplicate firmware IPN state.

use kernel::prelude::*;
use wireless_ieee80211::channel::Channel;
use wireless_mac80211::{
    bip,
    crypto::Provider,
    pmf,
    rx_fragments::PacketNumber,
    rx_security::{BipAlgorithm, BipKeys, Identity, Outcome, Scope, Traffic},
};
use wireless_mt7925::{
    management_rx::{Capture, Error as RxError, IntegrityEpochs},
    rx_admission::Link,
    status::Station,
};

use crate::crypto::{Key, Suite, Workspace};

/// The only receive integrity table for this original physical link.
pub(crate) struct Integrity {
    station: Station,
    keys: BipKeys<Key>,
    workspace: Option<Workspace>,
}

pub(crate) struct Prepared {
    algorithm: BipAlgorithm,
    key: Key,
}

impl Prepared {
    /// Prepare a real synchronous kernel transform outside native locks.
    pub(crate) fn new(algorithm: BipAlgorithm, bytes: &[u8]) -> Result<Self> {
        Ok(Self {
            algorithm,
            key: Key::new(Suite::Management(algorithm), bytes)?,
        })
    }
}

/// A BIP operation requires at most four authenticated spans plus tag.
/// The kernel helper may split each span at page boundaries; reserve
/// enough entries for the maximum 16-bit MT7925 frame extent.
const WORKSPACE_ENTRIES: u32 = 32;

struct Crypto<'a>(Option<&'a mut Workspace>);

impl bip::Crypto<Key> for Crypto<'_> {
    type Error = Error;

    fn tag(
        &mut self,
        algorithm: BipAlgorithm,
        key: &Key,
        input: bip::Input<'_>,
    ) -> Result<[u8; 16]> {
        self.0
            .as_deref_mut()
            .ok_or(EACCES)?
            .bip(key, algorithm, &input)
    }
}

impl Integrity {
    pub(crate) fn allocate(link: Link) -> Result<KBox<Self>> {
        let scope = Scope::Group {
            peer: link.peer,
            link: link.lifetime,
        };
        // Initialize fields separately; never place the whole key table
        // and original crypto owners on the kernel stack.
        KBox::new_uninit(GFP_KERNEL)?.write_init(try_init!(Self {
            station: link.station,
            keys: BipKeys::new_management(scope, true).map_err(|_| EINVAL)?,
            workspace: None,
        } ? Error))
    }

    pub(crate) const fn station(&self) -> Station {
        self.station
    }

    pub(crate) fn epochs(&self, link: Link) -> core::result::Result<IntegrityEpochs, RxError> {
        if self.station != link.station {
            return Err(RxError::Stale);
        }
        IntegrityEpochs::capture(
            Scope::Group {
                peer: link.peer,
                link: link.lifetime,
            },
            &self.keys,
        )
    }

    /// The actual prepared transform is installed in the original shared
    /// table. Software-only programming is definitive and does not
    /// manufacture a firmware acknowledgment.
    pub(crate) fn install(
        &mut self,
        index: u8,
        initial: Option<PacketNumber>,
        proposed: Prepared,
    ) -> Result<Identity> {
        let Prepared { algorithm, key } = proposed;
        if let Some(workspace) = &mut self.workspace {
            workspace.prepare(&key, WORKSPACE_ENTRIES)?;
        } else {
            self.workspace = Some(Workspace::new(key.request_size(), WORKSPACE_ENTRIES)?);
        }
        let mut proposed = Some(key);
        let mut retired = None;
        self.keys
            .install_receive_integrity(index, algorithm, initial, &mut proposed, &mut retired)
            .map_err(key_error)
    }

    pub(crate) fn snapshot(&self, index: u8) -> Result<(BipAlgorithm, PacketNumber)> {
        let epoch = self.keys.epoch(index).ok_or(ENOENT)?;
        let floor = self
            .keys
            .floor(epoch.identity(), Traffic::Management)
            .map_err(key_error)?
            .ok_or(EINVAL)?;
        Ok((epoch.algorithm(), floor))
    }

    pub(crate) fn remove_index(&mut self, index: u8) -> Result {
        let identity = self.keys.live(index).ok_or(ENOENT)?;
        self.remove(identity)
    }

    pub(crate) fn remove(&mut self, identity: Identity) -> Result {
        let operation = self.keys.begin_remove(identity).map_err(key_error)?;
        self.keys
            .finish_remove(operation, Outcome::Accepted)
            .map_err(key_error)
    }

    /// Real CMAC/GMAC authentication, using the original replay table and
    /// request workspace. No transform allocation in the packet path.
    pub(crate) fn admit<'a>(
        &mut self,
        capture: Capture,
        bytes: &'a [u8],
        peer: pmf::Peer,
        channel: Channel,
    ) -> core::result::Result<pmf::Admitted<'a>, RxError> {
        if self.station != capture.source().link().station {
            return Err(RxError::Stale);
        }
        capture.admit_integrity(
            bytes,
            peer,
            channel,
            &mut self.keys,
            &mut Crypto(self.workspace.as_mut()),
        )
    }
}

fn key_error(error: wireless_mac80211::rx_security::Error) -> Error {
    use wireless_mac80211::rx_security::Error as K;
    match error {
        K::Busy | K::RetireRequired | K::OccupiedOutput => EBUSY,
        K::WrongIdentity | K::WrongPhase => ENOENT,
        K::GenerationExhausted => EOVERFLOW,
        _ => EINVAL,
    }
}
