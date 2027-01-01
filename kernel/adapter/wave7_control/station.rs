// SPDX-License-Identifier: GPL-2.0-only
//! Original AP station mutation, retained across real firmware/queue/key
//! completion. An AUTHORIZED flag never opens the port before its live key
//! and physical association authority.

use super::super::{htc, wireless_core};
use super::{Ap, ApError, ApPeer, Authority, Failure, Outcome, Runtime, invalid};
use kernel::prelude::*;
use wireless_cfg80211::{
    dispatch::operations::{
        Peer,
        ap_station::{Change, Intent, Mutation},
    },
    inventory::ProfileSource,
    regulatory::PolicyProvider,
    runtime::station::mac_error,
};
use wireless_mac80211::{
    ap::power_save::StationPolicy,
    runtime::tx::Error as PortError,
    rx_security::{KeyEpoch, Keys, Scope},
};

pub(super) enum Pending {
    Authorization(bool),
    Disassociate {
        intent: KBox<Intent>,
        completed: bool,
    },
}

/// Progress of the original request, not a second peer state machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Progress {
    /// Retained preassociation mutation or no-op associated flag update.
    Retained,
    /// Drive physical association and activate; an explicit port opening
    /// must additionally be completed if requested.
    Associate { authorize: bool },
    /// Complete the explicit port operation after actual key authority.
    Authorization { open: bool },
    /// Retire the original association but retain its firmware peer.
    Disassociate,
}

pub(crate) enum Authorization {
    Complete,
    ProtectionRequired,
}

impl ApPeer {
    pub(super) fn disassociating(&self) -> bool {
        matches!(self.pending_station, Some(Pending::Disassociate { .. }))
    }

    pub(super) fn station_blocked(&self) -> bool {
        matches!(
            self.pending_station,
            Some(Pending::Disassociate { .. } | Pending::Authorization(false))
        )
    }

    /// Sample negotiated flags and the original Port independently of
    /// transient producer pauses. The caller first checks the published
    /// association receipt and retained shared owner for this peer.
    pub(crate) fn station_flags(&self, ap: &Ap) -> Outcome<(u32, u32)> {
        use wireless_cfg80211::nl80211::uapi;

        const AUTH: u32 = 1 << uapi::NL80211_STA_FLAG_AUTHENTICATED;
        const ASSOC: u32 = 1 << uapi::NL80211_STA_FLAG_ASSOCIATED;
        const AUTHORIZED: u32 = 1 << uapi::NL80211_STA_FLAG_AUTHORIZED;
        const MFP: u32 = 1 << uapi::NL80211_STA_FLAG_MFP;
        const WME: u32 = 1 << uapi::NL80211_STA_FLAG_WME;

        self.check(ap)?;
        let association = self
            .association
            .as_ref()
            .ok_or(Failure::State(ApError::Stale))?;
        let (port, _) = association
            .port
            .receive(association.station.association())
            .map_err(|error| Failure::Dispatch(mac_error(error)))?;
        let mask = AUTH | ASSOC | AUTHORIZED | MFP | WME;
        let mut set = AUTH | ASSOC;
        if port.authorized {
            set |= AUTHORIZED;
        }
        if association.parameters.pmf() {
            set |= MFP;
        }
        if association.parameters.qos() {
            set |= WME;
        }
        Ok((mask, set))
    }

    // Finish copying the owned intent before negotiating radio parameters.
    #[inline(never)]
    fn merge_intent(&self, request: Peer<'_>) -> Outcome<(KBox<Intent>, Change, Option<bool>)> {
        let Mutation {
            intent,
            change,
            authorize,
        } = self.intent.merge(request).map_err(Failure::Dispatch)?;
        let intent =
            KBox::new(intent, GFP_KERNEL).map_err(|error| Failure::Kernel(error.into()))?;
        Ok((intent, change, authorize))
    }

    /// Apply a partial station request against the retained original
    /// parameters. No transient netlink borrow survives this call.
    pub(crate) fn station_request<P: htc::Protocol, I: ProfileSource, R: PolicyProvider, B>(
        &mut self,
        ap: &mut Ap,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        pool: &mut wireless_core::ApPackets<B>,
        request: Peer<'_>,
        policy: StationPolicy,
    ) -> Outcome<Progress> {
        self.check(ap)?;
        if self.closing || self.pending_station.is_some() || self.key_request.is_some() {
            return Err(Failure::State(ApError::Busy));
        }
        let (intent, change, authorize) = self.merge_intent(request)?;
        match change {
            Change::Retain => {
                ap.data_grant(runtime, authority)?;
                self.intent = intent;
                Ok(Progress::Retained)
            }
            Change::Associate => {
                let port = self.prepare_association(
                    ap,
                    runtime,
                    authority,
                    pool,
                    intent.parameters(),
                    policy,
                )?;
                // On reconnect hostapd can add a new peer with its old
                // AUTHORIZED flag. For a protected BSS the new port stays
                // closed until hostapd installs the new PTK and authorizes it.
                let authorize = authorize == Some(true) && port.allows_keyless_authorization();
                self.intent = intent;
                if authorize {
                    self.pending_station = Some(Pending::Authorization(true));
                }
                Ok(Progress::Associate { authorize })
            }
            Change::Associated => {
                let Some(open) = authorize else {
                    self.check_live_port(ap, runtime, authority)?;
                    self.intent = intent;
                    return Ok(Progress::Retained);
                };
                if open {
                    self.check_live_port(ap, runtime, authority)?;
                } else {
                    self.association
                        .as_mut()
                        .ok_or(Failure::State(ApError::Stale))?
                        .port
                        .close();
                }
                self.intent = intent;
                self.pending_station = Some(Pending::Authorization(open));
                Ok(Progress::Authorization { open })
            }
            Change::Disassociate => {
                let association = self
                    .association
                    .as_mut()
                    .ok_or(Failure::State(ApError::Stale))?;
                // Check the original registration before changing physical state.
                association.station.drained(pool).map_err(invalid)?;
                self.physical
                    .begin_disassociation(runtime)
                    .map_err(Failure::Kernel)?;
                association.port.close();
                if let Err(error) = association.station.close(pool) {
                    self.closing = true;
                    self.physical.close();
                    return Err(invalid(error));
                }
                self.pending_station = Some(Pending::Disassociate {
                    intent,
                    completed: false,
                });
                Ok(Progress::Disassociate)
            }
        }
    }

    fn exact_keys<K>(&self, keys: &Keys<K>) -> Outcome<()> {
        if keys.scope()
            != (Scope::Pairwise {
                peer: self.identity().station().generation(),
            })
            || keys.receive_only()
            || keys.software_tx()
            || !keys.stable()
        {
            return Err(Failure::Kernel(EACCES));
        }
        Ok(())
    }

    fn retired_keys<K>(&self, keys: &Keys<K>) -> Outcome<()> {
        self.exact_keys(keys)?;
        if (0..4).any(|index| keys.epoch(index).is_some()) {
            return Err(Failure::State(ApError::Busy));
        }
        Ok(())
    }

    /// Complete only the retained authorization request, after firmware
    /// activation or confirmed retirement of all original pairwise keys.
    pub(crate) fn finish_authorization<P: htc::Protocol, I: ProfileSource, R: PolicyProvider, K>(
        &mut self,
        ap: &Ap,
        runtime: &Runtime<'_, P>,
        authority: &mut Authority<'_, '_, '_, I, R>,
        keys: &Keys<K>,
        selected: Option<KeyEpoch>,
    ) -> Outcome<Authorization> {
        self.check(ap)?;
        if self.closing || self.key_request.is_some() {
            return Err(Failure::State(ApError::Busy));
        }
        let Some(Pending::Authorization(open)) = self.pending_station else {
            return Err(Failure::State(ApError::Stale));
        };
        if open {
            self.check_live_port(ap, runtime, authority)?;
            self.exact_keys(keys)?;
        } else {
            self.retired_keys(keys)?;
        }
        let association = self
            .association
            .as_mut()
            .ok_or(Failure::State(ApError::Stale))?;
        let result = match association.port.authorize(
            association.station.association(),
            open,
            keys,
            selected,
        ) {
            Ok(()) => Authorization::Complete,
            // A premature or stale key selection is a controlled-port
            // denial. Retire this request so the later PTK and retry can run.
            Err(PortError::Protection) if open => Authorization::ProtectionRequired,
            Err(_) => return Err(Failure::Kernel(EACCES)),
        };
        self.pending_station = None;
        Ok(result)
    }

    /// Close physical lookup admission only after native keys and all old
    /// station producers have joined. The original REO owner then flushes
    /// and reclaims the association's hardware queues.
    ///
    /// # Safety
    /// The caller has stopped and joined every original RX/TX, management
    /// and key producer and will not admit a new one until reactivation.
    pub(crate) unsafe fn disassociation_drained<P: htc::Protocol, B, K>(
        &mut self,
        runtime: &Runtime<'_, P>,
        pool: &wireless_core::ApPackets<B>,
        keys: &Keys<K>,
    ) -> Outcome<()> {
        if !matches!(
            self.pending_station,
            Some(Pending::Disassociate {
                completed: false,
                ..
            })
        ) {
            return Err(Failure::State(ApError::Stale));
        }
        if self.key_request.is_some() {
            return Err(Failure::State(ApError::Busy));
        }
        self.retired_keys(keys)?;
        let association = self
            .association
            .as_ref()
            .ok_or(Failure::State(ApError::Stale))?;
        if !association.station.drained(pool).map_err(invalid)? {
            return Err(Failure::State(ApError::Busy));
        }
        // SAFETY: the frontend supplies the complete original producer fence.
        unsafe { self.physical.drained(runtime) }.map_err(Failure::Kernel)
    }

    /// Finalize the association retirement only after the actual physical
    /// queue owner returned Disassociated. A new association uses a new
    /// shared AID incarnation and fresh REO allocations.
    pub(crate) fn finish_disassociation<B>(
        &mut self,
        ap: &mut Ap,
        pool: &mut wireless_core::ApPackets<B>,
    ) -> Outcome<()> {
        self.check(ap)?;
        if !matches!(
            self.pending_station,
            Some(Pending::Disassociate {
                completed: true,
                ..
            })
        ) || self.closing
        {
            return Err(Failure::State(ApError::Busy));
        }
        self.release_shared(ap, pool)?;
        let Some(Pending::Disassociate { intent, .. }) = self.pending_station.take() else {
            return Err(Failure::State(ApError::Stale));
        };
        self.intent = intent;
        Ok(())
    }
}
