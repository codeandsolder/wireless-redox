// SPDX-License-Identifier: GPL-2.0-only
//! Join the original management RX link, shared MLME and native BSS.

use wireless_mac80211::{mlme, telemetry::Scope};

use crate::{management_rx, rx_admission::Link, station::Registry};

use super::{BssState, Error, TsfBinding};

/// A snapshot of the exact associated management source and acknowledged BSS.
///
/// The live owner supplies the device/radio telemetry incarnations. The
/// interface, link and peer incarnations must match the original shared
/// MLME and native receive admission. Rebuild under the original producer
/// and Core gates before processing deferred management or clock evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Associated {
    route: management_rx::Binding,
    bss: TsfBinding,
    scope: Scope,
}

impl Associated {
    /// Resolve an installed station link under the existing owners.
    ///
    /// The caller obtains the current native link from the actual
    /// association producer, not from the deferred packet.
    /// # Errors
    /// Stale native/link/shared connection, disconnected BSS or wrong scope.
    pub fn new(
        registry: &Registry,
        route: management_rx::Binding,
        live_link: Link,
        station: &mlme::Station,
        scope: Scope,
    ) -> Result<Self, Error> {
        let source = route.source();
        let rx = route.rx();
        source
            .check(registry, live_link)
            .map_err(|_| Error::Stale)?;
        if management_rx::Binding::new(source, source.interface(), station)
            .map_err(|_| Error::Stale)?
            != route
            || station.admission(rx) == mlme::Admission::Closed
            || scope.interface != Some(rx.connection.interface())
            || scope.peer != Some(live_link.peer)
            || scope.link != Some(live_link.lifetime)
            || registry
                .record(source.interface())
                .map_err(|_| Error::Stale)?
                .bss_profile()
                .is_none_or(|profile| profile.state != BssState::Connected)
        {
            return Err(Error::Stale);
        }
        Ok(Self {
            route,
            bss: TsfBinding::new(registry, source.interface())?,
            scope,
        })
    }

    /// Exact associated native management link.
    #[must_use = "retain the original management source"]
    pub const fn route(self) -> management_rx::Binding {
        self.route
    }

    /// Original acknowledged BSS query identity.
    #[must_use = "bind observations to the original BSS"]
    pub const fn bss(self) -> TsfBinding {
        self.bss
    }

    /// Original shared device/radio/interface/link/peer incarnation.
    #[must_use = "retain the original association scope"]
    pub const fn scope(self) -> Scope {
        self.scope
    }
}
