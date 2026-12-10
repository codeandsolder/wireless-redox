// SPDX-License-Identifier: GPL-2.0-only
//! Join the original management RX link, shared MLME and native BSS.

use wireless_ieee80211::{frame::Frame, management::Header};
use wireless_mac80211::{mlme, pmf, telemetry::Scope};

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

    // Validate the retained native source and BSS before an action is
    // consumed. The caller must still join the current producer and shared
    // station via Associated::new; no packet may reconstruct that evidence.
    pub(super) fn validate(self, registry: &Registry) -> Result<(), Error> {
        self.bss.validate(registry)?;
        let source = self.route.source();
        source
            .check(registry, source.link())
            .map_err(|_| Error::Stale)
    }

    pub(super) fn write_action(self, body: &[u8], output: &mut [u8]) -> Result<(), Error> {
        if output.len() != 24 + body.len() {
            return Err(Error::Wire);
        }
        let link = self.route.source().link();
        mlme::wire::write_header(output, 13, link.addresses.local, link.addresses.peer)
            .map_err(|_| Error::Wire)?;
        // The actual BSSID is independent of the peer address.
        output[16..22].copy_from_slice(&link.addresses.bssid);
        output[24..].copy_from_slice(body);
        Ok(())
    }

    pub(super) fn check_action_tx(self, bytes: &[u8], body: &[u8]) -> Result<(), Error> {
        let frame = Frame::parse(bytes).map_err(|_| Error::Wire)?;
        let header = Header::parse(frame).map_err(|_| Error::Wire)?;
        let link = self.route.source().link();
        if header.control.subtype() != 13
            || header.control.protected()
            || header.control.order()
            || header.addresses.receiver != link.addresses.peer
            || header.addresses.transmitter != link.addresses.local
            || header.addresses.bssid != Some(link.addresses.bssid)
            || frame.body() != body
        {
            return Err(Error::Wire);
        }
        Ok(())
    }

    pub(super) fn check_action_rx(self, frame: &pmf::Admitted<'_>) -> Result<(), Error> {
        let header = Header::parse(Frame::parse(frame.wire_header).map_err(|_| Error::Wire)?)
            .map_err(|_| Error::Wire)?;
        let link = self.route.source().link();
        // S1G is non-robust; no encrypted or group admission substitutes
        // for the original unicast link and shared PMF result.
        if header != frame.header
            || header.control.subtype() != 13
            || header.control.protected()
            || header.control.order()
            || header.group()
            || frame.proof.is_some()
            || header.addresses.receiver != link.addresses.local
            || header.addresses.transmitter != link.addresses.peer
            || header.addresses.bssid != Some(link.addresses.bssid)
        {
            return Err(Error::Wire);
        }
        Ok(())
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
