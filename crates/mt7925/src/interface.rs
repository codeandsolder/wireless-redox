// SPDX-License-Identifier: GPL-2.0-only
//! Host interface incarnation and native single-link lifecycle records.
//!
//! The Linux pointer is used only while capturing a request at callback
//! entry. Deferred requests retain an opaque serial and exact station
//! identity, never a pointer that could resolve to a different netdev.

use core::num::NonZeroU64;

use crate::{
    control::{self, Connection, Request, Selectors},
    offchannel::ScanTarget,
    session::Epoch,
    station::{BSS_COUNT, Kind, Phase, Registry, Target},
    status::Station,
};

/// Exact native interface configuration retained until firmware removal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Config {
    station: Station,
    mac: [u8; 6],
    connection: Connection,
    selectors: Selectors,
}

impl Config {
    /// Derive the reference single-link selectors from the original BSS.
    /// No operating channel is invented before actual MLME negotiation.
    ///
    /// # Errors
    /// Invalid MAC, station identity or non-interface role.
    pub fn new(
        registry: &Registry,
        station: Station,
        mac: [u8; 6],
        connection: Connection,
    ) -> Result<Self, Error> {
        let record = registry.record(station).map_err(|_| Error::Native)?;
        let Kind::Interface { bss } = record.kind else {
            return Err(Error::Native);
        };
        if record.phase != Phase::Reserved
            || mac[0] & 1 != 0
            || mac == [0; 6]
            || matches!(connection, Connection::Broadcast | Connection::P2pClient)
        {
            return Err(Error::Native);
        }
        Ok(Self {
            station,
            mac,
            connection,
            selectors: Selectors {
                own_mac: bss,
                radio: None,
                wmm: bss,
                firmware_link: 0,
            },
        })
    }

    /// Retained exact WCID incarnation.
    #[must_use = "use the original station for every lifecycle step"]
    pub const fn station(self) -> Station {
        self.station
    }

    /// Original interface address.
    #[must_use = "register the same MAC as firmware"]
    pub const fn mac(self) -> [u8; 6] {
        self.mac
    }

    /// Original single-link selector inventory.
    #[must_use = "do not infer firmware selectors from a Linux index"]
    pub const fn selectors(self) -> Selectors {
        self.selectors
    }

    /// Qualify the exact ordered DEV/BASIC pair for initial activation or final removal.
    ///
    /// # Errors
    /// Mismatched original station or invalid lifecycle reservation.
    pub fn records(self, registry: &Registry, target: Target) -> Result<Records, control::Error> {
        if target.station() != self.station {
            return Err(control::Error::Target);
        }
        let enable = match target.ticket().operation() {
            crate::station::Operation::Install => true,
            crate::station::Operation::Remove => false,
            crate::station::Operation::Update => return Err(control::Error::Target),
        };
        let selectors = if enable {
            self.selectors
        } else {
            let record = registry.record(self.station)?;
            let profile = record.bss_profile().ok_or(control::Error::Target)?;
            if profile.connection != self.connection
                && !matches!(
                    (self.connection, profile.connection),
                    (Connection::InfrastructureStation, Connection::P2pClient)
                        | (Connection::InfrastructureAp, Connection::P2pGo)
                )
            {
                return Err(control::Error::Target);
            }
            registry
                .tx_bss(self.station)?
                .ok_or(control::Error::Target)?
                .selectors
        };
        Ok(Records {
            target,
            selectors,
            mac: self.mac,
            connection: self.connection,
            broadcast: registry
                .grouped_broadcast(target.ticket())?
                .unwrap_or(self.station),
            enable,
        })
    }
}

/// The two exact interface lifecycle records, encoded one at a time so
/// kernel callers need not allocate an entire command batch on the stack.
#[derive(Clone, Copy, Debug)]
pub struct Records {
    target: Target,
    selectors: Selectors,
    mac: [u8; 6],
    connection: Connection,
    broadcast: Station,
    enable: bool,
}

impl Records {
    /// Number of ordered lifecycle commands.
    pub const COUNT: usize = 2;

    /// Encode the indexed record into caller-owned storage.
    ///
    /// # Errors
    /// Invalid index, stale reservation or insufficient output.
    pub fn request<'a>(
        self,
        registry: &Registry,
        index: usize,
        output: &'a mut [u8],
    ) -> Result<Request<'a>, control::Error> {
        if index >= Self::COUNT || registry.target(self.target.ticket())? != self.target {
            return Err(control::Error::Target);
        }
        if (index == 0) == self.enable {
            control::device(self.target, self.selectors, self.mac, self.enable, output)
        } else {
            control::interface_basic(
                registry,
                self.target,
                self.selectors,
                self.connection,
                self.broadcast,
                output,
            )
        }
    }
}

/// Nonreusable host binding to an original firmware station.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route {
    station: Station,
    serial: NonZeroU64,
}

impl Route {
    /// The original firmware interface, never a later occupant of this WCID.
    #[must_use = "retain the original native interface identity"]
    pub const fn station(self) -> Station {
        self.station
    }
}

/// Native admission revision captured at scan preparation. A station
/// update can change the radio or BSS even without changing its WCID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScanBinding {
    route: Route,
    activation: NonZeroU64,
    bss: crate::control::BssProfile,
    revision: crate::station::Ticket,
    radio: u8,
}

impl ScanBinding {
    /// Original host route, used for callback-side cancellation.
    #[must_use = "retain the original host interface incarnation"]
    pub const fn route(self) -> Route {
        self.route
    }

    /// Build the native scan target from the acknowledged selectors.
    #[must_use = "use only the captured interface and firmware radio"]
    pub const fn target(self, deadline_ms: u64) -> ScanTarget {
        ScanTarget {
            station: self.route.station,
            radio: self.radio,
            deadline_ms,
        }
    }
}

/// Invalid Linux/native binding or admission transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Pointer or original station already owned.
    Duplicate,
    /// All native interface slots occupied.
    Full,
    /// Foreign or retired binding.
    Stale,
    /// Native station or acknowledged configuration is not eligible.
    Native,
    /// Host incarnation counter exhausted.
    Exhausted,
    /// Device permanently closed.
    Closed,
}

#[derive(Clone, Copy, Debug)]
struct Entry<K> {
    key: K,
    route: Route,
    open: bool,
}

/// Original device's bounded interface routing inventory. The caller
/// serializes callback capture with publication and removal.
#[derive(Debug)]
pub struct Routes<K> {
    epoch: Epoch,
    serial: u64,
    closed: bool,
    entries: [Option<Entry<K>>; BSS_COUNT as usize],
}

impl<K: Copy + Eq> Routes<K> {
    /// Allocate an empty routing inventory for one original device epoch.
    #[must_use = "retain one routing inventory per original PCI epoch"]
    pub const fn new(epoch: Epoch) -> Self {
        Self {
            epoch,
            serial: 0,
            closed: false,
            entries: [None; BSS_COUNT as usize],
        }
    }

    /// Attach only an acknowledged, active native interface to its exact
    /// published Linux identity. Neither a peer nor a retired BSS qualifies.
    ///
    /// # Errors
    /// Wrong epoch, inactive station, duplicate pointer/station or capacity.
    pub fn attach(
        &mut self,
        registry: &Registry,
        key: K,
        station: Station,
    ) -> Result<Route, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        let record = registry.record(station).map_err(|_| Error::Native)?;
        if station.epoch != self.epoch
            || !matches!(record.kind, Kind::Interface { .. })
            || record.phase != Phase::Active
            || record
                .bss_profile()
                .is_none_or(|profile| profile.state == control::BssState::Inactive)
            || registry
                .tx_bss(station)
                .map_err(|_| Error::Native)?
                .is_none_or(|bss| {
                    registry
                        .active(station.epoch, bss.broadcast.wlan)
                        .is_none_or(|record| record.station != bss.broadcast)
                })
        {
            return Err(Error::Native);
        }
        if self
            .entries
            .iter()
            .flatten()
            .any(|entry| entry.key == key || entry.route.station == station)
        {
            return Err(Error::Duplicate);
        }
        let slot = self
            .entries
            .iter_mut()
            .find(|entry| entry.is_none())
            .ok_or(Error::Full)?;
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        let route = Route { station, serial };
        *slot = Some(Entry {
            key,
            route,
            open: true,
        });
        self.serial = serial.get();
        Ok(route)
    }

    /// Capture the exact incarnation while Linux owns the original pointer.
    #[must_use = "deferred work must retain this route, not the raw key"]
    pub fn capture(&self, key: K) -> Option<Route> {
        if self.closed {
            return None;
        }
        self.entries
            .iter()
            .flatten()
            .find(|entry| entry.open && entry.key == key)
            .map(|entry| entry.route)
    }

    /// Revalidate a previously captured route, independently of pointer reuse.
    #[must_use = "reject queued operations for retired interfaces"]
    pub fn current(&self, route: Route) -> bool {
        !self.closed
            && self
                .entries
                .iter()
                .flatten()
                .any(|entry| entry.open && entry.route == route)
    }

    /// Resolve the exact active station and its acknowledged radio selector.
    /// The scan header carries bit 7 of the shifted band byte: automatic
    /// selection (0xff) is encoded as one, matching the original C assignment.
    ///
    /// # Errors
    /// Stale binding, changed/closed native station or invalid configuration.
    pub fn scan_binding(&self, registry: &Registry, route: Route) -> Result<ScanBinding, Error> {
        if !self.current(route) {
            return Err(Error::Stale);
        }
        let record = registry.record(route.station).map_err(|_| Error::Native)?;
        let profile = record
            .bss_profile()
            .filter(|profile| profile.state != control::BssState::Inactive)
            .ok_or(Error::Native)?;
        if record.phase != Phase::Active {
            return Err(Error::Native);
        }
        let bss = registry
            .tx_bss(route.station)
            .map_err(|_| Error::Native)?
            .ok_or(Error::Native)?;
        Ok(ScanBinding {
            route,
            activation: record.activation().ok_or(Error::Native)?,
            bss: profile,
            revision: bss.revision(),
            radio: bss.selectors.radio.unwrap_or(0xff) & 1,
        })
    }

    /// Close callback capture before any native or Linux retirement.
    ///
    /// # Errors
    /// Unknown or already detached binding.
    pub fn close(&mut self, route: Route) -> Result<(), Error> {
        let entry = self
            .entries
            .iter_mut()
            .flatten()
            .find(|entry| entry.route == route)
            .ok_or(Error::Stale)?;
        entry.open = false;
        Ok(())
    }

    /// Detach the original closed host binding after its producers join.
    /// This does not release or fence the native station registry.
    ///
    /// # Errors
    /// Binding is still open or stale.
    pub fn detach(&mut self, route: Route) -> Result<(), Error> {
        let slot = self
            .entries
            .iter_mut()
            .find(|entry| entry.is_some_and(|entry| entry.route == route && !entry.open))
            .ok_or(Error::Stale)?;
        *slot = None;
        Ok(())
    }

    /// Permanently close all callback routes for this device epoch.
    pub fn seal(&mut self) {
        self.closed = true;
        for entry in self.entries.iter_mut().flatten() {
            entry.open = false;
        }
    }
}
