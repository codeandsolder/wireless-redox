// SPDX-License-Identifier: GPL-2.0-only
//! Socket-owned management RX subscriptions with caller-owned storage.

use crate::{
    dispatch::{
        Error, Result, Socket,
        management::{Registration, Subtype},
    },
    inventory::{InterfaceId, Namespace},
};
use wireless_ieee80211::frame::Frame;

/// A bounded list of beacon receivers on one original wiphy incarnation.
#[derive(Debug)]
pub struct BeaconReceivers<'a>(&'a mut [Option<Socket>]);

impl<'a> BeaconReceivers<'a> {
    /// Borrow the wiphy's original preallocated listener slots.
    #[must_use = "use this view under the wiphy's serialization lock"]
    pub const fn new(slots: &'a mut [Option<Socket>]) -> Self {
        Self(slots)
    }

    /// Register the validated sender on this wiphy.
    /// # Errors
    /// `EALREADY` for the same socket, or `ENOSPC` if full.
    pub fn register(&mut self, socket: Socket) -> Result<()> {
        if self.0.contains(&Some(socket)) {
            return Err(Error::ALREADY);
        }
        *self
            .0
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(Error::NO_SPACE)? = Some(socket);
        Ok(())
    }

    /// Remove only the original released socket incarnation.
    pub fn close_socket(&mut self, socket: Socket) {
        if let Some(slot) = self.0.iter_mut().find(|slot| **slot == Some(socket)) {
            *slot = None;
        }
    }

    /// Snapshot listeners in the exact current wiphy namespace.
    pub fn sockets(&self, namespace: Namespace) -> impl Iterator<Item = Socket> + '_ {
        self.0
            .iter()
            .flatten()
            .copied()
            .filter(move |socket| socket.namespace == namespace)
    }
}

#[derive(Debug)]
enum Receive<B> {
    Frame(Registration<B>),
    Unexpected,
}

#[derive(Debug)]
struct Entry<B> {
    interface: InterfaceId,
    socket: Socket,
    receive: Receive<B>,
}

/// A preallocated subscription slot. The frame match bytes have their own
/// fallibly allocated owner (for example a kernel vector).
#[derive(Debug)]
pub struct Slot<B>(Option<Entry<B>>);

impl<B> Slot<B> {
    /// An empty slot suitable for caller-allocated storage.
    pub const EMPTY: Self = Self(None);
}

/// Borrow the original frontend subscription table under its control lock.
///
/// Reservations use checked command targets and the original sender. The
/// frontend must remove subscriptions when that interface or socket closes.
#[derive(Debug)]
pub struct Registrations<'a, B>(&'a mut [Slot<B>]);

impl<'a, B: AsRef<[u8]>> Registrations<'a, B> {
    /// Borrow the existing subscription slots without allocating.
    #[must_use = "use the view to update or inspect the original registration slots"]
    pub const fn new(slots: &'a mut [Slot<B>]) -> Self {
        Self(slots)
    }

    /// Register the actual requested subtype and copied prefix on this exact
    /// interface. As in cfg80211, overlapping prefixes conflict even when
    /// requested by separate sockets on the same interface.
    /// # Errors
    /// `EALREADY` for overlap, `ENOSPC` when every slot is in use.
    pub fn register_frame(
        &mut self,
        interface: InterfaceId,
        socket: Socket,
        registration: Registration<B>,
    ) -> Result<()> {
        let prefix = registration.prefix.as_ref();
        if self.entries(interface, socket.namespace).any(|entry| {
            let Receive::Frame(existing) = &entry.receive else {
                return false;
            };
            let old = existing.prefix.as_ref();
            existing.subtype == registration.subtype
                && old
                    .iter()
                    .zip(prefix)
                    .all(|(stored, requested)| stored == requested)
        }) {
            return Err(Error::ALREADY);
        }
        self.insert(interface, socket, Receive::Frame(registration))
    }

    /// Install the one unexpected-frame receiver on the exact interface.
    /// # Errors
    /// `EBUSY` if already registered, `ENOSPC` when every slot is in use.
    pub fn register_unexpected(&mut self, interface: InterfaceId, socket: Socket) -> Result<()> {
        if self
            .unexpected_destination(interface, socket.namespace)
            .is_some()
        {
            return Err(Error::BUSY);
        }
        self.insert(interface, socket, Receive::Unexpected)
    }

    fn insert(
        &mut self,
        interface: InterfaceId,
        socket: Socket,
        receive: Receive<B>,
    ) -> Result<()> {
        let slot = self
            .0
            .iter_mut()
            .find(|slot| slot.0.is_none())
            .ok_or(Error::NO_SPACE)?;
        slot.0 = Some(Entry {
            interface,
            socket,
            receive,
        });
        Ok(())
    }

    fn entries(
        &self,
        interface: InterfaceId,
        namespace: Namespace,
    ) -> impl Iterator<Item = &Entry<B>> {
        self.0
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .filter(move |entry| {
                entry.interface == interface && entry.socket.namespace == namespace
            })
    }

    /// Select the original receiver of an already admitted management frame.
    /// The caller validates physical RX admission before using the result.
    #[must_use = "deliver only to the matching registered socket"]
    pub fn frame_destination(
        &self,
        interface: InterfaceId,
        namespace: Namespace,
        frame: Frame<'_>,
    ) -> Option<Socket> {
        let subtype = Subtype::from_frame(frame)?;
        self.entries(interface, namespace).find_map(|entry| {
            let Receive::Frame(registration) = &entry.receive else {
                return None;
            };
            (registration.subtype == subtype
                && frame.body().starts_with(registration.prefix.as_ref()))
            .then_some(entry.socket)
        })
    }

    /// Select the original receiver of a physically classified class-3 or
    /// four-address frame.
    #[must_use = "deliver only to the registered unexpected-frame socket"]
    pub fn unexpected_destination(
        &self,
        interface: InterfaceId,
        namespace: Namespace,
    ) -> Option<Socket> {
        self.entries(interface, namespace)
            .find_map(|entry| matches!(entry.receive, Receive::Unexpected).then_some(entry.socket))
    }

    /// Purge every subscription owned by this exact socket incarnation.
    pub fn close_socket(&mut self, socket: Socket) {
        self.purge(|entry| entry.socket == socket);
    }

    /// Purge every subscription for the retiring interface incarnation.
    pub fn close_interface(&mut self, interface: InterfaceId) {
        self.purge(|entry| entry.interface == interface);
    }

    fn purge(&mut self, matches: impl Fn(&Entry<B>) -> bool) {
        for slot in &mut *self.0 {
            if slot.0.as_ref().is_some_and(&matches) {
                slot.0 = None;
            }
        }
    }
}
