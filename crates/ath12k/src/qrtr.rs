// SPDX-License-Identifier: GPL-2.0-only
//! Native QRTR name-service discovery for exactly one WLFW socket epoch.
//!
//! Wire format follows Linux uapi/linux/qrtr.h and net/qrtr/ns.c. The
//! original socket must remain open and unconnected so local name-service
//! notifications and remote QMI datagrams share the same ordered receive
//! queue. Service replacement never reuses a command lane.

use core::num::{NonZeroU32, NonZeroU64};

use crate::{
    ce_hw::Chip,
    qmi::{self, Datagram},
    qmi_session::{Endpoint, Identity},
    transport::BootIdentity,
};

/// QRTR local name-service control port.
pub const CONTROL_PORT: u32 = 0xffff_fffe;
const BROADCAST: u32 = u32::MAX;
const NEW_SERVER: u32 = 4;
const DEL_SERVER: u32 = 5;
const BYE: u32 = 3;
const NEW_LOOKUP: u32 = 10;
const CONTROL_BYTES: usize = 20;

/// Exact WLFW version/instance packed into a QRTR lookup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Instance(NonZeroU32);

impl Instance {
    /// Resolve the Wave 7 child `UserPD` number from the hardware profile.
    ///
    /// The reference adds the child number minus one to its per-chip
    /// instance base. This is not a WSI or radio link index.
    /// # Errors
    /// The child number does not match the supported physical chip.
    pub const fn wave7(chip: Chip, userpd: u8) -> Result<Self, Error> {
        let instance = match (chip, userpd) {
            (Chip::Ipq5332, 1) => 2,
            (Chip::Qcn6432, 2) => 0x61,
            (Chip::Qcn6432, 3) => 0x62,
            _ => return Err(Error::Instance),
        };
        match NonZeroU32::new(instance << 8 | qmi::WLFW_VERSION) {
            Some(value) => Ok(Self(value)),
            None => Err(Error::Instance),
        }
    }

    /// Name-service wire version and instance, not a Linux port number.
    #[must_use = "use the exact registered service filter"]
    pub const fn packed(self) -> u32 {
        self.0.get()
    }
}

/// Lifetime of a discovery socket and its original command-lane identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// Lookup has not been submitted.
    New,
    /// Waiting for the initial name-service listing or a matching service.
    Discovering,
    /// Exactly one service was selected for this socket epoch.
    Connected(Identity),
    /// Socket is permanently closed or its service was lost.
    Lost,
}

/// Failure to establish or maintain the original discovery connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Child number or firmware service instance is unsupported.
    Instance,
    /// Local QRTR node is not assigned yet.
    LocalNode,
    /// Operation is not valid in the current socket phase.
    Phase,
    /// Local name-service packet has invalid framing or endpoint.
    Control,
    /// Multiple distinct servers claim the same exact service instance.
    Ambiguous,
    /// Datagram from the selected service has invalid QMI framing.
    Wire(qmi::Error),
}

/// One lookup registration to submit on the original socket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lookup {
    /// Local QRTR name service destination.
    pub destination: Endpoint,
    /// Complete little-endian QRTR control datagram.
    pub bytes: [u8; CONTROL_BYTES],
}

/// Received event after validating the exact original sender.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event<'a> {
    /// Unrelated datagram, duplicate announcement or incomplete discovery.
    Ignore,
    /// Initial service identity for a new native QMI boot owner.
    Connected(Identity),
    /// Removal or invalidation of the original service.
    Lost(Identity),
    /// Data from the selected exact service incarnation.
    Data {
        /// Boot and socket incarnation to pass into the QMI owner.
        origin: Identity,
        /// Parsed native QMI header and payload, borrowed from receive storage.
        datagram: Datagram<'a>,
    },
}

/// Original lookup owner. A lost socket must never select a replacement
/// server, even if its node and port are identical to the previous ones.
#[derive(Debug)]
pub struct Discovery {
    boot: BootIdentity,
    incarnation: NonZeroU64,
    local_node: u32,
    instance: Instance,
    phase: Phase,
    listing: bool,
    candidate: Option<Endpoint>,
}

impl Discovery {
    /// Bind one socket epoch to the exact local node and hardware instance.
    /// # Errors
    /// Rejects an unassigned broadcast local node.
    pub const fn new(
        boot: BootIdentity,
        incarnation: NonZeroU64,
        local_node: u32,
        instance: Instance,
    ) -> Result<Self, Error> {
        if local_node == BROADCAST {
            return Err(Error::LocalNode);
        }
        Ok(Self {
            boot,
            incarnation,
            local_node,
            instance,
            phase: Phase::New,
            listing: false,
            candidate: None,
        })
    }

    /// Current discovery and service admission state.
    #[must_use = "gate sends on the current exact connection"]
    pub const fn phase(&self) -> Phase {
        self.phase
    }

    /// Reserve the only lookup publication for this socket. On a send
    /// failure the caller closes the socket, not resubmits the lookup.
    /// # Errors
    /// The lookup was already submitted or the socket was invalidated.
    pub fn lookup(&mut self) -> Result<Lookup, Error> {
        if self.phase != Phase::New {
            return Err(Error::Phase);
        }
        self.phase = Phase::Discovering;
        self.listing = true;
        let mut bytes = [0; CONTROL_BYTES];
        for (word, value) in bytes.as_chunks_mut::<4>().0.iter_mut().zip([
            NEW_LOOKUP,
            qmi::WLFW_SERVICE,
            self.instance.packed(),
            0,
            0,
        ]) {
            *word = value.to_le_bytes();
        }
        Ok(Lookup {
            destination: Endpoint {
                node: self.local_node,
                port: CONTROL_PORT,
            },
            bytes,
        })
    }

    const fn connect(&mut self) -> Event<'static> {
        let Some(endpoint) = self.candidate else {
            return Event::Ignore;
        };
        let identity = Identity {
            boot: self.boot,
            incarnation: self.incarnation,
            endpoint,
        };
        self.phase = Phase::Connected(identity);
        Event::Connected(identity)
    }

    /// Permanently invalidate this socket and return its original selected
    /// service exactly once. Use for socket errors including network reset.
    pub const fn close(&mut self) -> Option<Identity> {
        let old = self.phase;
        self.phase = Phase::Lost;
        self.candidate = None;
        match old {
            Phase::Connected(identity) => Some(identity),
            _ => None,
        }
    }

    fn remove(&mut self, node: u32, port: Option<u32>) -> Event<'static> {
        if !self.candidate.is_some_and(|endpoint| {
            endpoint.node == node && port.is_none_or(|port| endpoint.port == port)
        }) {
            return Event::Ignore;
        }
        self.candidate = None;
        if let Phase::Connected(identity) = self.phase {
            self.phase = Phase::Lost;
            return Event::Lost(identity);
        }
        Event::Ignore
    }

    fn announce(&mut self, endpoint: Endpoint) -> Result<Event<'static>, Error> {
        if endpoint.node == BROADCAST || matches!(endpoint.port, 0 | CONTROL_PORT | BROADCAST) {
            return Err(Error::Control);
        }
        if self.candidate == Some(endpoint) {
            return Ok(Event::Ignore);
        }
        if self.candidate.is_some() {
            return Err(Error::Ambiguous);
        }
        self.candidate = Some(endpoint);
        if self.listing {
            return Ok(Event::Ignore);
        }
        Ok(self.connect())
    }

    fn control(&mut self, bytes: &[u8]) -> Result<Event<'static>, Error> {
        let ([cmd, service, instance, node, port], []) = bytes.as_chunks::<4>() else {
            return Err(Error::Control);
        };
        let [cmd, service, instance, node, port] =
            [*cmd, *service, *instance, *node, *port].map(u32::from_le_bytes);
        if cmd == BYE {
            // The BYE union has node in the first server-field position.
            return Ok(self.remove(service, None));
        }
        if cmd == NEW_SERVER && [service, instance, node, port] == [0; 4] {
            if self.listing {
                self.listing = false;
                return Ok(self.connect());
            }
            return Ok(Event::Ignore);
        }
        if service != qmi::WLFW_SERVICE || instance != self.instance.packed() {
            return Ok(Event::Ignore);
        }
        match cmd {
            NEW_SERVER => self.announce(Endpoint { node, port }),
            DEL_SERVER => Ok(self.remove(node, Some(port))),
            _ => Ok(Event::Ignore),
        }
    }

    /// Classify a complete received datagram using its kernel-provided
    /// sender. The initial listing terminator must precede connection.
    /// On any error the caller invalidates the socket and its boot.
    /// # Errors
    /// Inactive socket, malformed local control, ambiguous service or
    /// malformed QMI datagram from the selected service.
    pub fn receive<'a>(&mut self, sender: Endpoint, bytes: &'a [u8]) -> Result<Event<'a>, Error> {
        if matches!(self.phase, Phase::New | Phase::Lost) {
            return Err(Error::Phase);
        }
        if sender.node == self.local_node && sender.port == CONTROL_PORT {
            return self.control(bytes);
        }
        if let Phase::Connected(origin) = self.phase
            && origin.endpoint == sender
        {
            return Ok(Event::Data {
                origin,
                datagram: Datagram::parse(bytes).map_err(Error::Wire)?,
            });
        }
        Ok(Event::Ignore)
    }
}
