// SPDX-License-Identifier: GPL-2.0-only
// Derived from Linux net/wireless/util.c and net/mac80211/rx.c.
// Copyright 2002-2005, Instant802 Networks, Inc.
// Copyright 2005-2006, Devicescape Software, Inc.
// Copyright 2006-2007 Jiri Benc
// Copyright 2007-2010 Johannes Berg
// Copyright 2013-2014 Intel Mobile Communications GmbH
// Copyright 2015-2017 Intel Deutschland GmbH
// Copyright 2018-2026 Intel Corporation
//! Native data receive admission, address checks and Ethernet decapsulation.
//!
//! Decryption, replay protection, station lookup and controlled-port policy
//! remain separate receive stages. This module must only see authenticated
//! plaintext when a protected frame is involved. It borrows bytes from the
//! packet owner; it never duplicates the packet's payload.

use wireless_ieee80211::{
    frame::{Addresses, Frame, FrameType},
    msdu::{
        Aggregate, Error as WireError, Ethernet, Layout, MeshControl, MeshLength, Subframe,
        Subframes,
    },
    scatter::Span,
};

/// Logical receive interface roles, independent of nl80211's numeric ABI.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// Infrastructure access point.
    AccessPoint,
    /// Access-point VLAN, including explicitly enabled four-address peers.
    ApVlan,
    /// Peer-to-peer group owner.
    P2pGo,
    /// Infrastructure client station.
    Station,
    /// Peer-to-peer client.
    P2pClient,
    /// Mesh forwarding interface.
    Mesh,
    /// Independent BSS (ad hoc) interface.
    AdHoc,
    /// Outside the context of a BSS (OCB) interface.
    Ocb,
    /// Neighbor Awareness Networking data interface.
    NanData,
}

impl Role {
    const fn accepts_ds(self, to_ds: bool, from_ds: bool) -> bool {
        match (to_ds, from_ds) {
            (true, false) => matches!(self, Self::AccessPoint | Self::ApVlan | Self::P2pGo),
            (true, true) => matches!(self, Self::Mesh | Self::ApVlan | Self::Station),
            (false, true) => matches!(self, Self::Station | Self::P2pClient | Self::Mesh),
            (false, false) => matches!(
                self,
                Self::AdHoc | Self::Station | Self::Ocb | Self::NanData
            ),
        }
    }
}

/// Receive data geometry, distribution or admission failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Frame is not a data-bearing 802.11 MPDU.
    NoData,
    /// Required MAC address or header bytes are missing.
    Truncated,
    /// To-DS and From-DS bits do not match the receiving interface role.
    InvalidDistribution,
    /// Downlink multicast reflects a frame originated by this interface.
    ReflectedMulticast,
    /// Single-MSDU path cannot consume an aggregate.
    AggregateRequired,
    /// Aggregate path requires an A-MSDU rather than a single MSDU.
    SingleMsduRequired,
    /// Four-address aggregate is not allowed for this role or peer.
    InvalidFourAddress,
    /// Aggregate has no validated transmitting peer.
    UnknownPeer,
    /// A-MSDU receiver address is multicast.
    MulticastReceiver,
    /// Legacy cipher is not permitted for A-MSDU admission.
    LegacyCipher,
    /// Mesh layout does not match the receiving interface or peer policy.
    UnexpectedMeshLayout,
    /// Controlled port is closed to non-EAPOL traffic.
    ClosedPort,
    /// Cleartext data is forbidden by the association.
    Unencrypted,
    /// Malformed MSDU, Ethernet encapsulation or aggregate geometry.
    Wire(WireError),
}

impl From<WireError> for Error {
    fn from(error: WireError) -> Self {
        Self::Wire(error)
    }
}

/// Validated outer data header, independent of packet storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    role: Role,
    addresses: Addresses,
    four_address: bool,
    aggregate: bool,
}

/// Checked outer data header and plaintext body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Data<'a> {
    header: Header,
    body: Span<'a>,
}

const fn multicast(address: [u8; 6]) -> bool {
    address[0] & 1 != 0
}

/// Validate data presence and distribution independently of packet storage.
///
/// # Errors
/// Rejects a non-data frame or DS routing inconsistent with the interface.
pub const fn check_distribution(
    control: wireless_ieee80211::frame::FrameControl,
    role: Role,
) -> Result<(), Error> {
    if !matches!(control.frame_type(), FrameType::Data) || control.subtype() & 4 != 0 {
        return Err(Error::NoData);
    }
    if !role.accepts_ds(control.is_to_ds(), control.is_from_ds()) {
        return Err(Error::InvalidDistribution);
    }
    Ok(())
}

/// Validate the distribution and reflection policy independent of the
/// backing packet geometry.
///
/// # Errors
/// Rejects non-data frames, invalid DS routing and reflected multicast.
pub fn check_header(
    frame: Frame<'_>,
    role: Role,
    local_address: [u8; 6],
) -> Result<Addresses, Error> {
    let control = frame.control();
    check_distribution(control, role)?;
    let addresses = frame.addresses().ok_or(Error::Truncated)?;
    check_reflection(
        control,
        local_address,
        addresses.destination,
        addresses.source,
    )?;
    Ok(addresses)
}

/// Reject a downlink multicast reflected from the receiving interface.
///
/// # Errors
/// Returns `ReflectedMulticast` when the packet is the interface's own data.
pub fn check_reflection(
    control: wireless_ieee80211::frame::FrameControl,
    local: [u8; 6],
    destination: [u8; 6],
    source: [u8; 6],
) -> Result<(), Error> {
    if !control.is_to_ds() && control.is_from_ds() && multicast(destination) && source == local {
        Err(Error::ReflectedMulticast)
    } else {
        Ok(())
    }
}

impl Header {
    /// Check data presence, DS routing and reflection.
    ///
    /// # Errors
    /// Rejects invalid frame type, distribution and address evidence.
    pub fn parse(frame: Frame<'_>, role: Role, local_address: [u8; 6]) -> Result<Self, Error> {
        let addresses = check_header(frame, role, local_address)?;
        Ok(Self {
            role,
            addresses,
            four_address: frame.control().four_address(),
            aggregate: frame
                .qos_control()
                .is_some_and(wireless_ieee80211::qos::QosControl::amsdu_present),
        })
    }

    /// Address roles from the validated outer header.
    #[must_use = "retain validated MAC address roles"]
    pub const fn addresses(self) -> Addresses {
        self.addresses
    }

    /// The hardware has already deaggregated this individual MSDU.
    #[must_use = "never parse an already deaggregated payload as an aggregate"]
    pub const fn individual(self) -> Self {
        Self {
            aggregate: false,
            ..self
        }
    }

    /// Bind the checked header to a normalized plaintext body span.
    #[must_use = "associate the checked header with the authenticated body"]
    pub const fn body(self, body: Span<'_>) -> Data<'_> {
        Data { header: self, body }
    }

    /// Shared software and hardware aggregate header admission.
    ///
    /// # Errors
    /// Rejects nonaggregated data and invalid peer/address/cipher policy.
    pub fn check_aggregate(self, admission: Admission) -> Result<(), Error> {
        if !self.aggregate {
            return Err(Error::SingleMsduRequired);
        }
        check_aggregate(
            self.role,
            self.four_address,
            self.addresses.receiver,
            admission,
        )
    }
}

impl<'a> Data<'a> {
    /// Check a contiguous frame using the common normalized header/body path.
    /// Remove FCS before calling.
    ///
    /// # Errors
    /// Rejects invalid headers and truncated plaintext payload offsets.
    pub fn parse(
        frame: Frame<'a>,
        role: Role,
        local_address: [u8; 6],
        data_offset: usize,
    ) -> Result<Self, Error> {
        let header = Header::parse(frame, role, local_address)?;
        let body = Span::linear(frame.body())
            .suffix(data_offset)
            .map_err(|_| Error::Truncated)?;
        Ok(header.body(body))
    }

    /// Retain the mesh header until the mesh forwarding decision.
    ///
    /// # Errors
    /// Rejects an aggregate or invalid mesh control fields.
    pub fn single(self) -> Result<Subframe<'a>, Error> {
        if self.header.aggregate {
            return Err(Error::AggregateRequired);
        }
        let (mesh, payload) = if self.header.role == Role::Mesh {
            let (mesh, payload) = MeshControl::parse(self.body)?;
            (Some(mesh), payload)
        } else {
            (None, self.body)
        };
        Ok(Subframe {
            destination: self.header.addresses.destination,
            source: self.header.addresses.source,
            mesh,
            payload,
        })
    }

    /// Validate the complete aggregate and derive per-subframe address rules.
    ///
    /// # Errors
    /// Rejects nonaggregated data, invalid peer/four-address/cipher admission,
    /// mismatched mesh format and malformed or injected aggregates.
    pub fn aggregate(
        self,
        admission: Admission,
        format: AggregateFormat,
    ) -> Result<ReceivedAggregate<'a>, Error> {
        self.header.check_aggregate(admission)?;
        let aggregate = match (self.header.role, format) {
            (Role::Mesh, AggregateFormat::Mesh(length)) => {
                Aggregate::parse(self.body, Layout::Mesh(length))?
            }
            (Role::Mesh, AggregateFormat::DetectMesh) => Aggregate::detect_mesh(self.body)?,
            (Role::Mesh, AggregateFormat::Plain)
            | (_, AggregateFormat::Mesh(_) | AggregateFormat::DetectMesh) => {
                return Err(Error::UnexpectedMeshLayout);
            }
            (_, AggregateFormat::Plain) => Aggregate::parse(self.body, Layout::Plain)?,
        };
        let (destination, source) = subframe_addresses(
            self.header.role,
            self.header.addresses,
            self.header.four_address,
            admission.direct_link_peer,
        );
        Ok(ReceivedAggregate {
            aggregate,
            destination,
            source,
        })
    }
}

/// Check aggregate eligibility from the wireless receiver and DS layout.
///
/// # Errors
/// Rejects invalid four-address operation, unknown peers, multicast
/// receivers and legacy ciphers.
pub fn check_aggregate(
    role: Role,
    four_address: bool,
    receiver: [u8; 6],
    admission: Admission,
) -> Result<(), Error> {
    if four_address
        && !(role == Role::Mesh
            || (matches!(role, Role::ApVlan | Role::Station) && admission.four_address))
    {
        return Err(Error::InvalidFourAddress);
    }
    if !admission.known_peer {
        return Err(Error::UnknownPeer);
    }
    if multicast(receiver) {
        return Err(Error::MulticastReceiver);
    }
    if admission.cipher == CipherClass::Legacy {
        return Err(Error::LegacyCipher);
    }
    Ok(())
}

/// Derive address checks shared by software and hardware A-MSDU deaggregation.
#[must_use = "enforce address policy on every delivered subframe"]
pub const fn subframe_addresses(
    role: Role,
    addresses: Addresses,
    four_address: bool,
    direct_link_peer: bool,
) -> (Option<[u8; 6]>, Option<[u8; 6]>) {
    let (destination, source) = if four_address || matches!(role, Role::Mesh) {
        (false, false)
    } else {
        match role {
            Role::AccessPoint | Role::ApVlan | Role::P2pGo => (false, true),
            Role::Station | Role::P2pClient => (true, direct_link_peer),
            _ => (true, true),
        }
    };
    (
        if destination {
            Some(addresses.destination)
        } else {
            None
        },
        if source { Some(addresses.source) } else { None },
    )
}

/// Apply the same subframe address policy regardless of hardware offload.
#[must_use = "drop mismatched aggregate subframes"]
pub fn subframe_allowed(
    expected: (Option<[u8; 6]>, Option<[u8; 6]>),
    destination: [u8; 6],
    source: [u8; 6],
) -> bool {
    expected
        .0
        .is_none_or(|address| multicast(destination) || destination == address)
        && expected.1.is_none_or(|address| source == address)
}

/// Legacy WEP/TKIP cannot safely carry A-MSDUs. Authentication and actual
/// cipher selection are owned by the earlier security stage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CipherClass {
    /// Frame has no encryption or integrity cipher.
    Unprotected,
    /// Authenticated modern cipher suitable for A-MSDU reception.
    Modern,
    /// Legacy WEP or TKIP cipher, disallowed for A-MSDUs.
    Legacy,
}

/// Live controlled-port admission and negotiated protocol for one peer.
/// The original association owner supplies this value at delivery time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Port {
    /// Actual authorization state, not just association success.
    pub authorized: bool,
    /// Negotiated control-port `EtherType` (normally EAPOL).
    pub protocol: u16,
}

impl Port {
    /// Is this the exact negotiated control protocol?
    #[must_use = "route only the actual negotiated control protocol"]
    pub const fn control(self, protocol: u16) -> bool {
        self.protocol == protocol
    }

    /// Check the final Ethernet protocol against the live controlled port.
    ///
    /// # Errors
    /// Closed port and non-control traffic.
    pub const fn check(self, protocol: u16) -> Result<(), Error> {
        if self.authorized || self.control(protocol) {
            Ok(())
        } else {
            Err(Error::ClosedPort)
        }
    }
}

/// Cleartext policy of the current association, independent of packet format.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cleartext {
    /// Ordinary cleartext is allowed subject to the controlled port.
    Allowed,
    /// Only control-port traffic can be accepted without protection.
    ControlPortOnly,
    /// The association rejects all unprotected data.
    Rejected,
}

impl Cleartext {
    /// Apply the cleartext policy before the shared delivery port check.
    ///
    /// # Errors
    /// Cleartext is forbidden by the negotiated association.
    pub const fn admit(self, protected: bool, port: Port) -> Result<Port, Error> {
        if protected {
            return Ok(port);
        }
        match self {
            Self::Allowed => Ok(port),
            Self::ControlPortOnly => Ok(Port {
                authorized: false,
                ..port
            }),
            Self::Rejected => Err(Error::Unencrypted),
        }
    }
}

/// Peer and cipher evidence supplied by the live receive owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Admission {
    /// The transmitting peer was resolved to a current association context.
    pub known_peer: bool,
    /// Four-address operation is enabled for this peer.
    pub four_address: bool,
    /// Peer uses a direct-link data path rather than distribution-system routing.
    pub direct_link_peer: bool,
    /// Cipher classification from the completed authentication stage.
    pub cipher: CipherClass,
}

/// Expected aggregate subframe layout for the receiving interface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AggregateFormat {
    /// Ordinary A-MSDU without mesh control.
    Plain,
    /// Mesh A-MSDU with an already selected length convention.
    Mesh(MeshLength),
    /// Validate and detect the peer's mesh length convention.
    DetectMesh,
}

/// Validated aggregate plus MAC address policy.
///
/// Malformed aggregates never
/// yield packets; valid but address-mismatched subframes are individually
/// discarded. This borrows, rather than allocates, the eventual Ethernet data.
#[derive(Clone, Copy, Debug)]
pub struct ReceivedAggregate<'a> {
    aggregate: Aggregate<'a>,
    destination: Option<[u8; 6]>,
    source: Option<[u8; 6]>,
}

impl<'a> ReceivedAggregate<'a> {
    /// Validated aggregate's selected length layout.
    #[must_use = "retain the selected mesh layout in the peer's receive state"]
    pub const fn layout(self) -> Layout {
        self.aggregate.layout()
    }

    /// Total validated subframes before address-policy filtering.
    #[must_use = "the count is an upper bound on the resulting packet owners"]
    pub const fn subframe_count(self) -> usize {
        self.aggregate.len()
    }

    /// Iterate only address-admitted MSDUs, preserving their mesh control
    /// for the forwarding stage.
    #[must_use = "iterate only address-admitted MSDUs"]
    pub const fn subframes(self) -> AdmittedSubframes<'a> {
        AdmittedSubframes {
            frames: self.aggregate.subframes(),
            expected: (self.destination, self.source),
        }
    }
}

/// Iterator over structurally valid subframes that also pass MAC address policy.
#[derive(Clone, Debug)]
pub struct AdmittedSubframes<'a> {
    frames: Subframes<'a>,
    expected: (Option<[u8; 6]>, Option<[u8; 6]>),
}

impl<'a> Iterator for AdmittedSubframes<'a> {
    type Item = Subframe<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        self.frames
            .find(|frame| subframe_allowed(self.expected, frame.destination, frame.source))
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.frames.len()))
    }
}

impl core::iter::FusedIterator for AdmittedSubframes<'_> {}

/// Only admitted Ethernet frames, or mesh MSDUs awaiting a forwarding
/// decision, reach the packet adapter. Mesh frames never use the
/// ordinary Ethernet fast path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryFrame<'a> {
    /// Admitted Ethernet frame for the regular network receive path.
    Ethernet(Ethernet<'a>),
    /// Mesh subframe retaining control information for forwarding.
    Mesh(Subframe<'a>),
}

#[derive(Clone, Debug)]
enum DeliverySource<'a> {
    Single(Option<DeliveryFrame<'a>>),
    Aggregate(AdmittedSubframes<'a>),
}

/// Allocation-free delivery iterator; structural validation of the whole
/// aggregate precedes delivery. Address and port policy filter each MSDU.
#[derive(Clone, Debug)]
pub struct Delivery<'a> {
    source: DeliverySource<'a>,
    port: Port,
    layout: Option<Layout>,
}

fn delivery_frame(frame: Subframe<'_>, port: Port) -> Result<DeliveryFrame<'_>, Error> {
    if frame.mesh.is_some() {
        if !port.authorized {
            return Err(Error::ClosedPort);
        }
        return Ok(DeliveryFrame::Mesh(frame));
    }
    let ethernet = frame.ethernet()?;
    port.check(ethernet.header.protocol)?;
    Ok(DeliveryFrame::Ethernet(ethernet))
}

impl<'a> Delivery<'a> {
    /// Admit already-decapsulated hardware Ethernet.
    ///
    /// # Errors
    /// Applies the same controlled port as software decapsulation.
    pub const fn ethernet(frame: Ethernet<'a>, port: Port) -> Result<Self, Error> {
        match port.check(frame.header.protocol) {
            Ok(()) => Ok(Self {
                source: DeliverySource::Single(Some(DeliveryFrame::Ethernet(frame))),
                port,
                layout: None,
            }),
            Err(error) => Err(error),
        }
    }

    /// Detected aggregate layout, or none for an individual MSDU.
    #[must_use = "retain a detected mesh length convention for this peer"]
    pub const fn layout(&self) -> Option<Layout> {
        self.layout
    }
}

impl<'a> Data<'a> {
    /// Produce the final MAC delivery stream for a normalized data body.
    ///
    /// # Errors
    /// Invalid aggregate geometry or peer admission rejects the entire
    /// MPDU. An unauthorized single MSDU is rejected before delivery.
    pub fn delivery(
        self,
        admission: Admission,
        format: AggregateFormat,
        port: Port,
    ) -> Result<Delivery<'a>, Error> {
        if self.header.aggregate {
            let aggregate = self.aggregate(admission, format)?;
            let layout = aggregate.layout();
            Ok(Delivery {
                source: DeliverySource::Aggregate(aggregate.subframes()),
                port,
                layout: Some(layout),
            })
        } else {
            let frame = delivery_frame(self.single()?, port)?;
            Ok(Delivery {
                source: DeliverySource::Single(Some(frame)),
                port,
                layout: None,
            })
        }
    }
}

impl<'a> Iterator for Delivery<'a> {
    type Item = Result<DeliveryFrame<'a>, Error>;
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.source {
            DeliverySource::Single(frame) => frame.take().map(Ok),
            DeliverySource::Aggregate(frames) => {
                for frame in frames {
                    match delivery_frame(frame, self.port) {
                        Err(Error::ClosedPort) => (),
                        result => return Some(result),
                    }
                }
                None
            }
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.source {
            DeliverySource::Single(frame) => {
                let count = usize::from(frame.is_some());
                (count, Some(count))
            }
            DeliverySource::Aggregate(frames) => frames.size_hint(),
        }
    }
}

impl core::iter::FusedIterator for Delivery<'_> {}
