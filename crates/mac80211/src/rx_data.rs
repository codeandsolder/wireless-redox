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
    msdu::{Aggregate, Error as WireError, Layout, MeshControl, MeshLength, Subframe},
};

/// Logical receive interface roles, independent of nl80211's numeric ABI.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    AccessPoint,
    ApVlan,
    P2pGo,
    Station,
    P2pClient,
    Mesh,
    AdHoc,
    Ocb,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    NoData,
    Truncated,
    InvalidDistribution,
    ReflectedMulticast,
    AggregateRequired,
    SingleMsduRequired,
    InvalidFourAddress,
    UnknownPeer,
    MulticastReceiver,
    LegacyCipher,
    UnexpectedMeshLayout,
    Wire(WireError),
}

impl From<WireError> for Error {
    fn from(error: WireError) -> Self {
        Self::Wire(error)
    }
}

/// Checked outer data header and plaintext body. The interface and address
/// rules apply to both ordinary MSDUs and aggregate MPDUs.
#[derive(Clone, Copy, Debug)]
pub struct Data<'a> {
    role: Role,
    addresses: Addresses,
    body: &'a [u8],
    four_address: bool,
    aggregate: bool,
}

const fn multicast(address: [u8; 6]) -> bool {
    address[0] & 1 != 0
}

impl<'a> Data<'a> {
    /// Check data presence, DS routing and reflection. An explicit offset
    /// allows a driver to account for a retained crypto header after
    /// authenticating the body. Remove FCS before calling.
    ///
    /// # Errors
    /// Rejects invalid frame type, null-data subtypes, incorrect interface
    /// distribution bits, reflected multicast and truncated payload offsets.
    pub fn parse(
        frame: Frame<'a>,
        role: Role,
        local_address: [u8; 6],
        data_offset: usize,
    ) -> Result<Self, Error> {
        let control = frame.control();
        if control.frame_type() != FrameType::Data || control.subtype() & 4 != 0 {
            return Err(Error::NoData);
        }
        let addresses = frame.addresses().ok_or(Error::Truncated)?;
        if !role.accepts_ds(control.is_to_ds(), control.is_from_ds()) {
            return Err(Error::InvalidDistribution);
        }
        if !control.is_to_ds()
            && control.is_from_ds()
            && multicast(addresses.destination)
            && addresses.source == local_address
        {
            return Err(Error::ReflectedMulticast);
        }
        let body = frame.body().get(data_offset..).ok_or(Error::Truncated)?;
        Ok(Self {
            role,
            addresses,
            body,
            four_address: control.four_address(),
            aggregate: frame
                .qos_control()
                .is_some_and(wireless_ieee80211::qos::QosControl::amsdu_present),
        })
    }

    /// Retain the mesh header until the mesh forwarding decision.
    ///
    /// # Errors
    /// Rejects an aggregate or invalid mesh control fields.
    pub fn single(self) -> Result<Subframe<'a>, Error> {
        if self.aggregate {
            return Err(Error::AggregateRequired);
        }
        let (mesh, payload) = if self.role == Role::Mesh {
            let (mesh, payload) = MeshControl::parse(self.body)?;
            (Some(mesh), payload)
        } else {
            (None, self.body)
        };
        Ok(Subframe {
            destination: self.addresses.destination,
            source: self.addresses.source,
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
        if !self.aggregate {
            return Err(Error::SingleMsduRequired);
        }
        if self.four_address
            && !(self.role == Role::Mesh
                || (matches!(self.role, Role::ApVlan | Role::Station) && admission.four_address))
        {
            return Err(Error::InvalidFourAddress);
        }
        if !admission.known_peer {
            return Err(Error::UnknownPeer);
        }
        if multicast(self.addresses.receiver) {
            return Err(Error::MulticastReceiver);
        }
        if admission.cipher == CipherClass::Legacy {
            return Err(Error::LegacyCipher);
        }
        let aggregate = match (self.role, format) {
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
        let (check_destination, check_source) = if self.four_address || self.role == Role::Mesh {
            (false, false)
        } else {
            match self.role {
                Role::AccessPoint | Role::ApVlan | Role::P2pGo => (false, true),
                Role::Station | Role::P2pClient => (true, admission.direct_link_peer),
                _ => (true, true),
            }
        };
        Ok(ReceivedAggregate {
            aggregate,
            destination: check_destination.then_some(self.addresses.destination),
            source: check_source.then_some(self.addresses.source),
        })
    }
}

/// Legacy WEP/TKIP cannot safely carry A-MSDUs. Authentication and actual
/// cipher selection are owned by the earlier security stage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CipherClass {
    Unprotected,
    Modern,
    Legacy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Admission {
    pub known_peer: bool,
    pub four_address: bool,
    pub direct_link_peer: bool,
    pub cipher: CipherClass,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AggregateFormat {
    Plain,
    Mesh(MeshLength),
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
    pub fn subframes(self) -> impl Iterator<Item = Subframe<'a>> {
        self.aggregate.subframes().filter(move |frame| {
            self.destination
                .is_none_or(|address| multicast(frame.destination) || frame.destination == address)
                && self.source.is_none_or(|address| frame.source == address)
        })
    }
}
