// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire definitions from ath12k/htc.h and htc.c.
//! HTC framing, control messages and validated credit trailers.
//!
//! No DMA or endpoint mutation occurs during parsing.

/// Maximum complete HTC frame size including its header.
pub const MAX_FRAME: usize = 4096;
/// Maximum advertised payload size excluding the eight-byte header.
pub const MAX_PAYLOAD: usize = MAX_FRAME - 8;
/// Number of valid HTC endpoint identifiers.
pub const ENDPOINT_COUNT: u8 = 9;
/// Maximum HTC control message size.
pub const MAX_CONTROL: usize = 256;

/// Validated HTC endpoint identifier in the negotiated transport domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Endpoint(u8);

impl Endpoint {
    /// Reserved HTC control endpoint.
    pub const CONTROL: Self = Self(0);

    /// Validate an endpoint number before constructing its identity.
    #[must_use = "reject invalid endpoint identifiers before indexing state"]
    pub const fn new(value: u8) -> Option<Self> {
        if value < ENDPOINT_COUNT {
            Some(Self(value))
        } else {
            None
        }
    }

    /// Numeric endpoint identifier for the wire header.
    #[must_use = "the endpoint identifies the transport destination"]
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// Firmware service identifier carried by HTC connection messages.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Service(pub u16);

impl Service {
    /// Reserved HTC control service.
    pub const CONTROL: Self = Self(1);
    /// Primary WMI control service.
    pub const WMI: Self = Self(0x100);
    /// Second MAC's WMI control service.
    pub const WMI_MAC1: Self = Self(0x105);
    /// Third MAC's WMI control service.
    pub const WMI_MAC2: Self = Self(0x106);
    /// HTT datapath service.
    pub const HTT: Self = Self(0x300);

    /// Whether the service requires firmware credit flow control.
    #[must_use = "these services use firmware credit flow control"]
    pub const fn credit_flow(self) -> bool {
        matches!(self, Self::WMI | Self::WMI_MAC1 | Self::WMI_MAC2)
    }
}

/// HTC framing, credit or control negotiation validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Input does not contain the complete HTC header.
    TruncatedHeader,
    /// Endpoint identifier is outside the supported endpoint domain.
    InvalidEndpoint(u8),
    /// Advertised frame exceeds the transport's maximum size.
    FrameTooLong,
    /// Input does not contain the full advertised payload.
    TruncatedPayload,
    /// Trailer length is invalid for this frame.
    InvalidTrailer,
    /// Trailer record extends beyond the available bytes.
    TruncatedRecord,
    /// Credit record has invalid entry-array geometry.
    InvalidCreditRecord,
    /// Control message lacks its mandatory fields.
    TruncatedControl,
    /// Control message exceeds the permitted maximum size.
    ControlTooLong,
    /// Firmware-ready event advertises invalid credit geometry.
    InvalidReady,
    /// Service identifier is reserved or invalid for connection.
    InvalidService,
    /// Connection response status or endpoint/message geometry is invalid.
    InvalidConnect,
    /// Response service differs from the outstanding request.
    WrongService,
    /// Caller-provided destination is shorter than the encoded command.
    BufferTooShort,
}

/// Parsed or prepared eight-byte HTC header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    /// Endpoint selecting the transport destination.
    pub endpoint: Endpoint,
    /// Original HTC header flags.
    pub flags: u8,
    /// Advertised payload length including any trailer.
    pub payload_len: u16,
    /// Direction-dependent HTC control bytes.
    pub control: [u8; 2],
    /// Reserved wire header bytes.
    pub reserved: [u8; 2],
}

impl Header {
    /// Create a normal, non-bundled TX header.
    ///
    /// # Errors
    /// The full frame must fit the maximum transport size.
    pub fn tx(
        endpoint: Endpoint,
        payload_len: usize,
        sequence: u8,
        credit_flow: bool,
    ) -> Result<Self, Error> {
        if payload_len > MAX_PAYLOAD {
            return Err(Error::FrameTooLong);
        }
        Ok(Self {
            endpoint,
            flags: u8::from(credit_flow),
            payload_len: u16::try_from(payload_len).map_err(|_| Error::FrameTooLong)?,
            control: [0, sequence],
            reserved: [0, 0],
        })
    }

    /// Decode an HTC header.
    ///
    /// # Errors
    /// Rejects out-of-range endpoints and oversized frames.
    pub fn from_wire(bytes: [u8; 8]) -> Result<Self, Error> {
        let [eid, flags, l0, l1, c0, c1, r0, r1] = bytes;
        let endpoint = Endpoint::new(eid).ok_or(Error::InvalidEndpoint(eid))?;
        let payload_len = u16::from_le_bytes([l0, l1]);
        if usize::from(payload_len) > MAX_PAYLOAD {
            return Err(Error::FrameTooLong);
        }
        Ok(Self {
            endpoint,
            flags,
            payload_len,
            control: [c0, c1],
            reserved: [r0, r1],
        })
    }

    /// Encode the complete eight-byte HTC header.
    #[must_use = "write the encoded header before publishing the frame"]
    pub const fn to_wire(self) -> [u8; 8] {
        let [l0, l1] = self.payload_len.to_le_bytes();
        let [c0, c1] = self.control;
        let [r0, r1] = self.reserved;
        [self.endpoint.0, self.flags, l0, l1, c0, c1, r0, r1]
    }
}

/// One endpoint credit grant decoded from a validated trailer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Credit {
    /// Endpoint receiving the returned transport credits.
    pub endpoint: Endpoint,
    /// Number of credits granted by this record entry.
    pub count: u8,
}

/// One borrowed HTC trailer record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record<'a> {
    /// Raw trailer record type identifier.
    pub id: u8,
    /// Reserved bytes from the trailer record header.
    pub reserved: [u8; 2],
    /// Validated borrowed record value.
    pub value: &'a [u8],
}

fn split_record(bytes: &[u8]) -> Result<(Record<'_>, &[u8]), Error> {
    let ([id, len, p0, p1], tail) = bytes
        .split_first_chunk::<4>()
        .ok_or(Error::TruncatedRecord)?;
    let (value, remaining) = tail
        .split_at_checked(usize::from(*len))
        .ok_or(Error::TruncatedRecord)?;
    Ok((
        Record {
            id: *id,
            reserved: [*p0, *p1],
            value,
        },
        remaining,
    ))
}

/// Fully checked trailer; even a malformed later record prevents access to
/// earlier credits. Unknown record IDs remain available.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Trailer<'a>(&'a [u8]);

impl<'a> Trailer<'a> {
    /// Validate all record extents and credit endpoint IDs.
    ///
    /// # Errors
    /// Rejects partial records, empty or misaligned credit arrays and
    /// invalid credit endpoint identifiers.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let mut tail = bytes;
        while !tail.is_empty() {
            let (record, next) = split_record(tail)?;
            if record.id == 1 {
                let (words, rest) = record.value.as_chunks::<4>();
                if words.is_empty() || !rest.is_empty() {
                    return Err(Error::InvalidCreditRecord);
                }
                for word in words {
                    if Endpoint::new(word[0]).is_none() {
                        return Err(Error::InvalidEndpoint(word[0]));
                    }
                }
            }
            tail = next;
        }
        Ok(Self(bytes))
    }

    /// Iterate every validated trailer record, including unknown types.
    pub fn records(self) -> impl Iterator<Item = Record<'a>> {
        let mut tail = self.0;
        core::iter::from_fn(move || {
            let (record, next) = split_record(tail).ok()?;
            tail = next;
            Some(record)
        })
    }

    /// Iterate the decoded endpoint credit grants only.
    pub fn credits(self) -> impl Iterator<Item = Credit> + 'a {
        self.records()
            .filter(|record| record.id == 1)
            .flat_map(|record| {
                record.value.as_chunks::<4>().0.iter().map(|word| Credit {
                    endpoint: Endpoint(word[0]),
                    count: word[1],
                })
            })
    }
}

/// RX packet bounded by the advertised payload, with trailer removed.
/// Bytes beyond the declared frame remain outside the message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Frame<'a> {
    /// Validated frame header.
    pub header: Header,
    /// Message payload with the trailer removed.
    pub payload: &'a [u8],
    /// Validated original HTC trailer records.
    pub trailer: Trailer<'a>,
    /// Input bytes beyond the advertised complete frame.
    pub remainder: &'a [u8],
}

impl<'a> Frame<'a> {
    /// Parse one firmware-to-host frame, including a credit-only frame.
    ///
    /// # Errors
    /// Rejects invalid length, endpoint or trailer data.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let (header, tail) = bytes
            .split_first_chunk::<8>()
            .ok_or(Error::TruncatedHeader)?;
        let header = Header::from_wire(*header)?;
        let (payload, remainder) = tail
            .split_at_checked(usize::from(header.payload_len))
            .ok_or(Error::TruncatedPayload)?;
        let (payload, trailer) = if header.flags & 2 != 0 {
            let len = usize::from(header.control[0]);
            if len < 4 || len > payload.len() {
                return Err(Error::InvalidTrailer);
            }
            payload.split_at(payload.len() - len)
        } else {
            (payload, &[][..])
        };
        Ok(Self {
            header,
            payload,
            trailer: Trailer::parse(trailer)?,
            remainder,
        })
    }
}

/// Firmware-ready control message and advertised credit geometry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ready {
    /// Total advertised firmware transport credits.
    pub credits: u16,
    /// Credit size used for transport flow control.
    pub credit_size: u16,
    /// Maximum endpoint count advertised by the firmware.
    pub max_endpoints: u8,
    /// Optional extended firmware-ready capabilities.
    pub extended: Option<ReadyExtension>,
}

/// Optional extended firmware-ready control fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReadyExtension {
    /// Firmware HTC protocol version.
    pub version: u8,
    /// Advertised maximum frame-bundle count.
    pub max_bundle: u8,
}

/// Host service-connection control request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectRequest<'a> {
    /// Service to connect.
    pub service: Service,
    /// Connection flags including credit allocation policy.
    pub flags: u16,
    /// Optional service-specific metadata bytes.
    pub metadata: &'a [u8],
}

impl ConnectRequest<'_> {
    /// Build the native host request. The WMI control services alone use
    /// credit flow; the metadata defaults to empty.
    #[must_use = "send the resulting service connection request"]
    pub const fn for_service(service: Service, credits: u8) -> Self {
        let disable = if service.credit_flow() { 0 } else { 8 };
        Self {
            service,
            flags: ((credits as u16) << 8) | disable,
            metadata: &[],
        }
    }

    /// Encode a service request; destination is unchanged on failure.
    ///
    /// # Errors
    /// Rejects reserved services, oversized metadata or insufficient storage.
    pub fn write(self, dst: &mut [u8]) -> Result<&mut [u8], Error> {
        if matches!(self.service, Service(0) | Service::CONTROL) {
            return Err(Error::InvalidService);
        }
        let len = u8::try_from(self.metadata.len()).map_err(|_| Error::ControlTooLong)?;
        let size = 8 + usize::from(len);
        if size > MAX_CONTROL {
            return Err(Error::ControlTooLong);
        }
        let (out, _) = dst
            .split_at_mut_checked(size)
            .ok_or(Error::BufferTooShort)?;
        let (header, meta) = out.split_at_mut(8);
        let [s0, s1] = self.service.0.to_le_bytes();
        let [f0, f1] = self.flags.to_le_bytes();
        header.copy_from_slice(&[2, 0, s0, s1, f0, f1, len, 0]);
        meta.copy_from_slice(self.metadata);
        Ok(out)
    }
}

/// Firmware service-connection control response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConnectResponse<'a> {
    /// Service to which the response applies.
    pub service: Service,
    /// Raw firmware connection status.
    pub status: u8,
    /// Endpoint assigned by firmware, validated at acceptance.
    pub endpoint: u8,
    /// Maximum message size advertised for the connected service.
    pub max_message: u16,
    /// Borrowed service-specific response metadata.
    pub metadata: &'a [u8],
}

impl ConnectResponse<'_> {
    /// Validate a successful response against the outstanding service.
    ///
    /// # Errors
    /// Rejects failure status, incorrect service, control endpoint reuse,
    /// invalid endpoint ID and invalid maximum message size.
    pub fn accepted(self, expected: Service) -> Result<Endpoint, Error> {
        if self.service != expected {
            return Err(Error::WrongService);
        }
        if self.status != 0 || self.endpoint == 0 || self.max_message == 0 {
            return Err(Error::InvalidConnect);
        }
        Endpoint::new(self.endpoint).ok_or(Error::InvalidEndpoint(self.endpoint))
    }
}

/// Decoded HTC control message received from firmware.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Control<'a> {
    /// Firmware-ready event announcing credit geometry.
    Ready(Ready),
    /// Service-connection response.
    Connect(ConnectResponse<'a>),
    /// Firmware acknowledgment of suspend.
    SuspendAck,
    /// Firmware rejection of suspend.
    SuspendNack,
    /// Firmware wakeup notification.
    Wakeup,
    /// Unrecognized control message retained with its original body.
    Unknown {
        /// Original control message identifier.
        id: u16,
        /// Original control message body after its identifier.
        body: &'a [u8],
    },
}

impl<'a> Control<'a> {
    /// Decode a firmware control message after stripping the HTC trailer.
    ///
    /// # Errors
    /// Rejects oversized or truncated messages and invalid credit geometry.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_CONTROL {
            return Err(Error::ControlTooLong);
        }
        let ([i0, i1, s0, s1], tail) = bytes
            .split_first_chunk::<4>()
            .ok_or(Error::TruncatedControl)?;
        let id = u16::from_le_bytes([*i0, *i1]);
        let upper = u16::from_le_bytes([*s0, *s1]);
        match id {
            1 => {
                let ([c0, c1, ep, _], rest) = tail
                    .split_first_chunk::<4>()
                    .ok_or(Error::TruncatedControl)?;
                let credit_size = u16::from_le_bytes([*c0, *c1]);
                if upper == 0 || credit_size == 0 {
                    return Err(Error::InvalidReady);
                }
                let extended = if rest.is_empty() {
                    None
                } else {
                    let [version, max_bundle, ..] =
                        *rest.first_chunk::<4>().ok_or(Error::TruncatedControl)?;
                    Some(ReadyExtension {
                        version,
                        max_bundle,
                    })
                };
                Ok(Self::Ready(Ready {
                    credits: upper,
                    credit_size,
                    max_endpoints: *ep,
                    extended,
                }))
            }
            3 => {
                let ([status, eid, l0, l1, meta, _, _, _], rest) = tail
                    .split_first_chunk::<8>()
                    .ok_or(Error::TruncatedControl)?;
                let metadata = rest
                    .get(..usize::from(*meta))
                    .ok_or(Error::TruncatedControl)?;
                Ok(Self::Connect(ConnectResponse {
                    service: Service(upper),
                    status: *status,
                    endpoint: *eid,
                    max_message: u16::from_le_bytes([*l0, *l1]),
                    metadata,
                }))
            }
            6 => Ok(Self::SuspendAck),
            7 => Ok(Self::SuspendNack),
            8 => Ok(Self::Wakeup),
            _ => Ok(Self::Unknown { id, body: tail }),
        }
    }
}

/// Standard setup-complete-extended control command.
pub const SETUP_COMPLETE: [u8; 12] = [5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
