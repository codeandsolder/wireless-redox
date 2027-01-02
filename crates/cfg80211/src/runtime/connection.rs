// SPDX-License-Identifier: GPL-2.0-only
//! Retain accepted netlink request storage and its actual selected BSS.
//!
//! The transport transfers the original owned buffer after decoding. The
//! owner never stores a reference into itself or copies variable-size
//! credentials/IEs. All borrowed views are reconstructed on demand from
//! the retained immutable bytes, using caller-provided decoder scratch.

use core::{fmt, num::NonZeroU64};
use wireless_ieee80211::discovery::Ssid;
use wireless_mac80211::{
    mlme::{
        self, AuthOwner, Effect, Ticket, Transmission, Work,
        topology::{Address, Target as Topology},
        wire,
    },
    pmf,
    runtime::tx::PortPolicy,
};

use crate::{
    dispatch::{
        self, Context, Error, Limits, Operation, Policy, Result, Target, bss,
        owners::{self, ConnectionBinding},
        replies,
        station::{self, Connect, ControlPort, Mode},
    },
    inventory::{ProfileSource, Registry},
    nl80211::decoder::{Features, INDEX_LEN, RequestHeader},
};

/// A terminal notification limited to an unexposed initial request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrivateTerminal(Terminal);

impl PrivateTerminal {
    /// Capture the exact native request before its private peer is returned.
    ///
    /// # Errors
    /// The ticket does not own an unconnected, nontransmitting drain.
    pub fn capture(native: &mlme::Station, ticket: Ticket) -> Result<Self> {
        let terminal = Terminal::capture(native, ticket, false)?;
        if terminal.retirement.connected || terminal.retirement.transmit {
            return Err(Error::STALE);
        }
        Ok(Self(terminal))
    }

    /// The original connection incarnation.
    #[must_use = "retain the original connection identity"]
    pub const fn connection(self) -> mlme::ConnectionId {
        self.0.connection()
    }

    /// Emit the terminal notification for the exact retired request.
    ///
    /// # Errors
    /// The notice has another incarnation or exposed association, or the
    /// output cannot represent the event.
    pub fn encode(
        self,
        notice: mlme::Notice,
        mlme: replies::Mlme,
        output: replies::Encoding<'_>,
    ) -> dispatch::Result<replies::Event> {
        self.0.encode(notice, mlme, None, output)
    }

    /// Retain the checked private request in a common notification slot.
    #[must_use = "retain the checked request for terminal notification delivery"]
    pub const fn into_terminal(self) -> Terminal {
        self.0
    }
}

/// Original station request and drain identity retained through MLME delivery.
/// An admitted peer frame or original local TX frame stays with the driver.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Terminal {
    ticket: Ticket,
    kind: mlme::RequestKind,
    peer: [u8; 6],
    local: [u8; 6],
    association: bool,
    retirement: mlme::Retirement,
}

impl Terminal {
    /// Snapshot the original request before its native owner is returned.
    /// `association` distinguishes the two phases of a split SME request.
    ///
    /// # Errors
    /// A foreign or non-draining ticket.
    pub fn capture(native: &mlme::Station, ticket: Ticket, association: bool) -> Result<Self> {
        let retirement = native.retirement(ticket).map_err(owners::mlme_error)?;
        let request = native.request(ticket.connection()).ok_or(Error::STALE)?;
        Ok(Self {
            ticket,
            kind: request.kind,
            peer: request.target.peer().bytes(),
            local: request.target.local().bytes(),
            association,
            retirement,
        })
    }

    /// Original connection incarnation.
    #[must_use = "retain the original connection identity"]
    pub const fn connection(self) -> mlme::ConnectionId {
        self.ticket.connection()
    }

    /// Emit the terminal notification after the exact drain has joined.
    /// A split SME expects the original management frame. The combined
    /// SME consumes a disconnect reason or a failed connection result.
    ///
    /// # Errors
    /// A stale notice, foreign frame, or insufficient output.
    pub fn encode(
        self,
        notice: mlme::Notice,
        mlme: replies::Mlme,
        frame: Option<(Ticket, &[u8])>,
        output: replies::Encoding<'_>,
    ) -> dispatch::Result<replies::Event> {
        let mlme::Notice::Disconnected(id, retirement) = notice else {
            return Err(dispatch::Error::STALE);
        };
        if id != self.connection() || retirement != self.retirement {
            return Err(dispatch::Error::STALE);
        }
        if self.kind == mlme::RequestKind::Authenticate
            && let Some((ticket, bytes)) = frame
        {
            if ticket != self.ticket {
                return Err(Error::STALE);
            }
            return self.split_disconnect(bytes, mlme, output);
        }
        if retirement.connected {
            let (reason, from_ap) = match retirement.cause {
                mlme::Cause::Local(_, reason) => (reason, false),
                mlme::Cause::Peer(_, reason) => (reason, true),
                _ => (0, false),
            };
            return mlme.disconnected(reason, from_ap, None, output);
        }
        match self.kind {
            mlme::RequestKind::Authenticate => {
                let phase = if self.association {
                    replies::MlmeFrame::Association
                } else {
                    replies::MlmeFrame::Authentication
                };
                mlme.timeout(phase, self.peer, output)
            }
            mlme::RequestKind::Connect => {
                let status = match retirement.cause {
                    mlme::Cause::Timeout => replies::ConnectStatus::Timeout(0),
                    mlme::Cause::Rejected(status) if status != 0 => {
                        replies::ConnectStatus::Status(status)
                    }
                    _ => replies::ConnectStatus::Status(1), // IEEE unspecified failure
                };
                mlme.connection(
                    replies::Connection {
                        peer: Some(self.peer),
                        outcome: replies::ConnectionOutcome::Connect {
                            status,
                            assoc_encrypted: false,
                        },
                        request_ies: None,
                        response_ies: None,
                        links: &[],
                        fils: replies::Fils::default(),
                    },
                    output,
                )
            }
        }
    }

    fn split_disconnect(
        self,
        bytes: &[u8],
        mlme: replies::Mlme,
        output: replies::Encoding<'_>,
    ) -> dispatch::Result<replies::Event> {
        use wireless_ieee80211::frame::{Frame, FrameType};
        let frame = Frame::parse(bytes).map_err(|_| Error::PROTOCOL)?;
        let addresses = frame.addresses().ok_or(Error::PROTOCOL)?;
        let (kind, reason, from_ap) = match self.retirement.cause {
            mlme::Cause::Local(kind, reason) => (kind, reason, false),
            mlme::Cause::Peer(kind, reason) => (kind, reason, true),
            _ if self.retirement.transmit => (wire::DisconnectKind::Deauthentication, 3, false),
            _ => return Err(Error::STALE),
        };
        let directed = if from_ap {
            addresses.transmitter == self.peer
                && (addresses.receiver == self.local || addresses.receiver == [0xff; 6])
        } else {
            addresses.transmitter == self.local && addresses.receiver == self.peer
        };
        if !directed
            || addresses.bssid != Some(self.peer)
            || frame.control().frame_type() != FrameType::Management
            || frame.control().subtype() != kind.subtype()
            || frame.body().first_chunk() != Some(&reason.to_le_bytes())
        {
            return Err(Error::STALE);
        }
        let event = match kind {
            wire::DisconnectKind::Deauthentication => replies::FrameEvent::Deauthentication {
                frame: bytes,
                reconnect: false,
            },
            wire::DisconnectKind::Disassociation => replies::FrameEvent::Disassociation {
                frame: bytes,
                reconnect: false,
            },
        };
        mlme.frame(event, output)
    }
}

/// Original trusted transport facts, retained separately from untrusted bytes.
#[derive(Clone, Copy, Debug)]
pub struct Transport {
    /// Exact socket and credentials.
    pub context: Context,
    /// Qualified kernel feature configuration.
    pub features: Features,
    /// Original outer netlink flags.
    pub flags: u16,
}

/// Borrowed decoder resources; no large scratch allocation in the connection.
#[derive(Debug)]
pub struct Decode<'a> {
    /// Actual qualified frontend capabilities.
    pub limits: Limits<'a>,
    /// Reusable caller-owned attribute index.
    pub index: &'a mut [u32; INDEX_LEN],
}

/// Original accepted command owner. Buffer storage must keep its byte view
/// immutable and securely retire any credentials it contains.
pub struct Request<B> {
    buffer: B,
    transport: Transport,
    target: Target,
    mode: Mode,
    port: ControlPort,
    policy: PortPolicy,
    handshake_1x: bool,
    mfp: u32,
}

impl<B> fmt::Debug for Request<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("target", &self.target)
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

impl<B: AsRef<[u8]>> Request<B> {
    /// Decode from the same buffer that will own the request.
    ///
    /// On any error the original buffer remains in its caller's slot.
    /// No driver or MLME state is changed by this step.
    ///
    /// # Errors
    /// Malformed, unauthorized, stale or non-connection operation.
    pub fn accept<P: ProfileSource>(
        buffer: &mut Option<B>,
        transport: Transport,
        registry: &Registry<'_, P>,
        policy: &impl Policy,
        index: &mut [u32; INDEX_LEN],
    ) -> Result<Self> {
        let command = dispatch::prepare(
            transport.context,
            transport.features,
            buffer.as_ref().ok_or(Error::INVALID)?.as_ref(),
            transport.flags,
            index,
            registry,
            policy,
        )?;
        // The command borrows the original bytes. Extract only its fixed
        // fields before moving the original allocation.
        let accepted = Self::fields(&command)?;
        Self::retain(buffer, transport, accepted)
    }

    pub(crate) fn from_checked(
        buffer: &mut Option<B>,
        transport: Transport,
        command: &dispatch::Command<'_>,
    ) -> Result<Self> {
        Self::retain(buffer, transport, Self::fields(command)?)
    }

    fn fields(
        command: &dispatch::Command<'_>,
    ) -> Result<(Target, Mode, ControlPort, PortPolicy, bool, u32)> {
        let (Operation::Authenticate(request)
        | Operation::Associate(request)
        | Operation::Connect(request)) = command.operation
        else {
            return Err(Error::UNSUPPORTED);
        };
        let crypto = request.crypto;
        let port = crypto.port;
        let protected_data = crypto.requires_protection();
        let policy = PortPolicy {
            ethertype: port.ethertype,
            clear_control: port.no_encrypt,
            protected_data,
        };
        Ok((
            request.target,
            request.mode,
            port,
            policy,
            crypto.handshake_1x,
            crypto.mfp,
        ))
    }

    fn retain(
        buffer: &mut Option<B>,
        transport: Transport,
        (target, mode, port, policy, handshake_1x, mfp): (
            Target,
            Mode,
            ControlPort,
            PortPolicy,
            bool,
            u32,
        ),
    ) -> Result<Self> {
        Ok(Self {
            buffer: buffer.take().ok_or(Error::INVALID)?,
            transport,
            target,
            mode,
            port,
            policy,
            handshake_1x,
            mfp,
        })
    }

    /// Borrow the exact original checked command fields. Unlike dispatch,
    /// this does not repeat interface/connection phase admission.
    ///
    /// # Errors
    /// The original bytes no longer satisfy the qualified decoder limits.
    pub fn view(&self, decode: &mut Decode<'_>) -> Result<Connect<'_>> {
        let header = RequestHeader::parse(
            self.buffer.as_ref(),
            self.transport.flags,
            self.transport.features,
        )?;
        let request = header.validate(decode.index)?;
        // MLO attributes were checked against the actual profile at acceptance.
        station::connect(&request, self.target, decode.limits, true)
    }

    /// Select and retain the actual BSS for this original request.
    /// The caller qualifies each candidate's security and radio evidence
    /// before the cache ranks eligible records. Split association must
    /// instead use the original authentication connection's held BSS.
    ///
    /// # Errors
    /// Invalid retained request, closed cache or no eligible matching BSS.
    pub fn select_bss<T: AsRef<[u8]>, S: AsRef<[bss::Slot<T>]> + AsMut<[bss::Slot<T>]>, Q>(
        &self,
        cache: &mut bss::Cache<T, S>,
        decode: &mut Decode<'_>,
        now: u64,
        mut eligible: impl FnMut(&Connect<'_>, &bss::View<'_>) -> Option<Q>,
    ) -> Result<(bss::Hold, Q)> {
        let request = self.view(decode)?;
        if request.mode == Mode::Associate {
            return Err(Error::INVALID);
        }
        cache.select(request.bss, now, |view| {
            if view.id.wiphy() != self.target.id().wiphy() {
                return None;
            }
            eligible(&request, view)
        })
    }

    /// Original transport-owned buffer, never a reconstructed IE stream.
    #[must_use = "retire the original secure request owner outside serialization"]
    pub fn into_buffer(self) -> B {
        self.buffer
    }

    /// Accepted request's original station target.
    #[must_use = "qualify the exact interface incarnation"]
    pub const fn target(&self) -> Target {
        self.target
    }

    /// Exact accepted station operation.
    #[must_use = "preserve the negotiated connection mode"]
    pub const fn mode(&self) -> Mode {
        self.mode
    }

    /// Original sender namespace, retained independently of the connection
    /// lifetime ownership flag.
    #[must_use = "route notifications in the original namespace"]
    pub const fn namespace(&self) -> crate::inventory::Namespace {
        self.transport.context.socket.namespace
    }

    /// Exact negotiated control-port transport.
    #[must_use = "deliver control-port frames through the selected transport"]
    pub const fn control_port(&self) -> ControlPort {
        self.port
    }

    /// Native data-plane admission policy from the actual accepted request.
    #[must_use = "program the actual connection security requirements"]
    pub const fn port_policy(&self) -> PortPolicy {
        self.policy
    }

    /// Requested firmware handshake offload, never inferred from key presence.
    #[must_use = "honor the qualified handshake owner"]
    pub const fn handshake_1x(&self) -> bool {
        self.handshake_1x
    }
}

/// Actual algorithm selected from the qualified capabilities and BSS security.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Authentication {
    /// Selected nl80211 authentication selector, including for automatic mode.
    pub algorithm: u32,
    /// Qualified native, userspace or firmware execution owner.
    pub owner: AuthOwner,
}

impl Authentication {
    fn validate(self, request: &Connect<'_>, limits: Limits<'_>) -> Result<()> {
        let algorithm = station::algorithm_from_uapi(self.algorithm)?;
        let mask = match request.mode {
            Mode::Authenticate => limits.auth_mask,
            Mode::Connect => limits.connect_auth_mask,
            Mode::Associate => return Err(Error::INVALID),
        };
        if mask & (1 << self.algorithm) == 0
            || request.auth.is_some_and(|auth| auth != self.algorithm)
        {
            return Err(Error::INVALID);
        }
        match self.owner {
            AuthOwner::Open if algorithm.native_open() => Ok(()),
            AuthOwner::External(actual) if actual == algorithm && !algorithm.native_open() => {
                Ok(())
            }
            AuthOwner::Firmware if request.mode == Mode::Connect => Ok(()),
            _ => Err(Error::INVALID),
        }
    }
}

/// Preallocated selected topology, with the original BSS reference.
#[derive(Debug)]
pub struct Selection {
    /// Exact primary BSS hold, moved into the connection on acceptance.
    pub bss: Option<bss::Hold>,
    /// Actual qualified local/peer link allocation.
    pub topology: Topology,
    /// Non-reusable peer identity.
    pub peer: NonZeroU64,
    /// Selected qualified authentication owner and algorithm.
    pub authentication: Authentication,
}

fn validate_bss(view: &bss::View<'_>, topology: &Topology, request: &Connect<'_>) -> Result<()> {
    let primary = topology.link(topology.primary()).ok_or(Error::INVALID)?;
    if !view.held
        || view.capability & 3 != 1
        || view.preferred.bssid != primary.peer.bytes()
        || view.preferred.ssid != Ssid::Named(request.bss.ssid)
        || Some(view.metadata.frequency_khz) != primary.channel.frequency_khz()
        || view.id.wiphy() != request.target.id().wiphy()
    {
        return Err(Error::INVALID);
    }
    Ok(())
}

/// Superseded request owner; retire outside the serialization lock.
#[derive(Debug)]
#[must_use = "retire the original request after any dependent work has joined"]
pub struct Superseded<B> {
    /// Last exact TX identity using the retained request, if any.
    pub transmission: Option<Ticket>,
    /// Original request owner, not a copied credential or IE stream.
    pub request: Request<B>,
}

/// Borrow the original authentication data and IE stream for a live TX.
/// Its target remains the actual MLME allocation, not reconstructed MACs.
pub struct AuthenticationTx<'a> {
    target: &'a Topology,
    auth: wire::Auth<'a>,
    ies: &'a [u8],
}

impl fmt::Debug for AuthenticationTx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticationTx")
            .field("algorithm", &self.auth.algorithm)
            .field("transaction", &self.auth.transaction)
            .finish_non_exhaustive()
    }
}

impl AuthenticationTx<'_> {
    /// Exact final frame size for outside-lock allocation.
    /// # Errors
    /// Malformed authentication data or unrepresentable extent.
    pub fn length(&self) -> Result<usize> {
        wire::auth_frame_length(self.target, self.auth, self.ies).map_err(|_| Error::INVALID)
    }

    /// Encode directly into the original packet with actual link addresses.
    /// The MLE continues to describe the logical MLD, not its link address.
    /// # Errors
    /// Missing primary link, malformed data or short destination.
    pub fn write<'a>(&self, dst: &'a mut [u8]) -> Result<&'a mut [u8]> {
        let frame = wire::auth_frame_parts(self.target, self.auth, self.ies, dst)
            .map_err(|_| Error::INVALID)?;
        let link = self
            .target
            .link(self.target.primary())
            .ok_or(Error::STALE)?;
        wire::write_header(frame, 11, link.local.bytes(), link.peer.bytes())
            .map_err(|_| Error::INVALID)?;
        Ok(frame)
    }
}

/// Original association request and selected logical topology. The
/// negotiated capability/IE stream comes from the actual BSS/PHY owner;
/// raw netlink extra IEs alone are not a complete association request.
pub struct AssociationTx<'a> {
    target: &'a Topology,
    request: Connect<'a>,
    previous: Option<Address>,
}

impl fmt::Debug for AssociationTx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssociationTx")
            .field("previous", &self.previous)
            .finish_non_exhaustive()
    }
}

impl<'a> AssociationTx<'a> {
    /// Original accepted userspace association policy and extra IEs.
    #[must_use = "negotiate the actual request against the held BSS"]
    pub const fn request(&self) -> &Connect<'a> {
        &self.request
    }

    /// Original selected topology.
    #[must_use = "qualify the real peer and link capabilities"]
    pub const fn target(&self) -> &'a Topology {
        self.target
    }

    /// The actual previous AP of a reassociation.
    #[must_use = "do not substitute an ordinary association"]
    pub const fn previous(&self) -> Option<Address> {
        self.previous
    }

    /// Encode qualified complete association IEs directly into the
    /// original transmit frame. The board/PHY owner must produce those IEs
    /// from this request and the held BSS, including original extra IEs.
    /// # Errors
    /// Wrong previous AP, missing link, malformed IEs or short destination.
    pub fn write<'b>(
        &self,
        qualified: wire::AssocRequest<'_>,
        dst: &'b mut [u8],
    ) -> Result<&'b mut [u8]> {
        if qualified.previous_ap != self.previous.map(Address::bytes) {
            return Err(Error::INVALID);
        }
        let frame =
            wire::association_frame(self.target, qualified, dst).map_err(|_| Error::INVALID)?;
        let link = self
            .target
            .link(self.target.primary())
            .ok_or(Error::STALE)?;
        wire::write_header(
            frame,
            if self.previous.is_some() { 2 } else { 0 },
            link.local.bytes(),
            link.peer.bytes(),
        )
        .map_err(|_| Error::INVALID)?;
        Ok(frame)
    }
}

/// Terminal result of an actual driver operation for an original MLME ticket.
/// Submission or firmware token release alone is not management TX ACK.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DriverCompletion {
    /// Actual peer and channel preparation completed.
    Prepared(bool),
    /// Authenticated station state programming completed.
    Authenticated(bool),
    /// Association-specific preparation completed.
    AssociationPrepared(bool),
    /// Negotiated peer/link installation completed.
    Installed(bool),
    /// Controlled port programming completed.
    Port(bool),
    /// Exact management transmission terminal result.
    Transmitted(bool),
    /// Qualified firmware SME result, where firmware owns the exchange.
    Firmware(core::result::Result<mlme::topology::Association, u16>),
}

mod security;

/// Management protection selected against the actual association IEs,
/// distinct from the original nl80211 request's MFP preference.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ManagementProtection {
    /// Negotiated protected management frames.
    pub pmf: bool,
    /// Negotiated beacon protection.
    pub beacon: bool,
}

/// Original connection resources kept through all native MLME transitions.
/// The driver keeps any other peer/link/key/physical owners for this ID.
#[derive(Debug)]
pub struct Connection<B> {
    binding: ConnectionBinding,
    bss: bss::Hold,
    primary: Request<B>,
    authentication: Authentication,
    transmission: Option<Ticket>,
    association: Option<Request<B>>,
    management: Option<ManagementProtection>,
}

/// Returned only after the actual native drain acknowledgment.
#[derive(Debug)]
#[must_use = "release BSS reference and retire secure request buffers outside the owner lock"]
pub struct Retired<B> {
    /// Transition and any next connection preparation work.
    pub effect: Effect,
    /// Release this exact cache reference.
    pub bss: bss::Hold,
    /// Original combined request or latest split auth request.
    pub primary: Request<B>,
    /// Separate accepted association request, if any.
    pub association: Option<Request<B>>,
}

/// Original connection storage after releasing the exact cache hold.
/// The caller joins the notice and retires these request buffers outside
/// the serialization boundary.
#[derive(Debug)]
#[must_use = "publish the actual transition and retire the original request storage"]
pub struct Released<B> {
    /// Transition and any next connection preparation work.
    pub effect: Effect,
    /// Original combined request or latest split auth request.
    pub primary: Request<B>,
    /// Separate accepted association request, if any.
    pub association: Option<Request<B>>,
}

impl<B> Retired<B> {
    /// Release the exact original BSS only after the actual native drain.
    /// On failure retain the whole receipt, including both request owners,
    /// for retry with the correct original cache.
    ///
    /// # Errors
    /// Foreign or stale cache reference.
    pub fn release_bss<T: AsRef<[u8]>, S: AsRef<[bss::Slot<T>]> + AsMut<[bss::Slot<T>]>>(
        slot: &mut Option<Self>,
        cache: &mut bss::Cache<T, S>,
    ) -> Result<Released<B>> {
        let Self {
            effect,
            bss,
            primary,
            association,
        } = slot.take().ok_or(Error::STALE)?;
        match cache.release(bss) {
            Ok(()) => Ok(Released {
                effect,
                primary,
                association,
            }),
            Err((error, bss)) => {
                *slot = Some(Self {
                    effect,
                    bss,
                    primary,
                    association,
                });
                Err(error)
            }
        }
    }
}

impl<B: AsRef<[u8]>> Connection<B> {
    /// Reserve against actual BSS contents and the native station owner.
    ///
    /// On rejection, neither original request nor selected BSS hold moves.
    /// On success both belong to the same exact connection until drain.
    ///
    /// # Errors
    /// Foreign or stale BSS, mismatched algorithm/topology or MLME rejection.
    #[inline(never)]
    pub fn begin<
        P: ProfileSource,
        T: AsRef<[u8]>,
        S: AsRef<[bss::Slot<T>]> + AsMut<[bss::Slot<T>]>,
    >(
        registry: &Registry<'_, P>,
        cache: &bss::Cache<T, S>,
        native: &mut mlme::Station,
        request: &mut Option<Request<B>>,
        selected: &mut Selection,
        decode: &mut Decode<'_>,
        now: u64,
    ) -> Result<(Self, Effect)> {
        let (binding, effect) = Self::prepare_begin(
            registry,
            cache,
            native,
            request.as_ref().ok_or(Error::INVALID)?,
            selected,
            decode,
            now,
        )?;
        Ok((
            Self {
                binding,
                bss: selected.bss.take().ok_or(Error::STALE)?,
                primary: request.take().ok_or(Error::STALE)?,
                authentication: selected.authentication,
                transmission: None,
                association: None,
                management: None,
            },
            effect,
        ))
    }

    // Keep borrowed request validation and the topology copy out of the
    // stack frame that constructs the owned connection and effect.
    #[inline(never)]
    fn prepare_begin<
        P: ProfileSource,
        T: AsRef<[u8]>,
        S: AsRef<[bss::Slot<T>]> + AsMut<[bss::Slot<T>]>,
    >(
        registry: &Registry<'_, P>,
        cache: &bss::Cache<T, S>,
        native: &mut mlme::Station,
        owner: &Request<B>,
        selected: &Selection,
        decode: &mut Decode<'_>,
        now: u64,
    ) -> Result<(ConnectionBinding, Effect)> {
        let view = owner.view(decode)?;
        selected.authentication.validate(&view, decode.limits)?;
        let hold = selected.bss.as_ref().ok_or(Error::INVALID)?;
        Self::validate_selected(cache, hold, &selected.topology, &view, now)?;
        let selection = owners::Selected {
            bss: hold,
            topology: selected.topology,
            peer: selected.peer,
            authentication: selected.authentication.owner,
        };
        owners::connect(
            registry,
            owner.transport.context.socket,
            native,
            &view,
            &selection,
            now,
        )
    }

    #[inline(never)]
    fn validate_selected<T: AsRef<[u8]>, S: AsRef<[bss::Slot<T>]> + AsMut<[bss::Slot<T>]>>(
        cache: &bss::Cache<T, S>,
        hold: &bss::Hold,
        topology: &Topology,
        request: &Connect<'_>,
        now: u64,
    ) -> Result<()> {
        let view = cache.view(hold.id(), now).ok_or(Error::STALE)?;
        validate_bss(&view, topology, request)
    }

    /// Exact original native connection and socket identity.
    #[must_use = "route operations to this original connection"]
    pub const fn binding(&self) -> &ConnectionBinding {
        &self.binding
    }

    /// Actual selected algorithm and execution owner.
    #[must_use = "configure the original authentication execution owner"]
    pub const fn authentication(&self) -> Authentication {
        self.authentication
    }

    /// Original combined-connect or current split-authentication request.
    #[must_use = "use the retained original authentication fields"]
    pub const fn primary(&self) -> &Request<B> {
        &self.primary
    }

    /// Actual accepted association request, not the initial split auth request.
    #[must_use = "derive data-plane policy from the original association"]
    pub const fn association(&self) -> Option<&Request<B>> {
        match self.primary.mode {
            Mode::Connect => Some(&self.primary),
            _ => self.association.as_ref(),
        }
    }

    /// Retain the actual selected management protection policy once.
    /// The caller qualifies it against the retained BSS and complete
    /// association IEs before publishing the association transmission.
    /// An optional MFP request does not by itself establish negotiation.
    /// # Errors
    /// Incompatible requested policy, stale owner or conflicting selection.
    pub fn qualify_management(
        &mut self,
        native: &mlme::Station,
        id: mlme::ConnectionId,
        selected: ManagementProtection,
    ) -> Result<()> {
        if id != self.binding.id() || native.current() != Some(id) {
            return Err(Error::STALE);
        }
        let request = self.association().ok_or(Error::NOT_CONNECTED)?;
        let compatible = match request.mfp {
            0 => !selected.pmf,
            1 => selected.pmf,
            2 => true,
            _ => false,
        };
        if !compatible || (selected.beacon && !selected.pmf) {
            return Err(Error::INVALID);
        }
        if self.management.is_some_and(|old| old != selected) {
            return Err(Error::BUSY);
        }
        self.management = Some(selected);
        Ok(())
    }

    /// The original shared MLME determines association state. The original
    /// native replay table independently supplies pairwise key history.
    /// # Errors
    /// Stale owner or required/optional MFP selection not yet qualified.
    pub fn management_peer(&self, native: &mlme::Station) -> Result<pmf::Peer> {
        if native.current() != Some(self.binding.id()) {
            return Err(Error::STALE);
        }
        let selected = match (self.association(), self.management) {
            (_, Some(selected)) => selected,
            (None, None) => ManagementProtection::default(),
            (Some(request), None) if request.mfp == 0 => ManagementProtection::default(),
            _ => return Err(Error::BUSY),
        };
        Ok(pmf::Peer::Known {
            associated: native.connected(),
            pmf: selected.pmf,
            pairwise_required: false,
            beacon_required: selected.beacon,
            encrypted_association: matches!(
                station::algorithm_from_uapi(self.authentication.algorithm)?.wire(),
                4..=6
            ),
        })
    }

    /// Authentication precedes association protection negotiation. Only
    /// the authenticated original receive path may select this policy
    /// for an actual authentication subtype. Never bypass live PMF.
    /// # Errors
    /// Stale owner or unqualified policy on an established connection.
    pub fn authentication_peer(&self, native: &mlme::Station) -> Result<pmf::Peer> {
        match self.management_peer(native) {
            Err(Error::BUSY) if !native.connected() => Ok(pmf::Peer::Known {
                associated: false,
                pmf: false,
                pairwise_required: false,
                beacon_required: false,
                encrypted_association: matches!(
                    station::algorithm_from_uapi(self.authentication.algorithm)?.wire(),
                    4..=6
                ),
            }),
            result => result,
        }
    }

    fn selected(&self, native: &mlme::Station) -> Result<owners::Selected<'_>> {
        let original = native.request(self.binding.id()).ok_or(Error::STALE)?;
        Ok(owners::Selected {
            bss: &self.bss,
            topology: original.target,
            peer: original.peer_lifetime,
            authentication: original.authentication,
        })
    }

    /// Apply actual completion evidence to the retained original request.
    /// Track every newly generated authentication TX ticket before handing
    /// its work to the physical producer, including retries.
    ///
    /// # Errors
    /// Foreign, stale or wrong-phase completion.
    #[inline(never)]
    pub fn complete_driver(
        &mut self,
        native: &mut mlme::Station,
        ticket: Ticket,
        completion: DriverCompletion,
        now: u64,
    ) -> Result<Effect> {
        if ticket.connection() != self.binding.id() || native.current() != Some(self.binding.id()) {
            return Err(Error::STALE);
        }
        let effect = match completion {
            DriverCompletion::Prepared(success) => native.prepared(ticket, success, now),
            DriverCompletion::Authenticated(success) => native.authenticated(ticket, success, now),
            DriverCompletion::AssociationPrepared(success) => {
                native.association_prepared(ticket, success, now)
            }
            DriverCompletion::Installed(success) => native.installed(ticket, success, now),
            DriverCompletion::Port(success) => native.port_result(ticket, success, now),
            DriverCompletion::Transmitted(acked) => native.tx_status(ticket, acked, now),
            DriverCompletion::Firmware(result) => native.firmware_result(ticket, result, now),
        }
        .map_err(owners::mlme_error)?;
        self.track_effect(native, effect)
    }

    /// Process the exact armed deadline; an early or superseded timer has
    /// no effect. Any retry retains the same original authentication bytes.
    ///
    /// # Errors
    /// Native transition or retained transmission identity inconsistency.
    #[inline(never)]
    pub fn expire(
        &mut self,
        native: &mut mlme::Station,
        ticket: Ticket,
        now: u64,
    ) -> Result<Effect> {
        if ticket.connection() != self.binding.id() || native.current() != Some(self.binding.id()) {
            return Ok(Effect::NONE);
        }
        let effect = native.expire(ticket, now).map_err(owners::mlme_error)?;
        self.track_effect(native, effect)
    }

    fn track_effect(&mut self, native: &mlme::Station, effect: Effect) -> Result<Effect> {
        if matches!(
            effect.work,
            Work::SendAuthentication(_)
                | Work::SendExternalAuthentication(..)
                | Work::RetrySplitAuthentication(..)
        ) {
            self.track_authentication(native, effect.work)?;
        }
        Ok(effect)
    }

    /// Arm the exact original retained split authentication transmission
    /// under the physical producer gate. Duplicate or superseded work
    /// cannot become hardware visible.
    ///
    /// # Errors
    /// Foreign, stale or already armed transmission.
    pub fn arm_authentication(
        &self,
        native: &mut mlme::Station,
        exchange: Ticket,
        transmission: Ticket,
    ) -> Result<()> {
        self.authentication_request(transmission)?;
        if exchange.connection() != self.binding.id() {
            return Err(Error::STALE);
        }
        native
            .split_tx_arm(exchange, transmission)
            .map_err(owners::mlme_error)
    }

    /// Borrow the exact original authentication payload for a current TX.
    /// Combined connect IEs belong to association, not open authentication.
    /// # Errors
    /// Stale or incompatible transmission/request.
    pub fn authentication_tx<'a>(
        &'a self,
        native: &'a mlme::Station,
        ticket: Ticket,
        decode: &mut Decode<'_>,
    ) -> Result<AuthenticationTx<'a>> {
        let original = native.request(ticket.connection()).ok_or(Error::STALE)?;
        let kind = native.transmission(ticket).map_err(owners::mlme_error)?;
        let request = self.authentication_request(ticket)?.view(decode)?;
        let (auth, ies) = match kind {
            Transmission::OpenAuthentication => (
                wire::Auth {
                    algorithm: mlme::policy::Algorithm::OPEN,
                    transaction: 1,
                    status: 0,
                    data: &[],
                },
                if request.mode == Mode::Authenticate {
                    request.ies
                } else {
                    &[][..]
                },
            ),
            Transmission::SplitAuthentication {
                algorithm,
                transaction,
                status,
                ..
            } => {
                let auth = request.authentication()?;
                if (auth.algorithm, auth.transaction, auth.status)
                    != (algorithm, transaction, status)
                {
                    return Err(Error::STALE);
                }
                (auth, request.ies)
            }
            Transmission::Association { .. } => return Err(Error::INVALID),
        };
        Ok(AuthenticationTx {
            target: &original.target,
            auth,
            ies,
        })
    }

    /// Borrow the original accepted association request for an actual
    /// current association/reassociation TX, not a comeback timer. This
    /// inspection precedes protection qualification; the physical encoder
    /// and publication owner must check `management_peer` before sending.
    /// # Errors
    /// Stale or wrong-phase operation or invalid retained request.
    pub fn association_tx<'a>(
        &'a self,
        native: &'a mlme::Station,
        ticket: Ticket,
        decode: &mut Decode<'_>,
    ) -> Result<AssociationTx<'a>> {
        if ticket.connection() != self.binding.id() {
            return Err(Error::STALE);
        }
        let Transmission::Association { previous } =
            native.transmission(ticket).map_err(owners::mlme_error)?
        else {
            return Err(Error::INVALID);
        };
        let original = native.request(ticket.connection()).ok_or(Error::STALE)?;
        let request = self.association().ok_or(Error::STALE)?.view(decode)?;
        Ok(AssociationTx {
            target: &original.target,
            request,
            previous,
        })
    }

    /// Record the actual authentication work returned by native MLME.
    ///
    /// A retry changes the transmission identity, never the request bytes.
    ///
    /// # Errors
    /// Foreign connection or superseded retry.
    pub fn track_authentication(&mut self, native: &mlme::Station, work: Work) -> Result<()> {
        let ticket = match work {
            Work::SendAuthentication(t) | Work::SendExternalAuthentication(_, t) => t,
            Work::RetrySplitAuthentication(_, previous, next)
                if self.transmission == Some(previous) =>
            {
                next
            }
            _ => return Err(Error::STALE),
        };
        if ticket.connection() != self.binding.id()
            || native
                .deadline()
                .is_none_or(|(current, _)| current != ticket)
        {
            return Err(Error::STALE);
        }
        self.transmission = Some(ticket);
        Ok(())
    }

    /// Original request bytes for the exact current transmission.
    ///
    /// # Errors
    /// Stale or superseded transmission identity.
    pub fn authentication_request(&self, ticket: Ticket) -> Result<&Request<B>> {
        if self.transmission != Some(ticket) {
            return Err(Error::STALE);
        }
        Ok(&self.primary)
    }

    /// Submit the retained initial split authentication after native prepare.
    ///
    /// # Errors
    /// Wrong phase/socket, foreign BSS or malformed retained auth payload.
    pub fn initial_authentication<P: ProfileSource>(
        &mut self,
        registry: &Registry<'_, P>,
        native: &mut mlme::Station,
        decode: &mut Decode<'_>,
        now: u64,
    ) -> Result<Effect> {
        if self.transmission.is_some() {
            return Err(Error::BUSY);
        }
        let selected = self.selected(native)?;
        let request = self.primary.view(decode)?;
        let effect = owners::continue_authentication(
            registry,
            self.primary.transport.context.socket,
            native,
            &self.binding,
            &request,
            &selected,
            now,
        )?;
        self.track_authentication(native, effect.work)?;
        Ok(effect)
    }

    /// Submit a new owned request for the original split exchange.
    ///
    /// # Errors
    /// Foreign socket, invalid auth continuation or stale connection.
    /// The incoming owner remains in its slot on rejection.
    #[inline(never)]
    pub fn continue_authentication<P: ProfileSource>(
        &mut self,
        registry: &Registry<'_, P>,
        native: &mut mlme::Station,
        incoming: &mut Option<Request<B>>,
        decode: &mut Decode<'_>,
        now: u64,
    ) -> Result<(Effect, Superseded<B>)> {
        let owner = incoming.as_ref().ok_or(Error::INVALID)?;
        let request = owner.view(decode)?;
        self.authentication.validate(&request, decode.limits)?;
        let selected = self.selected(native)?;
        let effect = owners::continue_authentication(
            registry,
            owner.transport.context.socket,
            native,
            &self.binding,
            &request,
            &selected,
            now,
        )?;
        let transmission = self.transmission;
        self.track_authentication(native, effect.work)?;
        let request = core::mem::replace(&mut self.primary, incoming.take().ok_or(Error::STALE)?);
        Ok((
            effect,
            Superseded {
                transmission,
                request,
            },
        ))
    }

    /// Accept the actual association command from the split SME, including
    /// an explicit handoff to its dedicated connection socket.
    ///
    /// # Errors
    /// Foreign socket, stale connection, incompatible topology or MLME phase.
    /// The original association request remains in its slot on rejection.
    pub fn associate<P: ProfileSource>(
        &mut self,
        registry: &Registry<'_, P>,
        native: &mut mlme::Station,
        incoming: &mut Option<Request<B>>,
        topology: &Topology,
        decode: &mut Decode<'_>,
        now: u64,
    ) -> Result<Effect> {
        if self.association.is_some() {
            return Err(Error::BUSY);
        }
        let owner = incoming.as_ref().ok_or(Error::INVALID)?;
        let request = owner.view(decode)?;
        let effect = owners::associate(
            registry,
            owner.transport.context.socket,
            native,
            &mut self.binding,
            &request,
            owners::AssociationTarget {
                bss: &self.bss,
                topology,
            },
            now,
        )?;
        self.association = incoming.take();
        Ok(effect)
    }

    /// Retire the exact socket owner via native MLME, not a recycled port ID.
    ///
    /// # Errors
    /// Native teardown failure.
    pub fn socket_closed(
        &mut self,
        native: &mut mlme::Station,
        socket: dispatch::Socket,
        now: u64,
    ) -> Result<Effect> {
        owners::socket_closed(native, &mut self.binding, socket, now)
    }

    /// Release the original connection's cache hold when the entire
    /// physical wiphy has retired and its native station is being destroyed.
    /// No MLME transition or replacement preparation is emitted for a dead
    /// device. The caller must join every original producer before calling
    /// and must destroy the original station rather than reuse it.
    ///
    /// # Errors
    /// Wiphy is not closing, or the cache does not own the original hold.
    /// On failure the original connection and buffers remain retained.
    pub fn release_after_device<
        T: AsRef<[u8]>,
        S: AsRef<[bss::Slot<T>]> + AsMut<[bss::Slot<T>]>,
    >(
        slot: &mut Option<Self>,
        registry: &Registry<'_, impl ProfileSource>,
        cache: &mut bss::Cache<T, S>,
    ) -> Result<Released<B>> {
        let owner = slot.as_ref().ok_or(Error::STALE)?;
        if !registry.wiphy_closing(owner.binding.activation().interface().wiphy()) {
            return Err(Error::BUSY);
        }
        let mut owner = slot.take().ok_or(Error::STALE)?;
        match cache.release(owner.bss) {
            Ok(()) => Ok(Released {
                effect: Effect::NONE,
                primary: owner.primary,
                association: owner.association,
            }),
            Err((error, bss)) => {
                owner.bss = bss;
                *slot = Some(owner);
                Err(error)
            }
        }
    }

    /// Acknowledge actual complete owner retirement.
    ///
    /// Caller must already have joined all original physical, scheduler,
    /// key, link, RF and pending request work. The original owner remains
    /// in its slot on any error; successful retirement returns all resources.
    ///
    /// # Errors
    /// Foreign or non-draining native ticket.
    pub fn drained(
        slot: &mut Option<Self>,
        native: &mut mlme::Station,
        ticket: Ticket,
        now: u64,
    ) -> Result<Retired<B>> {
        let owner = slot.as_ref().ok_or(Error::STALE)?;
        if owner.binding.id() != ticket.connection() {
            return Err(Error::STALE);
        }
        let effect = native.drained(ticket, now).map_err(owners::mlme_error)?;
        let owner = slot.take().ok_or(Error::STALE)?;
        Ok(Retired {
            effect,
            bss: owner.bss,
            primary: owner.primary,
            association: owner.association,
        })
    }
}
