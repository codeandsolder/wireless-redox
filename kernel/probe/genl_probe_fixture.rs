// SPDX-License-Identifier: GPL-2.0-only
//! Read-only diagnostic inventory for a disposable kernel. Not a production
//! frontend: no physical radios, interface mutations or firmware callbacks.
use super::genl;
use core::{num::NonZeroU64, pin::Pin};
use kernel::{
    alloc::{KBox, KVec, flags::GFP_KERNEL},
    prelude::*,
    sync::Mutex,
};
use wireless_cfg80211::{
    dispatch::{
        self, ApState, Command, Consumer, InterfaceState, Limits, LinkTarget, Operation, Policy,
        Qualified, ScanChannel, Socket, Target, replies,
    },
    inventory::{
        Authority, FrequencyRange, Generations, Interface, InterfaceId, Link, ProfileSource, Radio,
        Registry, Wiphy, WiphyId,
        capability::{Combination, Common, Role},
    },
    nl80211::{Multicast, uapi as u},
};

const COUNT: usize = 96;
const FREQ: [FrequencyRange; 1] = [FrequencyRange {
    low: 2_400_000,
    high: 2_500_000,
}];
const CHANNELS: [replies::Frequency; 1] = [replies::Frequency {
    khz: 2_412_000,
    power: 0,
    flags: &[u::NL80211_FREQUENCY_ATTR_DISABLED],
    dfs_state: None,
    cac_ms: None,
}];
const BANDS: [replies::Band<'static>; 1] = [replies::Band {
    index: 0,
    frequencies: &CHANNELS,
    rates: &[],
    capabilities: &[],
    roles: &[],
}];

struct Profile(NonZeroU64);

impl ProfileSource for Profile {
    fn radios(&self) -> impl Iterator<Item = Radio<'_>> {
        core::iter::once(Radio {
            id: self.0,
            common: Common {
                roles: Role::Station.bit(),
                features: 0,
                extended: [0; 4],
                mlo_roles: 0,
                max_links: 1,
                netns: true,
            },
            frequencies: &FREQ,
            combinations: &[],
        })
    }

    fn combinations(&self) -> &[Combination] {
        &[]
    }
    fn software_roles(&self) -> u16 {
        0
    }
}

// KVec exposes its storage via DerefMut, not AsMut.
struct Slots<T>(KVec<T>);

impl<T> AsMut<[T]> for Slots<T> {
    fn as_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}

type Inventory =
    Authority<Profile, Slots<Option<Wiphy<Profile>>>, [Option<Interface>; 0], [Option<Link>; 0]>;

struct State {
    inventory: Inventory,
    last: Option<Socket>,
    closed: Option<Socket>,
}

pub(super) struct Fixture {
    state: Pin<KBox<Mutex<State>>>,
}

fn driver_error(error: dispatch::Error) -> Error {
    Error::from_errno(error.linux())
}

impl Fixture {
    pub(super) fn new() -> Result<Self> {
        let namespace = genl::Net::initial()?.id();
        let mut slots = KVec::with_capacity(COUNT, GFP_KERNEL)?;
        for _ in 0..COUNT {
            slots.push(None, GFP_KERNEL)?;
        }
        let mut inventory = Inventory::new(Generations::default(), Slots(slots), [], [])
            .map_err(|error| driver_error(error.into()))?;
        {
            let mut registry = inventory.registry();
            for index in 0..COUNT {
                let physical = NonZeroU64::new(index as u64 + 1).ok_or(EINVAL)?;
                let id = registry
                    .reserve_wiphy(namespace, Profile(physical))
                    .map_err(|(error, _)| driver_error(error.into()))?;
                registry
                    .publish_wiphy(id)
                    .map_err(|error| driver_error(error.into()))?;
            }
        }
        let state = State {
            inventory,
            last: None,
            closed: None,
        };
        Ok(Self {
            state: KBox::pin_init(
                kernel::new_mutex!(state, "wireless-genl-fixture"),
                GFP_KERNEL,
            )?,
        })
    }
}

struct ReadOnly;

impl Policy for ReadOnly {
    fn supports(&self, _: Option<WiphyId>, command: u8) -> bool {
        matches!(
            command,
            u::NL80211_CMD_GET_WIPHY
                | u::NL80211_CMD_GET_INTERFACE
                | u::NL80211_CMD_GET_PROTOCOL_FEATURES
        )
    }
    fn limits(&self, _: WiphyId) -> Limits<'_> {
        Limits {
            scan_ssids: 0,
            scan_ie_bytes: 0,
            ciphers: &[],
            akms: &[],
            scan_flags: 0,
            features: Qualified::default(),
            auth_mask: 0,
            connect_auth_mask: 0,
            ap_auth_mask: 0,
        }
    }
    fn interface_state(&self, _: InterfaceId) -> InterfaceState {
        InterfaceState {
            connected: false,
            connection_owner: None,
            ibss_joined: false,
        }
    }
    fn ap_state(&self, _: Target, _: LinkTarget) -> ApState {
        ApState::Idle
    }
    fn scan_busy(&self, _: WiphyId) -> bool {
        false
    }
    fn scan_channel(&self, _: InterfaceId, _: u32) -> ScanChannel {
        ScanChannel::Disabled
    }
    fn scan_frequencies(&self, _: WiphyId) -> impl Iterator<Item = u32> + '_ {
        core::iter::empty()
    }
}

enum Accepted {
    Protocol,
    Wiphy(WiphyId),
}

impl Consumer<Profile> for ReadOnly {
    type Accepted = Accepted;
    fn accept(
        &mut self,
        _: &mut Registry<'_, Profile>,
        command: Command<'_>,
    ) -> dispatch::Result<Accepted> {
        match command.operation {
            Operation::ProtocolFeatures => Ok(Accepted::Protocol),
            Operation::GetWiphy(id) => Ok(Accepted::Wiphy(id)),
            _ => Err(dispatch::Error::UNSUPPORTED),
        }
    }
}

fn encode_wiphy(
    id: WiphyId,
    section: Option<usize>,
    output: replies::Encoding<'_>,
) -> dispatch::Result<usize> {
    let physical = NonZeroU64::new(u64::from(id.index()) + 1).ok_or(dispatch::Error::INVALID)?;
    let mut name = *b"redox-fixture-000";
    let index = id.index();
    name[14] = b'0' + u8::try_from(index / 100 % 10).map_err(|_| dispatch::Error::INVALID)?;
    name[15] = b'0' + u8::try_from(index / 10 % 10).map_err(|_| dispatch::Error::INVALID)?;
    name[16] = b'0' + u8::try_from(index % 10).map_err(|_| dispatch::Error::INVALID)?;
    replies::Wiphy {
        id,
        name: &name,
        generation: 1,
        profile: &Profile(physical),
        limits: ReadOnly.limits(id),
        bands: &BANDS,
    }
    .encode(section, &ReadOnly, output)
}

pub(super) struct Cursor {
    ids: KVec<WiphyId>,
    next: usize,
    split: bool,
    position: replies::Dump,
}

impl genl::Dump for Cursor {
    fn emit(&mut self, writer: &mut genl::Writer<'_>) -> dispatch::Result<genl::Progress> {
        let mut output = [0; 512];
        while let Some(&id) = self.ids.get(self.next) {
            let sections = if self.split { 2 } else { 1 };
            if writer.room() < 20 {
                return Ok(genl::Progress::More);
            }
            if self.position.interrupted(1) {
                writer.interrupt();
            }
            let encoding = writer.encoding(&mut output);
            self.position.next(
                u64::from(id.index()),
                sections,
                encoding,
                |section, encoding| encode_wiphy(id, self.split.then_some(section), encoding),
                |payload| writer.append(payload),
            )?;
            if self.position.pending().is_none() {
                self.next += 1;
            }
        }
        Ok(genl::Progress::Complete)
    }
}

impl genl::Handler for Fixture {
    type Cursor = Cursor;

    fn request(
        &self,
        request: &genl::Request<'_>,
        scratch: &mut genl::Scratch,
    ) -> dispatch::Result<()> {
        let socket = request.context().socket;
        let (accepted, event, stale) = {
            let mut state = self.state.lock();
            let mut registry = state.inventory.registry();
            let accepted = request.dispatch(scratch, &mut registry, &mut ReadOnly)?;
            let event = registry.visible_wiphys(socket.namespace).next();
            let stale = state.last.filter(|previous| {
                previous.namespace == socket.namespace
                    && previous.port == socket.port
                    && previous.incarnation != socket.incarnation
            });
            if stale.is_some() && state.closed != stale {
                return Err(dispatch::Error::PROTOCOL);
            }
            state.last = Some(socket);
            (accepted, event, stale)
        };

        // This fixture deliberately exercises an obsolete socket identity
        // after close/rebind, without holding the owner lock over delivery.
        let mut output = [0; 512];
        match accepted {
            Accepted::Protocol => {
                let length = replies::protocol_features(genl::standalone_encoding(&mut output))?;
                let net = request.namespace();
                let publisher = request.publisher();
                if let Some(old) = stale {
                    let result = publisher.notify(
                        Some(&net),
                        replies::Event {
                            length,
                            destination: replies::Destination::Unicast(old),
                        },
                        &output,
                    );
                    if !matches!(result, Err(error) if error.linux() == -116) {
                        return Err(dispatch::Error::PROTOCOL);
                    }
                }
                request.reply(&output[..length])?;
                if let Some(id) = event {
                    let length = encode_wiphy(id, None, genl::standalone_encoding(&mut output))?;
                    publisher.notify(
                        Some(&net),
                        replies::Event {
                            length,
                            destination: replies::Destination::Multicast(
                                socket.namespace,
                                Multicast::Config,
                            ),
                        },
                        &output,
                    )?;
                }
                // A synthetic country event only in the isolated fixture:
                // real runtime emits this from the qualified regulatory owner.
                let event = replies::RegChange {
                    command: replies::RegChangeCommand::Global,
                    initiator: replies::RegInitiator::Core,
                    alpha2: *b"00",
                    intersect: false,
                    device: None,
                }
                .event(genl::standalone_encoding(&mut output))?;
                publisher.notify(None, event, &output)?;
                Ok(())
            }
            Accepted::Wiphy(id) => {
                let length = encode_wiphy(id, None, genl::standalone_encoding(&mut output))?;
                request.reply(&output[..length])
            }
        }
    }

    fn start(
        &self,
        request: &genl::Request<'_>,
        scratch: &mut genl::Scratch,
    ) -> dispatch::Result<KBox<Cursor>> {
        let mut ids =
            KVec::with_capacity(COUNT, GFP_KERNEL).map_err(|_| dispatch::Error::NO_MEMORY)?;
        let split = {
            let mut state = self.state.lock();
            let registry = state.inventory.registry();
            let command = request.prepare(scratch, &registry, &ReadOnly)?;
            match command.operation {
                Operation::DumpWiphy { filter, split } => {
                    for id in registry.visible_wiphys(command.context.socket.namespace) {
                        if filter.is_none_or(|selected| selected == id) {
                            ids.push(id, GFP_KERNEL)
                                .map_err(|_| dispatch::Error::NO_MEMORY)?;
                        }
                    }
                    split
                }
                Operation::DumpInterfaces(_) => false,
                _ => return Err(dispatch::Error::UNSUPPORTED),
            }
        };
        KBox::new(
            Cursor {
                ids,
                next: 0,
                split,
                position: replies::Dump::new(1),
            },
            GFP_KERNEL,
        )
        .map_err(|_| dispatch::Error::NO_MEMORY)
    }

    fn closed(&self, socket: Socket) {
        let mut state = self.state.lock();
        if state.last == Some(socket) {
            state.closed = Some(socket);
        }
    }
}
