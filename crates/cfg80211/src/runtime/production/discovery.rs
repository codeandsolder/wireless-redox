// SPDX-License-Identifier: GPL-2.0-only
//! Native discovery over the original inventory and BSS cache.

use super::{
    DeviceSlot, Frontend, GlobalControl, GlobalPolicy, PrivateRegulatory, Router, StationRecord,
    StationSelection, WorkSlot,
};
use crate::{
    dispatch::{self, DiscoveryNetdev, DumpFilter, Error, Operation, Policy, Result, bss, replies},
    inventory::{InterfaceView, Namespace, ProfileSource, Registry, Selector, WiphyId},
    nl80211::decoder::{Diagnostic, INDEX_LEN},
    runtime::connection::Transport,
};
use core::{
    num::{NonZeroU32, NonZeroU64},
    ops::DerefMut,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Wiphys {
        filter: DumpFilter,
        split: bool,
    },
    Interfaces(DumpFilter),
    Stations {
        interface: InterfaceView,
        revision: u64,
        peer: Option<[u8; 6]>,
        link_stats: bool,
    },
    Regulatory {
        revision: u64,
    },
    Scan {
        interface: InterfaceView,
        generation: u32,
        after: Option<bss::Id>,
    },
}

/// Owned continuation of a real namespace-scoped multipart query.
/// Only exact identifiers are retained, never references to device owners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cursor {
    epoch: core::num::NonZeroU64,
    namespace: Namespace,
    revision: u64,
    position: replies::Dump,
    kind: Kind,
}

/// Result of a single attempted multipart record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DumpProgress {
    /// One record was committed; cursor advanced.
    Record,
    /// No more visible records.
    Complete,
    /// The original inventory or cache changed. Mark `NLM_F_DUMP_INTR`.
    Interrupted,
}

const fn generation(revision: u64) -> u32 {
    // The UAPI carries only 32 bits. Cursor consistency uses the full
    // internal revision, not this truncated presentation value.
    let [a, b, c, d, _, _, _, _] = revision.to_le_bytes();
    u32::from_le_bytes([a, b, c, d])
}

impl<F: Policy, G: GlobalPolicy, S, Q> Router<F, G, S, Q>
where
    S: DerefMut<Target = [DeviceSlot<F>]>,
    Q: DerefMut<Target = [WorkSlot]>,
{
    fn with_wiphy<P: ProfileSource, B, R>(
        &self,
        registry: &Registry<'_, P>,
        namespace: Namespace,
        id: WiphyId,
        consume: impl FnOnce(replies::Wiphy<'_, P>, &F) -> Result<R>,
    ) -> Result<R>
    where
        F: Frontend<P, B>,
    {
        let frontend = self.published(id).ok_or(Error::NO_DEVICE)?;
        let profile = registry.profile(namespace, id)?;
        let name = registry.wiphy_name(id)?;
        frontend.with_wiphy_report(|report| {
            consume(
                replies::Wiphy {
                    id,
                    name: name.bytes(),
                    generation: generation(registry.discovery_revision()),
                    profile,
                    limits: frontend.limits(id),
                    bands: report.bands,
                },
                frontend,
            )
        })
    }

    pub(super) fn encode_wiphy<P: ProfileSource, B>(
        &self,
        registry: &Registry<'_, P>,
        namespace: Namespace,
        id: WiphyId,
        section: Option<usize>,
        output: replies::Encoding<'_>,
    ) -> Result<usize>
    where
        F: Frontend<P, B>,
    {
        self.with_wiphy::<P, B, _>(registry, namespace, id, |report, frontend| {
            report.encode(section, frontend, output)
        })
    }

    /// Encode the actual committed `NEW_WIPHY` configuration notification.
    ///
    /// # Errors
    /// Stale owner or insufficient output.
    pub fn rename_event<P: ProfileSource, B>(
        &self,
        registry: &Registry<'_, P>,
        namespace: Namespace,
        id: WiphyId,
        output: replies::Encoding<'_>,
    ) -> Result<replies::Event>
    where
        F: Frontend<P, B>,
    {
        Ok(replies::Event {
            length: self.encode_wiphy::<P, B>(registry, namespace, id, None, output)?,
            destination: replies::Destination::Multicast(
                namespace,
                crate::nl80211::Multicast::Config,
            ),
        })
    }

    pub(super) fn encode_interface<P: ProfileSource, B>(
        &self,
        registry: &Registry<'_, P>,
        view: InterfaceView,
        output: replies::Encoding<'_>,
    ) -> Result<usize>
    where
        F: Frontend<P, B>,
    {
        let frontend = self.published(view.id.wiphy()).ok_or(Error::NO_DEVICE)?;
        let generation = generation(registry.discovery_revision());
        let report = frontend.interface_report(view, generation)?;
        if report.view != view || report.generation != generation {
            return Err(Error::STALE);
        }
        report.encode(output)
    }

    pub(super) fn encode_regulatory<P: ProfileSource, B>(
        &self,
        id: Option<WiphyId>,
        output: replies::Encoding<'_>,
    ) -> Result<usize>
    where
        F: Frontend<P, B>,
        G: GlobalControl<P, B, F>,
    {
        use replies::{RegReply, RegScope};
        if let Some(wiphy) = id {
            let frontend = self.published(wiphy).ok_or(Error::NO_DEVICE)?;
            match frontend.private_regulatory_domain()? {
                PrivateRegulatory::Private(domain) => {
                    if !matches!(domain.scope, RegScope::Private(info) if info.wiphy == wiphy) {
                        return Err(Error::STALE);
                    }
                    return domain.encode(RegReply::Single, output);
                }
                PrivateRegulatory::SelfManagedUnavailable => return Err(Error::INVALID),
                PrivateRegulatory::Inherited => {}
            }
        }
        let mut domain = self.global.regulatory_domain()?.ok_or(Error::NO_DEVICE)?;
        if !matches!(domain.scope, RegScope::Global { .. }) {
            return Err(Error::STALE);
        }
        if let Some(wiphy) = id {
            domain.scope = RegScope::Inherited(wiphy);
        }
        domain.encode(RegReply::Single, output)
    }

    /// Validate and start a multipart query under the original inventory
    /// lock. No request or frontend references survive in the cursor.
    /// # Errors
    /// Closed family, invalid selectors, unsupported cache or decoder error.
    pub fn start_dump<P: ProfileSource, B>(
        &self,
        registry: &Registry<'_, P>,
        transport: Transport,
        payload: &[u8],
        index: &mut [u32; INDEX_LEN],
        fallback: &dyn Fn(Namespace, NonZeroU32) -> DiscoveryNetdev,
    ) -> Result<(Cursor, Option<Diagnostic>)>
    where
        F: Frontend<P, B>,
        G: GlobalControl<P, B, F>,
    {
        self.open()?;
        let command = dispatch::prepare(
            transport.context,
            transport.features,
            payload,
            transport.flags,
            index,
            registry,
            &self.routes(fallback),
        )?;
        let kind = match command.operation {
            Operation::DumpWiphy { filter, split } => Kind::Wiphys { filter, split },
            Operation::DumpInterfaces(filter) => Kind::Interfaces(filter),
            Operation::DumpStations {
                target,
                peer,
                link_stats,
            } => {
                let frontend = self
                    .published(target.id().wiphy())
                    .ok_or(Error::NO_DEVICE)?;
                Kind::Stations {
                    interface: target.interface,
                    revision: frontend
                        .station_revision(target.interface)
                        .ok_or(Error::UNSUPPORTED)?,
                    peer,
                    link_stats,
                }
            }
            Operation::DumpReg => Kind::Regulatory {
                revision: self
                    .global
                    .regulatory_revision()
                    .ok_or(Error::UNSUPPORTED)?,
            },
            Operation::GetScan(target) => {
                let frontend = self
                    .published(target.id().wiphy())
                    .ok_or(Error::NO_DEVICE)?;
                Kind::Scan {
                    interface: target.interface,
                    generation: frontend.scan_generation().ok_or(Error::UNSUPPORTED)?,
                    after: None,
                }
            }
            _ => return Err(Error::INVALID),
        };
        let cursor = Cursor {
            epoch: self.epoch,
            namespace: transport.context.socket.namespace,
            revision: registry.discovery_revision(),
            position: replies::Dump::new(generation(registry.discovery_revision())),
            kind,
        };
        Ok((cursor, command.warning))
    }

    /// Encode and append a single multipart record from the live original
    /// owner. Advance only after actual append; on EMSGSIZE the transport
    /// may retry with a fresh skb. Stop on any generation change, including
    /// before the empty final batch, so retired objects are never resumed.
    /// # Errors
    /// Inconsistent frontend metadata or insufficient output/append room.
    pub fn next_dump<P: ProfileSource, B>(
        &self,
        registry: &Registry<'_, P>,
        cursor: &mut Cursor,
        now_ms: u64,
        output: replies::Encoding<'_>,
        append: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<DumpProgress>
    where
        F: Frontend<P, B>,
        G: GlobalControl<P, B, F>,
    {
        if self.closed
            || cursor.epoch != self.epoch
            || cursor.revision != registry.discovery_revision()
            || registry.discovery_revision() == u64::MAX
        {
            return Ok(DumpProgress::Interrupted);
        }
        let namespace = cursor.namespace;
        let after = cursor.position.after();
        match cursor.kind {
            Kind::Wiphys { filter, split } => {
                let pending = cursor.position.pending().map(|(id, _)| id);
                let Some(id) = registry
                    .visible_wiphys(namespace)
                    .filter(|id| filter.matches(id.index()))
                    .filter(|id| {
                        let wire = u64::from(id.index());
                        pending.map_or_else(|| after.is_none_or(|a| wire > a), |p| wire == p)
                    })
                    .min_by_key(|id| id.index())
                else {
                    return Ok(if pending.is_some() {
                        DumpProgress::Interrupted
                    } else {
                        DumpProgress::Complete
                    });
                };
                if registry.rename_pending(id) {
                    return Ok(DumpProgress::Interrupted);
                }
                self.with_wiphy::<P, B, _>(registry, namespace, id, |report, frontend| {
                    let sections = if split { report.sections() } else { 1 };
                    cursor.position.next(
                        u64::from(id.index()),
                        sections,
                        output,
                        |section, encoding| {
                            report.encode(split.then_some(section), frontend, encoding)
                        },
                        append,
                    )
                })?;
            }
            Kind::Interfaces(filter) => {
                let Some(view) = registry
                    .visible_interfaces(namespace)
                    .filter(|v| {
                        filter.matches(v.id.wiphy().index())
                            && after.is_none_or(|a| v.id.wire().get() > a)
                    })
                    .min_by_key(|v| v.id.wire())
                else {
                    return Ok(DumpProgress::Complete);
                };
                cursor.position.next(
                    view.id.wire().get(),
                    1,
                    output,
                    |_, encoding| self.encode_interface::<P, B>(registry, view, encoding),
                    append,
                )?;
            }
            Kind::Stations { .. } => {
                return self.next_station::<P, B>(registry, cursor, output, append);
            }
            Kind::Regulatory { revision } => {
                return self.next_regulatory::<P, B>(registry, cursor, revision, output, append);
            }
            Kind::Scan { .. } => {
                return self.next_scan::<P, B>(registry, cursor, now_ms, output, append);
            }
        }
        Ok(DumpProgress::Record)
    }
    fn with_station<P: ProfileSource, B, R>(
        &self,
        view: InterfaceView,
        revision: u64,
        selection: StationSelection,
        consume: impl FnOnce(Option<StationRecord<'_>>) -> Result<R>,
    ) -> Result<R>
    where
        F: Frontend<P, B>,
    {
        let frontend = self.published(view.id.wiphy()).ok_or(Error::NO_DEVICE)?;
        if revision == u64::MAX || frontend.station_revision(view) != Some(revision) {
            return Err(Error::STALE);
        }
        frontend.with_station(view, selection, |record| {
            if let Some(record) = record
                && (record.report.interface != view
                    || record.report.generation != generation(revision)
                    || !selection.matches(record.incarnation, record.report.peer))
            {
                return Err(Error::STALE);
            }
            consume(record)
        })
    }

    pub(super) fn encode_station<P: ProfileSource, B>(
        &self,
        view: InterfaceView,
        peer: [u8; 6],
        output: replies::Encoding<'_>,
    ) -> Result<usize>
    where
        F: Frontend<P, B>,
    {
        let frontend = self.published(view.id.wiphy()).ok_or(Error::NO_DEVICE)?;
        let revision = frontend.station_revision(view).ok_or(Error::UNSUPPORTED)?;
        self.with_station::<P, B, _>(view, revision, StationSelection::Address(peer), |record| {
            record
                .ok_or(Error::NO_ENTRY)?
                .report
                .encode(false, false, output)
        })
    }

    fn next_station<P: ProfileSource, B>(
        &self,
        registry: &Registry<'_, P>,
        cursor: &mut Cursor,
        output: replies::Encoding<'_>,
        append: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<DumpProgress>
    where
        F: Frontend<P, B>,
    {
        let Kind::Stations {
            interface,
            revision,
            peer,
            link_stats,
        } = cursor.kind
        else {
            return Err(Error::INVALID);
        };
        let Ok(view) = registry.resolve(
            cursor.namespace,
            Selector {
                wdev: Some(interface.id.wire().get()),
                ..Selector::default()
            },
        ) else {
            return Ok(DumpProgress::Interrupted);
        };
        let Some(frontend) = self.published(interface.id.wiphy()) else {
            return Ok(DumpProgress::Interrupted);
        };
        if view != interface
            || frontend.station_revision(view) != Some(revision)
            || revision == u64::MAX
        {
            return Ok(DumpProgress::Interrupted);
        }
        let after = cursor.position.after().and_then(NonZeroU64::new);
        let selection = if let Some(peer) = peer {
            if after.is_some() {
                return Ok(DumpProgress::Complete);
            }
            StationSelection::Address(peer)
        } else {
            StationSelection::Next(after)
        };
        self.with_station::<P, B, _>(view, revision, selection, |record| {
            let Some(record) = record else {
                return Ok(DumpProgress::Complete);
            };
            cursor.position.next(
                record.incarnation.get(),
                1,
                output,
                |_, out| record.report.encode(false, link_stats, out),
                append,
            )?;
            Ok(DumpProgress::Record)
        })
    }

    fn next_regulatory<P: ProfileSource, B>(
        &self,
        registry: &Registry<'_, P>,
        cursor: &mut Cursor,
        revision: u64,
        output: replies::Encoding<'_>,
        append: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<DumpProgress>
    where
        F: Frontend<P, B>,
        G: GlobalControl<P, B, F>,
    {
        use replies::{RegReply, RegScope};
        if self.global.regulatory_revision() != Some(revision) || revision == u64::MAX {
            return Ok(DumpProgress::Interrupted);
        }
        let after = cursor.position.after();
        if after.is_none()
            && let Some(domain) = self.global.regulatory_domain()?
        {
            if !matches!(domain.scope, RegScope::Global { .. }) {
                return Err(Error::STALE);
            }
            cursor.position.next(
                0,
                1,
                output,
                |_, out| domain.encode(RegReply::Dump, out),
                append,
            )?;
            return Ok(DumpProgress::Record);
        }
        // Linux's regulatory list is global, unlike interface discovery.
        // Examine only regulatory domains, never other namespace data.
        let mut candidate = None;
        for (id, wiphy) in registry.regulatory_wiphys() {
            if after.is_some_and(|a| id <= a)
                || candidate
                    .as_ref()
                    .is_some_and(|(current, _)| id >= *current)
            {
                continue;
            }
            let frontend = self.published(wiphy).ok_or(Error::STALE)?;
            if let PrivateRegulatory::Private(domain) = frontend.private_regulatory_domain()? {
                if !matches!(domain.scope, RegScope::Private(info) if info.wiphy == wiphy) {
                    return Err(Error::STALE);
                }
                candidate = Some((id, domain));
            }
        }
        let Some((id, domain)) = candidate else {
            return Ok(DumpProgress::Complete);
        };
        cursor.position.next(
            id,
            1,
            output,
            |_, out| domain.encode(RegReply::Dump, out),
            append,
        )?;
        Ok(DumpProgress::Record)
    }

    fn next_scan<P: ProfileSource, B>(
        &self,
        registry: &Registry<'_, P>,
        cursor: &mut Cursor,
        now_ms: u64,
        output: replies::Encoding<'_>,
        append: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<DumpProgress>
    where
        F: Frontend<P, B>,
    {
        let Kind::Scan {
            interface,
            generation,
            after,
        } = cursor.kind
        else {
            return Err(Error::INVALID);
        };
        let namespace = cursor.namespace;
        let Ok(view) = registry.resolve(
            namespace,
            Selector {
                wdev: Some(interface.id.wire().get()),
                ..Selector::default()
            },
        ) else {
            return Ok(DumpProgress::Interrupted);
        };
        let Some(frontend) = self.published(interface.id.wiphy()) else {
            return Ok(DumpProgress::Interrupted);
        };
        if view != interface || frontend.scan_generation() != Some(generation) {
            return Ok(DumpProgress::Interrupted);
        }
        let Some(report) = frontend.next_bss(view, after, now_ms)? else {
            return Ok(DumpProgress::Complete);
        };
        let id = report.bss.id;
        if report.interface != view
            || report.generation != generation
            || id.wiphy() != view.id.wiphy()
            || after.is_some_and(|previous| id.serial() <= previous.serial())
        {
            return Err(Error::STALE);
        }
        cursor.position.next(
            id.serial().get(),
            1,
            output,
            |_, encoding| report.encode(encoding),
            append,
        )?;
        cursor.kind = Kind::Scan {
            interface,
            generation,
            after: Some(id),
        };

        Ok(DumpProgress::Record)
    }
}
