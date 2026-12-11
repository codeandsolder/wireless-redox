// SPDX-License-Identifier: GPL-2.0-only
//! Exercise typed TX-monitor setup/filter through the original CE owner.

use super::*;
use wireless_ath12k::{
    dp_lmac, ring_io,
    srng_hw::DmaRegion,
    transport::{ControlPhase, Error, Inbound, TxMonitorPublication, TxMonitorStep},
    tx_monitor::Filter,
    tx_monitor_rings::{self as rings, Kind, Memory, Notification, Workers},
};

#[derive(Debug)]
struct Words(Vec<u32>);

impl ring_io::Words for Words {
    type Error = &'static str;

    fn words(&self) -> u32 {
        u32::try_from(self.0.len()).unwrap_or(u32::MAX)
    }

    fn read_word(&mut self, index: u32) -> Result<u32, Self::Error> {
        self.0.get(index as usize).copied().ok_or("range")
    }

    fn write_word(&mut self, index: u32, value: u32) -> Result<(), Self::Error> {
        *self.0.get_mut(index as usize).ok_or("range")? = value;
        Ok(())
    }
}

struct Inventory {
    workers: Workers,
    _source: rings::SourceCursor<Words, Backend>,
    _destination: rings::DestinationCursor<Words, Backend>,
}

fn inventory(transport: &Transport) -> Result<Inventory, String> {
    let init = *transport.radio_ready().ok_or("radio")?.plan();
    let hardware = wmi_fixture::hardware(init)?;
    let lmac = check(
        check(dp_lmac::Plan::new(&hardware, lmac_memory()?))?.initialize(&mut DpIo::default()),
    )?;
    let memory = Memory {
        source: check(DmaRegion::new(0x13_0000_0000, 256 * 16))?,
        destination: check(DmaRegion::new(0x13_0010_0000, 512 * 16))?,
        pointers: check(DmaRegion::new(0x13_0020_0000, 16))?,
    };
    let mut workers = check(
        check(rings::Plan::new(
            &hardware,
            &lmac,
            memory,
            Notification::Poll,
            &[],
        ))?
        .initialize(&mut DpIo::default()),
    )?;
    let input = |kind| {
        let ring = workers.ring(kind);
        (
            ring.allocation(),
            Some((
                Words(vec![0; ring.geometry().words() as usize]),
                Backend::default(),
            )),
        )
    };
    let (source, mut source_input) = input(Kind::Source);
    let (destination, mut destination_input) = input(Kind::Destination);
    Ok(Inventory {
        _source: check(workers.bind_source(init.boot(), source, &mut source_input))?,
        _destination: check(workers.bind_destination(
            init.boot(),
            destination,
            &mut destination_input,
        ))?,
        workers,
    })
}

#[test]
fn rejects_missing_stale_and_replaced_original_ring_inventory() -> Result<(), String> {
    let (mut transport, _) = vdev_runtime_unprogrammed()?;
    assert_eq!(
        transport.prepare_tx_monitor_setup().err(),
        Some(Error::TxMonitorNotReady)
    );
    assert_eq!(
        transport
            .prepare_tx_monitor_filter(Filter::PowerEvidence)
            .err(),
        Some(Error::TxMonitorNotReady)
    );

    let (old, _) = vdev_runtime_unprogrammed_on(STALE.boot, 1)?;
    let old_rings = inventory(&old)?;
    assert_eq!(
        transport.begin_tx_monitor(&old_rings.workers.ready().ok_or("old owner")?),
        Err(Error::WrongBoot)
    );

    let (other, _) = vdev_runtime_unprogrammed_on(PIPE.boot, 2)?;
    let other_rings = inventory(&other)?;
    assert_eq!(
        transport.begin_tx_monitor(&other_rings.workers.ready().ok_or("other owner")?),
        Err(Error::WrongRadioPlan)
    );

    let rings = inventory(&transport)?;
    let ready = rings.workers.ready().ok_or("bound owner")?;
    check(transport.begin_tx_monitor(&ready))?;
    assert_eq!(
        transport.begin_tx_monitor(&ready),
        Err(Error::TxMonitorAlreadyStarted)
    );
    assert_eq!(
        transport
            .prepare_tx_monitor_filter(Filter::PowerEvidence)
            .err(),
        Some(Error::TxMonitorNotReady)
    );
    Ok(())
}

fn cancel_failed_attempt(
    transport: &mut Transport,
    tx: &mut Tx<u32, Backend, &mut [OwnerSlot<u32>]>,
    backend: &Backend,
    owner: u32,
    wire: &[u8],
    prepare: impl FnOnce(&mut Transport) -> Result<Option<transport::TxMonitorFrame>, Error>,
) -> Result<transport::ControlTicket, String> {
    let endpoint = transport.service_endpoint(Service::HTT).ok_or("HTT")?;
    let initial = transport.tx_monitor_progress().ok_or("progress")?;
    let credits = (transport.available(endpoint), transport.reserved(endpoint));

    let frame = check(prepare(transport))?.ok_or("command")?;
    assert_eq!(&frame.bytes()[8..], wire);
    let cancelled = frame.ticket();
    assert_eq!(
        transport.tx_monitor_progress().ok_or("pending")?.pending,
        Some(cancelled)
    );
    assert_eq!(transport.control_phase(), ControlPhase::Running);
    // Unsolicited HTC/HTT ingress stays available during mapping.
    let report = [0xff, 0, 0, 0];
    assert_eq!(
        check(transport.receive(PIPE.boot, 5, &report, None))?,
        Inbound::RawHtt(&report)
    );
    assert_eq!(
        transport.prepare_tx_monitor_setup().err(),
        Some(Error::TxMonitorBusy)
    );
    assert_eq!(
        transport.prepare_tx_monitor_filter(Filter::Disabled).err(),
        Some(Error::TxMonitorBusy)
    );
    assert_eq!(
        transport.prepare(endpoint, wire).err(),
        Some(Error::ControlState)
    );

    let length = check(u16::try_from(frame.bytes().len()))?;
    let mut pending = [Some(ce_owner::HtcSend {
        buffer: buffer(owner, length)?.ok_or("buffer")?,
        reservation: frame.into_reservation(),
    })];
    backend.fail(true);
    assert_eq!(
        tx.submit_htc(TX_PIPE, transport, &mut pending, None),
        Err(IoError::Io("write"))
    );
    assert_eq!(
        transport.tx_monitor_progress().ok_or("failed")?.step,
        initial.step
    );
    assert_eq!(
        transport.tx_monitor_progress().ok_or("failed")?.publication,
        initial.publication
    );
    check(transport.cancel(pending[0].take().ok_or("pending")?.reservation, None))?;
    assert_eq!(transport.tx_monitor_progress(), Some(initial));
    assert_eq!(
        (transport.available(endpoint), transport.reserved(endpoint)),
        credits
    );

    Ok(cancelled)
}

#[test]
fn setup_and_filter_advance_only_on_successful_ce_publication() -> Result<(), String> {
    let (mut transport, _) = vdev_runtime_unprogrammed()?;
    let rings = inventory(&transport)?;
    let ready = rings.workers.ready().ok_or("bound owner")?;
    check(transport.begin_tx_monitor(&ready))?;
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut tx = tx_ring(backend.clone(), &mut slots)?;
    let commands = [
        (
            TxMonitorStep::Source,
            check(ready.setup(Kind::Source))?,
            None,
        ),
        (
            TxMonitorStep::Destination,
            check(ready.setup(Kind::Destination))?,
            None,
        ),
        (
            TxMonitorStep::Disable,
            check(ready.filter(Filter::Disabled))?,
            Some(Filter::Disabled),
        ),
        (
            TxMonitorStep::Complete,
            check(ready.filter(Filter::PowerEvidence))?,
            Some(Filter::PowerEvidence),
        ),
        (
            TxMonitorStep::Complete,
            check(ready.filter(Filter::Disabled))?,
            Some(Filter::Disabled),
        ),
    ];
    let mut publication = None;
    for (index, (step, wire, filter)) in commands.into_iter().enumerate() {
        let prepare = |transport: &mut Transport| {
            if step == TxMonitorStep::Complete {
                transport.prepare_tx_monitor_filter(filter.ok_or(Error::TxMonitorNotReady)?)
            } else {
                transport.prepare_tx_monitor_setup()
            }
        };
        let initial = transport.tx_monitor_progress().ok_or("progress")?;
        assert_eq!(initial.step, step);
        assert_eq!(initial.publication, publication);
        assert_eq!(initial.pending, None);
        let owner = check(u32::try_from(index))? + 1;
        let cancelled =
            cancel_failed_attempt(&mut transport, &mut tx, &backend, owner, &wire, prepare)?;

        let retry = check(prepare(&mut transport))?.ok_or("retry")?;
        assert_eq!(&retry.bytes()[8..], &wire);
        let ticket = retry.ticket();
        assert_ne!(ticket, cancelled);
        let length = check(u16::try_from(retry.bytes().len()))?;
        let mut pending = [Some(ce_owner::HtcSend {
            buffer: buffer(owner, length)?.ok_or("buffer")?,
            reservation: retry.into_reservation(),
        })];
        backend.fail(false);
        assert_eq!(
            check(tx.submit_htc(TX_PIPE, &mut transport, &mut pending, None))?,
            1
        );
        let next = match step {
            TxMonitorStep::Source => TxMonitorStep::Destination,
            TxMonitorStep::Destination => TxMonitorStep::Disable,
            TxMonitorStep::Disable | TxMonitorStep::Complete => TxMonitorStep::Complete,
        };
        if let Some(filter) = filter {
            publication = Some(TxMonitorPublication { ticket, filter });
        }
        let progress = transport.tx_monitor_progress().ok_or("published")?;
        assert_eq!(progress.step, next);
        assert_eq!(progress.pending, None);
        assert_eq!(progress.publication, publication);

        backend.remote((owner % 4) * 4);
        assert_eq!(check(tx.refresh(TX_PIPE))?, 1);
        assert_eq!(
            check(tx.complete(TX_PIPE))?.ok_or("complete")?.into_owner(),
            owner
        );
        assert_eq!(transport.tx_monitor_progress(), Some(progress));
        if let Some(filter) = filter {
            assert!(check(transport.prepare_tx_monitor_filter(filter))?.is_none());
        }
    }
    assert!(check(transport.prepare_tx_monitor_setup())?.is_none());
    Ok(())
}

#[test]
fn tx_monitor_fault_blocks_publication_but_preserves_cancellation() -> Result<(), String> {
    let (mut transport, _) = vdev_runtime()?;
    let rings = inventory(&transport)?;
    let ready = rings.workers.ready().ok_or("bound owner")?;
    check(transport.begin_tx_monitor(&ready))?;
    let setup = check(transport.prepare_tx_monitor_setup())?.ok_or("source")?;
    let endpoint = transport.service_endpoint(Service::HTT).ok_or("HTT")?;
    let credits = transport.available(endpoint);
    let reserved = transport.reserved(endpoint);

    let vif = check(transport.allocate_vdev())?;
    let create = check(transport.prepare_vdev(vdev_create(vif), None))?;
    check(transport.published(create.into_reservation(), None))?;
    let start = check(transport.prepare_vdev(vdev_start(vif), None))?;
    let ticket = start.ticket();
    check(transport.published(start.into_reservation(), None))?;
    check(transport.vdev_timeout(ticket))?;
    assert_eq!(transport.control_phase(), ControlPhase::Faulted);
    assert_eq!(transport.tx_monitor_progress(), None);

    let failure = transport
        .published(setup.into_reservation(), None)
        .err()
        .ok_or("closed transport")?;
    assert_eq!(failure.reason, Error::ControlState);
    check(transport.cancel(failure.reservation, None))?;
    assert_eq!(transport.available(endpoint), credits + reserved);
    assert_eq!(transport.reserved(endpoint), 0);
    assert_eq!(transport.control_phase(), ControlPhase::Faulted);
    Ok(())
}

fn capture_publications() -> Result<(TxMonitorPublication, TxMonitorPublication), String> {
    let (mut transport, _) = vdev_runtime_unprogrammed()?;
    let rings = inventory(&transport)?;
    check(transport.begin_tx_monitor(&rings.workers.ready().ok_or("owner")?))?;
    while let Some(frame) = check(transport.prepare_tx_monitor_setup())? {
        check(transport.published(frame.into_reservation(), None))?;
    }
    let disabled = transport
        .tx_monitor_progress()
        .and_then(|progress| progress.publication)
        .ok_or("disabled")?;
    let frame =
        check(transport.prepare_tx_monitor_filter(Filter::PowerEvidence))?.ok_or("enable")?;
    check(transport.published(frame.into_reservation(), None))?;
    let enabled = transport
        .tx_monitor_progress()
        .and_then(|progress| progress.publication)
        .ok_or("enabled")?;
    Ok((disabled, enabled))
}

#[test]
fn diagnostic_capture_preserves_complete_original_raw_and_loss_records() -> Result<(), String> {
    use wireless_ath12k::tx_monitor::{
        Destination,
        status::{DIAGNOSTIC_SEED, Observation, Raw, capture},
    };
    let (disabled, enabled) = capture_publications()?;
    let mut raw = [DIAGNOSTIC_SEED; wireless_ath12k::tx_monitor::owner::BUFFER_BYTES as usize];
    raw[17] = 0xff;
    raw[1795] = 0x7d;
    let descriptor = Destination::new([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 31, 0, 2, 0]);
    let observation = Observation::Raw(check(Raw::new(descriptor, &raw))?);
    let loss = Destination::new([5, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 0, 0, 8, 0]);
    let mut bytes = vec![0x42; capture::RECORD_BYTES + capture::HEADER_BYTES];
    for (boot, publication) in [(STALE.boot, enabled), (PIPE.boot, disabled)] {
        assert_eq!(
            capture::write(&mut bytes, boot, publication, 100, 0, observation),
            Err(capture::Error::Publication)
        );
        assert!(bytes.iter().all(|byte| *byte == 0x42));
    }
    assert_eq!(
        capture::write(
            &mut bytes[..capture::RECORD_BYTES - 1],
            PIPE.boot,
            enabled,
            100,
            0,
            observation
        ),
        Err(capture::Error::Extent)
    );
    assert!(bytes.iter().all(|byte| *byte == 0x42));
    assert_eq!(
        capture::write(
            &mut bytes,
            PIPE.boot,
            enabled,
            100,
            0,
            Observation::Loss(descriptor)
        ),
        Err(capture::Error::Observation)
    );
    assert!(bytes.iter().all(|byte| *byte == 0x42));
    let length = check(capture::write(
        &mut bytes,
        PIPE.boot,
        enabled,
        100,
        0,
        observation,
    ))?;
    assert_eq!(length, capture::RECORD_BYTES);
    let encoded_loss = check(capture::write(
        &mut bytes[length..],
        PIPE.boot,
        enabled,
        123,
        1,
        Observation::Loss(loss),
    ))?;
    assert_eq!(encoded_loss, capture::HEADER_BYTES);
    let (record, rest) = check(capture::Record::split(&bytes))?;
    assert_eq!(record.stamp.boot, PIPE.boot);
    assert_eq!(record.stamp.publication.get(), enabled.ticket.sequence());
    assert_eq!(record.stamp.host_ns, 100);
    assert_eq!(record.stamp.index, 0);
    assert!(
        matches!(record.observation, Observation::Raw(view) if view.descriptor() == descriptor && view.bytes() == &raw)
    );
    let (record, rest) = check(capture::Record::split(rest))?;
    assert!(matches!(record.observation, Observation::Loss(d) if d == loss));
    assert_eq!(record.stamp.index, 1);
    assert_eq!(record.stamp.host_ns, 123);
    assert_eq!(rest, []);
    audit_capture_sequence(&mut bytes, length)?;
    for end in 0..length {
        assert_eq!(
            capture::Record::split(&bytes[..end]).err(),
            Some(capture::Error::Extent)
        );
    }
    for (offset, value) in [(0, 0), (44, 1), (48 + 14, 8)] {
        let saved = bytes[offset];
        bytes[offset] = value;
        assert_eq!(
            capture::Record::split(&bytes).err(),
            Some(capture::Error::Header)
        );
        bytes[offset] = saved;
    }
    Ok(())
}

fn audit_capture_sequence(bytes: &mut [u8], first_length: usize) -> Result<(), String> {
    use wireless_ath12k::tx_monitor::status::capture::{Error, Stream};
    assert_eq!(
        Stream::new(bytes)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("{error:?}"))?
            .len(),
        2
    );
    // Each independent record still parses, but the complete capture must
    // reject a changed device, boot, publication, timestamp or index.
    for (offset, value) in [(8, 2), (16, 2), (24, 0x7f), (32, 99), (40, 2)] {
        let saved = bytes[first_length + offset];
        bytes[first_length + offset] = value;
        let mut records = Stream::new(bytes);
        assert!(records.next().is_some_and(|record| record.is_ok()));
        assert_eq!(records.next().and_then(Result::err), Some(Error::Sequence));
        assert!(records.next().is_none());
        bytes[first_length + offset] = saved;
    }
    Ok(())
}
