// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    ce_hw::Chip,
    qmi::{self, Header, Kind, MessageId},
    qmi_session::{Endpoint, Identity},
    qrtr::{CONTROL_PORT, Discovery, Error, Event, Instance, Phase},
    transport::BootIdentity,
};

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const LOCAL: Endpoint = Endpoint {
    node: 1,
    port: CONTROL_PORT,
};
const A: Endpoint = Endpoint {
    node: 7,
    port: 0x4011,
};
const B: Endpoint = Endpoint {
    node: 8,
    port: 0x4012,
};
const INSTANCE: u32 = 0x6101;

fn control(cmd: u32, service: u32, instance: u32, endpoint: Endpoint) -> [u8; 20] {
    let mut bytes = [0; 20];
    for (word, value) in bytes.as_chunks_mut::<4>().0.iter_mut().zip([
        cmd,
        service,
        instance,
        endpoint.node,
        endpoint.port,
    ]) {
        *word = value.to_le_bytes();
    }
    bytes
}

fn notice(cmd: u32, endpoint: Endpoint) -> [u8; 20] {
    control(cmd, qmi::WLFW_SERVICE, INSTANCE, endpoint)
}

fn end_listing() -> [u8; 20] {
    control(4, 0, 0, Endpoint { node: 0, port: 0 })
}

fn discovery() -> Result<Discovery, Error> {
    Discovery::new(
        BOOT,
        NonZeroU64::MIN,
        LOCAL.node,
        Instance::wave7(Chip::Qcn6432, 2)?,
    )
}

const fn origin(endpoint: Endpoint) -> Identity {
    Identity {
        boot: BOOT,
        endpoint,
        incarnation: NonZeroU64::MIN,
    }
}

#[test]
fn exact_wave7_service_instances_and_lookup_bytes() -> Result<(), Error> {
    for (chip, pd, packed) in [
        (Chip::Ipq5332, 1, 0x201),
        (Chip::Qcn6432, 2, 0x6101),
        (Chip::Qcn6432, 3, 0x6201),
    ] {
        let instance = Instance::wave7(chip, pd)?;
        assert_eq!(instance.packed(), packed);
        let mut d = Discovery::new(BOOT, NonZeroU64::MIN, 1, instance)?;
        let lookup = d.lookup()?;
        assert_eq!(lookup.destination, LOCAL);
        assert_eq!(
            lookup.bytes,
            control(10, 0x45, packed, Endpoint { node: 0, port: 0 })
        );
        assert_eq!(d.lookup(), Err(Error::Phase));
    }
    for (chip, pd) in [
        (Chip::Ipq5332, 2),
        (Chip::Qcn6432, 1),
        (Chip::Qcn6432, 0),
        (Chip::Qcn6432, 4),
    ] {
        assert_eq!(Instance::wave7(chip, pd), Err(Error::Instance));
    }
    assert_eq!(
        Discovery::new(
            BOOT,
            NonZeroU64::MIN,
            u32::MAX,
            Instance::wave7(Chip::Ipq5332, 1)?
        )
        .err(),
        Some(Error::LocalNode)
    );
    Ok(())
}

#[test]
fn listing_and_exact_endpoint_are_required_before_native_qmi_delivery() -> Result<(), Error> {
    let mut d = discovery()?;
    d.lookup()?;
    assert_eq!(d.receive(A, &notice(4, A)), Ok(Event::Ignore));
    assert_eq!(
        d.receive(LOCAL, &control(4, 0x45, 0x6201, B)),
        Ok(Event::Ignore)
    );
    assert_eq!(d.receive(LOCAL, &notice(4, A)), Ok(Event::Ignore));
    assert_eq!(d.receive(LOCAL, &notice(4, A)), Ok(Event::Ignore));
    let bytes = Header {
        kind: Kind::Response,
        transaction: 3,
        message: MessageId::PHY_CAPABILITY,
    }
    .encode(0)
    .map_err(Error::Wire)?;
    assert_eq!(d.receive(A, &bytes), Ok(Event::Ignore));
    assert_eq!(
        d.receive(LOCAL, &end_listing()),
        Ok(Event::Connected(origin(A)))
    );
    assert_eq!(d.phase(), Phase::Connected(origin(A)));
    assert_eq!(d.receive(B, &bytes), Ok(Event::Ignore));
    assert_eq!(d.receive(LOCAL, &notice(4, A)), Ok(Event::Ignore));
    assert_eq!(
        d.receive(A, &bytes),
        Ok(Event::Data {
            origin: origin(A),
            datagram: qmi::Datagram::parse(&bytes).map_err(Error::Wire)?
        })
    );
    assert_eq!(d.receive(LOCAL, &notice(5, B)), Ok(Event::Ignore));
    assert_eq!(d.receive(LOCAL, &notice(5, A)), Ok(Event::Lost(origin(A))));
    assert_eq!(d.receive(LOCAL, &notice(4, A)), Err(Error::Phase));
    assert_eq!(d.close(), None);
    Ok(())
}

#[test]
fn initial_listing_can_remove_candidate_or_discover_late() -> Result<(), Error> {
    let mut d = discovery()?;
    d.lookup()?;
    assert_eq!(d.receive(LOCAL, &notice(4, A)), Ok(Event::Ignore));
    assert_eq!(d.receive(LOCAL, &notice(5, A)), Ok(Event::Ignore));
    assert_eq!(d.receive(LOCAL, &end_listing()), Ok(Event::Ignore));
    assert_eq!(
        d.receive(LOCAL, &notice(4, B)),
        Ok(Event::Connected(origin(B)))
    );
    let bye = control(3, B.node, 0, Endpoint { node: 0, port: 0 });
    assert_eq!(d.receive(LOCAL, &bye), Ok(Event::Lost(origin(B))));
    assert_eq!(d.phase(), Phase::Lost);
    Ok(())
}

#[test]
fn conflicting_servers_and_malformed_selected_packets_require_recovery() -> Result<(), Error> {
    let mut d = discovery()?;
    d.lookup()?;
    assert_eq!(d.receive(LOCAL, &notice(4, A)), Ok(Event::Ignore));
    assert_eq!(d.receive(LOCAL, &notice(4, B)), Err(Error::Ambiguous));
    assert_eq!(d.close(), None);
    let mut d = discovery()?;
    d.lookup()?;
    assert_eq!(d.receive(LOCAL, &notice(4, A)), Ok(Event::Ignore));
    assert_eq!(
        d.receive(LOCAL, &end_listing()),
        Ok(Event::Connected(origin(A)))
    );
    assert_eq!(d.receive(B, &[2]), Ok(Event::Ignore));
    assert_eq!(d.receive(A, &[2]), Err(Error::Wire(qmi::Error::Truncated)));
    assert_eq!(d.receive(LOCAL, &[4]), Err(Error::Control));
    assert_eq!(d.receive(LOCAL, &notice(4, B)), Err(Error::Ambiguous));
    assert_eq!(d.close(), Some(origin(A)));
    assert_eq!(d.close(), None);
    Ok(())
}
