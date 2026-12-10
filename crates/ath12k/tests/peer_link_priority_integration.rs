// SPDX-License-Identifier: GPL-2.0-only
//! The raw HTC service path must never bypass peer link policy ownership.

use core::num::NonZeroU64;
use wireless_ath12k::{
    htc::{Ready, Service},
    peer_link_priority::COMMAND,
    transport::{BootIdentity, Error, TransportSlot},
};

#[path = "support/htc.rs"]
mod fixture;

#[test]
fn raw_peer_link_priority_does_not_reserve_or_publish_htc_credits() -> Result<(), Error> {
    let identity = BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    };
    let ready = Ready {
        credits: 128,
        credit_size: 512,
        max_endpoints: 9,
        extended: None,
    };
    let mut slot = TransportSlot::EMPTY;
    let transport = slot.configure(identity, ready, 1, fixture::configuration(3))?;
    let endpoint = fixture::install(transport, identity, Service::WMI, 1, 1536)?;
    fixture::install(transport, identity, Service::HTT, 2, 1536)?;
    fixture::finish(transport, identity)?;
    let available = transport.available(endpoint);
    let reserved = transport.reserved(endpoint);
    for upper in [0_u32, 1, 255] {
        let header = (COMMAND | upper << 24).to_le_bytes();
        assert_eq!(
            transport.prepare(endpoint, &header).err(),
            Some(Error::ControlState)
        );
    }
    assert_eq!(transport.available(endpoint), available);
    assert_eq!(transport.reserved(endpoint), reserved);
    Ok(())
}
