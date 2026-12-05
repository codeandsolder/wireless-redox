// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ieee80211::{frame::Frame, qos::Tid};
use wireless_mac80211::{
    rx_fragments::PacketNumber,
    rx_security::{
        Algorithm, Error, Identity, Install, Keys, Operation, Outcome, Phase, Scope, Traffic,
    },
};

const SCOPE: Scope = Scope::Pairwise {
    peer: NonZeroU64::MIN,
};
const MAX_PN: u64 = (1 << 48) - 1;

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}
fn pn(number: u64) -> Result<PacketNumber, String> {
    PacketNumber::new(number).ok_or_else(|| "invalid PN".to_owned())
}
fn tid(index: u8) -> Result<Traffic, String> {
    Ok(Traffic::Qos(Tid::new(index).ok_or("invalid TID")?))
}
fn program(plan: Install) -> Result<Operation, String> {
    match plan {
        Install::Program(operation) => Ok(operation),
        Install::Existing(_) => Err("unexpected reinstall".to_owned()),
    }
}
fn install(
    keys: &mut Keys<Vec<u8>>,
    index: u8,
    algorithm: Algorithm,
    byte: u8,
    initial: Option<PacketNumber>,
) -> Result<Identity, String> {
    let mut material = Some(vec![byte; algorithm.key_bytes()]);
    let mut retired = None;
    let operation = program(check(keys.stage(
        index,
        algorithm,
        initial,
        &mut material,
        &mut retired,
    ))?)?;
    assert!(material.is_none());
    assert_eq!(keys.live(index), None);
    check(keys.finish_install(operation, Outcome::Accepted))?;
    assert_eq!(keys.live(index), Some(operation.identity()));
    Ok(operation.identity())
}

#[test]
fn replay_domains_and_full_48_bit_range_match_receive_semantics() -> Result<(), String> {
    for algorithm in [
        Algorithm::Ccmp128,
        Algorithm::Ccmp256,
        Algorithm::Gcmp128,
        Algorithm::Gcmp256,
        Algorithm::Tkip,
    ] {
        let mut keys = Keys::new(SCOPE, false);
        let identity = install(&mut keys, 0, algorithm, 1, None)?;
        let zero = pn(0)?;
        let t0 = tid(0)?;
        let initial = keys.preflight(identity, t0, &[zero]);
        if algorithm == Algorithm::Tkip {
            let proof = check(keys.commit_authenticated(check(initial)?))?;
            assert_eq!(proof.range(), (zero, zero));
        } else {
            assert_eq!(initial.err(), Some(Error::Replay));
        }
        assert_eq!(
            keys.preflight(identity, t0, &[zero]).err(),
            Some(Error::Replay)
        );
        let one = pn(1)?;
        let proof = check(keys.commit_authenticated(check(keys.preflight(
            identity,
            Traffic::NonQos,
            &[one],
        ))?))?;
        assert_eq!(proof.identity(), identity);
        assert_eq!(proof.traffic(), Traffic::NonQos);
        assert_eq!(check(keys.floor(identity, t0))?, Some(one));
        assert_eq!(
            keys.preflight(identity, t0, &[one]).err(),
            Some(Error::Replay)
        );
        for index in 1..16 {
            let traffic = tid(index)?;
            let maximum = pn(MAX_PN)?;
            let proof = check(keys.commit_authenticated(check(keys.preflight(
                identity,
                traffic,
                &[maximum],
            ))?))?;
            assert_eq!(proof.range(), (maximum, maximum));
            assert_eq!(check(keys.floor(identity, traffic))?, Some(maximum));
            assert_eq!(
                keys.preflight(identity, traffic, &[maximum]).err(),
                Some(Error::Replay)
            );
        }
        let management = keys.preflight(identity, Traffic::Management, &[one]);
        if algorithm == Algorithm::Tkip {
            assert_eq!(management.err(), Some(Error::InvalidTraffic));
        } else {
            let proof = check(keys.commit_authenticated(check(management)?))?;
            assert_eq!(proof.traffic(), Traffic::Management);
        }
        assert_eq!(PacketNumber::new(MAX_PN + 1), None);
    }
    Ok(())
}

#[test]
fn firmware_operations_and_replay_tickets_are_generation_bound() -> Result<(), String> {
    let mut keys = Keys::new(SCOPE, false);
    let mut material = Some(vec![1; 16]);
    let mut retired = None;
    let first = program(check(keys.stage(
        0,
        Algorithm::Ccmp128,
        Some(pn(100)?),
        &mut material,
        &mut retired,
    ))?)?;
    let identity = first.identity();
    assert_eq!(
        keys.preflight(identity, Traffic::NonQos, &[pn(101)?]).err(),
        Some(Error::WrongPhase)
    );
    check(keys.finish_install(first, Outcome::Rejected))?;
    assert_eq!(keys.phase(identity), Ok(Phase::Retryable));
    let retry = check(keys.reprogram_quiesced(identity))?;
    assert_eq!(retry.identity(), identity);
    assert_ne!(retry, first);
    assert_eq!(
        keys.finish_install(first, Outcome::Accepted),
        Err(Error::WrongIdentity)
    );
    check(keys.finish_install(retry, Outcome::Accepted))?;
    let old_ticket = check(keys.preflight(identity, Traffic::NonQos, &[pn(101)?]))?;
    let new_ticket = check(keys.preflight(identity, Traffic::NonQos, &[pn(102)?]))?;
    let proof = check(keys.commit_authenticated(new_ticket))?;
    assert_eq!(
        keys.commit_authenticated(old_ticket).err(),
        Some(Error::Replay)
    );
    check(keys.check_proof(&proof))?;
    let pending = check(keys.preflight(identity, Traffic::NonQos, &[pn(103)?]))?;
    let reset = check(keys.reprogram_quiesced(identity))?;
    assert_eq!(keys.live(0), None);
    assert_eq!(keys.check_proof(&proof), Err(Error::WrongPhase));
    check(keys.finish_install(reset, Outcome::Unknown))?;
    assert_eq!(keys.phase(identity), Ok(Phase::Faulted));
    let recovered = check(keys.reprogram_quiesced(identity))?;
    check(keys.finish_install(recovered, Outcome::Accepted))?;
    assert_eq!(
        check(keys.floor(identity, Traffic::NonQos))?,
        Some(pn(102)?)
    );
    assert_eq!(
        keys.commit_authenticated(pending).err(),
        Some(Error::WrongPhase)
    );
    assert_eq!(keys.check_proof(&proof), Err(Error::WrongPhase));
    let remove = check(keys.begin_remove(identity))?;
    assert_eq!(keys.finish_remove(remove, Outcome::Rejected), Ok(()));
    assert_eq!(keys.live(0), Some(identity));
    let remove2 = check(keys.begin_remove(identity))?;
    assert_eq!(
        keys.finish_remove(remove, Outcome::Accepted),
        Err(Error::WrongIdentity)
    );
    check(keys.finish_remove(remove2, Outcome::Accepted))?;
    assert_eq!(keys.phase(identity), Ok(Phase::Retired));
    Ok(())
}

#[test]
fn reinstall_and_index_reuse_never_reset_replay_state() -> Result<(), String> {
    let mut keys = Keys::new(SCOPE, false);
    let identity = install(&mut keys, 0, Algorithm::Ccmp128, 1, None)?;
    let ticket = check(keys.preflight(identity, Traffic::NonQos, &[pn(500)?]))?;
    let proof = check(keys.commit_authenticated(ticket))?;
    let mut duplicate = Some(vec![1; 16]);
    let mut retired = None;
    assert_eq!(
        keys.stage(0, Algorithm::Ccmp128, None, &mut duplicate, &mut retired),
        Ok(Install::Existing(identity))
    );
    assert!(duplicate.is_some() && retired.is_none());
    assert_eq!(
        keys.stage(1, Algorithm::Ccmp128, None, &mut duplicate, &mut retired),
        Err(Error::KeyReuse)
    );
    assert_eq!(
        keys.stage(0, Algorithm::Gcmp128, None, &mut duplicate, &mut retired),
        Err(Error::KeyReuse)
    );
    assert_eq!(
        keys.stage(2, Algorithm::Ccmp128, None, &mut duplicate, &mut retired),
        Err(Error::InvalidIndex)
    );
    assert_eq!(
        keys.preflight(identity, Traffic::NonQos, &[pn(500)?]).err(),
        Some(Error::Replay)
    );
    let mut replacement = Some(vec![2; 16]);
    assert_eq!(
        keys.stage(0, Algorithm::Ccmp128, None, &mut replacement, &mut retired),
        Err(Error::RetireRequired)
    );
    assert!(replacement.is_some());
    let removal = check(keys.begin_remove(identity))?;
    check(keys.finish_remove(removal, Outcome::Accepted))?;
    assert_eq!(
        keys.stage(0, Algorithm::Ccmp128, None, &mut duplicate, &mut retired),
        Err(Error::KeyReuse)
    );
    let operation = program(check(keys.stage(
        0,
        Algorithm::Ccmp128,
        None,
        &mut replacement,
        &mut retired,
    ))?)?;
    assert_eq!(retired, Some(vec![1; 16]));
    assert!(replacement.is_none());
    assert_ne!(operation.identity(), identity);
    check(keys.finish_install(operation, Outcome::Accepted))?;
    assert_eq!(keys.check_proof(&proof), Err(Error::WrongIdentity));
    assert_eq!(keys.phase(identity), Err(Error::WrongIdentity));
    assert_eq!(keys.into_quiesced_material()[0], Some(vec![2; 16]));
    Ok(())
}

#[test]
fn deferred_fragment_replay_commit_and_key_scope_are_independent() -> Result<(), String> {
    let group = Scope::Group {
        peer: NonZeroU64::MIN,
        link: NonZeroU64::MIN,
    };
    let mut keys = Keys::new(group, true);
    let identity = install(&mut keys, 3, Algorithm::Tkip, 1, Some(pn(10)?))?;
    let traffic = tid(7)?;
    let numbers = [pn(11)?, pn(16)?, pn(21)?];
    let _ticket = check(keys.preflight(identity, traffic, &numbers))?;
    // A failed MIC leaves the committed replay floor unchanged.
    assert_eq!(check(keys.floor(identity, traffic))?, Some(pn(10)?));
    let proof =
        check(keys.commit_authenticated(check(keys.preflight(identity, traffic, &numbers))?))?;
    assert_eq!(proof.range(), (numbers[0], numbers[2]));
    assert_eq!(
        keys.preflight(identity, traffic, &numbers).err(),
        Some(Error::Replay)
    );
    assert_eq!(
        keys.preflight(identity, traffic, &[pn(22)?, pn(22)?]).err(),
        Some(Error::InvalidSequence)
    );
    let mut duplicate = Some(vec![1; 32]);
    duplicate.as_mut().ok_or("missing duplicate")?[16..24].fill(2);
    let mut retired = None;
    assert_eq!(
        keys.stage(3, Algorithm::Tkip, None, &mut duplicate, &mut retired),
        Ok(Install::Existing(identity))
    );
    duplicate.as_mut().ok_or("missing duplicate")?[24] = 2;
    assert_eq!(
        keys.stage(3, Algorithm::Tkip, None, &mut duplicate, &mut retired),
        Err(Error::KeyReuse)
    );
    let mut another = Keys::new(
        Scope::Group {
            peer: NonZeroU64::MIN,
            link: NonZeroU64::new(2).ok_or("zero link")?,
        },
        true,
    );
    let other = install(&mut another, 3, Algorithm::Tkip, 1, None)?;
    assert_eq!(another.check_proof(&proof), Err(Error::WrongIdentity));
    assert_eq!(check(another.floor(other, traffic))?, None);
    let mut pairwise = Keys::new(SCOPE, false);
    let pair = install(&mut pairwise, 0, Algorithm::Gcmp128, 7, None)?;
    assert_eq!(
        pairwise.preflight(pair, traffic, &[pn(1)?, pn(3)?]).err(),
        Some(Error::InvalidSequence)
    );
    let consecutive = [pn(MAX_PN - 1)?, pn(MAX_PN)?];
    let proof = check(pairwise.commit_authenticated(check(pairwise.preflight(
        pair,
        traffic,
        &consecutive,
    ))?))?;
    assert_eq!(
        proof.range(),
        <(PacketNumber, PacketNumber)>::from(consecutive)
    );
    Ok(())
}

#[test]
fn extended_iv_and_traffic_domain_follow_wire_layout() -> Result<(), String> {
    for index in 0..4 {
        let common = [0x12, 0x34, 0, 0x20 | (index << 6), 0x56, 0x78, 0x9a, 0xbc];
        let tkip = [
            0x34,
            0x34 | 0x20,
            0x12,
            0x20 | (index << 6),
            0x56,
            0x78,
            0x9a,
            0xbc,
        ];
        for algorithm in [
            Algorithm::Tkip,
            Algorithm::Ccmp128,
            Algorithm::Ccmp256,
            Algorithm::Gcmp128,
            Algorithm::Gcmp256,
        ] {
            let bytes = if algorithm == Algorithm::Tkip {
                tkip
            } else {
                common
            };
            assert_eq!(
                algorithm.packet_number(&bytes, index),
                Ok(pn(0xbc9a_7856_3412)?)
            );
            for len in 0..8 {
                assert_eq!(
                    algorithm.packet_number(&bytes[..len], index),
                    Err(Error::InvalidIv)
                );
            }
            assert_eq!(
                algorithm.packet_number(&bytes, (index + 1) & 3),
                Err(Error::InvalidIv)
            );
        }
    }
    let mut bytes = [0; 26];
    for control in [0x0000u16, 0x0008, 0x0088, 0x00d4] {
        bytes[..2].copy_from_slice(&control.to_le_bytes());
        for index in 0..16 {
            bytes[24] = index;
            let frame = check(Frame::parse(&bytes))?;
            assert_eq!(
                Traffic::from_frame(frame),
                match control {
                    0 => Some(Traffic::Management),
                    8 => Some(Traffic::NonQos),
                    0x88 => Some(tid(index)?),
                    _ => None,
                }
            );
        }
    }
    Ok(())
}

#[test]
fn shared_hardware_replay_domain_tracks_overlapping_pairwise_keys() -> Result<(), String> {
    let mut keys = Keys::new(SCOPE, false);
    let mut proposed = Some(vec![1; 16]);
    let mut retired = None;
    let first = program(check(keys.stage(
        0,
        Algorithm::Ccmp128,
        None,
        &mut proposed,
        &mut retired,
    ))?)?;
    assert_eq!(keys.single_pairwise_after(first), Ok(true));
    let mut proposed = Some(vec![2; 16]);
    assert_eq!(
        keys.stage(1, Algorithm::Ccmp128, None, &mut proposed, &mut retired),
        Err(Error::Busy)
    );
    check(keys.finish_install(first, Outcome::Accepted))?;
    let old_epoch = keys.epoch(0).ok_or("epoch")?;
    let old_ticket = check(keys.preflight(first.identity(), Traffic::NonQos, &[pn(7)?]))?;
    let second = program(check(keys.stage(
        1,
        Algorithm::Ccmp128,
        None,
        &mut proposed,
        &mut retired,
    ))?)?;
    assert_eq!(keys.single_pairwise_after(second), Ok(false));
    assert_eq!(keys.live(0), None);
    assert_eq!(
        keys.commit_authenticated(old_ticket).err(),
        Some(Error::WrongPhase)
    );
    assert_eq!(keys.begin_remove(first.identity()), Err(Error::Busy));
    check(keys.finish_install(second, Outcome::Accepted))?;
    assert_eq!(keys.live(0), Some(first.identity()));
    assert_eq!(keys.check_epoch(old_epoch), Err(Error::WrongIdentity));
    let remove = check(keys.begin_remove(first.identity()))?;
    assert_eq!(keys.single_pairwise_after(remove), Ok(true));
    check(keys.finish_remove(remove, Outcome::Accepted))?;
    let remove = check(keys.begin_remove(second.identity()))?;
    assert_eq!(keys.single_pairwise_after(remove), Ok(false));
    check(keys.finish_remove(remove, Outcome::Accepted))?;
    Ok(())
}

#[test]
fn receive_only_tkip_reinstall_checks_exact_rx_half_and_preserves_owners() -> Result<(), String> {
    let mut keys = Keys::new(
        Scope::Group {
            peer: NonZeroU64::MIN,
            link: NonZeroU64::MIN,
        },
        true,
    );
    let identity = install(&mut keys, 3, Algorithm::Tkip, 1, None)?;
    let _proof = check(keys.commit_authenticated(check(keys.preflight(
        identity,
        Traffic::NonQos,
        &[pn(17)?],
    ))?))?;
    let mut retired = None;
    for offset in 16..32 {
        let mut bytes = vec![1; 32];
        bytes[offset] ^= 0x80;
        let mut proposed = Some(bytes.clone());
        let expected = if offset < 24 {
            Ok(Install::Existing(identity))
        } else {
            Err(Error::KeyReuse)
        };
        assert_eq!(
            keys.stage(3, Algorithm::Tkip, None, &mut proposed, &mut retired),
            expected
        );
        assert_eq!(proposed, Some(bytes));
        assert!(retired.is_none());
        assert_eq!(check(keys.floor(identity, Traffic::NonQos))?, Some(pn(17)?));
    }
    for length in [24, 31, 33] {
        let mut proposed = Some(vec![1; length]);
        assert_eq!(
            keys.stage(3, Algorithm::Tkip, None, &mut proposed, &mut retired),
            Err(Error::InvalidMaterial)
        );
        assert_eq!(proposed, Some(vec![1; length]));
        assert!(retired.is_none());
    }
    Ok(())
}
