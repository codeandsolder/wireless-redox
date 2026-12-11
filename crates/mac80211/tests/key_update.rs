// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_mac80211::{
    rx_fragments::PacketNumber,
    rx_security::{
        Algorithm, BipAlgorithm, BipKeys, Error, Keys, Outcome, Phase, Scope, Traffic,
        update::{Completion, Mutation, Progress},
    },
};
const PAIR: Scope = Scope::Pairwise {
    peer: NonZeroU64::MIN,
};
const GROUP: Scope = Scope::Group {
    peer: NonZeroU64::MIN,
    link: NonZeroU64::MIN,
};

fn program<K: AsRef<[u8]>, A: wireless_mac80211::rx_security::Suite, const D: usize>(
    update: &mut Mutation<K, A>,
    keys: &mut wireless_mac80211::rx_security::KeyTable<K, A, D>,
    result: Outcome,
) -> Result<wireless_mac80211::rx_security::Operation, Error> {
    let Progress::Program(op) = update.next(keys)? else {
        return Err(Error::WrongPhase);
    };
    let claim = keys.claim_programming(op)?;
    keys.finish_claim(&claim, result)?;
    update.complete(keys, op, result)?;
    Ok(op)
}

#[test]
fn same_key_reinstall_preserves_epoch_and_committed_replay_counter() -> Result<(), Error> {
    let mut keys = Keys::new(PAIR, false);
    let mut first = Mutation::install(PAIR, 0, Algorithm::Ccmp128, None, [0x31; 16]);
    program(&mut first, &mut keys, Outcome::Accepted)?;
    let epoch = keys.epoch(0).ok_or(Error::WrongIdentity)?;
    let pn = PacketNumber::new(47).ok_or(Error::InvalidSequence)?;
    let ticket = keys.preflight(epoch.identity(), Traffic::Management, &[pn])?;
    let proof = keys.commit_authenticated(ticket)?;
    keys.check_proof(&proof)?;
    let mut same = Mutation::install(PAIR, 0, Algorithm::Ccmp128, None, [0x31; 16]);
    assert_eq!(
        same.next(&mut keys)?,
        Progress::Complete(Completion {
            outcome: Outcome::Accepted,
            identity: Some(epoch.identity())
        })
    );
    assert_eq!(keys.epoch(0), Some(epoch));
    assert_eq!(keys.floor(epoch.identity(), Traffic::Management)?, Some(pn));
    assert_eq!(
        keys.preflight(epoch.identity(), Traffic::Management, &[pn])
            .err(),
        Some(Error::Replay)
    );
    Ok(())
}

#[test]
fn replacement_waits_for_confirmed_retirement_and_never_uses_old_epoch() -> Result<(), Error> {
    let mut keys = Keys::new(PAIR, false);
    let mut first = Mutation::install(PAIR, 1, Algorithm::Ccmp128, None, [0x31; 16]);
    program(&mut first, &mut keys, Outcome::Accepted)?;
    let old = keys.epoch(1).ok_or(Error::WrongIdentity)?;
    let mut replace = Mutation::install(PAIR, 1, Algorithm::Gcmp128, None, [0x42; 16]);
    let Progress::Program(remove) = replace.next(&mut keys)? else {
        return Err(Error::WrongPhase);
    };
    assert_eq!(remove.identity(), old.identity());
    assert_eq!(keys.phase(old.identity())?, Phase::Removing);
    assert_eq!(
        replace.complete(&keys, remove, Outcome::Accepted),
        Err(Error::WrongPhase)
    );
    assert_eq!(replace.next(&mut keys)?, Progress::Program(remove));
    let claim = keys.claim_programming(remove)?;
    keys.finish_claim(&claim, Outcome::Accepted)?;
    replace.complete(&keys, remove, Outcome::Accepted)?;
    let new = program(&mut replace, &mut keys, Outcome::Accepted)?;
    assert_ne!(new.identity(), old.identity());
    assert_eq!(
        keys.epoch(1).ok_or(Error::WrongIdentity)?.algorithm(),
        Algorithm::Gcmp128
    );
    assert_eq!(keys.check_epoch(old), Err(Error::WrongIdentity));
    assert_eq!(keys.material(new.identity())?, &[0x42; 16]);
    Ok(())
}

#[test]
fn failed_or_cancelled_removal_never_installs_the_replacement() -> Result<(), Error> {
    for outcome in [Outcome::Rejected, Outcome::Unknown] {
        let mut keys = Keys::new(PAIR, false);
        let mut first = Mutation::install(PAIR, 0, Algorithm::Ccmp128, None, [0x31; 16]);
        program(&mut first, &mut keys, Outcome::Accepted)?;
        let old = keys.live(0).ok_or(Error::WrongIdentity)?;
        let mut replace = Mutation::install(PAIR, 0, Algorithm::Ccmp128, None, [0x42; 16]);
        program(&mut replace, &mut keys, outcome)?;
        assert_eq!(
            replace.next(&mut keys)?,
            Progress::Complete(Completion {
                outcome,
                identity: None
            })
        );
        assert_eq!(keys.material(old)?, &[0x31; 16]);
        assert_eq!(keys.stable(), outcome == Outcome::Rejected);
    }
    let mut keys = Keys::new(PAIR, false);
    let mut first = Mutation::install(PAIR, 0, Algorithm::Ccmp128, None, [0x31; 16]);
    program(&mut first, &mut keys, Outcome::Accepted)?;
    let old = keys.live(0).ok_or(Error::WrongIdentity)?;
    let mut remove = Mutation::delete(PAIR, 0);
    let Progress::Program(op) = remove.next(&mut keys)? else {
        return Err(Error::WrongPhase);
    };
    let mut foreign = Keys::new(GROUP, false);
    assert_eq!(
        remove.cancel_unpublished(&mut foreign),
        Err(Error::WrongIdentity)
    );
    assert_eq!(
        remove.cancel_unpublished(&mut keys)?.outcome,
        Outcome::Rejected
    );
    assert_eq!(keys.live(0), Some(old));
    assert_eq!(keys.phase(op.identity())?, Phase::Live);
    Ok(())
}

#[test]
fn management_key_uses_same_owned_replacement_and_removal() -> Result<(), Error> {
    let mut keys = BipKeys::new_management(GROUP, false)?;
    let mut first = Mutation::install(GROUP, 4, BipAlgorithm::Cmac128, None, [0x31; 16]);
    program(&mut first, &mut keys, Outcome::Accepted)?;
    let mut replacement = Mutation::install(GROUP, 4, BipAlgorithm::Gmac128, None, [0x42; 16]);
    program(&mut replacement, &mut keys, Outcome::Accepted)?;
    program(&mut replacement, &mut keys, Outcome::Accepted)?;
    assert_eq!(
        keys.epoch(4).ok_or(Error::WrongIdentity)?.algorithm(),
        BipAlgorithm::Gmac128
    );
    let mut delete = Mutation::delete(GROUP, 4);
    program(&mut delete, &mut keys, Outcome::Accepted)?;
    assert_eq!(keys.live(4), None);
    assert_eq!(keys.live(5), None);
    Ok(())
}

#[test]
fn old_terminal_state_cannot_complete_a_different_programming_epoch() -> Result<(), Error> {
    let mut keys = Keys::new(PAIR, false);
    let mut original = Mutation::install(PAIR, 0, Algorithm::Ccmp128, None, [0x31; 16]);
    let Progress::Program(first) = original.next(&mut keys)? else {
        return Err(Error::WrongPhase);
    };
    let claim = keys.claim_programming(first)?;
    keys.finish_claim(&claim, Outcome::Rejected)?;
    let mut retry = Mutation::install(PAIR, 0, Algorithm::Ccmp128, None, [0x31; 16]);
    let second = program(&mut retry, &mut keys, Outcome::Accepted)?;
    assert_eq!(first.identity(), second.identity());
    assert_ne!(first, second);
    assert_eq!(
        original.complete(&keys, first, Outcome::Accepted),
        Err(Error::WrongIdentity)
    );
    Ok(())
}

#[test]
fn rejected_fresh_material_can_be_replaced_without_firmware_removal() -> Result<(), Error> {
    let mut keys = Keys::new(PAIR, false);
    let mut first = Mutation::install(PAIR, 0, Algorithm::Ccmp128, None, [0x11; 16]);
    let old = program(&mut first, &mut keys, Outcome::Rejected)?;
    let mut second = Mutation::install(PAIR, 0, Algorithm::Ccmp128, None, [0x22; 16]);
    let Progress::Program(op) = second.next(&mut keys)? else {
        return Err(Error::WrongPhase);
    };
    assert_ne!(old.identity(), op.identity());
    assert_eq!(keys.phase(op.identity())?, Phase::Installing);
    assert!(keys.fresh_install(op)?);
    let claim = keys.claim_programming(op)?;
    keys.finish_claim(&claim, Outcome::Accepted)?;
    second.complete(&keys, op, Outcome::Accepted)?;
    assert_eq!(keys.material(op.identity())?, &[0x22; 16]);
    Ok(())
}
