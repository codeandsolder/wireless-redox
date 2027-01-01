// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_mac80211::{
    ap::{
        Aid,
        lifecycle::{AccessPoint, ApLink, Association, Role},
        port::Port,
    },
    runtime::tx::{Error, PortPolicy, Protection},
    rx_data::Cleartext,
    rx_security::{Algorithm, Install, KeyEpoch, Keys, Outcome, Scope},
};

const POLICY: PortPolicy = PortPolicy {
    ethertype: 0x888e,
    clear_control: true,
    protected_data: true,
};
const SCOPE: Scope = Scope::Pairwise {
    peer: NonZeroU64::MIN,
};

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}

#[test]
fn association_and_key_epochs_control_ap_data_admission() -> Result<(), String> {
    let mut ap = check(AccessPoint::<(), (), _, _>::new(
        NonZeroU64::MIN,
        Role::Ap,
        [None; 1],
        [None::<ApLink<(), ()>>; 0],
    ))?;
    let aid = check(Aid::new(1))?;
    let association = check(ap.associate(aid))?;
    let mut port = check(Port::new(association, NonZeroU64::MIN, POLICY))?;
    let mut keys = Keys::new(SCOPE, false);
    assert_eq!(
        port.transmit(association, 0x800, false, &keys, None),
        Err(Error::Admission)
    );
    assert_eq!(
        port.transmit(association, POLICY.ethertype, false, &keys, None),
        Ok(Protection::Clear)
    );
    assert_eq!(
        port.authorize(association, true, &keys, None),
        Err(Error::Protection)
    );
    let (rx, clear) = check(port.receive(association))?;
    assert!(!rx.authorized);
    assert_eq!(clear, Cleartext::ControlPortOnly);
    let mut proposed = Some([5u8; 16]);
    let Install::Program(operation) =
        check(keys.stage(0, Algorithm::Ccmp128, None, &mut proposed, &mut None))?
    else {
        return Err("unexpected existing key".into());
    };
    assert_eq!(
        port.authorize(association, true, &keys, None),
        Err(Error::Protection)
    );
    check(keys.finish_install(operation, Outcome::Accepted))?;
    let epoch = keys.epoch(0).ok_or("missing epoch")?;
    check(port.authorize(association, true, &keys, Some(epoch)))?;
    assert!(check(port.receive(association))?.0.authorized);
    assert_eq!(
        port.transmit(association, 0x800, false, &keys, Some(epoch)),
        Ok(Protection::Hardware(epoch))
    );
    assert_eq!(
        port.transmit(association, 0x800, true, &keys, Some(epoch)),
        Err(Error::Protocol)
    );
    assert_eq!(
        port.transmit(association, POLICY.ethertype, false, &keys, Some(epoch)),
        Ok(Protection::Clear)
    );
    let foreign = Keys::<[u8; 16]>::new(
        Scope::Pairwise {
            peer: NonZeroU64::MAX,
        },
        false,
    );
    assert_eq!(
        port.transmit(association, 0x800, false, &foreign, Some(epoch)),
        Err(Error::Protection)
    );
    let remove = check(keys.begin_remove(epoch.identity()))?;
    assert_eq!(
        port.transmit(association, 0x800, false, &keys, Some(epoch)),
        Err(Error::Protection)
    );
    check(port.authorize(association, false, &keys, None))?;
    assert!(!check(port.receive(association))?.0.authorized);
    check(keys.finish_remove(remove, Outcome::Accepted))?;
    assert_eq!(
        port.authorize(association, true, &keys, Some(epoch)),
        Err(Error::Protection)
    );
    check(ap.disassociate(association))?;
    let replacement = check(ap.associate(aid))?;
    assert_eq!(port.receive(replacement), Err(Error::Stale));
    assert_eq!(
        port.authorize(replacement, true, &keys, None),
        Err(Error::Stale)
    );

    verify_replacement(replacement, foreign, epoch)
}

fn verify_replacement(
    replacement: Association,
    mut new_keys: Keys<[u8; 16]>,
    previous: KeyEpoch,
) -> Result<(), String> {
    let mut new_port = check(Port::new(replacement, NonZeroU64::MAX, POLICY))?;
    assert!(!new_port.allows_keyless_authorization());
    assert!(!check(new_port.receive(replacement))?.0.authorized);
    assert_eq!(
        new_port.transmit(replacement, POLICY.ethertype, false, &new_keys, None),
        Ok(Protection::Clear)
    );
    assert_eq!(
        new_port.authorize(replacement, true, &new_keys, Some(previous)),
        Err(Error::Protection)
    );
    let mut fresh_material = Some([6u8; 16]);
    let Install::Program(operation) =
        check(new_keys.stage(0, Algorithm::Ccmp128, None, &mut fresh_material, &mut None))?
    else {
        return Err("unexpected replacement key".into());
    };
    check(new_keys.finish_install(operation, Outcome::Accepted))?;
    assert!(!check(new_port.receive(replacement))?.0.authorized);
    let new_epoch = new_keys.epoch(0).ok_or("missing replacement epoch")?;
    check(new_port.authorize(replacement, true, &new_keys, Some(new_epoch)))?;
    assert!(check(new_port.receive(replacement))?.0.authorized);
    Ok(())
}

#[test]
fn open_association_still_requires_explicit_host_authorization() -> Result<(), String> {
    let mut ap = check(AccessPoint::<(), (), _, _>::new(
        NonZeroU64::MIN,
        Role::Ap,
        [None; 1],
        [None::<ApLink<(), ()>>; 0],
    ))?;
    let association = check(ap.associate(check(Aid::new(1))?))?;
    let mut port = check(Port::new(
        association,
        NonZeroU64::MIN,
        PortPolicy {
            protected_data: false,
            ..POLICY
        },
    ))?;
    let keys = Keys::<[u8; 16]>::new(SCOPE, false);
    assert!(port.allows_keyless_authorization());
    assert_eq!(
        port.transmit(association, 0x800, false, &keys, None),
        Err(Error::Admission)
    );
    check(port.authorize(association, true, &keys, None))?;
    assert_eq!(
        port.transmit(association, 0x800, false, &keys, None),
        Ok(Protection::Clear)
    );
    assert_eq!(check(port.receive(association))?.1, Cleartext::Allowed);
    port.close();
    assert_eq!(
        port.transmit(association, 0x800, false, &keys, None),
        Err(Error::Admission)
    );
    Ok(())
}

#[test]
fn original_group_default_does_not_fall_back_to_cleartext() -> Result<(), String> {
    use wireless_mac80211::ap::port::group_epoch;
    let open = PortPolicy {
        protected_data: false,
        ..POLICY
    };
    let mut keys = Keys::new(
        Scope::Group {
            peer: NonZeroU64::MIN,
            link: NonZeroU64::MAX,
        },
        false,
    );
    assert_eq!(group_epoch(open, &keys, None), Ok(None));
    assert_eq!(group_epoch(POLICY, &keys, None), Err(Error::Protection));
    assert_eq!(group_epoch(open, &keys, Some(1)), Err(Error::Protection));
    let mut material = Some([7u8; 16]);
    let Install::Program(operation) =
        check(keys.stage(1, Algorithm::Ccmp128, None, &mut material, &mut None))?
    else {
        return Err("missing original group install".into());
    };
    assert_eq!(group_epoch(open, &keys, None), Err(Error::Protection));
    check(keys.finish_install(operation, Outcome::Accepted))?;
    let epoch = keys.epoch(1).ok_or("missing GTK")?;
    assert_eq!(group_epoch(open, &keys, None), Err(Error::Protection));
    assert_eq!(group_epoch(POLICY, &keys, Some(1)), Ok(Some(epoch)));
    let remove = check(keys.begin_remove(epoch.identity()))?;
    assert_eq!(group_epoch(POLICY, &keys, Some(1)), Err(Error::Protection));
    check(keys.finish_remove(remove, Outcome::Accepted))?;
    assert_eq!(group_epoch(open, &keys, Some(1)), Err(Error::Protection));
    assert_eq!(group_epoch(open, &keys, None), Ok(None));
    let wrong = Keys::<[u8; 16]>::new(SCOPE, false);
    assert_eq!(group_epoch(open, &wrong, None), Err(Error::Protection));
    Ok(())
}
