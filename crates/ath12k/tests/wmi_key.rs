// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    transport::{BootIdentity, Radio},
    wmi_key::{Action, Cipher, Command, Completion, Disposition, Error, Kind, Lane, Target},
};
use wireless_mac80211::rx_security::BipAlgorithm;
use wireless_mac80211::{
    rx_fragments::PacketNumber,
    rx_security::{Algorithm, Install, Keys, Operation, Outcome, Phase, Scope},
};

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const TARGET: Target = Target {
    vdev: 37,
    peer: [2, 3, 4, 5, 6, 7],
    index: 0,
    kind: Kind::Pairwise,
};
const SCOPE: Scope = Scope::Pairwise {
    peer: NonZeroU64::MIN,
};

fn operation(keys: &mut Keys<[u8; 16]>) -> Result<Operation, String> {
    let mut material = Some([7; 16]);
    let mut retired = None;
    match keys
        .stage(0, Algorithm::Ccmp128, None, &mut material, &mut retired)
        .map_err(|e| format!("{e:?}"))?
    {
        Install::Program(op) => Ok(op),
        Install::Existing(_) => Err("unexpected existing key".into()),
    }
}

#[test]
fn command_layout_and_validation_are_transactional() -> Result<(), Error> {
    let material = [0x9a; 32];
    let command = Command {
        target: TARGET,
        action: Action::Install {
            cipher: Cipher::Data(Algorithm::Tkip),
            material: &material,
            receive_counter: PacketNumber::new(0x1234_5678_9abc),
        },
    };
    let mut buffer = [0x55; 150];
    assert_eq!(command.write(&mut buffer[..143]), Err(Error::ShortBuffer));
    assert_eq!(buffer, [0x55; 150]);
    assert_eq!(command.write(&mut buffer)?, 144);
    assert_eq!(&buffer[..8], &[9, 0x50, 0, 0, 100, 0, 96, 0]);
    assert_eq!(&buffer[12..20], &[2, 3, 4, 5, 6, 7, 0, 0]);
    assert_eq!(&buffer[32..40], &0x1234_5678_9abcu64.to_le_bytes());
    assert_eq!(&buffer[88..100], &[32, 0, 0, 0, 8, 0, 0, 0, 8, 0, 0, 0]);
    assert_eq!(&buffer[112..144], &material);
    assert_eq!(&buffer[144..], &[0x55; 6]);
    assert!(!format!("{command:?}").contains("154"));
    let invalid = Command {
        target: TARGET,
        action: Action::Install {
            cipher: Cipher::Bip(BipAlgorithm::Gmac256),
            material: &material,
            receive_counter: None,
        },
    };
    let snapshot = buffer;
    assert_eq!(invalid.write(&mut buffer), Err(Error::InvalidTarget));
    assert_eq!(buffer, snapshot);
    let remove = Command {
        target: TARGET,
        action: Action::Remove,
    };
    assert_eq!(remove.write(&mut buffer)?, 112);
    assert_eq!(&buffer[28..108], &[0; 80]);
    assert_eq!(&buffer[108..112], &[0, 0, 17, 0]);
    Ok(())
}

#[test]
fn completion_validates_message_tlv_and_target() -> Result<(), Error> {
    let mut bytes = [0; 60];
    bytes[..8].copy_from_slice(&[3, 0x50, 0, 0, 24, 0, 42, 0]);
    bytes[8..12].copy_from_slice(&TARGET.vdev.to_le_bytes());
    bytes[12..18].copy_from_slice(&TARGET.peer);
    assert_eq!(
        Completion::parse(&bytes[..32])?,
        Completion {
            target: TARGET,
            status: 0
        }
    );
    for len in 0..32 {
        assert!(Completion::parse(&bytes[..len]).is_err());
    }
    bytes.copy_within(4..32, 32);
    assert_eq!(Completion::parse(&bytes), Err(Error::DuplicateCompletion));
    bytes[24] = 2;
    assert_eq!(
        Completion::parse(&bytes[..32]),
        Err(Error::InvalidCompletion)
    );
    Ok(())
}

#[test]
fn untagged_completion_never_reuses_timed_out_lane() -> Result<(), String> {
    let mut keys = Keys::new(SCOPE, false);
    let op = operation(&mut keys)?;
    let mut lane = Lane::new(Radio {
        boot: BOOT,
        firmware_pdev: 0,
    });
    let ticket = lane.reserve(TARGET, op).map_err(|e| format!("{e:?}"))?;
    assert_eq!(lane.reserve(TARGET, op), Err(Error::Busy));
    assert_eq!(
        lane.complete(
            BOOT,
            Completion {
                target: TARGET,
                status: 0
            }
        ),
        Err(Error::WrongOperation)
    );
    let cancelled = lane.cancel(ticket).map_err(|e| format!("{e:?}"))?;
    assert_eq!(cancelled.ticket(), ticket);
    assert_eq!(cancelled.ticket().operation(), op);
    assert_eq!(cancelled.disposition(), Disposition::Cancelled);
    let next = lane.reserve(TARGET, op).map_err(|e| format!("{e:?}"))?;
    assert_ne!(ticket, next);
    assert_eq!(lane.publish(ticket), Err(Error::WrongOperation));
    lane.publish(next).map_err(|e| format!("{e:?}"))?;
    assert_eq!(lane.cancel(next), Err(Error::WrongOperation));
    assert_eq!(
        lane.complete(
            BOOT,
            Completion {
                target: Target { vdev: 2, ..TARGET },
                status: 0
            }
        ),
        Err(Error::WrongOperation)
    );
    assert_eq!(
        lane.complete(
            BootIdentity {
                generation: NonZeroU64::new(2).ok_or("generation")?,
                ..BOOT
            },
            Completion {
                target: TARGET,
                status: 0
            }
        ),
        Err(Error::WrongBoot)
    );
    let timed_out = lane.timeout(next).map_err(|e| format!("{e:?}"))?;
    assert_eq!(timed_out.ticket(), next);
    assert_eq!(timed_out.outcome(), Some(Outcome::Unknown));
    assert_eq!(timed_out.disposition(), Disposition::TimedOut);
    assert_eq!(lane.reserve(TARGET, op), Err(Error::Poisoned));
    assert_eq!(
        lane.complete(
            BOOT,
            Completion {
                target: TARGET,
                status: 0
            }
        ),
        Err(Error::WrongOperation)
    );
    keys.finish_install(op, Outcome::Unknown)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(keys.phase(op.identity()), Ok(Phase::Faulted));
    Ok(())
}

#[test]
fn completion_returns_operation_without_publishing_key() -> Result<(), String> {
    let mut keys = Keys::new(SCOPE, false);
    let op = operation(&mut keys)?;
    let mut lane = Lane::new(Radio {
        boot: BOOT,
        firmware_pdev: 0,
    });
    let ticket = lane.reserve(TARGET, op).map_err(|e| format!("{e:?}"))?;
    lane.publish(ticket).map_err(|e| format!("{e:?}"))?;
    let completed = lane
        .complete(
            BOOT,
            Completion {
                target: TARGET,
                status: 0,
            },
        )
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(completed.ticket(), ticket);
    assert_eq!(completed.ticket().operation(), op);
    assert_eq!(completed.outcome(), Some(Outcome::Accepted));
    assert_eq!(keys.live(0), None);
    assert_eq!(keys.phase(op.identity()), Ok(Phase::Installing));
    let ticket = lane.reserve(TARGET, op).map_err(|e| format!("{e:?}"))?;
    lane.publish(ticket).map_err(|e| format!("{e:?}"))?;
    let failed = lane
        .complete(
            BOOT,
            Completion {
                target: TARGET,
                status: 7,
            },
        )
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(failed.ticket(), ticket);
    assert_eq!(failed.disposition(), Disposition::Completed(7));
    assert_eq!(failed.outcome(), Some(Outcome::Unknown));
    assert_eq!(lane.reserve(TARGET, op), Err(Error::Poisoned));
    Ok(())
}
