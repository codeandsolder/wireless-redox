// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    ce_hw::Chip,
    htt::umac_recovery::{
        self as recovery, Error, Initiation, NotificationRoute, Setup, Stage, State,
    },
    srng_hw::DmaRegion,
    transport::BootIdentity,
};

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};

fn setup() -> Result<Setup, String> {
    let region = DmaRegion::new(0x12_3456_7800, 12).map_err(|e| format!("{e:?}"))?;
    Setup::new(BOOT, region, Chip::Qcn6432).map_err(|e| format!("{e:?}"))
}

#[test]
fn firmware_setup_has_original_five_words_and_initial_mailbox() -> Result<(), String> {
    let s = setup()?;
    assert_eq!(
        s.encode(),
        [
            0x21, 0, 0, 0, 7, 0, 0, 0, 12, 0, 0, 0, 0, 0x78, 0x56, 0x34, 0x12, 0, 0, 0,
        ]
    );
    assert_eq!(
        recovery::initial_mailbox(),
        [0xef, 0xbe, 0xad, 0xde, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    Ok(())
}

#[test]
fn acknowledge_only_exact_pending_recovery_stage() -> Result<(), String> {
    let s = setup()?;
    let mut mailbox = recovery::initial_mailbox();
    for stage in [
        Stage::PreReset,
        Stage::PostResetStart,
        Stage::PostResetComplete,
    ] {
        let bit = stage as u32;
        mailbox[4..8].copy_from_slice(&bit.to_le_bytes());
        mailbox[8..12].fill(0);
        let sample = s
            .observe(BOOT, s.region(), &mailbox)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(sample.state(), State::Pending(stage));
        let ack = sample
            .acknowledgement(s, stage)
            .map_err(|e| format!("{e:?}"))?;
        mailbox[8..12].copy_from_slice(&ack.ack_word());
        mailbox[4..8].copy_from_slice(&ack.request_word());
        let sample = s
            .observe(BOOT, s.region(), &mailbox)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(sample.state(), State::AwaitingFirmware(stage));
        assert_eq!(sample.acknowledgement(s, stage), Err(Error::NotPending));
        // Firmware, not the host, clears the acknowledgement.
        mailbox[8..12].fill(0);
        let sample = s
            .observe(BOOT, s.region(), &mailbox)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(sample.state(), State::Idle);
    }
    Ok(())
}

#[test]
fn reject_wrong_owner_or_ambiguous_request_without_erasing_notification() -> Result<(), String> {
    let s = setup()?;
    let mut mailbox = recovery::initial_mailbox();
    let wrong = BootIdentity {
        device: BOOT.device,
        generation: NonZeroU64::new(2).ok_or("generation")?,
    };
    assert_eq!(
        s.observe(wrong, s.region(), &mailbox),
        Err(Error::Ownership)
    );
    assert_eq!(
        s.observe(BOOT, s.region(), &mailbox[..8]),
        Err(Error::Extent)
    );
    for mask in [3_u32, 9, 17, 24, 0x8000_0001] {
        mailbox[4..8].copy_from_slice(&mask.to_le_bytes());
        let sample = s
            .observe(BOOT, s.region(), &mailbox)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(sample.request(), mask);
        assert_eq!(sample.state(), State::Other);
        assert_eq!(
            sample.acknowledgement(s, Stage::PreReset),
            Err(Error::NotPending)
        );
    }
    mailbox[0] = 0;
    assert_eq!(s.observe(BOOT, s.region(), &mailbox), Err(Error::Magic));
    Ok(())
}

#[test]
fn recovery_mailbox_requires_original_aligned_extent() -> Result<(), String> {
    for (address, length) in [
        (0, 12),
        (0x1234_8001, 12),
        (0x1234_8004, 12),
        (0x1234_8000, 16),
    ] {
        let region = DmaRegion::new(address, length).map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            Setup::new(BOOT, region, Chip::Qcn6432),
            Err(Error::Geometry)
        );
    }
    let s = setup()?;
    let other = DmaRegion::new(0x1234_9000, 12).map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        s.observe(BOOT, other, &recovery::initial_mailbox()),
        Err(Error::Ownership)
    );
    Ok(())
}

#[test]
fn original_wave7_dedicated_ipc_routes_are_not_ordinary_msi() -> Result<(), String> {
    let integrated = NotificationRoute::new(Chip::Ipq5332);
    let hybrid = NotificationRoute::new(Chip::Qcn6432);
    assert_eq!((integrated.spi(), integrated.setup_data()), (419, 451));
    assert_eq!((hybrid.spi(), hybrid.setup_data()), (410, 7));
    assert_eq!(integrated.pcie_clear(), None);
    let clear = hybrid.pcie_clear().ok_or("missing QCN6432 W1C")?;
    assert_eq!((clear.address, clear.mask), (0x1800_0884, 0x100));
    assert!(clear.cleared(0x8000_0001));
    assert!(!clear.cleared(0x8000_0101));
    let region = DmaRegion::new(0x12_3456_7800, 12).map_err(|e| format!("{e:?}"))?;
    let setup = Setup::new(BOOT, region, Chip::Ipq5332).map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        setup.encode(),
        [
            0x21, 0, 0, 0, 0xc3, 1, 0, 0, 12, 0, 0, 0, 0, 0x78, 0x56, 0x34, 0x12, 0, 0, 0
        ]
    );
    Ok(())
}

#[test]
fn original_initiation_events_are_not_stage_acknowledgements() -> Result<(), String> {
    let s = setup()?;
    for (mask, initiation) in [
        (8_u32, Initiation::UmacHang),
        (16, Initiation::TargetRecovery),
    ] {
        let mut mailbox = recovery::initial_mailbox();
        mailbox[4..8].copy_from_slice(&mask.to_le_bytes());
        let observation = s
            .observe(BOOT, s.region(), &mailbox)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(observation.state(), State::Initiate(initiation));
        for stage in [
            Stage::PreReset,
            Stage::PostResetStart,
            Stage::PostResetComplete,
        ] {
            assert_eq!(
                observation.acknowledgement(s, stage),
                Err(Error::NotPending)
            );
        }
    }
    Ok(())
}
