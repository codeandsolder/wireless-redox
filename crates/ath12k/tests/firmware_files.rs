// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::{
    ce_hw::Chip,
    firmware_boot::{Calibration, M3Loader, MemoryMode},
    firmware_files::{
        BoardIdentity, Error, FirmwareInfo, Match, Namespace, Profile, VARIANT_BYTES, board_kind,
        select_board,
    },
    qmi_download::BoardKind,
};

const BOARD: &[u8] = b"QCA-ATH12K-BOARD\0";
const FIRMWARE: &[u8] = b"QCOM-ATH12K-FW\0";

fn container(magic: &[u8]) -> Vec<u8> {
    let mut bytes = magic.to_vec();
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    bytes
}

fn ie(bytes: &mut Vec<u8>, id: u32, payload: &[u8]) -> Result<(), Error> {
    bytes.extend(id.to_le_bytes());
    bytes.extend(
        u32::try_from(payload.len())
            .map_err(|_| Error::Extent)?
            .to_le_bytes(),
    );
    bytes.extend(payload);
    bytes.resize(bytes.len().next_multiple_of(4), 0xa5);
    Ok(())
}

fn record(
    bytes: &mut Vec<u8>,
    namespace: Namespace,
    names: &[&[u8]],
    data: &[u8],
) -> Result<(), Error> {
    let mut nested = Vec::new();
    for name in names {
        ie(&mut nested, 0, name)?;
    }
    ie(&mut nested, 1, data)?;
    ie(bytes, namespace as u32, &nested)
}

#[test]
fn full_name_has_priority_over_default_and_other_namespaces() -> Result<(), Error> {
    let mut bytes = container(BOARD);
    let exact = b"board,variant=wave7";
    let default = b"board-default";
    record(&mut bytes, Namespace::Regulatory, &[exact], b"regulatory")?;
    record(&mut bytes, Namespace::Board, &[default], b"default")?;
    ie(&mut bytes, 42, b"ignored")?;
    record(&mut bytes, Namespace::Board, &[b"alias", exact], b"exact")?;
    for (namespace, query, expected, matched) in [
        (
            Namespace::Board,
            exact.as_slice(),
            b"exact".as_slice(),
            Match::Exact,
        ),
        (
            Namespace::Board,
            b"missing".as_slice(),
            b"default".as_slice(),
            Match::Default,
        ),
        (
            Namespace::Board,
            b"alias".as_slice(),
            b"exact".as_slice(),
            Match::Exact,
        ),
        (
            Namespace::Regulatory,
            exact.as_slice(),
            b"regulatory".as_slice(),
            Match::Exact,
        ),
    ] {
        let selection = select_board(&bytes, namespace, query, default)?.ok_or(Error::Empty)?;
        assert_eq!(selection.matched, matched);
        assert_eq!(bytes[selection.range], *expected);
    }
    assert_eq!(
        select_board(&bytes, Namespace::Board, b"boar", b"none")?,
        None
    );
    Ok(())
}

#[test]
fn aliases_end_at_their_data_and_exact_duplicates_must_agree() -> Result<(), Error> {
    let mut bytes = container(BOARD);
    let mut nested = Vec::new();
    ie(&mut nested, 0, b"first")?;
    ie(&mut nested, 1, b"one")?;
    ie(&mut nested, 0, b"second")?;
    ie(&mut nested, 1, b"two")?;
    ie(&mut bytes, Namespace::Board as u32, &nested)?;
    record(&mut bytes, Namespace::Board, &[b"first"], b"one")?;
    for (name, data) in [
        (b"first".as_slice(), b"one"),
        (b"second".as_slice(), b"two"),
    ] {
        let selection =
            select_board(&bytes, Namespace::Board, name, b"other")?.ok_or(Error::Empty)?;
        assert_eq!(&bytes[selection.range], data);
    }
    record(&mut bytes, Namespace::Board, &[b"first"], b"conflict")?;
    assert_eq!(
        select_board(&bytes, Namespace::Board, b"first", b"other"),
        Err(Error::Ambiguous)
    );
    Ok(())
}

#[test]
fn malformed_container_tail_cannot_hide_behind_successful_match() -> Result<(), Error> {
    let mut bytes = container(BOARD);
    record(&mut bytes, Namespace::Board, &[b"name"], b"data")?;
    for cut in 1..bytes.len() {
        let result = select_board(&bytes[..cut], Namespace::Board, b"name", b"default");
        // A completely empty container is valid but does not match.
        if cut == BOARD.len().next_multiple_of(4) {
            assert_eq!(result, Ok(None));
        } else {
            assert!(result.is_err(), "cut {cut}");
        }
    }
    let mut tail = bytes.clone();
    tail.push(1);
    assert_eq!(
        select_board(&tail, Namespace::Board, b"name", b"default"),
        Err(Error::Truncated)
    );
    ie(
        &mut bytes,
        Namespace::Board as u32,
        &[1, 0, 0, 0, 255, 255, 255, 255],
    )?;
    assert!(matches!(
        select_board(&bytes, Namespace::Board, b"name", b"default"),
        Err(Error::Extent | Error::Truncated)
    ));
    let mut bytes = container(BOARD);
    record(&mut bytes, Namespace::Board, &[b"name"], b"")?;
    assert_eq!(
        select_board(&bytes, Namespace::Board, b"name", b"default"),
        Err(Error::Empty)
    );
    Ok(())
}

#[test]
fn firmware_features_distinguish_absence_and_explicit_veto_and_retain_image_ranges()
-> Result<(), Error> {
    let mut bytes = container(FIRMWARE);
    assert_eq!(FirmwareInfo::parse(&bytes)?.mlo(), None);
    ie(&mut bytes, 1, &[])?;
    assert_eq!(FirmwareInfo::parse(&bytes)?.mlo(), Some(false));
    ie(&mut bytes, 1, &[1])?;
    assert_eq!(FirmwareInfo::parse(&bytes)?.features, Some(1));
    ie(&mut bytes, 1, &[0xfe, 0x55])?;
    ie(&mut bytes, 0, &1234u32.to_le_bytes())?;
    for (id, payload) in [
        (2, b"amss".as_slice()),
        (3, b"m3"),
        (4, b"dual"),
        (5, b"aux"),
    ] {
        ie(&mut bytes, id, payload)?;
    }
    let info = FirmwareInfo::parse(&bytes)?;
    assert_eq!(info.mlo(), Some(true));
    assert_eq!(info.features, Some(3));
    assert_eq!(info.timestamp, Some(1234));
    for (range, data) in [
        (info.amss, b"amss".as_slice()),
        (info.m3, b"m3"),
        (info.dualmac, b"dual"),
        (info.auxiliary, b"aux"),
    ] {
        assert_eq!(&bytes[range.ok_or(Error::Empty)?], data);
    }
    ie(&mut bytes, 3, b"wrong")?;
    assert_eq!(FirmwareInfo::parse(&bytes), Err(Error::Ambiguous));
    Ok(())
}

#[test]
fn wave7_names_use_real_hardware_profile_and_child_number() -> Result<(), Error> {
    for (chip, pd, directory, calibration) in [
        (Chip::Ipq5332, 1, "IPQ5332/hw1.0", "caldata.bin"),
        (Chip::Qcn6432, 2, "QCN6432/hw1.0", "caldata_1.bin"),
        (Chip::Qcn6432, 3, "QCN6432/hw1.0", "caldata_2.bin"),
    ] {
        let profile = Profile::new(chip, pd)?;
        let policy = profile.policy();
        assert_eq!(policy.chip, chip);
        assert_eq!(policy.calibration, Calibration::Optional);
        assert_eq!(policy.memory, MemoryMode::Fixed);
        assert_eq!(policy.m3, M3Loader::Remoteproc);
        assert!(!policy.auxiliary);
        assert_eq!(
            profile.path("vendor", "board-2.bin")?.bytes(),
            format!("ath12k/{directory}/board-2.bin").as_bytes()
        );
        assert_eq!(
            profile.path("vendor", "regdb.bin")?.bytes(),
            format!("ath12k/{directory}/vendor/regdb.bin").as_bytes()
        );
        assert_eq!(
            profile.default_calibration()?.bytes(),
            calibration.as_bytes()
        );
        assert_eq!(
            Profile::device_calibration("c000000.wifi")?.terminated(),
            b"cal-ahb-c000000.wifi.bin\0"
        );
    }
    assert_eq!(Profile::new(Chip::Ipq5332, 2), Err(Error::Profile));
    assert_eq!(Profile::new(Chip::Qcn6432, 0), Err(Error::Profile));
    let profile = Profile::new(Chip::Qcn6432, 2)?;
    assert_eq!(
        profile.path(&"a".repeat(100), "regdb.bin"),
        Err(Error::Name)
    );
    assert_eq!(profile.path("a\0b", "regdb.bin"), Err(Error::Name));
    assert_eq!(
        Profile::device_calibration(&"a".repeat(64)),
        Err(Error::Name)
    );
    let id = BoardIdentity {
        chip: 2,
        board: 0x53,
    };
    assert_eq!(
        id.exact("Wave7")?.bytes(),
        b"bus=ahb,qmi-chip-id=2,qmi-board-id=83,variant=Wave7"
    );
    assert_eq!(
        id.default_name()?.terminated(),
        b"bus=ahb,qmi-chip-id=2,qmi-board-id=255\0"
    );
    assert_eq!(id.exact(&"a".repeat(VARIANT_BYTES + 1)), Err(Error::Name));
    let signed = BoardIdentity {
        chip: u32::MAX,
        board: 0x8000_0000,
    };
    assert_eq!(
        signed.exact("")?.bytes(),
        b"bus=ahb,qmi-chip-id=-1,qmi-board-id=-2147483648"
    );
    assert_eq!(board_kind(b"\x7fELF"), BoardKind::Elf);
    assert_eq!(board_kind(b"\x7fEL"), BoardKind::Binary);
    Ok(())
}

use std::collections::BTreeMap;
use wireless_ath12k::{
    firmware_files::{
        ArtifactSource, BOARD_BYTES, LoadError, Loader, Name, PATH_BYTES, Request, Selector,
    },
    qmi_download::File,
};

#[derive(Default)]
struct Files {
    files: BTreeMap<Vec<u8>, Result<Vec<u8>, u8>>,
    requests: Vec<Vec<u8>>,
}

impl Loader for Files {
    type Blob = Vec<u8>;
    type Error = u8;

    fn request(&mut self, path: &Name<PATH_BYTES>) -> Result<Option<Vec<u8>>, u8> {
        self.requests.push(path.bytes().to_vec());
        self.files.remove(path.bytes()).transpose()
    }
}

impl Files {
    fn insert(
        &mut self,
        selector: Selector<'_>,
        file: &str,
        data: Result<Vec<u8>, u8>,
    ) -> Result<(), Error> {
        self.files.insert(
            selector
                .profile
                .path(selector.subdirectory, file)?
                .bytes()
                .to_vec(),
            data,
        );
        Ok(())
    }
}

const ID: BoardIdentity = BoardIdentity {
    chip: 2,
    board: 0x53,
};

fn hybrid() -> Result<Selector<'static>, Error> {
    Ok(Selector {
        profile: Profile::new(Chip::Qcn6432, 2)?,
        subdirectory: "variant-dir",
        variant: "Wave7",
        device: "wifi",
    })
}

#[test]
fn real_loader_selection_preserves_container_extent_and_transfer_kind() -> Result<(), String> {
    let check = |error| format!("{error:?}");
    let selector = hybrid().map_err(check)?;
    let mut files = Files::default();
    let mut board = container(BOARD);
    let exact = ID.exact(selector.variant).map_err(check)?;
    let default = ID.default_name().map_err(check)?;
    record(
        &mut board,
        Namespace::Regulatory,
        &[default.bytes()],
        b"regdb",
    )
    .map_err(check)?;
    let mut bdf = vec![0x42; BOARD_BYTES];
    bdf[..4].copy_from_slice(b"\x7fELF");
    record(&mut board, Namespace::Board, &[exact.bytes()], &bdf).map_err(check)?;
    files
        .insert(selector, "board-2.bin", Ok(board.clone()))
        .map_err(check)?;
    let Some(File::Board {
        board_id,
        kind: BoardKind::Elf,
        bytes,
    }) = selector
        .select(&mut files, Request::Board(ID))
        .map_err(|e| format!("{e:?}"))?
    else {
        return Err("wrong board file".into());
    };
    assert_eq!(board_id, 0x53);
    assert_eq!(bytes.as_ref(), &bdf);
    assert_eq!(
        bytes.source(),
        ArtifactSource::Container {
            namespace: Namespace::Board,
            matched: Match::Exact,
        }
    );
    assert_eq!(
        files.requests,
        [b"ath12k/QCN6432/hw1.0/board-2.bin".to_vec()]
    );
    files
        .insert(selector, "board-2.bin", Ok(board))
        .map_err(check)?;
    let Some(File::Board {
        kind: BoardKind::Regdb,
        bytes,
        ..
    }) = selector
        .select(&mut files, Request::Regulatory(ID))
        .map_err(|e| format!("{e:?}"))?
    else {
        return Err("wrong regulatory file".into());
    };
    assert_eq!(bytes.as_ref(), b"regdb");
    assert_eq!(
        bytes.source(),
        ArtifactSource::Container {
            namespace: Namespace::Regulatory,
            matched: Match::Default,
        }
    );
    Ok(())
}

#[test]
fn standalone_stock_files_and_calibration_have_one_native_download_path() -> Result<(), String> {
    let selector = hybrid().map_err(|e| format!("{e:?}"))?;
    let mut files = Files::default();
    let check = |error| format!("{error:?}");
    assert!(
        selector
            .manifest(&mut files)
            .map_err(|e| format!("{e:?}"))?
            .is_none()
    );
    files
        .insert(selector, "board.bin", Ok(vec![0x42; 100_352]))
        .map_err(check)?;
    files
        .insert(selector, "regdb.bin", Ok(vec![0x43; 25_656]))
        .map_err(check)?;
    files
        .insert(selector, "fw_ini_cfg.bin", Ok(vec![0x44; 691]))
        .map_err(check)?;
    files
        .insert(selector, "caldata_1.bin", Ok(vec![0x45; 100_352]))
        .map_err(check)?;
    for (request, length, kind) in [
        (Request::Board(ID), 100_352, BoardKind::Binary),
        (Request::Regulatory(ID), 25_656, BoardKind::Regdb),
        (
            Request::Calibration {
                identity: ID,
                eeprom: false,
            },
            100_352,
            BoardKind::Calibration,
        ),
    ] {
        let Some(File::Board {
            board_id,
            kind: actual,
            bytes,
        }) = selector
            .select(&mut files, request)
            .map_err(|e| format!("{e:?}"))?
        else {
            return Err("wrong stock file".into());
        };
        assert_eq!(board_id, 0x53);
        assert_eq!(actual, kind);
        assert_eq!(bytes.as_ref().len(), length);
        assert_eq!(
            bytes.source(),
            match kind {
                BoardKind::Binary => ArtifactSource::Standalone(Namespace::Board),
                BoardKind::Regdb => ArtifactSource::Standalone(Namespace::Regulatory),
                BoardKind::Calibration => ArtifactSource::DefaultCalibration,
                BoardKind::Elf => return Err("unexpected ELF".into()),
            }
        );
    }
    let Some(File::Ini(bytes)) = selector
        .select(&mut files, Request::Ini)
        .map_err(|e| format!("{e:?}"))?
    else {
        return Err("missing INI".into());
    };
    assert_eq!(bytes.as_ref().len(), 691);
    let requests = files.requests.len();
    assert!(matches!(
        selector.select(
            &mut files,
            Request::Calibration {
                identity: ID,
                eeprom: true
            }
        ),
        Ok(Some(File::Eeprom { board_id: 0x53 }))
    ));
    assert_eq!(files.requests.len(), requests);
    assert!(
        selector
            .select(
                &mut files,
                Request::Calibration {
                    identity: ID,
                    eeprom: false
                }
            )
            .map_err(|e| format!("{e:?}"))?
            .is_none()
    );
    assert!(matches!(
        selector.select(&mut files, Request::Board(ID)),
        Err(LoadError::Missing(Request::Board(ID)))
    ));
    assert_eq!(
        files.requests[5..7],
        [
            b"ath12k/QCN6432/hw1.0/variant-dir/cal-ahb-wifi.bin".to_vec(),
            b"ath12k/QCN6432/hw1.0/variant-dir/caldata_1.bin".to_vec(),
        ]
    );
    Ok(())
}

#[test]
fn corrupt_or_failed_preferred_file_is_not_treated_as_missing() -> Result<(), Error> {
    let selector = hybrid()?;
    let mut files = Files::default();
    files.insert(selector, "board-2.bin", Ok(vec![1, 2, 3]))?;
    files.insert(selector, "board.bin", Ok(vec![0x42]))?;
    assert!(matches!(
        selector.select(&mut files, Request::Board(ID)),
        Err(LoadError::Format(Error::Magic))
    ));
    assert_eq!(files.requests.len(), 1);
    files.insert(selector, "cal-ahb-wifi.bin", Err(5))?;
    files.insert(selector, "caldata_1.bin", Ok(vec![1, 2, 3]))?;
    assert!(matches!(
        selector.select(
            &mut files,
            Request::Calibration {
                identity: ID,
                eeprom: false
            }
        ),
        Err(LoadError::Loader(5))
    ));
    assert_eq!(files.requests.len(), 2);
    files.insert(selector, "firmware-2.bin", Ok(vec![1]))?;
    assert!(matches!(
        selector.manifest(&mut files),
        Err(LoadError::Format(Error::Magic))
    ));
    Ok(())
}

#[test]
fn oversized_selected_artifact_is_not_silently_truncated_or_replaced() -> Result<(), Error> {
    let selector = hybrid()?;
    let mut files = Files::default();
    let mut board = container(BOARD);
    let exact = ID.exact(selector.variant)?;
    record(
        &mut board,
        Namespace::Board,
        &[exact.bytes()],
        &vec![0x42; BOARD_BYTES + 1],
    )?;
    files.insert(selector, "board-2.bin", Ok(board))?;
    files.insert(selector, "board.bin", Ok(vec![0x42; 100_352]))?;
    assert!(matches!(
        selector.select(&mut files, Request::Board(ID)),
        Err(LoadError::Format(Error::Extent))
    ));
    assert_eq!(files.requests.len(), 1);
    files.insert(
        selector,
        "cal-ahb-wifi.bin",
        Ok(vec![0x42; BOARD_BYTES + 1]),
    )?;
    files.insert(selector, "caldata_1.bin", Ok(vec![0x42; 100_352]))?;
    assert!(matches!(
        selector.select(
            &mut files,
            Request::Calibration {
                identity: ID,
                eeprom: false
            }
        ),
        Err(LoadError::Format(Error::Extent))
    ));
    assert_eq!(files.requests.len(), 2);
    Ok(())
}

#[test]
fn device_calibration_source_is_not_mislabeled_as_default() -> Result<(), String> {
    let selector = hybrid().map_err(|e| format!("{e:?}"))?;
    let mut files = Files::default();
    files
        .insert(selector, "cal-ahb-wifi.bin", Ok(vec![0x42; 100_352]))
        .map_err(|e| format!("{e:?}"))?;
    let Some(File::Board { bytes, .. }) = selector
        .select(
            &mut files,
            Request::Calibration {
                identity: ID,
                eeprom: false,
            },
        )
        .map_err(|e| format!("{e:?}"))?
    else {
        return Err("missing original device calibration".into());
    };
    assert_eq!(bytes.source(), ArtifactSource::DeviceCalibration);
    assert_eq!(files.requests.len(), 1);
    Ok(())
}
