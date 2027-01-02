// SPDX-License-Identifier: GPL-2.0-only
//! Synthetic inputs. Never install on a radio.
use super::{DIRECTORY, FIRMWARE, Result, SCHEMA, verify};
use crate::package;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{fmt::Write, fs, path::Path};

fn fixture(root: &Path) -> Result<String> {
    let dir = root.join(DIRECTORY);
    fs::create_dir_all(&dir)?;
    let mut text = format!(
        "{SCHEMA}\nfactory=001122334455001122334456\nPL ETSI 2412 20MHz 20dBm\nTPC 55 40 80 2 588\n"
    );
    for name in FIRMWARE {
        fs::write(dir.join(name), name)?;
        writeln!(text, "{:x}  {name}", Sha256::digest(name))?;
    }
    text.push_str("complete\n");
    Ok(text)
}

#[test]
fn fixed_reference_binds_every_firmware_file_and_factory_identity() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let text = fixture(root)?;
    verify(&text, root)?;
    for (from, to) in [
        ("PL ETSI", "US FCC"),
        ("2412", "2417"),
        ("40 80", "42 80"),
        ("2 588", "1 588"),
        ("4456", "4455"),
        ("factory=00", "factory=02"),
        ("board.bin", "../data"),
        ("complete\n", ""),
        ("complete\n", "complete\nextra\n"),
    ] {
        assert!(verify(&text.replacen(from, to, 1), root).is_err(), "{from}");
    }
    for name in FIRMWARE {
        let file = root.join(DIRECTORY).join(name);
        fs::write(&file, "different")?;
        assert!(verify(&text, root).is_err(), "{name}");
        fs::write(file, name)?;
    }
    for alternate in ["board-2.bin", "cal-ahb-soc.bin"] {
        let file = root.join(DIRECTORY).join(alternate);
        fs::write(&file, "unexpected")?;
        assert!(verify(&text, root).is_err());
        fs::remove_file(file)?;
    }
    Ok(())
}

#[test]
fn stock_record_cannot_raise_the_ceiling_or_use_a_new_observation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let text = fixture(root)?;
    let evidence = root.join("reference");
    let request = root.join("request");
    let output = root.join("record");
    fs::write(&evidence, &text)?;
    let mut profile = json!({
        "schema": SCHEMA, "controller_dbm": 14, "maximum_phy": "HE20",
        "stock_sha256": format!("{:x}", Sha256::digest(&text)),
    });
    let write = |profile: &serde_json::Value| fs::write(&request, serde_json::to_vec(profile)?);
    write(&profile)?;
    assert!(package(&request, &evidence, &output, None).is_err());
    package(&request, &evidence, &output, Some(root))?;
    let record = fs::read(&output)?;
    assert_eq!(record.len(), 76);
    assert_eq!(&record[..16], b"W7RF\x02\x02\x01\0PL\0\0W7\x01\0");
    assert_eq!(
        &record[16..28],
        &[0, 17, 34, 51, 68, 85, 0, 17, 34, 51, 68, 86]
    );
    for (word, limit) in record[28..44]
        .as_chunks::<4>()
        .0
        .iter()
        .zip([1400_i32, 2000, 40, 2])
    {
        assert_eq!(i32::from_le_bytes(*word), limit);
    }
    assert_eq!(&record[44..], &Sha256::digest(fs::read(&request)?)[..]);
    fs::remove_file(&output)?;
    for power in [0, 21, 100] {
        profile["controller_dbm"] = json!(power);
        write(&profile)?;
        assert!(package(&request, &evidence, &output, Some(root)).is_err());
    }
    profile["controller_dbm"] = json!(20);
    write(&profile)?;
    fs::write(&evidence, text.replace("4456", "4457"))?;
    assert!(package(&request, &evidence, &output, Some(root)).is_err());
    assert!(!output.exists());
    Ok(())
}

fn companion_fixture(root: &Path) -> Result<String> {
    let integrated = fixture(root)?;
    let mut stock = integrated
        .replacen(SCHEMA, super::COMPANION_SCHEMA, 1)
        .replacen(
            "PL ETSI 2412 20MHz 20dBm\nTPC 55 40 80 2 588",
            "QCN6432 0x53 PL ETSI 5180 20MHz HE20\nPOWER 23 23 0\nTPC 55 5180 46 92 2 588\nMASKS 3 3 NSS 2 2",
            1,
        )
        .replace("  ", "  IPQ5332/hw1.0/");
    stock.truncate(stock.len() - "complete\n".len());
    let companion = root.join(super::COMPANION_DIRECTORY);
    fs::create_dir_all(&companion)?;
    for name in super::COMPANION_FIRMWARE {
        fs::write(companion.join(name), name)?;
        writeln!(stock, "{:x}  QCN6432/hw1.0/{name}", Sha256::digest(name))?;
    }
    stock.push_str("complete\n");
    Ok(stock)
}

#[test]
fn companion_he80_needs_its_own_stock_observation_and_review() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let narrow = companion_fixture(root)?;
    let wide = narrow
        .replacen(super::COMPANION_SCHEMA, super::COMPANION_WIDE_SCHEMA, 1)
        .replacen("20MHz HE20", "80MHz HE80", 1);
    let evidence = root.join("reference");
    let review = root.join("review");
    let output = root.join("record");
    let write = |stock: &str, schema: &str, phy: &str| -> Result<()> {
        fs::write(&evidence, stock)?;
        let request = json!({
            "schema": schema, "maximum_phy": phy, "controller_dbm": 23,
            "stock_sha256": format!("{:x}", Sha256::digest(stock)),
            "installation_environment": "indoor",
        });
        fs::write(&review, serde_json::to_vec(&request)?)?;
        Ok(())
    };
    for (stock, schema, phy) in [
        (narrow.as_str(), super::COMPANION_WIDE_SCHEMA, "HE80"),
        (wide.as_str(), super::COMPANION_SCHEMA, "HE20"),
        (wide.as_str(), super::COMPANION_WIDE_SCHEMA, "HE20"),
        (narrow.as_str(), super::COMPANION_SCHEMA, "HE80"),
    ] {
        write(stock, schema, phy)?;
        assert!(package(&review, &evidence, &output, Some(root)).is_err());
    }
    let wrong = wide.replacen("80MHz HE80", "20MHz HE20", 1);
    write(&wrong, super::COMPANION_WIDE_SCHEMA, "HE80")?;
    assert!(package(&review, &evidence, &output, Some(root)).is_err());
    write(&wide, super::COMPANION_WIDE_SCHEMA, "HE80")?;
    package(&review, &evidence, &output, Some(root))?;
    let record = fs::read(&output)?;
    assert_eq!(record.len(), 84);
    assert_eq!(&record[..16], b"W7RF\x04\x03\x24\x01PL\x53\0W7\x01\x01");
    assert_eq!(&record[44..76], &Sha256::digest(fs::read(review)?)[..]);
    Ok(())
}

#[test]
fn companion_record_binds_the_original_five_ghz_evidence_and_indoor_review() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let stock = companion_fixture(root)?;
    let evidence = root.join("reference");
    let review = root.join("review");
    let output = root.join("new");
    let request = json!({
        "schema": super::COMPANION_SCHEMA, "maximum_phy": "HE20", "controller_dbm": 14,
        "stock_sha256": format!("{:x}", Sha256::digest(&stock)), "installation_environment": "indoor",
    });
    fs::write(&evidence, &stock)?;
    let original = serde_json::to_vec(&request)?;
    fs::write(&review, &original)?;
    let digest = package(&review, &evidence, &output, Some(root))?;
    let record = fs::read(&output)?;
    assert_eq!(digest, format!("{:x}", Sha256::digest(&record)));
    assert_eq!(record.len(), 84);
    assert_eq!(&record[..16], b"W7RF\x03\x02\x24\x01PL\x53\0W7\x01\x01");
    assert_eq!(
        &record[16..28],
        &[0, 17, 34, 51, 68, 85, 0, 17, 34, 51, 68, 86]
    );
    assert_eq!(
        record[28..44]
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(i32::from_le_bytes)
            .collect::<Vec<_>>(),
        [1400, 2300, 46, 0]
    );
    assert_eq!(&record[44..76], &Sha256::digest(&original)[..]);
    assert_eq!(&record[76..], &[3, 0, 0, 0, 3, 0, 0, 0]);
    fs::remove_file(&output)?;
    assert!(package(&review, &evidence, &output, None).is_err());
    for name in super::COMPANION_FIRMWARE {
        let file = root.join(super::COMPANION_DIRECTORY).join(name);
        fs::write(&file, "different")?;
        assert!(
            package(&review, &evidence, &output, Some(root)).is_err(),
            "{name}"
        );
        fs::write(file, name)?;
    }
    for (field, value) in [
        ("controller_dbm", json!(24)),
        ("controller_dbm", json!(0)),
        ("maximum_phy", json!("HT20")),
        ("installation_environment", json!("outdoor")),
        ("installation_environment", json!(null)),
    ] {
        let mut bad = request.clone();
        bad[field] = value;
        fs::write(&review, serde_json::to_vec(&bad)?)?;
        assert!(
            package(&review, &evidence, &output, Some(root)).is_err(),
            "{field}"
        );
    }
    for (from, to) in [
        ("0x53", "0x91"),
        ("PL ETSI", "US FCC"),
        ("5180", "5975"),
        ("TPC 55 5180", "TPC 55 5975"),
        ("20MHz", "160MHz"),
        ("HE20", "EHT20"),
        ("MASKS 3 3 NSS 2 2", "MASKS 3 3 NSS 2 1"),
        ("MASKS 3 3 NSS 2 2", "MASKS 7 3 NSS 2 2"),
        ("92 2 588", "92 1 588"),
        ("92 2 588", "92 2 0"),
        ("46 92", "23 92"),
        ("46 92", "46 46"),
        ("23 23 0", "23 23 100"),
        ("23 23 0", "23 13 0"),
        ("23 23 0", "24 23 0"),
        ("23 23 0", "23 2147483647 0"),
        ("caldata.bin", "other.bin"),
        ("QCN6432/hw1.0/caldata_1.bin", "IPQ5332/hw1.0/caldata_1.bin"),
        ("complete\n", "complete\nextra\n"),
    ] {
        let bad_stock = stock.replacen(from, to, 1);
        let mut bad = request.clone();
        bad["stock_sha256"] = json!(format!("{:x}", Sha256::digest(&bad_stock)));
        fs::write(&review, serde_json::to_vec(&bad)?)?;
        fs::write(&evidence, bad_stock)?;
        assert!(
            package(&review, &evidence, &output, Some(root)).is_err(),
            "{from} -> {to}"
        );
    }
    assert!(!output.exists());
    Ok(())
}
