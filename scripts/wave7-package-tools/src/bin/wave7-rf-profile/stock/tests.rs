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
