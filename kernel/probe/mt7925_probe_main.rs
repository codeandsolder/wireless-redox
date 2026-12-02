// SPDX-License-Identifier: GPL-2.0-only
//! Independent MT7925 kernel ABI and mixed-object link diagnostic.
//! No device access or registration is performed.

use kernel::prelude::*;

module! {
    type: Mt7925Probe,
    name: "wireless_mt7925_probe",
    authors: ["wireless-redox contributors"],
    description: "Native MT7925 Rust Kbuild integration probe",
    license: "GPL",
}

struct Mt7925Probe;

impl kernel::Module for Mt7925Probe {
    fn init(_module: &'static ThisModule) -> Result<Self> {
        let mut mcu_header = [0; wireless_mt7925::mcu::LEGACY_HEADER_LEN];
        let command = wireless_mt7925::mcu::Command::Legacy {
            id: 4,
            kind: wireless_mt7925::mcu::LegacyKind::Basic,
            destination: wireless_mt7925::mcu::Destination::Network,
        };
        let encoded = command
            .encode_header(wireless_mt7925::mcu::Sequence::FIRST, 4, &mut mcu_header)
            .map_err(|_| EINVAL)?;
        if encoded != mcu_header.len() || mcu_header[36] != 4 {
            return Err(EINVAL);
        }
        pr_info!("wireless-redox MT7925 Kbuild probe passed\n");
        Ok(Self)
    }
}
