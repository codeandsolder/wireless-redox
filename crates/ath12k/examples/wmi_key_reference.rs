// SPDX-License-Identifier: GPL-2.0-only
use std::io::{self, Write};
use wireless_ath12k::wmi_key::{Action, Cipher, Command, Kind, Target};
use wireless_mac80211::rx_security::BipAlgorithm;
use wireless_mac80211::{rx_fragments::PacketNumber, rx_security::Algorithm};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ciphers = [
        (Cipher::Data(Algorithm::Tkip), 32),
        (Cipher::Data(Algorithm::Ccmp128), 16),
        (Cipher::Data(Algorithm::Ccmp256), 32),
        (Cipher::Data(Algorithm::Gcmp128), 16),
        (Cipher::Data(Algorithm::Gcmp256), 32),
        (Cipher::Bip(BipAlgorithm::Cmac128), 16),
        (Cipher::Bip(BipAlgorithm::Cmac256), 32),
        (Cipher::Bip(BipAlgorithm::Gmac128), 16),
        (Cipher::Bip(BipAlgorithm::Gmac256), 32),
    ];
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    let mut buffer = [0; 144];
    for sample in 0u8..=255 {
        let key = core::array::from_fn::<_, 32, _>(|i| {
            sample.wrapping_add(u8::try_from(i).unwrap_or_default())
        });
        for (kind, limit) in [(Kind::Pairwise, 2), (Kind::Group, 8)] {
            for index in 0..limit {
                let target = Target {
                    vdev: u32::from(sample),
                    peer: [2, 3, 4, 5, 6, 7],
                    index,
                    kind,
                };
                for (cipher, len) in ciphers {
                    if matches!(cipher, Cipher::Data(_)) != (index < 4) {
                        continue;
                    }
                    let command = Command {
                        target,
                        action: Action::Install {
                            cipher,
                            material: &key[..len],
                            receive_counter: PacketNumber::new(
                                u64::from(sample) * 0x0101_0101_0101,
                            ),
                        },
                    };
                    let len = command.write(&mut buffer).map_err(|e| format!("{e:?}"))?;
                    stdout.write_all(&buffer[..len])?;
                }
                let len = Command {
                    target,
                    action: Action::Remove,
                }
                .write(&mut buffer)
                .map_err(|e| format!("{e:?}"))?;
                stdout.write_all(&buffer[..len])?;
            }
        }
    }
    Ok(())
}
