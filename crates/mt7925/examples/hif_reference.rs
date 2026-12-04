// SPDX-License-Identifier: GPL-2.0-only
//! Emit the complete HIF request inventory for the extracted C oracle.

use std::io::{self, Write};
use wireless_mt7925::hif::{self, Interface};

fn main() -> io::Result<()> {
    let mut out = io::stdout().lock();
    for interface in [Interface::Sdio, Interface::Usb, Interface::Pcie] {
        for suspend in [false, true] {
            out.write_all(&hif::request(interface, suspend))?;
        }
    }
    out.flush()
}
