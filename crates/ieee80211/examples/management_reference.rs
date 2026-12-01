// SPDX-License-Identifier: GPL-2.0-only
use std::io::{self, Write};
use wireless_ieee80211::management::Action;

fn main() -> io::Result<()> {
    let mut output = io::BufWriter::new(io::stdout().lock());
    for category in 0..=u8::MAX {
        for code in 0..=u8::MAX {
            let action = Action { category, code };
            output.write_all(&[
                u8::from(action.robust()),
                u8::from(action.group_privacy()),
                u8::from(action.public_has_protected_dual()),
            ])?;
        }
    }
    output.flush()
}
