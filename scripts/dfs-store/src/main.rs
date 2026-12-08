// SPDX-License-Identifier: GPL-2.0-only
//! Privileged DFS journal service and explicit installation utility.

use std::{fs::OpenOptions, io, path::Path};
use wireless_cfg80211::regulatory::dfs_io::RadioKey;
use wireless_dfs_store::Store;

fn usage() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "usage: wireless-dfs-store serve [directory device] | install RADIO_KEY [directory]",
    )
}
fn key(s: &str) -> io::Result<RadioKey> {
    if s.len() != 32 || !s.is_ascii() {
        return Err(usage());
    }
    let mut bytes = [0; 16];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| usage())?;
    }
    Ok(RadioKey(bytes))
}
fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let default = "/etc/wireless-redox-dfs";
    match args.as_slice() {
        [cmd] if cmd == "serve" => serve(default, "/dev/wireless-redox-dfs"),
        [cmd, root, device] if cmd == "serve" => serve(root, device),
        [cmd, radio] if cmd == "install" => install(default, radio),
        [cmd, radio, root] if cmd == "install" => install(root, radio),
        _ => Err(usage()),
    }
}
fn serve(root: &str, device: &str) -> io::Result<()> {
    let store = Store::open(Path::new(root))?;
    let mut device = OpenOptions::new().read(true).write(true).open(device)?;
    store.serve(&mut device)
}
fn install(root: &str, radio: &str) -> io::Result<()> {
    let installation = Store::open(Path::new(root))?.install(key(radio)?)?;
    println!("{:02x?}", installation.bytes());
    Ok(())
}
