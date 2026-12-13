// SPDX-License-Identifier: GPL-2.0-only
// The captured Wyse dispatch entry for system-error recovery and the
// normal runtime state of its two recovery words. This independently
// recorded guard supplements the older retirement captures.
pub const REGISTERS: [(u32, u32); 4] = [
    (0x0221_bfbc, 0x13),
    (0x0221_bfc0, 0xe006_5404),
    (0x0223_009c, 0),
    (0x0223_00c8, 0),
];

pub fn read(address: u32) -> Option<u32> {
    REGISTERS
        .iter()
        .find_map(|&(a, v)| (a == address).then_some(v))
}
