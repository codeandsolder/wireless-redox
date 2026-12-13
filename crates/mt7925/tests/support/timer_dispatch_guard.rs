// SPDX-License-Identifier: GPL-2.0-only
// Wyse live message-1 dispatch and captured idle timer dispatcher.
// The busy word 00000100 was also physically observed before and
// after station retirement, without changing unrelated bytes.
pub const REGISTERS: [(u32, u32); 3] = [
    (0x0221_43bc, 1),
    (0x0221_43c0, 0xe002_6e30),
    (0x0222_fdc4, 0),
];

pub fn read(address: u32) -> Option<u32> {
    REGISTERS
        .iter()
        .find_map(|&(a, v)| (a == address).then_some(v))
}
