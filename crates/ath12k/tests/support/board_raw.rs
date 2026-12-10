// SPDX-License-Identifier: GPL-2.0-only
// A complete valid raw file with distinct metadata/content. The fixture
// checksum is calculated independently of the parser.
pub const fn raw<const N: usize>(mask: u8, revision: u8) -> [u8; N] {
    let mut bytes = [0; N];
    let length = N.to_le_bytes();
    bytes[8] = length[0];
    bytes[9] = length[1];
    bytes[10] = length[2];
    bytes[11] = length[3];
    bytes[0x11] = revision;
    bytes[0x159] = 1;
    bytes[0x192] = mask;
    let mut checksum = u16::MAX;
    let mut i = 0;
    while i < N {
        checksum ^= u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        i += 2;
    }
    let checksum = checksum.to_le_bytes();
    bytes[12] = checksum[0];
    bytes[13] = checksum[1];
    bytes
}
