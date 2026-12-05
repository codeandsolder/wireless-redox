// SPDX-License-Identifier: GPL-2.0-only
//! Known answers for the actual kernel provider, executed only by diagnostic
//! module initialization. The AES values come from the independent OpenSSL
//! EVP oracle in scripts/crypto-kat-vectors.sh; ARC4 is RFC 6229 (128-bit key).
use super::{Key, Suite, Workspace};
use kernel::{
    alloc::{KVVec, flags::GFP_KERNEL},
    error::{Result, code::EINVAL},
};
use wireless_ieee80211::frame::Frame;
use wireless_mac80211::{
    bip,
    crypto::{Direction, Provider, aead},
    rx_fragments::PacketNumber,
    rx_security::{Algorithm, BipAlgorithm},
};

const HEADER: [u8; 24] = [
    8, 0x40, 0, 0, 2, 1, 2, 3, 4, 5, 4, 6, 7, 8, 9, 10, 6, 11, 12, 13, 14, 15, 0x70, 0x11,
];
const NONCE: [u8; 12] = [4, 6, 7, 8, 9, 10, 1, 2, 3, 4, 5, 6];

fn require(condition: bool) -> Result<()> {
    if condition { Ok(()) } else { Err(EINVAL) }
}

pub(super) fn known_answers() -> Result<()> {
    let key_bytes: [u8; 32] = core::array::from_fn(|i| i as u8);
    let payload: [u8; 31] = core::array::from_fn(|i| 0x20 + i as u8);
    let frame = Frame::parse(&HEADER).map_err(|_| EINVAL)?;
    let number = PacketNumber::from_be_octets([1, 2, 3, 4, 5, 6]);
    // Force one slice to cross a virtual page boundary, and also exercise
    // disjoint spans, empty spans and the vmapped kernel stack.
    let page = kernel::page::PAGE_SIZE;
    let extent = page * 2 + payload.len();
    let mut backing = KVVec::with_capacity(extent, GFP_KERNEL)?;
    for _ in 0..extent {
        backing.push(0u8, GFP_KERNEL)?;
    }
    let offset = page * 2 - (backing.as_ptr() as usize % page) - 7;
    let data = &mut backing[offset..offset + payload.len()];
    let mut workspace = Workspace::new(0, 1)?;
    for (algorithm, (encrypted, expected_tag)) in [
        Algorithm::Ccmp128,
        Algorithm::Ccmp256,
        Algorithm::Gcmp128,
        Algorithm::Gcmp256,
    ]
    .into_iter()
    .zip(DATA_ANSWERS)
    {
        let key = Key::new(Suite::Data(algorithm), &key_bytes[..algorithm.key_bytes()])?;
        workspace.prepare(&key, 32)?;
        let input = aead::input(algorithm, frame, number, false, None).map_err(|_| EINVAL)?;
        let tag_len = aead::tag_bytes(algorithm).ok_or(EINVAL)?;
        let mut tag = [0; 16];
        data.copy_from_slice(&payload);
        // Verify a preflight capacity failure does not consume packet data,
        // and that its partial scatterlist cannot contaminate the next call.
        let mut short = Workspace::new(key.request_size(), 1)?;
        require(
            short
                .aead(
                    &key,
                    algorithm,
                    &input,
                    &mut [data],
                    &mut tag[..tag_len],
                    Direction::Seal,
                )
                .is_err(),
        )?;
        require(data == payload)?;
        let (first, rest) = data.split_at_mut(15);
        workspace.aead(
            &key,
            algorithm,
            &input,
            &mut [first, &mut [], rest],
            &mut tag[..tag_len],
            Direction::Seal,
        )?;
        require(data == encrypted && tag[..tag_len] == expected_tag[..tag_len])?;
        let (first, rest) = data.split_at_mut(7);
        workspace.aead(
            &key,
            algorithm,
            &input,
            &mut [first, rest],
            &mut tag[..tag_len],
            Direction::Open,
        )?;
        require(data == payload)?;
        data.copy_from_slice(&encrypted);
        tag[0] ^= 1;
        require(
            workspace
                .aead(
                    &key,
                    algorithm,
                    &input,
                    &mut [data],
                    &mut tag[..tag_len],
                    Direction::Open,
                )
                .is_err(),
        )?;
    }
    let aad = core::array::from_fn(|i| i as u8);
    let body: [u8; 13] = core::array::from_fn(|i| 0x40 + i as u8);
    for (algorithm, expected) in [
        BipAlgorithm::Cmac128,
        BipAlgorithm::Cmac256,
        BipAlgorithm::Gmac128,
        BipAlgorithm::Gmac256,
    ]
    .into_iter()
    .zip(BIP_ANSWERS)
    {
        let key = Key::new(
            Suite::Management(algorithm),
            &key_bytes[..algorithm.key_bytes()],
        )?;
        workspace.prepare(&key, 32)?;
        let input = bip::Input {
            aad,
            nonce: algorithm.gmac().then_some(NONCE),
            timestamp: &[0; 8],
            body: &body,
            zero_mic: &[0; 16][..algorithm.mic_bytes()],
        };
        require(workspace.bip(&key, algorithm, &input)? == expected)?;
    }
    let key = Key::new(Suite::Data(Algorithm::Tkip), &key_bytes)?;
    workspace.prepare(&key, 32)?;
    let seed: [u8; 16] = core::array::from_fn(|i| i as u8 + 1);
    let mut stream = [0; 12];
    let mut icv = [0; 4];
    let (first, rest) = stream.split_at_mut(5);
    workspace.arc4(&seed, &mut [first, rest], &mut icv)?;
    require(
        stream
            == [
                0x9a, 0xc7, 0xcc, 0x9a, 0x60, 0x9d, 0x1e, 0xf7, 0xb2, 0x93, 0x28, 0x99,
            ]
            && icv == [0xcd, 0xe4, 0x1b, 0x97],
    )?;
    let crc = workspace.crc32(!0, b"1234");
    require(!workspace.crc32(crc, b"56789") == 0xcbf4_3926)
}

// Generated by scripts/crypto-kat-vectors.sh.
const DATA_ANSWERS: [([u8; 31], [u8; 16]); 4] = [
    (
        [
            0x7b, 0x16, 0xc9, 0x73, 0xb5, 0x17, 0x6f, 0x1c, 0x57, 0x17, 0xb0, 0x48, 0x31, 0xdb,
            0xb9, 0x3c, 0x87, 0x5c, 0x75, 0xea, 0x8c, 0xb6, 0x25, 0xdb, 0x45, 0x60, 0x6a, 0x58,
            0xb1, 0x8c, 0x90,
        ],
        [
            0xbd, 0xb1, 0xa2, 0x33, 0xd0, 0xfc, 0xb6, 0x93, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ],
    ),
    (
        [
            0x22, 0xfb, 0x28, 0xd4, 0x12, 0x57, 0x22, 0x49, 0xb4, 0x0e, 0x19, 0x64, 0x2d, 0x11,
            0x16, 0xb7, 0x1b, 0x84, 0xca, 0xbe, 0x9c, 0x2f, 0xb1, 0xb7, 0x18, 0xf5, 0x81, 0xa6,
            0x19, 0x30, 0xdd,
        ],
        [
            0x63, 0xe2, 0xa7, 0xff, 0x17, 0x0e, 0x70, 0x34, 0x79, 0xf1, 0xa4, 0xec, 0x33, 0x64,
            0x27, 0x85,
        ],
    ),
    (
        [
            0x70, 0xfe, 0xa2, 0xd7, 0x6e, 0xe6, 0x49, 0x84, 0x6c, 0x95, 0xb4, 0xa3, 0xb8, 0x16,
            0x93, 0x3a, 0xcc, 0x7d, 0x3a, 0xb0, 0x9a, 0x78, 0x98, 0xe2, 0xa5, 0x7a, 0xcb, 0x90,
            0x3e, 0xc7, 0x6f,
        ],
        [
            0x7a, 0xe1, 0xcb, 0xf2, 0xc0, 0xc6, 0x95, 0xa1, 0xde, 0x6e, 0xd4, 0x18, 0x7d, 0x4c,
            0xe9, 0x84,
        ],
    ),
    (
        [
            0xb2, 0x5e, 0x70, 0x77, 0x96, 0xfb, 0xf1, 0xb9, 0xc5, 0xb8, 0x54, 0xa2, 0xee, 0xab,
            0x88, 0xa2, 0x5d, 0x63, 0x16, 0x25, 0x2a, 0x7e, 0x5d, 0xa2, 0x0b, 0xc8, 0x19, 0x0f,
            0x53, 0x07, 0x06,
        ],
        [
            0x50, 0x43, 0xf4, 0x8f, 0xb9, 0x96, 0xe5, 0xdf, 0xb0, 0x81, 0x34, 0x42, 0x37, 0x60,
            0x11, 0x64,
        ],
    ),
];
const BIP_ANSWERS: [[u8; 16]; 4] = [
    [
        0xde, 0x73, 0xd1, 0x8d, 0x16, 0x8c, 0x86, 0xfd, 0x57, 0x94, 0xd8, 0xad, 0xaf, 0x69, 0x3b,
        0x2f,
    ],
    [
        0x92, 0x0d, 0x06, 0x8e, 0x16, 0x28, 0x93, 0x32, 0x87, 0x7d, 0xa1, 0xb6, 0x0c, 0x10, 0x43,
        0x45,
    ],
    [
        0xb9, 0xed, 0xbe, 0x56, 0x8f, 0xc1, 0x01, 0xe1, 0xc8, 0x0d, 0x30, 0x9a, 0x08, 0xb0, 0xdf,
        0x33,
    ],
    [
        0x8a, 0xe4, 0x46, 0x85, 0x2e, 0x1f, 0x8e, 0xcf, 0x60, 0x90, 0x34, 0x39, 0x3c, 0x1d, 0xa9,
        0xd6,
    ],
];
