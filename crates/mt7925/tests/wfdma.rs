// SPDX-License-Identifier: GPL-2.0-only
use wireless_mt7925::{
    descriptor::{self, Buffer, Error, RawDescriptor, RxCompletion, TxDescriptor},
    pci::{self, MemoryError, RingKind, RingMemory, RingRegisters},
};

#[test]
fn pci_inventory() {
    for device in 0..=u16::MAX {
        assert_eq!(
            pci::matches(0x14c3, device),
            matches!(device, 0x7925 | 0x0717)
        );
        assert!(!pci::matches(0x1234, device));
    }
    let expected = [
        (RingKind::TxData, 2048, 0xd_4300),
        (RingKind::TxMcu, 256, 0xd_43f0),
        (RingKind::TxFirmware, 128, 0xd_4400),
        (RingKind::RxMcu, 512, 0xd_4500),
        (RingKind::RxData, 1536, 0xd_4520),
    ];
    for ((kind, count, base), actual) in expected.into_iter().zip(pci::RINGS) {
        assert_eq!(actual, kind);
        assert_eq!(kind.spec().count, count);
        assert_eq!(
            kind.spec().registers,
            RingRegisters {
                descriptor_base: base,
                count: base + 4,
                cpu_index: base + 8,
                dma_index: base + 12,
            }
        );
        assert_eq!(kind.capacity(), count - if kind.is_tx() { 2 } else { 1 });
    }
}

#[test]
fn dma_extent_boundaries() -> Result<(), String> {
    let last = u64::from(u32::MAX);
    assert_eq!(Buffer::new(last, 2), Err(Error::AddressWidth));
    assert_eq!(Buffer::new(last + 1, 1), Err(Error::AddressWidth));
    assert_eq!(Buffer::new(u64::MAX, 2), Err(Error::AddressWidth));
    assert_eq!(Buffer::new(0, 0), Err(Error::InvalidLength));
    assert_eq!(Buffer::new(0, 0x4000), Err(Error::InvalidLength));
    assert_eq!(Buffer::new(0, usize::MAX), Err(Error::InvalidLength));
    assert_eq!(Buffer::new(last, 1).map(Buffer::address), Ok(u32::MAX));
    let kind = RingKind::TxFirmware;
    assert_eq!(RingMemory::new(kind, 1, 2048), Err(MemoryError::Misaligned));
    assert_eq!(RingMemory::new(kind, 0, 2047), Err(MemoryError::TooShort));
    assert_eq!(
        RingMemory::new(kind, last - 15, 2048),
        Err(MemoryError::AddressWidth)
    );
    assert_eq!(
        RingMemory::new(kind, last - 2047, 2048).map(RingMemory::base),
        Ok(0xffff_f800)
    );
    let buf = Buffer::new(0x1234, 17).map_err(|error| format!("{error:?}"))?;
    assert_eq!(buf.address(), 0x1234);
    assert_eq!(buf.length(), 17);
    Ok(())
}

#[test]
fn every_dma_length() -> Result<(), Error> {
    for len in 1..=0x3fff_u16 {
        let first = Buffer::new(0x1234_5678, usize::from(len))?;
        let second = Buffer::new(0xabcd_0000, usize::from(0x4000 - len))?;
        let single = TxDescriptor::single(first);
        assert!(single.terminal());
        assert_eq!(
            single.raw().0,
            [0x1234_5678, (u32::from(len) << 16) | (1 << 30), 0, 0]
        );
        for terminal in [false, true] {
            let pair = TxDescriptor::pair(first, second, terminal);
            assert_eq!(pair.terminal(), terminal);
            assert_eq!(
                pair.raw().0,
                [
                    0x1234_5678,
                    (u32::from(len) << 16)
                        | u32::from(0x4000 - len)
                        | if terminal { 1 << 14 } else { 0 },
                    0xabcd_0000,
                    0
                ]
            );
        }
        let rx = descriptor::rx(first);
        assert_eq!(rx.0, [0x1234_5678, u32::from(len) << 16, 0, 0]);
        assert_eq!(rx.rx_completion(first)?, None);
        let done = RawDescriptor([0, (u32::from(len) << 16) | (3 << 30), 0, 0x1234]);
        assert_eq!(
            done.rx_completion(first)?,
            Some(RxCompletion {
                len,
                last: true,
                drop: false,
                info: 0x1234
            })
        );
    }
    assert_eq!(
        RawDescriptor([0x1234_5678, 0x8765_4321, 0, 0]).bytes(),
        [
            0x78, 0x56, 0x34, 0x12, 0x21, 0x43, 0x65, 0x87, 0, 0, 0, 0, 0, 0, 0, 0
        ]
    );
    Ok(())
}

#[test]
fn rx_drop_flags() -> Result<(), Error> {
    let buffer = Buffer::new(0, 2048)?;
    for flags in 0..16_u32 {
        for reason in 0..16_u32 {
            for frag in [false, true] {
                let ctrl = (1 << 31) | (512 << 16) | ((flags & 1) << 7) | ((flags & 0xe) << 11);
                let info = u32::from(frag) << 9;
                let done = RawDescriptor([0, ctrl, reason << 12, info]);
                let drop = if flags & 1 == 0 {
                    flags & (2 | 8) != 0
                } else {
                    match reason {
                        1 => true,
                        2 => !frag,
                        _ => flags & 4 != 0,
                    }
                };
                assert_eq!(
                    done.rx_completion(buffer)?,
                    Some(RxCompletion {
                        len: 512,
                        last: false,
                        drop,
                        info,
                    })
                );
            }
        }
    }
    assert_eq!(
        RawDescriptor([0, (1 << 31) | (2049 << 16), 0, 0]).rx_completion(buffer),
        Err(Error::RxLengthExceedsBuffer)
    );
    Ok(())
}

#[test]
fn hardware_pointer_record() -> Result<(), Error> {
    let segments = [
        Buffer::new(0x1122_3344, 1)?,
        Buffer::new(0x5566_7788, 4095)?,
        Buffer::new(0x99aa_bbcc, 256)?,
        Buffer::new(0xddee_ff00, 17)?,
    ];
    for token in 0..pci::TX_TOKEN_COUNT {
        for count in 1..=segments.len() {
            let encoded = descriptor::tx_pointer(token, &segments[..count])?;
            assert_eq!(&encoded[..2], &(token | 0x8000).to_le_bytes());
            assert_eq!(&encoded[2..8], [0; 6]);
            for (index, (addr, len)) in [(8, 12), (16, 14), (20, 24), (28, 26)]
                .into_iter()
                .enumerate()
            {
                if index < count {
                    assert_eq!(
                        &encoded[addr..addr + 4],
                        &segments[index].address().to_le_bytes()
                    );
                    let expected_len =
                        segments[index].length() | if index == count - 1 { 0x8000 } else { 0 };
                    assert_eq!(&encoded[len..len + 2], &expected_len.to_le_bytes());
                } else {
                    assert_eq!(&encoded[addr..addr + 4], [0; 4]);
                    assert_eq!(&encoded[len..len + 2], [0; 2]);
                }
            }
        }
    }
    assert_eq!(
        descriptor::tx_pointer(8192, &segments),
        Err(Error::InvalidToken)
    );
    assert_eq!(descriptor::tx_pointer(1, &[]), Err(Error::TooManySegments));
    assert_eq!(
        descriptor::tx_pointer(1, &[segments[0]; 5]),
        Err(Error::TooManySegments)
    );
    assert_eq!(
        descriptor::tx_pointer(1, &[Buffer::new(0, 4096)?]),
        Err(Error::InvalidLength)
    );
    Ok(())
}
