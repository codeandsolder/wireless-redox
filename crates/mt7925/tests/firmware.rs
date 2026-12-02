// SPDX-License-Identifier: GPL-2.0-only
use wireless_mt7925::{
    firmware::{self, Failure, ImageError, LoadError, Patch, PatchOutcome, Ram, Step, Transport},
    mcu::{Command, Destination, LegacyKind, Response},
};

fn put_le(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_be(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
}

fn ram_image() -> Vec<u8> {
    let mut image = vec![0x11; 4097];
    image.extend([0x22; 3]);
    image.extend([0x33; 5]);
    image.extend([0x44; 7]);
    let mut table = [0; 120];
    put_le(&mut table, 16, 0x90_d000);
    put_le(&mut table, 20, 4097);
    table[24] = 0x21;
    put_le(&mut table, 40 + 16, 0);
    put_le(&mut table, 40 + 20, 3);
    table[40 + 24] = 0x60; // Host-only, override must not be used.
    table[40 + 25] = 2;
    put_le(&mut table, 80 + 16, 0x40_4000);
    put_le(&mut table, 80 + 20, 5);
    table[80 + 24] = 0x15;
    image.extend(table);
    let mut trailer = [0; 36];
    trailer[0] = 0x18;
    trailer[2] = 3;
    trailer[3] = 2;
    image.extend(trailer);
    image
}

fn patch_image() -> Vec<u8> {
    let mut image = vec![0; 224];
    put_be(&mut image, 44, 2);
    for (row, offset, len, address, mode) in [
        (96, 224, 4097, 0x90_0000, 0x0100_0002),
        (160, 4321, 5, 0xe000_2800, 0x0200_0000),
    ] {
        put_be(&mut image, row, 0x0003_0002);
        put_be(&mut image, row + 4, offset);
        put_be(&mut image, row + 8, len);
        put_be(&mut image, row + 12, address);
        put_be(&mut image, row + 16, len);
        put_be(&mut image, row + 20, mode);
    }
    image.extend([0x55; 4097]);
    image.extend([0x66; 5]);
    image
}

#[test]
fn ram_geometry_and_host_metadata() -> Result<(), ImageError> {
    let image = ram_image();
    let ram = Ram::parse(&image)?;
    let regions: Vec<_> = ram.regions().collect();
    assert_eq!(regions.len(), 3);
    assert_eq!(regions[0].address, 0x90_d000);
    assert_eq!(regions[0].bytes, [0x11; 4097]);
    assert!(regions[0].overrides_entry());
    assert_eq!(regions[0].mode(), 0x8000_0009);
    assert_eq!(regions[1].bytes, [0x22; 3]);
    assert!(!regions[1].downloadable());
    assert!(!regions[1].overrides_entry());
    assert_eq!(regions[1].kind, 2);
    assert_eq!(regions[2].bytes, [0x33; 5]);
    assert_eq!(regions[2].mode(), 0x8000_004d);
    assert_eq!(ram.trailing_metadata(), [0x44; 7]);
    assert_eq!(ram.trailer()[0], 0x18);
    Ok(())
}

#[test]
fn malformed_ram_before_any_transfer() {
    let image = ram_image();
    assert_eq!(Ram::parse(&image[..35]), Err(ImageError::Header));
    let mut malformed = image.clone();
    let trailer = malformed.len() - 36;
    malformed[trailer + 2] = u8::MAX;
    assert_eq!(Ram::parse(&malformed), Err(ImageError::Table));
    let table = trailer - 120;
    malformed = image.clone();
    put_le(&mut malformed, table + 20, u32::MAX);
    assert_eq!(Ram::parse(&malformed), Err(ImageError::Extent));
    malformed = image.clone();
    put_le(&mut malformed, table + 20, 0);
    assert_eq!(Ram::parse(&malformed), Err(ImageError::EmptyDownload));
    malformed = image;
    malformed[table + 24] |= 0x40;
    malformed[table + 80 + 24] |= 0x40;
    assert_eq!(Ram::parse(&malformed), Err(ImageError::EmptyDownload));
}

#[test]
fn patch_geometry_and_validation() -> Result<(), ImageError> {
    let image = patch_image();
    let patch = Patch::parse(&image)?;
    let regions: Vec<_> = patch.regions().collect();
    assert_eq!(regions.len(), 2);
    assert_eq!(regions[0].address, 0x90_0000);
    assert_eq!(regions[0].bytes, [0x55; 4097]);
    assert_eq!(regions[0].mode, 0x8000_000d);
    assert_eq!(regions[1].bytes, [0x66; 5]);
    assert_eq!(regions[1].mode, 0x8000_0049);
    assert_eq!(Patch::parse(&image[..95]), Err(ImageError::Header));
    let mut malformed = image.clone();
    put_be(&mut malformed, 44, u32::MAX);
    assert_eq!(Patch::parse(&malformed), Err(ImageError::Table));
    malformed = image.clone();
    put_be(&mut malformed, 160, 3);
    assert_eq!(Patch::parse(&malformed), Err(ImageError::SectionType));
    malformed = image.clone();
    put_be(&mut malformed, 164, 223);
    assert_eq!(Patch::parse(&malformed), Err(ImageError::Extent));
    malformed = image.clone();
    put_be(&mut malformed, 176, u32::MAX);
    assert_eq!(Patch::parse(&malformed), Err(ImageError::Extent));
    malformed = image.clone();
    put_be(&mut malformed, 180, 0x0300_0000);
    assert_eq!(Patch::parse(&malformed), Err(ImageError::UnsupportedMode));
    put_be(&mut malformed, 180, u32::MAX);
    let accepted = Patch::parse(&malformed)?;
    assert_eq!(
        accepted.regions().last().map(|region| region.mode),
        Some(0x8000_0000)
    );
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Event {
    Command(u8, Vec<u8>),
    Scatter(Vec<u8>),
    Flush,
}

#[derive(Debug)]
struct Mock {
    events: Vec<Event>,
    acquire: u8,
    release: u8,
    finish: u8,
    fail: Vec<usize>,
    pending: usize,
}

impl Mock {
    const fn new() -> Self {
        Self {
            events: Vec::new(),
            acquire: 2,
            release: 3,
            finish: 0,
            fail: Vec::new(),
            pending: 0,
        }
    }

    fn record(&mut self, event: Event) -> Result<(), usize> {
        let index = self.events.len();
        self.events.push(event);
        if self.fail.contains(&index) {
            Err(index)
        } else {
            Ok(())
        }
    }
}

impl Transport for Mock {
    type Error = usize;

    fn request(&mut self, cmd: Command, payload: &[u8]) -> Result<Response<'_>, usize> {
        let Command::Legacy {
            id,
            kind: LegacyKind::Basic,
            destination: Destination::Network,
        } = cmd
        else {
            return Err(usize::MAX);
        };
        assert_eq!(
            self.pending, 0,
            "command overtook unconsumed scatter fragments"
        );
        self.record(Event::Command(id, payload.to_vec()))?;
        Ok(match id {
            0x10 if payload == [1, 0, 0, 0] => Response::PatchStatus(self.acquire),
            0x10 => Response::PatchStatus(self.release),
            7 => Response::PatchStatus(self.finish),
            _ => Response::Data(&[]),
        })
    }

    fn scatter(&mut self, bytes: &[u8]) -> Result<(), usize> {
        self.record(Event::Scatter(bytes.to_vec()))?;
        self.pending += 1;
        Ok(())
    }

    fn flush_scatter(&mut self) -> Result<(), usize> {
        self.record(Event::Flush)?;
        self.pending = 0;
        Ok(())
    }
}

fn init(id: u8, address: u32, len: u32, mode: u32) -> Event {
    let mut bytes = Vec::new();
    for word in [address, len, mode] {
        bytes.extend(word.to_le_bytes());
    }
    Event::Command(id, bytes)
}

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

#[test]
fn patch_request_order_and_exact_bytes() -> Result<(), String> {
    let image = patch_image();
    let patch = check(Patch::parse(&image))?;
    let mut mock = Mock::new();
    assert_eq!(
        check(firmware::load_patch(&mut mock, patch))?,
        PatchOutcome::Downloaded
    );
    assert_eq!(
        mock.events,
        [
            Event::Command(0x10, vec![1, 0, 0, 0]),
            init(5, 0x90_0000, 4097, 0x8000_000d),
            Event::Scatter(vec![0x55; 4096]),
            Event::Scatter(vec![0x55; 1]),
            Event::Flush,
            init(5, 0xe000_2800, 5, 0x8000_0049),
            Event::Scatter(vec![0x66; 5]),
            Event::Flush,
            Event::Command(7, vec![0; 4]),
            Event::Command(0x10, vec![0; 4]),
        ]
    );
    let mut already = Mock::new();
    already.acquire = 1;
    assert_eq!(
        check(firmware::load_patch(&mut already, patch))?,
        PatchOutcome::AlreadyLoaded
    );
    assert_eq!(already.events, [Event::Command(0x10, vec![1, 0, 0, 0])]);
    let mut busy = Mock::new();
    busy.acquire = 0;
    assert_eq!(
        firmware::load_patch(&mut busy, patch),
        Err(LoadError {
            primary: Failure::Status {
                step: Step::AcquirePatch,
                status: 0
            },
            cleanup: None,
        })
    );
    assert_eq!(busy.events.len(), 1);
    Ok(())
}

#[test]
fn patch_failures_preserve_error_and_fence_before_release() -> Result<(), String> {
    let image = patch_image();
    let patch = check(Patch::parse(&image))?;
    for (index, step) in [
        (0, Step::AcquirePatch),
        (1, Step::InitRegion),
        (2, Step::Scatter),
        (3, Step::Scatter),
        (4, Step::FlushScatter),
        (5, Step::InitRegion),
        (6, Step::Scatter),
        (7, Step::FlushScatter),
        (8, Step::FinishPatch),
        (9, Step::ReleasePatch),
    ] {
        let mut mock = Mock::new();
        mock.fail.push(index);
        assert_eq!(
            firmware::load_patch(&mut mock, patch),
            Err(LoadError {
                primary: Failure::Transport { step, error: index },
                cleanup: None,
            })
        );
        if index != 0 {
            assert_eq!(mock.events.last(), Some(&Event::Command(0x10, vec![0; 4])));
        }
    }
    let mut mock = Mock::new();
    mock.fail.extend([3, 4]);
    assert_eq!(
        firmware::load_patch(&mut mock, patch),
        Err(LoadError {
            primary: Failure::Transport {
                step: Step::Scatter,
                error: 3
            },
            cleanup: Some(Failure::Transport {
                step: Step::FlushScatter,
                error: 4
            }),
        })
    );
    assert_eq!(mock.events.last(), Some(&Event::Flush));
    let mut mock = Mock::new();
    mock.finish = 9;
    mock.release = 1;
    assert_eq!(
        firmware::load_patch(&mut mock, patch),
        Err(LoadError {
            primary: Failure::Status {
                step: Step::FinishPatch,
                status: 9
            },
            cleanup: Some(Failure::Status {
                step: Step::ReleasePatch,
                status: 1
            }),
        })
    );
    Ok(())
}

#[test]
fn ram_request_order_and_no_host_only_transfer() -> Result<(), String> {
    let image = ram_image();
    let ram = check(Ram::parse(&image))?;
    let mut mock = Mock::new();
    check(firmware::load_ram(&mut mock, ram))?;
    assert_eq!(
        mock.events,
        [
            init(1, 0x90_d000, 4097, 0x8000_0009),
            Event::Scatter(vec![0x11; 4096]),
            Event::Scatter(vec![0x11; 1]),
            Event::Flush,
            init(1, 0x40_4000, 5, 0x8000_004d),
            Event::Scatter(vec![0x33; 5]),
            Event::Flush,
            Event::Command(2, vec![1, 0, 0, 0, 0, 0xd0, 0x90, 0]),
        ]
    );
    for (index, step) in [
        (0, Step::InitRegion),
        (1, Step::Scatter),
        (2, Step::Scatter),
        (3, Step::FlushScatter),
        (4, Step::InitRegion),
        (5, Step::Scatter),
        (6, Step::FlushScatter),
        (7, Step::StartRam),
    ] {
        let mut mock = Mock::new();
        mock.fail.push(index);
        assert_eq!(
            firmware::load_ram(&mut mock, ram),
            Err(Failure::Transport { step, error: index })
        );
        assert_eq!(mock.events.len(), index + 1);
    }
    Ok(())
}
