// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    qmi::{self, Datagram, FirmwareResult, Header, Kind, MessageId},
    qmi_download::{
        BoardKind, CHUNK_BYTES, DownloadKind, Error, File, MAX_DATAGRAM_BYTES, Status, Transfer,
    },
    qmi_session::{self, Endpoint, Identity, Session, Ticket},
    transport::BootIdentity,
};

const ORIGIN: Identity = Identity {
    boot: BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    },
    endpoint: Endpoint { node: 1, port: 3 },
    incarnation: NonZeroU64::MIN,
};
const SUCCESS: &[u8] = &[2, 4, 0, 0, 0, 0, 0];

const fn reply(ticket: Ticket, payload: &[u8]) -> Datagram<'_> {
    Datagram {
        header: Header {
            kind: Kind::Response,
            ..ticket.header()
        },
        payload,
    }
}

fn check<T>(r: Result<T, Error>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}

fn fields(bytes: &[u8]) -> Result<Vec<(u8, &[u8])>, String> {
    let d = Datagram::parse(bytes).map_err(|e| format!("{e:?}"))?;
    let mut payload = d.payload;
    let mut fields = Vec::new();
    while !payload.is_empty() {
        let ([tag, lo, hi], tail) = payload.split_first_chunk().ok_or("short TLV")?;
        let (value, rest) = tail
            .split_at_checked(usize::from(u16::from_le_bytes([*lo, *hi])))
            .ok_or("short value")?;
        fields.push((*tag, value));
        payload = rest;
    }
    Ok(fields)
}

fn check_complete_receipt<B: AsRef<[u8]>>(
    transfer: &Transfer<B>,
    terminal: Ticket,
    is_board: bool,
    total: usize,
    segments: usize,
) -> Result<(), String> {
    let receipt = transfer.receipt().ok_or("missing final receipt")?;
    assert_eq!(receipt.ticket(), terminal);
    assert_eq!(
        receipt.kind(),
        if is_board {
            DownloadKind::Board {
                board_id: -7,
                kind: BoardKind::Elf,
            }
        } else {
            DownloadKind::Ini
        }
    );
    assert_eq!(receipt.total_bytes() as usize, total);
    assert_eq!(receipt.result().result, 0);
    assert_eq!(receipt.acknowledged_bytes() as usize, total);
    assert_eq!(receipt.acknowledged_segments() as usize, segments);
    Ok(())
}

#[test]
fn segmented_files_preserve_exact_bytes_and_protocol_lengths() -> Result<(), String> {
    let chunk_bytes = usize::from(CHUNK_BYTES);
    let data: Vec<u8> = (0..=(2 * chunk_bytes))
        .map(|i| i.to_le_bytes()[0])
        .collect();
    for file in [
        File::Board {
            board_id: -7,
            kind: BoardKind::Elf,
            bytes: &data,
        },
        File::Ini(&data),
    ] {
        let mut session = Session::new(ORIGIN);
        let mut transfer = check(Transfer::new(ORIGIN, file))?;
        let is_board = matches!(file, File::Board { .. });
        let mut out = vec![0x55; MAX_DATAGRAM_BYTES + 1];
        for (index, chunk) in data.chunks(chunk_bytes).enumerate() {
            let (ticket, length) = check(transfer.prepare(&mut session, &mut out))?;
            let start = index * chunk_bytes;
            let size = u32::try_from(if is_board {
                data.len() - start
            } else {
                data.len()
            })
            .map_err(|e| format!("{e:?}"))?;
            let mut expected = Vec::new();
            if is_board {
                expected.push((1, vec![1]));
            }
            expected.push((
                0x10,
                (if is_board { -7i32 } else { 0 }).to_le_bytes().to_vec(),
            ));
            expected.push((0x11, size.to_le_bytes().to_vec()));
            expected.push((
                0x12,
                u32::try_from(index)
                    .map_err(|e| format!("{e:?}"))?
                    .to_le_bytes()
                    .to_vec(),
            ));
            let mut wire_data = u16::try_from(chunk.len())
                .map_err(|e| format!("{e:?}"))?
                .to_le_bytes()
                .to_vec();
            wire_data.extend(chunk);
            expected.push((0x13, wire_data));
            expected.push((0x14, vec![u8::from(start + chunk.len() == data.len())]));
            if is_board {
                expected.push((0x15, vec![1]));
            }
            let actual = fields(&out[..length])?;
            assert_eq!(
                actual,
                expected
                    .iter()
                    .map(|(tag, value)| (*tag, value.as_slice()))
                    .collect::<Vec<_>>()
            );
            assert_eq!(
                ticket.header().message,
                if is_board {
                    MessageId::BOARD_DOWNLOAD
                } else {
                    MessageId::INI_DOWNLOAD
                }
            );
            assert_eq!(transfer.acknowledged_bytes() as usize, start);
            assert_eq!(transfer.receipt(), None);
            assert_eq!(out[MAX_DATAGRAM_BYTES], 0x55);
            check(transfer.publish(&mut session, ticket))?;
            check(transfer.response(&mut session, ORIGIN, reply(ticket, SUCCESS)))?;
            assert_eq!(transfer.acknowledged_bytes() as usize, start + chunk.len());
            if start + chunk.len() == data.len() {
                check_complete_receipt(&transfer, ticket, is_board, data.len(), index + 1)?;
            } else {
                assert_eq!(transfer.receipt(), None);
            }
        }
        assert_eq!(transfer.status(), Status::Complete);
        assert_eq!(
            transfer.prepare(&mut session, &mut out),
            Err(Error::Inactive(Status::Complete))
        );
    }
    Ok(())
}

#[test]
fn eeprom_is_one_request_without_data_tlv() -> Result<(), String> {
    let mut session = Session::new(ORIGIN);
    let mut transfer = check(Transfer::new(
        ORIGIN,
        File::<&[u8]>::Eeprom { board_id: 0x1234 },
    ))?;
    let mut out = [0; 40];
    let (ticket, length) = check(transfer.prepare(&mut session, &mut out))?;
    assert_eq!(length, 40);
    assert_eq!(
        fields(&out)?,
        [
            (1, &[1][..]),
            (0x10, &[0x34, 0x12, 0, 0]),
            (0x11, &[64, 0, 0, 0]),
            (0x12, &[0, 0, 0, 0]),
            (0x14, &[1]),
            (0x15, &[3]),
        ]
    );
    check(transfer.publish(&mut session, ticket))?;
    check(transfer.response(&mut session, ORIGIN, reply(ticket, SUCCESS)))?;
    assert_eq!(transfer.status(), Status::Complete);
    let receipt = transfer.receipt().ok_or("missing EEPROM receipt")?;
    assert_eq!(receipt.ticket(), ticket);
    assert_eq!(receipt.result().result, 0);
    assert_eq!(receipt.kind(), DownloadKind::Eeprom { board_id: 0x1234 });
    assert_eq!(receipt.total_bytes(), 64);
    assert_eq!(receipt.acknowledged_bytes(), 64);
    assert_eq!(receipt.acknowledged_segments(), 1);
    Ok(())
}

#[test]
fn cancel_short_buffer_stale_reply_and_rejection_never_advance() -> Result<(), String> {
    let mut session = Session::new(ORIGIN);
    assert_eq!(
        Transfer::new(ORIGIN, File::Ini(&[])).err(),
        Some(Error::EmptyFile)
    );
    let mut transfer = check(Transfer::new(ORIGIN, File::Ini(&[7])))?;
    let mut short = [0xaa; 37];
    assert_eq!(
        transfer.prepare(&mut session, &mut short),
        Err(Error::Wire(qmi::Error::BufferTooShort))
    );
    assert_eq!(short, [0xaa; 37]);
    let mut out = [0; 38];
    let (first, _) = check(transfer.prepare(&mut session, &mut out))?;
    check(transfer.cancel(&mut session, first))?;
    let (second, _) = check(transfer.prepare(&mut session, &mut out))?;
    assert_ne!(first, second);
    check(transfer.publish(&mut session, second))?;
    assert_eq!(
        transfer.response(&mut session, ORIGIN, reply(first, SUCCESS)),
        Err(Error::WrongTicket)
    );
    let stale = Identity {
        incarnation: ORIGIN.incarnation.saturating_add(1),
        ..ORIGIN
    };
    assert_eq!(
        transfer.response(&mut session, stale, reply(second, SUCCESS)),
        Err(Error::Session(qmi_session::Error::WrongService))
    );
    assert_eq!(
        transfer.cancel(&mut session, second),
        Err(Error::Session(qmi_session::Error::AlreadyPublished))
    );
    assert_eq!(transfer.receipt(), None);
    let denied = [2, 4, 0, 1, 0, 42, 0];
    assert_eq!(
        transfer.response(&mut session, ORIGIN, reply(second, &denied)),
        Err(Error::Rejected(FirmwareResult {
            result: 1,
            error: 42
        }))
    );
    assert_eq!(transfer.status(), Status::Faulted);
    assert_eq!(transfer.acknowledged_bytes(), 0);
    let receipt = transfer.receipt().ok_or("missing rejection receipt")?;
    assert_eq!(receipt.ticket(), second);
    assert_eq!(
        receipt.result(),
        FirmwareResult {
            result: 1,
            error: 42
        }
    );
    assert_eq!(receipt.acknowledged_bytes(), 0);
    assert_eq!(receipt.acknowledged_segments(), 0);
    Ok(())
}

#[test]
fn uncertain_publication_and_malformed_replies_fault_the_transfer() -> Result<(), String> {
    for timeout in [false, true] {
        let mut session = Session::new(ORIGIN);
        let mut transfer = check(Transfer::new(ORIGIN, File::Ini(&[1, 2, 3])))?;
        let mut out = [0; 40];
        let (ticket, _) = check(transfer.prepare(&mut session, &mut out))?;
        check(transfer.publish(&mut session, ticket))?;
        if timeout {
            check(transfer.fault(&mut session, ticket))?;
        } else {
            assert_eq!(
                transfer.response(&mut session, ORIGIN, reply(ticket, &[2])),
                Err(Error::Session(qmi_session::Error::Wire(
                    qmi::Error::Truncated
                )))
            );
        }
        assert_eq!(transfer.status(), Status::Faulted);
        assert_eq!(session.status(), qmi_session::Status::Faulted);
        assert_eq!(transfer.acknowledged_bytes(), 0);
        assert_eq!(transfer.receipt(), None);
    }
    Ok(())
}

#[test]
fn owned_file_lives_until_transfer_is_retired() -> Result<(), String> {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    struct Source {
        bytes: Vec<u8>,
        dropped: Arc<AtomicBool>,
    }
    impl AsRef<[u8]> for Source {
        fn as_ref(&self) -> &[u8] {
            &self.bytes
        }
    }
    impl Drop for Source {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::Release);
        }
    }
    let dropped = Arc::new(AtomicBool::new(false));
    let source = Source {
        bytes: vec![0x42; usize::from(CHUNK_BYTES) + 1],
        dropped: dropped.clone(),
    };
    let mut transfer = check(Transfer::new(ORIGIN, File::Ini(source)))?;
    let mut session = Session::new(ORIGIN);
    let mut out = vec![0; MAX_DATAGRAM_BYTES];
    for _ in 0..2 {
        let (ticket, _) = check(transfer.prepare(&mut session, &mut out))?;
        check(transfer.publish(&mut session, ticket))?;
        check(transfer.response(&mut session, ORIGIN, reply(ticket, SUCCESS)))?;
        assert!(!dropped.load(Ordering::Acquire));
    }
    assert_eq!(transfer.status(), Status::Complete);
    drop(transfer);
    assert!(dropped.load(Ordering::Acquire));
    Ok(())
}
