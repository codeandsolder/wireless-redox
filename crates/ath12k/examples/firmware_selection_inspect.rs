//! Offline replay of the native firmware selector and QMI download path
//! against an actual extracted firmware tree. No physical firmware response
//! or RF qualification is inferred from the local acknowledgement replay.

use std::{fs, io, num::NonZeroU64, path::PathBuf};
use wireless_ath12k::{
    ce_hw::Chip,
    firmware_files::{BoardIdentity, Loader, Name, PATH_BYTES, Profile, Request, Selector},
    qmi::{Datagram, Header, Kind},
    qmi_download::{File, MAX_DATAGRAM_BYTES, Status, Transfer},
    qmi_session::{Endpoint, Identity, Session},
    transport::BootIdentity,
};

const ORIGIN: Identity = Identity {
    boot: BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    },
    incarnation: NonZeroU64::MIN,
    endpoint: Endpoint { node: 1, port: 1 },
};

struct Tree(PathBuf);

impl Loader for Tree {
    type Blob = Vec<u8>;
    type Error = io::Error;

    fn request(&mut self, path: &Name<PATH_BYTES>) -> io::Result<Option<Self::Blob>> {
        let path = std::str::from_utf8(path.bytes()).map_err(io::Error::other)?;
        match fs::read(self.0.join(path)) {
            Ok(bytes) => {
                println!("  {path}: {} bytes", bytes.len());
                Ok(Some(bytes))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }
}

fn check<T, E: std::fmt::Debug>(value: Result<T, E>) -> Result<T, String> {
    value.map_err(|error| format!("{error:?}"))
}

fn number(value: &str) -> Result<u32, String> {
    value
        .strip_prefix("0x")
        .map_or_else(|| value.parse(), |hex| u32::from_str_radix(hex, 16))
        .map_err(|error| error.to_string())
}

fn data_tlv(mut payload: &[u8]) -> Result<&[u8], String> {
    let mut found = None;
    while !payload.is_empty() {
        let ([tag, lo, hi], tail) = payload.split_first_chunk().ok_or("short TLV")?;
        let (value, rest) = tail
            .split_at_checked(usize::from(u16::from_le_bytes([*lo, *hi])))
            .ok_or("short value")?;
        if *tag == 0x13 {
            let (length, bytes) = value.split_first_chunk::<2>().ok_or("short data length")?;
            if usize::from(u16::from_le_bytes(*length)) != bytes.len()
                || found.replace(bytes).is_some()
            {
                return Err("invalid or duplicate data TLV".into());
            }
        }
        payload = rest;
    }
    found.ok_or_else(|| "missing data TLV".into())
}

fn replay<B: AsRef<[u8]>>(file: &File<B>) -> Result<(), String> {
    let (wire_file, source, kind) = match file {
        File::Board {
            board_id,
            kind,
            bytes,
        } => (
            File::Board {
                board_id: *board_id,
                kind: *kind,
                bytes: bytes.as_ref(),
            },
            bytes.as_ref(),
            format!("{kind:?} board_id={board_id}"),
        ),
        File::Ini(bytes) => (
            File::Ini(bytes.as_ref()),
            bytes.as_ref(),
            String::from("INI"),
        ),
        File::Eeprom { .. } => {
            return Err("host file replay does not exercise firmware-side EEPROM".into());
        }
    };
    let mut session = Session::new(ORIGIN);
    let mut transfer = check(Transfer::new(ORIGIN, wire_file))?;
    let mut output = vec![0; MAX_DATAGRAM_BYTES];
    let mut offset = 0;
    let mut segments = 0;
    while transfer.status() == Status::Active {
        let (ticket, length) = check(transfer.prepare(&mut session, &mut output))?;
        let frame = check(Datagram::parse(&output[..length]))?;
        let bytes = data_tlv(frame.payload)?;
        let end = offset + bytes.len();
        if frame.header != ticket.header()
            || bytes.is_empty()
            || source.get(offset..end) != Some(bytes)
        {
            return Err("encoded bytes differ from selected immutable file".into());
        }
        check(transfer.publish(&mut session, ticket))?;
        check(transfer.response(
            &mut session,
            ORIGIN,
            Datagram {
                header: Header {
                    kind: Kind::Response,
                    ..ticket.header()
                },
                payload: &[2, 4, 0, 0, 0, 0, 0],
            },
        ))?;
        if usize::try_from(transfer.acknowledged_bytes()).ok() != Some(end) {
            return Err("acknowledged extent differs from actual bytes".into());
        }
        offset = end;
        segments += 1;
    }
    if transfer.status() != Status::Complete || offset != source.len() {
        return Err("incomplete selected file".into());
    }
    println!("  {kind}: {offset} bytes, {segments} exact encoded segments");
    Ok(())
}

fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [root, chip, pd, device, qmi_chip, qmi_board, tail @ ..] = args.as_slice() else {
        return Err("usage: firmware_selection_inspect FIRMWARE_ROOT IPQ5332|QCN6432 USERPD DEVICE QMI_CHIP QMI_BOARD [SUBDIR] [VARIANT]".into());
    };
    if tail.len() > 2 {
        return Err("too many firmware selector arguments".into());
    }
    let chip = match chip.as_str() {
        "IPQ5332" => Chip::Ipq5332,
        "QCN6432" => Chip::Qcn6432,
        _ => return Err("unknown chip".into()),
    };
    let profile = check(Profile::new(chip, check(u8::try_from(number(pd)?))?))?;
    let selector = Selector {
        profile,
        device,
        subdirectory: tail.first().map_or("", String::as_str),
        variant: tail.get(1).map_or("", String::as_str),
    };
    let identity = BoardIdentity {
        chip: number(qmi_chip)?,
        board: number(qmi_board)?,
    };
    let mut tree = Tree(PathBuf::from(root));
    println!("{chip:?} {device}, QMI identity {identity:?}");
    let manifest = check(selector.manifest(&mut tree))?;
    println!(
        "  firmware manifest MLO: {:?}",
        manifest.as_ref().and_then(|manifest| manifest.info.mlo())
    );
    for request in [
        profile.policy().platform().ini.then_some(Request::Ini),
        Some(Request::Regulatory(identity)),
        Some(Request::Board(identity)),
        Some(Request::Calibration {
            identity,
            eeprom: false,
        }),
    ]
    .into_iter()
    .flatten()
    {
        println!("{request:?}");
        if let Some(file) = check(selector.select(&mut tree, request))? {
            replay(&file)?;
        } else {
            println!("  optional calibration absent");
        }
    }
    println!("FIRMWARE SELECTION AND ENCODING PASS (offline)");
    Ok(())
}
