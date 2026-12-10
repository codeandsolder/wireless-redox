// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Wire formats and selection: ath12k/{core.c,core.h,fw.c,fw.h,hw.h,qmi.c,wifi7/hw.c},
// backports-7.2 and Wave 7 patches.
//! Checked, allocation-free firmware container parsing and Wave 7 file naming.

use core::{
    fmt::{self, Write},
    ops::Range,
};

use crate::{
    ce_hw::Chip,
    firmware_boot::{Calibration, M3Loader, MemoryMode, Policy},
    qmi_download::BoardKind,
    qmi_target::DEFAULT_BOARD_ID,
    qrtr::Instance,
};

const BOARD_MAGIC: &[u8] = b"QCA-ATH12K-BOARD\0";
const FIRMWARE_MAGIC: &[u8] = b"QCOM-ATH12K-FW\0";

/// Maximum board, regulatory or calibration bytes transferred by either Wave 7 chip.
pub const BOARD_BYTES: usize = 256 * 1024;
/// Reference driver board-name buffer extent, including the terminating NUL.
pub const NAME_BYTES: usize = 200;
/// Reference firmware path buffer extent, including the terminating NUL.
pub const PATH_BYTES: usize = 100;
/// Maximum calibration variant length, excluding the terminating NUL.
pub const VARIANT_BYTES: usize = 31;

/// Invalid container framing, ambiguous selection or unsupported platform data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Incorrect container identifier, including the required terminating NUL.
    Magic,
    /// Incomplete header, element payload or alignment padding.
    Truncated,
    /// Length or offset is not representable.
    Extent,
    /// More than one distinct payload claims the same selected name or image.
    Ambiguous,
    /// A selected record contains no data.
    Empty,
    /// A path or name exceeds the corresponding reference buffer or is invalid.
    Name,
    /// Unsupported chip and child processor combination.
    Profile,
}

#[derive(Clone, Debug)]
struct Element {
    id: u32,
    range: Range<usize>,
}

/// Cursor over aligned little-endian 32-bit type/length records.
/// Offsets are relative to the original immutable file.
struct Elements<'a> {
    bytes: &'a [u8],
    offset: usize,
    end: usize,
}

impl<'a> Elements<'a> {
    fn container(bytes: &'a [u8], magic: &[u8]) -> Result<Self, Error> {
        if !bytes.starts_with(magic) {
            return Err(Error::Magic);
        }
        let offset = magic.len().next_multiple_of(4);
        if offset > bytes.len() {
            return Err(Error::Truncated);
        }
        Ok(Self {
            bytes,
            offset,
            end: bytes.len(),
        })
    }

    const fn nested(&self, range: Range<usize>) -> Self {
        Self {
            bytes: self.bytes,
            offset: range.start,
            end: range.end,
        }
    }

    fn next(&mut self) -> Result<Option<Element>, Error> {
        if self.offset == self.end {
            return Ok(None);
        }
        let bytes = self.bytes.get(self.offset..self.end).ok_or(Error::Extent)?;
        let (header, tail) = bytes.split_first_chunk::<8>().ok_or(Error::Truncated)?;
        let (words, _) = header.as_chunks::<4>();
        let id = u32::from_le_bytes(words[0]);
        let length = usize::try_from(u32::from_le_bytes(words[1])).map_err(|_| Error::Extent)?;
        let padded = length.checked_next_multiple_of(4).ok_or(Error::Extent)?;
        if padded > tail.len() {
            return Err(Error::Truncated);
        }
        let start = self.offset + 8;
        self.offset = start + padded;
        Ok(Some(Element {
            id,
            range: start..start + length,
        }))
    }
}

/// Board-data container namespace; both contain name (0) and data (1) elements.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Namespace {
    /// Board data, including binary or ELF BDF.
    Board = 0,
    /// Regulatory database.
    Regulatory = 1,
}

/// Exact or profile-default name selected from the API-2 container.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Match {
    /// Full chip/board identity and optional variant.
    Exact,
    /// Reference driver default name for this namespace.
    Default,
}

/// Selected immutable byte extent and its matching priority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Selection {
    /// Offset and length excluding IE headers and padding.
    pub range: Range<usize>,
    /// Which of the two supported names matched.
    pub matched: Match,
}

fn remember(
    bytes: &[u8],
    slot: &mut Option<Range<usize>>,
    range: Range<usize>,
) -> Result<(), Error> {
    if range.is_empty() {
        return Err(Error::Empty);
    }
    if let Some(old) = slot {
        if bytes[old.clone()] != bytes[range] {
            return Err(Error::Ambiguous);
        }
    } else {
        *slot = Some(range);
    }
    Ok(())
}

/// Search the entire board container, preferring exact to default matches.
///
/// Multiple name IEs may alias one data IE; a subsequent data IE starts a
/// fresh association. Unknown IEs are skipped using their padded extent.
/// Unlike the reference parser, malformed tails and conflicting matches
/// are rejected rather than silently selecting an arbitrary payload.
///
/// # Errors
/// Invalid magic, malformed framing, empty matched data or ambiguous names.
pub fn select_board(
    bytes: &[u8],
    namespace: Namespace,
    exact: &[u8],
    default: &[u8],
) -> Result<Option<Selection>, Error> {
    let mut outer = Elements::container(bytes, BOARD_MAGIC)?;
    let mut exact_range = None;
    let mut default_range = None;
    while let Some(element) = outer.next()? {
        if element.id != namespace as u32 {
            continue;
        }
        let mut inner = outer.nested(element.range);
        let mut exact_name = false;
        let mut default_name = false;
        while let Some(element) = inner.next()? {
            match element.id {
                0 => {
                    let name = &bytes[element.range];
                    exact_name |= name == exact;
                    default_name |= name == default;
                }
                1 => {
                    if exact_name {
                        remember(bytes, &mut exact_range, element.range.clone())?;
                    }
                    if default_name {
                        remember(bytes, &mut default_range, element.range)?;
                    }
                    exact_name = false;
                    default_name = false;
                }
                _ => (),
            }
        }
    }
    Ok(exact_range
        .map(|range| Selection {
            range,
            matched: Match::Exact,
        })
        .or_else(|| {
            default_range.map(|range| Selection {
                range,
                matched: Match::Default,
            })
        }))
}

/// Feature bits and image extents from a validated API-2 firmware container.
/// Remoteproc-loaded Wave 7 images remain owned by the kernel remoteproc.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FirmwareInfo {
    /// Build timestamp, if a correctly sized timestamp IE was present.
    pub timestamp: Option<u32>,
    /// Whether a firmware feature IE was present; bit 0 is multi-QRTR ID,
    /// bit 1 is MLO. Absence differs from an explicit zero bitmap.
    pub features: Option<u8>,
    /// AMSS image bytes.
    pub amss: Option<Range<usize>>,
    /// M3 image bytes.
    pub m3: Option<Range<usize>>,
    /// Dual-MAC AMSS image bytes.
    pub dualmac: Option<Range<usize>>,
    /// Auxiliary microcontroller image bytes.
    pub auxiliary: Option<Range<usize>>,
}

impl FirmwareInfo {
    /// Parse all aligned records; repeated feature IEs contribute their union.
    ///
    /// # Errors
    /// Invalid framing, empty images or conflicting duplicate image data.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let mut elements = Elements::container(bytes, FIRMWARE_MAGIC)?;
        let mut info = Self::default();
        while let Some(element) = elements.next()? {
            let payload = &bytes[element.range.clone()];
            match element.id {
                0 => {
                    if let Ok(word) = <[u8; 4]>::try_from(payload) {
                        info.timestamp = Some(u32::from_le_bytes(word));
                    }
                }
                1 => {
                    info.features = Some(
                        info.features.unwrap_or(0) | (payload.first().copied().unwrap_or(0) & 3),
                    );
                }
                2 => remember(bytes, &mut info.amss, element.range)?,
                3 => remember(bytes, &mut info.m3, element.range)?,
                4 => remember(bytes, &mut info.dualmac, element.range)?,
                5 => remember(bytes, &mut info.auxiliary, element.range)?,
                _ => (),
            }
        }
        Ok(info)
    }

    /// Image feature evidence for the group capability barrier.
    #[must_use = "distinguish absent feature information from explicit lack of MLO"]
    pub const fn mlo(&self) -> Option<bool> {
        match self.features {
            Some(bits) => Some(bits & 2 != 0),
            None => None,
        }
    }
}

/// A checked fixed-size, NUL-terminated name or path, without truncation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Name<const N: usize> {
    bytes: [u8; N],
    length: usize,
}

impl<const N: usize> Name<N> {
    fn format(args: fmt::Arguments<'_>) -> Result<Self, Error> {
        let mut name = Self {
            bytes: [0; N],
            length: 0,
        };
        name.write_fmt(args).map_err(|_| Error::Name)?;
        Ok(name)
    }

    /// Name without its NUL terminator, for container matching.
    #[must_use = "match the exact bytes stored in the container"]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }

    /// Name including its single terminating NUL, for the firmware loader.
    #[must_use = "pass the complete terminated name to the loader"]
    pub fn terminated(&self) -> &[u8] {
        &self.bytes[..=self.length]
    }
}

impl<const N: usize> Write for Name<N> {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        let end = self.length.checked_add(value.len()).ok_or(fmt::Error)?;
        if end >= N || value.as_bytes().contains(&0) {
            return Err(fmt::Error);
        }
        self.bytes[self.length..end].copy_from_slice(value.as_bytes());
        self.length = end;
        Ok(())
    }
}

/// Exact firmware selection policy for a physical Wave 7 child.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Profile {
    chip: Chip,
    userpd: u8,
}

impl Profile {
    /// Construct from the same chip and child number used for QRTR discovery.
    /// # Errors
    /// Unsupported chip/child combination.
    pub const fn new(chip: Chip, userpd: u8) -> Result<Self, Error> {
        match Instance::wave7(chip, userpd) {
            Ok(_) => Ok(Self { chip, userpd }),
            Err(_) => Err(Error::Profile),
        }
    }

    /// Physical firmware policy from the reference hardware table.
    #[must_use = "use the actual selected chip's boot policy"]
    pub const fn policy(self) -> Policy {
        Policy {
            chip: self.chip,
            calibration: Calibration::Optional,
            memory: MemoryMode::Fixed,
            auxiliary: false,
            m3: M3Loader::Remoteproc,
        }
    }

    /// Resolve the per-chip directory, excluding the common ath12k prefix.
    #[must_use = "use the selected hardware revision's directory"]
    pub const fn directory(self) -> &'static str {
        match self.chip {
            Chip::Ipq5332 => "IPQ5332/hw1.0",
            Chip::Qcn6432 => "QCN6432/hw1.0",
        }
    }

    /// Resolve the selected loader path. The DT firmware-name subdirectory
    /// applies to non-board filenames only, as in the reference driver.
    ///
    /// # Errors
    /// Empty or oversized filename, invalid NUL or overlong combined path.
    pub fn path(self, subdirectory: &str, file: &str) -> Result<Name<PATH_BYTES>, Error> {
        if file.is_empty() {
            return Err(Error::Name);
        }
        if subdirectory.is_empty() || file.starts_with("board") {
            Name::format(format_args!("ath12k/{}/{file}", self.directory()))
        } else {
            Name::format(format_args!(
                "ath12k/{}/{subdirectory}/{file}",
                self.directory()
            ))
        }
    }

    /// Per-device calibration filename, before the hardware-profile default.
    /// # Errors
    /// Invalid or overlong name.
    pub fn device_calibration(device: &str) -> Result<Name<64>, Error> {
        if device.is_empty() {
            return Err(Error::Name);
        }
        Name::format(format_args!("cal-ahb-{device}.bin"))
    }

    /// Default calibration filename. Hybrid numbering uses `UserPD` minus one,
    /// not WSI or link index; both buses use the name "ahb".
    /// # Errors
    /// Name is not representable.
    pub fn default_calibration(self) -> Result<Name<64>, Error> {
        match self.chip {
            Chip::Ipq5332 => Name::format(format_args!("caldata.bin")),
            Chip::Qcn6432 => Name::format(format_args!("caldata_{}.bin", self.userpd - 1)),
        }
    }
}

/// Board-selection identity from the correlated target capability reply.
/// Wire identifiers use the reference signed-decimal formatting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoardIdentity {
    /// QMI chip identifier (zero if omitted by firmware).
    pub chip: u32,
    /// QMI board identifier (255 if omitted by firmware).
    pub board: u32,
}

impl BoardIdentity {
    /// Exact AHB/hybrid board-data name, including the DT variant if present.
    /// # Errors
    /// Invalid or overlong variant.
    pub fn exact(self, variant: &str) -> Result<Name<NAME_BYTES>, Error> {
        if variant.len() > VARIANT_BYTES {
            return Err(Error::Name);
        }
        let chip = i32::from_ne_bytes(self.chip.to_ne_bytes());
        let board = i32::from_ne_bytes(self.board.to_ne_bytes());
        if variant.is_empty() {
            Name::format(format_args!(
                "bus=ahb,qmi-chip-id={chip},qmi-board-id={board}"
            ))
        } else {
            Name::format(format_args!(
                "bus=ahb,qmi-chip-id={chip},qmi-board-id={board},variant={variant}"
            ))
        }
    }

    /// Reference default for AHB/hybrid board and regulatory selection.
    /// Both use the same chip and board ID 255 (not the PCI bus-only key).
    /// # Errors
    /// Name is not representable.
    pub fn default_name(self) -> Result<Name<NAME_BYTES>, Error> {
        Self {
            board: DEFAULT_BOARD_ID,
            ..self
        }
        .exact("")
    }
}

/// Reference discriminator for a selected BDF's actual first four bytes.
#[must_use = "advertise ELF only for a file with ELF magic"]
pub fn board_kind(bytes: &[u8]) -> BoardKind {
    if bytes.starts_with(b"\x7fELF") {
        BoardKind::Elf
    } else {
        BoardKind::Binary
    }
}

/// Immutable firmware loader. Absence is distinct from an I/O or allocation
/// failure, so an unavailable optional file cannot conceal a broken loader.
pub trait Loader {
    /// Original retained firmware allocation.
    type Blob: AsRef<[u8]>;
    /// Loader-specific failure details.
    type Error;

    /// Request the exact native-selected path.
    /// # Errors
    /// Return the original I/O or allocation error. Only absence is Ok(None).
    fn request(&mut self, path: &Name<PATH_BYTES>) -> Result<Option<Self::Blob>, Self::Error>;
}

/// The actual source selected by the native loader, not a reconstruction
/// from the target ID or the contents of a subsequently reopened file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArtifactSource {
    /// Platform INI file.
    Ini,
    /// Selected record inside the board container.
    Container {
        /// Board or regulatory namespace.
        namespace: Namespace,
        /// Actual matched name priority.
        matched: Match,
    },
    /// Selected standalone board or regulatory file.
    Standalone(Namespace),
    /// Per-device calibration filename.
    DeviceCalibration,
    /// Hardware profile's default calibration filename.
    DefaultCalibration,
}

/// Retain an original firmware allocation and its validated selected extent.
#[derive(Debug)]
pub struct Selected<B> {
    blob: B,
    range: Range<usize>,
    source: ArtifactSource,
}

impl<B: AsRef<[u8]>> Selected<B> {
    fn new(blob: B, range: Range<usize>, source: ArtifactSource) -> Result<Self, Error> {
        if range.is_empty() {
            return Err(Error::Empty);
        }
        if blob.as_ref().get(range.clone()).is_none() {
            return Err(Error::Extent);
        }
        Ok(Self {
            blob,
            range,
            source,
        })
    }

    fn whole(blob: B, source: ArtifactSource) -> Result<Self, Error> {
        let length = blob.as_ref().len();
        Self::new(blob, 0..length, source)
    }

    /// Source provenance from the original immutable selection.
    #[must_use = "do not infer the selected source from the requested name"]
    pub const fn source(&self) -> ArtifactSource {
        self.source
    }

    fn bounded(self) -> Result<Self, Error> {
        if self.range.len() > BOARD_BYTES {
            return Err(Error::Extent);
        }
        Ok(self)
    }
}

impl<B: AsRef<[u8]>> AsRef<[u8]> for Selected<B> {
    fn as_ref(&self) -> &[u8] {
        &self.blob.as_ref()[self.range.clone()]
    }
}

/// A selected file for the currently accepted boot phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request {
    /// Pre-memory INI transfer.
    Ini,
    /// Regulatory database for the current target.
    Regulatory(BoardIdentity),
    /// Board data for the current target.
    Board(BoardIdentity),
    /// Calibration for the current target, or firmware-side EEPROM.
    Calibration {
        /// Accepted target identity.
        identity: BoardIdentity,
        /// Firmware requests EEPROM rather than host data.
        eeprom: bool,
    },
}

/// Native file selection failure, preserving the original cause.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoadError<E> {
    /// The original firmware loader failed.
    Loader(E),
    /// A supplied firmware container or name was malformed.
    Format(Error),
    /// A required vendor file is absent.
    Missing(Request),
    /// Boot rejected the file or phase transition.
    Boot(crate::firmware_boot::Error),
}

impl<E> From<Error> for LoadError<E> {
    fn from(error: Error) -> Self {
        Self::Format(error)
    }
}

impl<E> From<crate::firmware_boot::Error> for LoadError<E> {
    fn from(error: crate::firmware_boot::Error) -> Self {
        Self::Boot(error)
    }
}

/// Result of a native selection operation using the original loader's error.
pub type LoadResult<L, T> = Result<T, LoadError<<L as Loader>::Error>>;

/// Original immutable API-2 image and its validated metadata.
#[derive(Debug)]
pub struct Manifest<B> {
    /// Original retained loader allocation.
    pub blob: B,
    /// Feature bits and image extents in that allocation.
    pub info: FirmwareInfo,
}

/// Selected native WLFW transfer retaining the immutable source allocation.
pub type Download<B> = crate::qmi_download::File<Selected<B>>;

/// Exact native file-selection policy, borrowing only stable device strings.
#[derive(Clone, Copy, Debug)]
pub struct Selector<'a> {
    /// Physical chip and child processor profile.
    pub profile: Profile,
    /// Optional DT firmware-name subdirectory.
    pub subdirectory: &'a str,
    /// Optional DT board calibration variant.
    pub variant: &'a str,
    /// Original Linux device name.
    pub device: &'a str,
}

impl Selector<'_> {
    fn request<L: Loader>(
        self,
        loader: &mut L,
        file: &str,
    ) -> Result<Option<L::Blob>, LoadError<L::Error>> {
        let path = self.profile.path(self.subdirectory, file)?;
        loader.request(&path).map_err(LoadError::Loader)
    }

    /// Retain the original optional firmware-2.bin and its parsed metadata.
    /// # Errors
    /// Loader failures and corrupt present manifests are not treated as absence.
    pub fn manifest<L: Loader>(self, loader: &mut L) -> LoadResult<L, Option<Manifest<L::Blob>>> {
        let Some(blob) = self.request(loader, "firmware-2.bin")? else {
            return Ok(None);
        };
        let info = FirmwareInfo::parse(blob.as_ref())?;
        Ok(Some(Manifest { blob, info }))
    }

    fn board<L: Loader>(
        self,
        loader: &mut L,
        identity: BoardIdentity,
        namespace: Namespace,
    ) -> Result<Option<Selected<L::Blob>>, LoadError<L::Error>> {
        if let Some(blob) = self.request(loader, "board-2.bin")? {
            let exact = identity.exact(self.variant)?;
            let default = identity.default_name()?;
            if let Some(selection) =
                select_board(blob.as_ref(), namespace, exact.bytes(), default.bytes())?
            {
                return Ok(Some(
                    Selected::new(
                        blob,
                        selection.range,
                        ArtifactSource::Container {
                            namespace,
                            matched: selection.matched,
                        },
                    )?
                    .bounded()?,
                ));
            }
        }
        // The vendor's standalone file is a supported native format,
        // not an alternative transfer implementation.
        let name = match namespace {
            Namespace::Board => "board.bin",
            Namespace::Regulatory => "regdb.bin",
        };
        self.request(loader, name)?
            .map(|blob| {
                Selected::whole(blob, ArtifactSource::Standalone(namespace))
                    .and_then(Selected::bounded)
                    .map_err(LoadError::Format)
            })
            .transpose()
    }

    fn calibration<L: Loader>(
        self,
        loader: &mut L,
    ) -> Result<Option<Selected<L::Blob>>, LoadError<L::Error>> {
        let device = Profile::device_calibration(self.device)?;
        let name = core::str::from_utf8(device.bytes()).map_err(|_| Error::Name)?;
        let selected = if let Some(blob) = self.request(loader, name)? {
            Some((blob, ArtifactSource::DeviceCalibration))
        } else {
            let default = self.profile.default_calibration()?;
            let name = core::str::from_utf8(default.bytes()).map_err(|_| Error::Name)?;
            self.request(loader, name)?
                .map(|blob| (blob, ArtifactSource::DefaultCalibration))
        };
        selected
            .map(|(blob, source)| {
                Selected::whole(blob, source)
                    .and_then(Selected::bounded)
                    .map_err(LoadError::Format)
            })
            .transpose()
    }

    /// Load the exact immutable file, or return None for absent optional calibration.
    ///
    /// # Errors
    /// Required files must exist; malformed containers and loader failures stop
    /// selection instead of falling through to a different calibration file.
    pub fn select<L: Loader>(
        self,
        loader: &mut L,
        request: Request,
    ) -> LoadResult<L, Option<Download<L::Blob>>> {
        use crate::qmi_download::File;
        let board_id = |identity: BoardIdentity| i32::from_ne_bytes(identity.board.to_ne_bytes());
        let file = match request {
            Request::Ini => {
                let blob = self
                    .request(loader, "fw_ini_cfg.bin")?
                    .ok_or(LoadError::Missing(request))?;
                File::Ini(Selected::whole(blob, ArtifactSource::Ini)?)
            }
            Request::Regulatory(identity) => File::Board {
                board_id: board_id(identity),
                kind: BoardKind::Regdb,
                bytes: self
                    .board(loader, identity, Namespace::Regulatory)?
                    .ok_or(LoadError::Missing(request))?,
            },
            Request::Board(identity) => {
                let bytes = self
                    .board(loader, identity, Namespace::Board)?
                    .ok_or(LoadError::Missing(request))?;
                File::Board {
                    board_id: board_id(identity),
                    kind: board_kind(bytes.as_ref()),
                    bytes,
                }
            }
            Request::Calibration {
                identity,
                eeprom: true,
            } => File::Eeprom {
                board_id: board_id(identity),
            },
            Request::Calibration {
                identity,
                eeprom: false,
            } => {
                let Some(bytes) = self.calibration(loader)? else {
                    return Ok(None);
                };
                File::Board {
                    board_id: board_id(identity),
                    kind: BoardKind::Calibration,
                    bytes,
                }
            }
        };
        Ok(Some(file))
    }

    /// Select and start the original boot's current file transfer.
    /// Missing optional calibration advances the actual native boot state.
    ///
    /// # Errors
    /// Requires the selected physical policy, current file phase and accepted
    /// target identity. Loader, parser and command failures retain their cause.
    pub fn prepare<L: Loader>(
        self,
        loader: &mut L,
        boot: &mut crate::firmware_boot::Boot<Selected<L::Blob>>,
    ) -> Result<(), LoadError<L::Error>> {
        use crate::firmware_boot::{Error as BootError, Phase};
        if boot.policy() != self.profile.policy() {
            return Err(Error::Profile.into());
        }
        let identity = || boot.board_identity().ok_or(BootError::MissingTarget);
        let request = match boot.phase() {
            Phase::Ini => Request::Ini,
            Phase::Regdb => Request::Regulatory(identity()?),
            Phase::Board => Request::Board(identity()?),
            Phase::Calibration => Request::Calibration {
                identity: identity()?,
                eeprom: boot.reads_eeprom(),
            },
            phase => return Err(BootError::WrongPhase(phase).into()),
        };
        if let Some(file) = self.select(loader, request)? {
            boot.start_file(file)?;
        } else {
            boot.skip_calibration()?;
        }
        Ok(())
    }
}
