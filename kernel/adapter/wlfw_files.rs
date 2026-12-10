// SPDX-License-Identifier: GPL-2.0-only
//! Actual firmware loader and zero-copy board selection for one Wave 7 child.

use core::ffi::CStr;
use kernel::prelude::*;
use wireless_ath12k::{
    firmware_boot::{Boot, Policy},
    firmware_files::{
        LoadError, Loader, Manifest, Name, PATH_BYTES, Profile, Selected, Selector, VARIANT_BYTES,
    },
    transport::BootIdentity,
};

use super::{firmware_blob::Firmware, remoteproc::UserPd, streaming::DeviceRef};

#[repr(C)]
struct Names {
    subdirectory: [u8; PATH_BYTES],
    variant: [u8; VARIANT_BYTES + 1],
    device: [u8; 64],
}

unsafe extern "C" {
    fn wireless_redox_file_names(device: *mut c_void, names: *mut Names) -> c_int;
}

fn text(bytes: &[u8]) -> Result<&str> {
    let cstr = CStr::from_bytes_until_nul(bytes).map_err(|_| EINVAL)?;
    cstr.to_str().map_err(|_| EINVAL)
}

impl Loader for DeviceRef {
    type Blob = Firmware;
    type Error = Error;

    fn request(&mut self, path: &Name<PATH_BYTES>) -> Result<Option<Firmware>> {
        let name = CStr::from_bytes_with_nul(path.terminated()).map_err(|_| EINVAL)?;
        match Firmware::request_direct(self.device(), name) {
            Ok(firmware) => Ok(Some(firmware)),
            Err(ENOENT) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

/// Original kernel allocation and a selected immutable extent.
pub(crate) type File = Selected<Firmware>;

/// All names and image evidence are tied to the original device and UserPD.
/// Acquire before assembling the group member list, then move into WLFW.
pub(crate) struct Files {
    device: DeviceRef,
    boot: BootIdentity,
    profile: Profile,
    names: Names,
    // Retain original metadata and its allocation, even though the remote
    // processor itself owns the actual Wave 7 executable firmware image.
    manifest: Option<Manifest<Firmware>>,
}

impl Files {
    pub(crate) fn acquire(firmware: &UserPd) -> Result<Self> {
        let device = firmware.device().clone();
        let mut names = Names {
            subdirectory: [0; PATH_BYTES],
            variant: [0; VARIANT_BYTES + 1],
            device: [0; 64],
        };
        // SAFETY: retained original device and exclusive, initialized output.
        kernel::error::to_result(unsafe {
            wireless_redox_file_names(device.raw().cast(), &mut names)
        })?;
        let mut files = Self {
            device,
            boot: firmware.boot(),
            profile: firmware.profile(),
            names,
            manifest: None,
        };
        files.manifest = files
            .selector()?
            .manifest(&mut files.device.clone())
            .map_err(|error| match error {
                LoadError::Loader(error) => error,
                _ => EINVAL,
            })?;
        Ok(files)
    }

    pub(crate) fn mlo(&self) -> Option<bool> {
        self.manifest
            .as_ref()
            .and_then(|manifest| manifest.info.mlo())
    }

    pub(super) fn boot(&self) -> BootIdentity {
        self.boot
    }

    pub(super) fn device(&self) -> &DeviceRef {
        &self.device
    }

    pub(super) fn policy(&self) -> Policy {
        self.profile.policy()
    }

    fn selector(&self) -> Result<Selector<'_>> {
        Ok(Selector {
            profile: self.profile,
            subdirectory: text(&self.names.subdirectory)?,
            variant: text(&self.names.variant)?,
            device: text(&self.names.device)?,
        })
    }

    /// Select only the file for the current accepted boot phase, retaining
    /// the original loader allocation through acknowledged transfer.
    pub(super) fn prepare(
        &self,
        boot: &mut Boot<File>,
    ) -> core::result::Result<(), LoadError<Error>> {
        if boot.identity().boot != self.boot {
            return Err(LoadError::Loader(EINVAL));
        }
        self.selector()
            .map_err(LoadError::Loader)?
            .prepare(&mut self.device.clone(), boot)
    }
}
