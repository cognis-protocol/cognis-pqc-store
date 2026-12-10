// SPDX-License-Identifier: Apache-2.0
//! Atomic, fail-closed output: a temporary file in the destination directory,
//! fsync, mode 0600 (Unix), rename. Dropped without `commit` -> the temporary
//! file is deleted and the destination is untouched.

use crate::error::{Error, Result};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub(crate) fn abspath(p: &Path) -> Result<PathBuf> {
    Ok(std::path::absolute(p)?)
}

/// Windows counterpart of mode 0600: a protected DACL with one entry, full
/// access for the file owner (`OW`); nothing is inherited from the parent
/// directory. The only `unsafe` in the crate: two Win32 calls.
#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) fn restrict_to_owner(p: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        SetFileSecurityW, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    let wide = |s: &std::ffi::OsStr| s.encode_wide().chain(Some(0)).collect::<Vec<u16>>();
    let sddl = wide(std::ffi::OsStr::new("D:P(A;;FA;;;OW)"));
    let path = wide(p.as_os_str());
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: both strings are NUL-terminated UTF-16 buffers that outlive the
    // block; `sd` is allocated by the system and released with LocalFree.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut())
            == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let ok = SetFileSecurityW(path.as_ptr(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd) != 0;
        let err = std::io::Error::last_os_error();
        LocalFree(sd);
        if ok {
            Ok(())
        } else {
            Err(err)
        }
    }
}

pub(crate) struct AtomicOut {
    tmp: PathBuf,
    dest: PathBuf,
    file: Option<File>,
}

impl AtomicOut {
    /// `prefix` e.g. `.cognis-pqc-`. Refuses an existing destination unless
    /// `overwrite` (PolicyError, as files.py:38).
    pub(crate) fn create(dest: &Path, prefix: &str, overwrite: bool) -> Result<Self> {
        let dest = abspath(dest)?;
        if dest.exists() && !overwrite {
            return Err(Error::policy(format!(
                "refusing to overwrite an existing file: {}",
                dest.display()
            )));
        }
        let dir = dest.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
        // files.py: os.makedirs(parent, exist_ok=True)
        std::fs::create_dir_all(&dir)?;
        let mut last_err = None;
        for _ in 0..16 {
            let mut rnd = [0u8; 8];
            aws_lc_rs::rand::fill(&mut rnd).map_err(|_| Error::policy("random generator failed"))?;
            let name: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
            let tmp = dir.join(format!("{prefix}{name}.tmp"));
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&tmp) {
                Ok(file) => {
                    // Built first so that Drop deletes the file if the DACL fails.
                    let out = AtomicOut { tmp, dest, file: Some(file) };
                    // Owner-only DACL before any byte is written (Windows 0600).
                    #[cfg(windows)]
                    restrict_to_owner(&out.tmp)?;
                    return Ok(out);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last_err = Some(e),
                Err(e) => return Err(e.into()),
            }
        }
        Err(last_err.map(Error::from).unwrap_or_else(|| Error::Io("could not create a temporary file".into())))
    }

    pub(crate) fn write_all(&mut self, data: &[u8]) -> Result<()> {
        match self.file.as_mut() {
            Some(f) => Ok(f.write_all(data)?),
            None => Err(Error::Io("output already closed".into())),
        }
    }

    pub(crate) fn commit(mut self) -> Result<()> {
        if let Some(f) = self.file.take() {
            f.sync_all()?;
            drop(f);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&self.tmp, &self.dest)?;
        #[cfg(unix)]
        if let Some(dir) = self.dest.parent() {
            if let Ok(d) = File::open(dir) {
                let _ = d.sync_all();
            }
        }
        self.tmp = PathBuf::new();
        Ok(())
    }
}

impl Drop for AtomicOut {
    fn drop(&mut self) {
        self.file.take();
        if !self.tmp.as_os_str().is_empty() {
            let _ = std::fs::remove_file(&self.tmp);
        }
    }
}
