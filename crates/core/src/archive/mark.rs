// Copyright (C) 2026 Koimsurai
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under section 7 of the license: see NOTICE.

//! The mark Windows puts on a file that came from the internet (the `Zone.Identifier` stream):
//! what comes out of an archive with it gets one too, so a program or a document taken out of a
//! download is still asked about. As File Explorer gives it: the archive's zone, and the archive
//! as where it came from. Folders get none.
//!
//! The archive's own mark is read once for each pass over it. Without one nothing more is looked at
//! or written; with one, each file gets one more write, made before its date is set
//! ([`super::write_new_file`]), as writing the stream would change the date again.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// The zones whose files Windows asks about: the internet, and sites the user doesn't trust.
const MARKED_ZONES: [u32; 2] = [3, 4];

/// What the files out of one archive get.
pub(super) struct Mark(Option<Vec<u8>>);

/// Nothing: the archive has no mark, or the files don't go to the disk.
pub(super) static NO_MARK: Mark = Mark(None);

impl Mark {
    /// The mark for what comes out of `archive`: none unless Windows marked it as from the
    /// internet or a site that isn't trusted.
    pub(super) fn of(archive: &Path) -> Self {
        let zone = zone_of(archive).filter(|zone| MARKED_ZONES.contains(zone));
        Self(zone.map(|zone| {
            let from = archive.display();
            format!("[ZoneTransfer]\r\nZoneId={zone}\r\nReferrerUrl={from}\r\n").into_bytes()
        }))
    }

    /// Puts it on the file at `path`, which was just written. A drive that can't keep alternate
    /// data streams (FAT/exFAT) keeps none on any file: that is tolerated. Other errors fail
    /// closed so extracted files never silently lose their Mark of the Web.
    pub(super) fn put(&self, path: &Path) -> io::Result<()> {
        let Some(mark) = &self.0 else {
            return Ok(());
        };
        match fs::write(stream(path), mark) {
            Ok(()) => Ok(()),
            Err(error) if ads_unsupported(&error) => {
                log::debug!("no mark of the web on {}: {error}", path.display());
                Ok(())
            }
            Err(error) => {
                log::warn!(
                    "failed to write mark of the web on {}: {error}",
                    path.display()
                );
                Err(error)
            }
        }
    }

    /// [`Self::put`] on a file whose date is set already (one tar.exe wrote): it gets that date
    /// back. Removes `path` and returns the error if writing the mark fails on a stream-capable
    /// file system.
    #[cfg(windows)]
    pub(super) fn put_keeping_date(&self, path: &Path) -> io::Result<()> {
        if self.0.is_none() {
            return Ok(());
        }
        let modified = fs::metadata(path).and_then(|meta| meta.modified());
        if let Err(error) = self.put(path) {
            if let Err(rm_err) = fs::remove_file(path) {
                log::warn!("failed to remove unmarked {}: {rm_err}", path.display());
            }
            return Err(error);
        }
        if let (Ok(modified), Ok(file)) = (modified, fs::File::options().write(true).open(path)) {
            let _ = file.set_modified(modified);
        }
        Ok(())
    }
}

/// Whether `error` indicates a file system without alternate data stream support (e.g. FAT/exFAT)
/// rather than a path-length or permission failure.
fn ads_unsupported(error: &io::Error) -> bool {
    if cfg!(windows) {
        // ERROR_INVALID_FUNCTION (1), ERROR_NOT_SUPPORTED (50), ERROR_INVALID_PARAMETER (87),
        // ERROR_INVALID_NAME (123), ERROR_FILE_SYSTEM_LIMITATION (665). Notably excludes
        // ERROR_PATH_NOT_FOUND (3), ERROR_ACCESS_DENIED (5), and ERROR_FILENAME_EXCED_RANGE (206).
        matches!(error.raw_os_error(), Some(1 | 50 | 87 | 123 | 665))
    } else {
        true
    }
}

/// The security zone the file at `file` came from (3 is the internet), if Windows marked it. Reads
/// the disk on Windows only.
pub fn zone_of(file: &Path) -> Option<u32> {
    if !cfg!(windows) {
        return None;
    }
    let mark = fs::read(stream(file)).ok()?;
    let text = String::from_utf8_lossy(&mark);
    text.lines()
        .find_map(|line| line.trim().strip_prefix("ZoneId=")?.trim().parse().ok())
}

/// Where the mark of the file at `path` is kept. On Windows, absolute paths are converted to
/// verbatim (`\\?\`) form before appending `:Zone.Identifier` so 244–259 char paths never exceed
/// `MAX_PATH` and silently drop the stream.
pub(crate) fn stream(path: &Path) -> PathBuf {
    let base = if cfg!(windows) && path.is_absolute() {
        crate::path::verbatim(path)
    } else {
        path.to_path_buf()
    };
    let mut name = base.into_os_string();
    name.push(":Zone.Identifier");
    PathBuf::from(name)
}
