// Copyright (C) 2026 Koimsurai
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under section 7 of the license: see NOTICE.

//! Service log: written to the install folder (admin-only, so it can't be swapped for a link);
//! console mode logs to stderr.

use parking_lot::Mutex;
use std::io::Write;
use std::path::Path;

struct FileLog {
    file: Mutex<std::fs::File>,
    identity: arke_core::scrub::Identity,
}

impl log::Log for FileLog {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::Level::Info
    }

    fn log(&self, record: &log::Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let msg = arke_core::scrub::scrub(&record.args().to_string(), &self.identity, false);
        let _ = writeln!(self.file.lock(), "{secs} {} {msg}", record.level());
    }

    fn flush(&self) {}
}

/// Logs to `path`, starting over once the file exceeds 1 MB.
pub(crate) fn to_file(path: &Path) {
    let big = std::fs::metadata(path).is_ok_and(|m| m.len() > 1024 * 1024);
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(!big)
        .write(true)
        .truncate(big)
        .open(path);
    if let Ok(file) = file
        && log::set_boxed_logger(Box::new(FileLog {
            file: Mutex::new(file),
            identity: arke_core::scrub::Identity::from_env(),
        }))
        .is_ok()
    {
        log::set_max_level(log::LevelFilter::Info);
    }
}
