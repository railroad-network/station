//! Owner-only, atomic file writes for the wallet and the recovery package.

use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

/// Writes `bytes` to `path` atomically, through a sibling `<path>.tmp` that is
/// owner-only (`0o600` on Unix) from the moment it exists.
///
/// The temp file is created with `create_new`, so a stale `.tmp` from a crash
/// (whatever its mode) is removed first rather than written through. `rename`
/// is atomic within a filesystem, so a crash never leaves a half-written file
/// at `path`.
pub(crate) fn write_private_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = tmp_path(path);
    write_private(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

/// `path` with a `.tmp` suffix appended.
fn tmp_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".tmp");
    PathBuf::from(s)
}

/// Creates `path` owner-only, writes `bytes` and fsyncs, removing a stale file
/// at `path` first.
fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}
