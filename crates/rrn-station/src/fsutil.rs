//! Owner-only file and directory creation and directory fsync, for files that
//! hold a ledger or a wallet.

use std::fs::File;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

/// Creates a new file at `path` that only the owner can read or write.
///
/// Fails if `path` already exists, so a caller never writes through a file or
/// symlink someone else put there.
pub fn create_private_file(path: &Path) -> io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Creates `path` and any missing parents. A leaf this call creates is
/// owner-only; a directory that already exists keeps its mode.
pub fn create_private_dir_all(path: &Path) -> io::Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// Writes `bytes` to `path` atomically through a sibling `<path>.tmp` that is
/// owner-only from the moment it exists, then fsyncs the parent directory. A
/// stale `.tmp` left by a crash is replaced, never written through.
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = create_private_file(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)?;
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => fsync_dir(parent),
        _ => fsync_dir(Path::new(".")),
    }
}

/// Narrows a directory this process's user owns to `0o700` when group or
/// others have any access. Returns whether it changed the mode.
///
/// A directory owned by another user is left alone with a warning.
pub fn tighten_dir(path: &Path) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = std::fs::metadata(path)?;
        if meta.mode() & 0o077 == 0 {
            return Ok(false);
        }
        if meta.uid() != nix::unistd::geteuid().as_raw() {
            tracing::warn!(
                dir = %path.display(),
                mode = format!("{:o}", meta.mode() & 0o777),
                owner = meta.uid(),
                "directory is readable by other users and owned by someone else; leaving it alone"
            );
            return Ok(false);
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
        Ok(true)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(false)
    }
}

/// Whether `a` and `b` are on the same filesystem (the same `st_dev`). Fails
/// where there is no `st_dev` to compare.
pub fn same_filesystem(a: &Path, b: &Path) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(std::fs::metadata(a)?.dev() == std::fs::metadata(b)?.dev())
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

/// Flushes a directory's entries to disk, which is what makes a create, rename
/// or unlink inside it survive a power loss.
pub fn fsync_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(path)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_private_file_refuses_an_existing_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        create_private_file(&path).unwrap();
        assert_eq!(
            create_private_file(&path).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
    }

    #[cfg(unix)]
    #[test]
    fn created_files_and_leaf_directories_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();

        let leaf = dir.path().join("a/b");
        create_private_dir_all(&leaf).unwrap();
        create_private_dir_all(&leaf).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&leaf), 0o700);

        let file = leaf.join("f");
        create_private_file(&file).unwrap();
        assert_eq!(mode(&file), 0o600);
        fsync_dir(&leaf).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn tighten_dir_narrows_a_wide_directory_and_reports_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let wide = dir.path().join("wide");
        std::fs::create_dir(&wide).unwrap();
        std::fs::set_permissions(&wide, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert!(
            tighten_dir(&wide).unwrap(),
            "a 0755 dir must be reported as changed"
        );
        let mode = std::fs::metadata(&wide).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        assert!(
            !tighten_dir(&wide).unwrap(),
            "an owner-only dir is left as is"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_private_atomic_replaces_a_stale_world_readable_temp_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("list.json");
        let stale = dir.path().join("list.json.tmp");
        std::fs::write(&stale, b"left by a crash").unwrap();
        std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut held = File::open(&stale).unwrap();

        write_private_atomic(&path, b"fresh").unwrap();

        let mut seen = Vec::new();
        std::io::Read::read_to_end(&mut held, &mut seen).unwrap();
        assert_eq!(
            seen, b"left by a crash",
            "the stale temp is replaced, not reused"
        );

        assert_eq!(std::fs::read(&path).unwrap(), b"fresh");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "mode was {mode:o}");
        assert!(!stale.exists());
    }
}
