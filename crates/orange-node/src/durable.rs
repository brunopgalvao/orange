//! Files put in place so that a power cut leaves the old one or the new
//! one, never a mix or an empty one. A rename alone promises that only
//! against a crash of the process: a file system may write the rename to
//! disk before the bytes of the file it renames, so the file is synced
//! first; and it may lose the rename itself, so a caller that goes on
//! relying on the new file has the directory synced after.

use std::fs::{self, File};
use std::io;
use std::path::Path;

/// Writes `path`'s contents, a file's bytes or a directory's entries, to disk.
pub(crate) fn sync(path: &Path) -> io::Result<()> {
    #[cfg(test)]
    tests::note("sync", path);
    File::open(path)?.sync_all()
}

/// Puts the file written at `tmp` in place at `path`, whole. A power cut can
/// still undo the rename, for a caller that then only does its work again;
/// [`replace`] rules that out too.
///
/// # Errors
/// If the file cannot be synced or renamed.
pub fn place(tmp: &Path, path: &Path) -> io::Result<()> {
    sync(tmp)?;
    #[cfg(test)]
    tests::note("rename", path);
    fs::rename(tmp, path)
}

/// Replaces the file at `path`, or creates it, with `bytes`, through a
/// temporary file beside it; on return the new file is what a power cut
/// leaves.
///
/// # Errors
/// If the temporary file cannot be written, or put in place.
pub fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    place(&tmp, path)?;
    // A bare file name is in the working directory.
    let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    sync(dir.unwrap_or(Path::new(".")))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::path::PathBuf;

    thread_local! {
        /// What this thread synced and renamed, in order.
        static STEPS: RefCell<Vec<(&'static str, PathBuf)>> = const { RefCell::new(Vec::new()) };
    }

    pub(crate) fn note(step: &'static str, path: &Path) {
        STEPS.with_borrow_mut(|steps| steps.push((step, path.to_path_buf())));
    }

    /// The steps since the last call, in order.
    pub(crate) fn steps() -> Vec<(&'static str, PathBuf)> {
        STEPS.take()
    }

    #[test]
    fn a_file_is_on_disk_before_its_name_and_its_name_before_the_return() {
        let dir = orange_scratch::Scratch::dir("durable", "replace");
        let path = dir.join("file.dat");
        for bytes in [&b"old"[..], b"new"] {
            replace(&path, bytes).unwrap();
            assert_eq!(fs::read(&path).unwrap(), bytes);
            assert_eq!(
                steps(),
                [
                    ("sync", dir.join("file.tmp")),
                    ("rename", path.clone()),
                    ("sync", dir.to_path_buf()),
                ]
            );
        }
        assert!(!dir.join("file.tmp").exists());
        // Nothing is renamed where nothing was written.
        assert!(replace(&dir.join("gone/file.dat"), b"x").is_err());
        assert!(place(&dir.join("gone"), &path).is_err());
        assert_eq!(steps(), [("sync", dir.join("gone"))]);
        assert_eq!(fs::read(&path).unwrap(), b"new");
    }
}
