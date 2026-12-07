//! A log file with a size limit.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// How large a log file grows before it is rotated.
const MAX_BYTES: u64 = 4 * 1024 * 1024;

/// A file that is appended to until it is full, then renamed to `<path>.1`, replacing the last
/// one, and started again. Two files of [`MAX_BYTES`] are the most it keeps.
///
/// Each call to `write` is taken as one record, which is never split between the files.
pub struct RotatingFile {
    path: PathBuf,
    file: File,
    written: u64,
    max: u64,
}

impl RotatingFile {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::with_max(path.as_ref(), MAX_BYTES)
    }

    fn with_max(path: &Path, max: u64) -> io::Result<Self> {
        let file = append(path)?;
        Ok(Self {
            written: file.metadata()?.len(),
            path: path.to_owned(),
            file,
            max,
        })
    }

    fn is_full(&self, size: u64, record: usize) -> bool {
        size > 0 && size + record as u64 > self.max
    }

    /// The app may rename or empty the file itself, so what is at the path now decides: only a
    /// full file replaces the old one.
    fn rotate(&mut self, record: usize) -> io::Result<()> {
        self.file.flush()?;
        let size = fs::metadata(&self.path).map_or(0, |found| found.len());
        if self.is_full(size, record) {
            let mut old = self.path.clone().into_os_string();
            old.push(".1");
            if fs::rename(&self.path, old).is_err() {
                // Not through `self.file`: Windows does not truncate a file opened to append.
                OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(&self.path)?;
            }
        }
        self.file = append(&self.path)?;
        self.written = self.file.metadata()?.len();
        Ok(())
    }
}

impl Write for RotatingFile {
    fn write(&mut self, record: &[u8]) -> io::Result<usize> {
        if self.is_full(self.written, record.len()) {
            self.rotate(record.len())?;
        }
        self.file.write_all(record)?;
        self.written += record.len() as u64;
        Ok(record.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn append(path: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Log {
        directory: tempfile::TempDir,
    }

    impl Log {
        fn new() -> Self {
            Self {
                directory: tempfile::tempdir().unwrap(),
            }
        }

        fn path(&self) -> PathBuf {
            self.directory.path().join("shoes.log")
        }

        fn old(&self) -> PathBuf {
            self.directory.path().join("shoes.log.1")
        }

        fn open(&self) -> RotatingFile {
            RotatingFile::with_max(&self.path(), 10).unwrap()
        }
    }

    fn read(path: PathBuf) -> String {
        fs::read_to_string(path).unwrap_or_default()
    }

    #[test]
    fn rotates_before_a_record_that_does_not_fit() {
        let log = Log::new();
        let mut file = log.open();
        file.write_all(b"1234\n").unwrap();
        file.write_all(b"5678\n").unwrap();
        assert!(!log.old().exists());

        file.write_all(b"a\n").unwrap();
        assert_eq!(read(log.old()), "1234\n5678\n");
        assert_eq!(read(log.path()), "a\n");
    }

    #[test]
    fn keeps_only_one_old_file() {
        let log = Log::new();
        let mut file = log.open();
        for record in ["first..\n", "second.\n", "third..\n"] {
            file.write_all(record.as_bytes()).unwrap();
        }
        assert_eq!(read(log.old()), "second.\n");
        assert_eq!(read(log.path()), "third..\n");
        assert_eq!(fs::read_dir(log.directory.path()).unwrap().count(), 2);
    }

    #[test]
    fn continues_the_file_of_the_last_run() {
        let log = Log::new();
        log.open().write_all(b"first\n").unwrap();
        log.open().write_all(b"2nd\n").unwrap();
        assert_eq!(read(log.path()), "first\n2nd\n");

        log.open().write_all(b"third\n").unwrap();
        assert_eq!(read(log.old()), "first\n2nd\n");
        assert_eq!(read(log.path()), "third\n");
    }

    #[test]
    fn rotates_a_file_that_is_already_too_large() {
        let log = Log::new();
        fs::write(log.path(), "left by an older version\n").unwrap();
        log.open().write_all(b"new\n").unwrap();
        assert_eq!(read(log.old()), "left by an older version\n");
        assert_eq!(read(log.path()), "new\n");
    }

    #[test]
    fn writes_a_record_longer_than_the_limit() {
        let log = Log::new();
        let mut file = log.open();
        file.write_all(b"longer than ten\n").unwrap();
        file.write_all(b"next\n").unwrap();
        assert_eq!(read(log.old()), "longer than ten\n");
        assert_eq!(read(log.path()), "next\n");
    }

    #[test]
    fn a_file_the_app_emptied_is_not_full() {
        let log = Log::new();
        let mut file = log.open();
        file.write_all(b"12345678\n").unwrap();
        fs::write(log.path(), "").unwrap();
        file.write_all(b"next\n").unwrap();
        assert_eq!(read(log.path()), "next\n");
        assert!(!log.old().exists());
    }

    #[test]
    fn keeps_the_old_file_the_app_made() {
        let log = Log::new();
        let mut file = log.open();
        file.write_all(b"12345678\n").unwrap();
        fs::rename(log.path(), log.old()).unwrap();
        fs::write(log.path(), "").unwrap();
        file.write_all(b"next\n").unwrap();
        assert_eq!(read(log.old()), "12345678\n");
        assert_eq!(read(log.path()), "next\n");
    }

    #[test]
    fn empties_the_file_when_it_cannot_be_renamed() {
        let log = Log::new();
        fs::create_dir(log.old()).unwrap();
        let mut file = log.open();
        file.write_all(b"12345678\n").unwrap();
        file.write_all(b"next\n").unwrap();
        assert_eq!(read(log.path()), "next\n");
    }
}
