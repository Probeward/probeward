//! A log file that rotates by size: `probe.log`, then `probe.log.1` up to `probe.log.<keep>`,
//! oldest dropped. A Windows service has no journal to write to; the service manager records
//! starts, stops and crashes in the System event log, and this file has the rest.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub const DEFAULT_MAX_BYTES: u64 = 10 << 20;
pub const DEFAULT_KEEP: usize = 5;

struct Inner {
    path: PathBuf,
    file: Option<File>,
    written: u64,
    max_bytes: u64,
    keep: usize,
}

impl Inner {
    fn rotated(&self, n: usize) -> PathBuf {
        let mut p = self.path.as_os_str().to_owned();
        p.push(format!(".{n}"));
        PathBuf::from(p)
    }

    fn rotate(&mut self) {
        self.file = None;
        let _ = std::fs::remove_file(self.rotated(self.keep));
        for n in (1..self.keep).rev() {
            let _ = std::fs::rename(self.rotated(n), self.rotated(n + 1));
        }
        let _ = std::fs::rename(&self.path, self.rotated(1));
        self.written = 0;
    }

    fn open(&mut self) -> std::io::Result<&mut File> {
        if self.file.is_none() {
            let f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?;
            self.written = f.metadata().map(|m| m.len()).unwrap_or(0);
            self.file = Some(f);
        }
        self.file
            .as_mut()
            .ok_or_else(|| std::io::Error::other("the log file is not open"))
    }
}

/// A shared, size-rotated log file.
#[derive(Clone)]
pub struct RotatingFile(Arc<Mutex<Inner>>);

impl RotatingFile {
    /// Open (creating the directory) `dir/name`.
    pub fn open(dir: &Path, name: &str, max_bytes: u64, keep: usize) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let mut inner = Inner {
            path: dir.join(name),
            file: None,
            written: 0,
            max_bytes: max_bytes.max(1024),
            keep: keep.max(1),
        };
        inner.open()?;
        Ok(RotatingFile(Arc::new(Mutex::new(inner))))
    }
}

/// One writer handed out per log event; the lock makes lines whole.
pub struct Writer(Arc<Mutex<Inner>>);

impl Write for Writer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if g.written > 0 && g.written + buf.len() as u64 > g.max_bytes {
            g.rotate();
        }
        let f = g.open()?;
        f.write_all(buf)?;
        g.written += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        match g.file.as_mut() {
            Some(f) => f.flush(),
            None => Ok(()),
        }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for RotatingFile {
    type Writer = Writer;
    fn make_writer(&'a self) -> Writer {
        Writer(self.0.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::fmt::MakeWriter;

    #[test]
    fn the_file_rotates_by_size_and_keeps_a_fixed_number() {
        let dir = tempfile::tempdir().expect("dir");
        let log = RotatingFile::open(dir.path(), "probe.log", 1024, 2).expect("open");
        let line = vec![b'x'; 300];
        for _ in 0..20 {
            log.make_writer().write_all(&line).expect("write");
        }
        let names: Vec<String> = {
            let mut v: Vec<String> = std::fs::read_dir(dir.path())
                .expect("dir")
                .filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            v.sort();
            v
        };
        assert_eq!(names, ["probe.log", "probe.log.1", "probe.log.2"]);
        for n in &names {
            let len = std::fs::metadata(dir.path().join(n)).expect("meta").len();
            assert!(len <= 1024, "{n} is {len} bytes");
        }
    }
}
