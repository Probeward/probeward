//! Probe self-update.
//!
//! **Core side.** Binaries live in a directory the operator controls (`PROBEWARD_PROBE_BINARIES_DIR`)
//! with a `manifest.json`:
//!
//! ```json
//! {"version": "0.2.0", "files": {"x86_64-unknown-linux-musl": "probeward-x86_64",
//!                                "aarch64-unknown-linux-musl": "probeward-aarch64"}}
//! ```
//!
//! The published image has such a directory built in, with the binaries of its own version, and
//! names it in the variable: a core started from it offers its probes the version it runs.
//!
//! A probe older than the manifest version, with auto-update on, is offered the file for its
//! target with its size and SHA-256.
//!
//! **Verification.** The hash travels over the mutually authenticated session, pinned to the
//! core's CA, so a file that matches it is exactly the file the core's operator placed in the
//! directory; there is no separate signing key to manage or lose. Release signatures are checked
//! by the operator when placing binaries (see `docs/probes.md`).
//!
//! **Probe side.** The file is written next to the running binary (same file system, so the
//! final rename is atomic), checked for size and hash, made executable and asked for its
//! version (`<new> version` must print the offered version). Only then is the running binary
//! copied to `<exe>.previous` and the new one renamed over it; the process then re-executes
//! itself. Any failure before the rename leaves the old binary untouched; a failure to start
//! the new one puts the previous binary back.
//!
//! **Windows.** A running `.exe` cannot be overwritten or deleted, but it can be renamed. So the
//! running binary is renamed to `<exe>.previous` and the new one renamed into its place; the
//! process then exits with [`RESTART_EXIT_CODE`] and the service manager's recovery action
//! starts the new binary (in a console the process starts it itself). A new binary that keeps
//! failing before it reaches the core is rolled back on its fourth start; see
//! [`super::agent::run`].

use super::protocol::UpdateOffer;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The exit code of a probe that installed an update and wants to be started again. On
/// Windows the service's recovery actions restart it on any non-zero exit.
pub const RESTART_EXIT_CODE: u8 = 75;

/// Starts of an updated binary that may end without reaching the core before it is rolled back.
pub const MAX_STARTS_BEFORE_ROLLBACK: u32 = 3;

/// The name the download gets next to the running binary. Windows runs only files whose name
/// ends in `.exe`.
fn download_name(version: &str) -> String {
    if cfg!(windows) {
        format!("probeward-update-{version}.exe")
    } else {
        format!(".probeward-update-{version}")
    }
}

#[derive(Debug, Deserialize)]
struct Manifest {
    version: String,
    files: HashMap<String, String>,
}

/// A file the core can offer, with the offer that describes it.
#[derive(Clone, Debug)]
pub struct Available {
    pub offer: UpdateOffer,
    pub path: PathBuf,
}

/// `a` is newer than `b`. Versions that do not parse are never "newer", so a typo in the
/// manifest cannot start an update loop.
pub fn newer(a: &str, b: &str) -> bool {
    match (semver::Version::parse(a), semver::Version::parse(b)) {
        (Ok(a), Ok(b)) => a > b,
        _ => false,
    }
}

/// Hashes of update files by path, size and modification time, so a large file is read once
/// and not on every connect.
#[derive(Default)]
pub struct HashCache(std::sync::Mutex<HashMap<PathBuf, (u64, std::time::SystemTime, String)>>);

impl HashCache {
    fn sha256(&self, path: &Path) -> Result<(String, u64), String> {
        let err = |e: std::io::Error| format!("{}: {e}", path.display());
        let meta = std::fs::metadata(path).map_err(err)?;
        let key = (meta.len(), meta.modified().map_err(err)?);
        if let Ok(c) = self.0.lock()
            && let Some((len, at, hash)) = c.get(path)
            && (*len, *at) == key
        {
            return Ok((hash.clone(), *len));
        }
        let mut f = std::fs::File::open(path).map_err(err)?;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 256 * 1024];
        let mut len = 0u64;
        loop {
            let n = std::io::Read::read(&mut f, &mut buf).map_err(err)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            len += n as u64;
        }
        let hash = data_encoding::HEXLOWER.encode(&h.finalize());
        if let Ok(mut c) = self.0.lock() {
            c.insert(path.to_owned(), (len, key.1, hash.clone()));
        }
        Ok((hash, len))
    }
}

/// What the binaries directory offers for `target`, if anything newer than `running`. Reads
/// the file the first time: call it off the async threads.
pub fn available(
    dir: &Path,
    target: &str,
    running: &str,
    cache: &HashCache,
) -> Result<Option<Available>, String> {
    let m = dir.join("manifest.json");
    let bytes = match std::fs::read(&m) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", m.display())),
    };
    let manifest: Manifest =
        serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", m.display()))?;
    if !newer(&manifest.version, running) {
        return Ok(None);
    }
    let Some(name) = manifest.files.get(target) else {
        return Ok(None);
    };
    // Only plain file names: the manifest must not point outside the directory.
    if name.contains('/') || name.contains('\\') || name.contains(':') || name.starts_with('.') {
        return Err(format!(
            "{}: file name {name:?} is not allowed",
            m.display()
        ));
    }
    let path = dir.join(name);
    let (sha256, size) = cache.sha256(&path)?;
    Ok(Some(Available {
        offer: UpdateOffer {
            version: manifest.version,
            target: target.to_owned(),
            sha256,
            size,
        },
        path,
    }))
}

/// An update being received, written next to the binary it will replace.
pub struct Download {
    pub offer: UpdateOffer,
    path: PathBuf,
    /// Open while receiving; closed before the file is run.
    file: Option<std::fs::File>,
    hash: Sha256,
    written: u64,
}

impl Download {
    pub fn start(exe: &Path, offer: UpdateOffer) -> Result<Download, String> {
        let dir = exe
            .parent()
            .ok_or_else(|| format!("{} has no directory", exe.display()))?;
        let path = dir.join(download_name(&offer.version));
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o700);
        let file = opts
            .open(&path)
            .map_err(|e| format!("cannot write the update next to {}: {e}", exe.display()))?;
        Ok(Download {
            offer,
            path,
            file: Some(file),
            hash: Sha256::new(),
            written: 0,
        })
    }

    pub fn chunk(&mut self, data: &[u8]) -> Result<(), String> {
        self.written += data.len() as u64;
        if self.written > self.offer.size {
            return Err("the update is larger than offered".into());
        }
        self.hash.update(data);
        let Some(file) = self.file.as_mut() else {
            return Err("the update is already complete".into());
        };
        file.write_all(data)
            .map_err(|e| format!("writing the update: {e}"))
    }

    /// Check size and hash and that the new binary runs; then swap it in. On error the
    /// download is removed (by `Drop`) and the running binary is untouched.
    pub async fn install(mut self, exe: &Path) -> Result<(), String> {
        if let Some(mut file) = self.file.take() {
            file.flush()
                .and_then(|()| file.sync_all())
                .map_err(|e| format!("writing the update: {e}"))?;
        }
        if self.written != self.offer.size {
            return Err(format!(
                "the update is {} bytes, {} were offered",
                self.written, self.offer.size
            ));
        }
        let got = data_encoding::HEXLOWER.encode(&self.hash.clone().finalize());
        if got != self.offer.sha256 {
            return Err(format!(
                "the update's SHA-256 is {got}, the core said {}",
                self.offer.sha256
            ));
        }
        #[cfg(unix)]
        std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        self_check(&self.path, &self.offer.version).await?;
        swap(exe, &self.path)
    }
}

impl Drop for Download {
    /// An abandoned or refused download leaves nothing behind; after a successful swap the
    /// file has been renamed away and there is nothing to remove.
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Run `<path> version` and expect it to print `version`.
pub async fn self_check(path: &Path, version: &str) -> Result<(), String> {
    let mut attempt = 0;
    let out = loop {
        let r = tokio::time::timeout(
            Duration::from_secs(15),
            tokio::process::Command::new(path)
                .arg("version")
                .kill_on_drop(true)
                .output(),
        )
        .await
        .map_err(|_| "the new binary did not answer `version` within 15 s".to_owned())?;
        match r {
            Ok(out) => break out,
            // A child forked elsewhere in this process can briefly hold the just-closed write
            // descriptor; that clears as soon as the child execs.
            Err(e) if e.raw_os_error() == Some(26) && attempt < 20 => {
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => return Err(format!("the new binary does not run here: {e}")),
        }
    };
    let text = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() || !text.split_whitespace().any(|w| w == version) {
        return Err(format!(
            "the new binary reported {:?}, expected version {version}",
            text.trim()
        ));
    }
    Ok(())
}

pub fn previous_path(exe: &Path) -> PathBuf {
    let mut p = exe.as_os_str().to_owned();
    p.push(".previous");
    PathBuf::from(p)
}

/// Keep a copy of the running binary, then rename the new one over it. The rename is atomic:
/// at every moment `exe` is either the old or the new binary.
#[cfg(not(windows))]
fn swap(exe: &Path, new: &Path) -> Result<(), String> {
    let prev = previous_path(exe);
    std::fs::copy(exe, &prev).map_err(|e| format!("cannot keep the previous binary: {e}"))?;
    std::fs::rename(new, exe).map_err(|e| format!("cannot replace {}: {e}", exe.display()))
}

/// Move the running binary aside and the new one into its place. Between the two renames
/// `exe` is missing; if the second fails, the first is undone.
#[cfg(windows)]
fn swap(exe: &Path, new: &Path) -> Result<(), String> {
    rename_in(exe, new, "the update")
}

/// Rename `exe` to `<exe>.previous`, replacing an older one, then `replacement` to `exe`.
#[cfg_attr(not(windows), allow(dead_code))]
fn rename_in(exe: &Path, replacement: &Path, what: &str) -> Result<(), String> {
    let prev = previous_path(exe);
    // An older previous binary is not running, so it can go.
    match std::fs::remove_file(&prev) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot remove {}: {e}", prev.display())),
    }
    std::fs::rename(exe, &prev).map_err(|e| format!("cannot move {} aside: {e}", exe.display()))?;
    if let Err(e) = std::fs::rename(replacement, exe) {
        let undo = std::fs::rename(&prev, exe);
        return Err(format!(
            "cannot put {what} in place of {}: {e}{}",
            exe.display(),
            match undo {
                Ok(()) => String::new(),
                Err(u) => format!("; and cannot put the running binary back: {u}"),
            }
        ));
    }
    Ok(())
}

/// Put the previous binary back after the new one failed to start.
#[cfg(not(windows))]
pub fn roll_back(exe: &Path) -> Result<(), String> {
    let prev = previous_path(exe);
    let tmp = exe.with_extension("rollback");
    std::fs::copy(&prev, &tmp)
        .and_then(|_| std::fs::rename(&tmp, exe))
        .map_err(|e| format!("cannot restore the previous binary: {e}"))
}

/// Put the previous binary back. The failed binary may be the one running, so it is renamed
/// away (to `<exe>.failed`) rather than overwritten, and the previous one is copied back so it
/// stays available for another roll back.
#[cfg(windows)]
pub fn roll_back(exe: &Path) -> Result<(), String> {
    let prev = previous_path(exe);
    let mut failed = exe.as_os_str().to_owned();
    failed.push(".failed");
    let failed = PathBuf::from(failed);
    let tmp = exe.with_extension("rollback.exe");
    std::fs::copy(&prev, &tmp).map_err(|e| format!("cannot restore the previous binary: {e}"))?;
    match std::fs::remove_file(&failed) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot remove {}: {e}", failed.display())),
    }
    std::fs::rename(exe, &failed)
        .and_then(|()| std::fs::rename(&tmp, exe))
        .map_err(|e| format!("cannot restore the previous binary: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Windows swap, on plain files: the replacement goes in, the running binary is kept
    /// as the previous one, an older previous one is replaced, and a replacement that cannot
    /// be moved in leaves the running binary where it was.
    #[test]
    fn the_rename_swap_keeps_the_running_binary_when_it_cannot_finish() {
        let dir = tempfile::tempdir().expect("dir");
        let exe = dir.path().join("probeward.exe");
        let new = dir.path().join("probeward-update-0.2.0.exe");
        std::fs::write(&exe, b"old").expect("write");
        std::fs::write(previous_path(&exe), b"older").expect("write");
        std::fs::write(&new, b"new").expect("write");
        rename_in(&exe, &new, "the update").expect("swap");
        assert_eq!(std::fs::read(&exe).expect("read"), b"new");
        assert_eq!(std::fs::read(previous_path(&exe)).expect("read"), b"old");
        assert!(!new.exists());

        let missing = dir.path().join("probeward-update-0.3.0.exe");
        let e = rename_in(&exe, &missing, "the update").expect_err("refused");
        assert!(e.contains("cannot put the update in place"), "{e}");
        assert_eq!(std::fs::read(&exe).expect("read"), b"new");
    }

    #[cfg(unix)]
    fn script(dir: &Path, name: &str, version: &str, ok: bool) -> PathBuf {
        let p = dir.join(name);
        let body = if ok {
            format!("#!/bin/sh\necho \"probeward {version}\"\n")
        } else {
            "#!/bin/sh\nexit 3\n".to_owned()
        };
        std::fs::write(&p, body).expect("write");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        p
    }

    #[cfg(unix)]
    fn offer_for(bytes: &[u8], version: &str) -> UpdateOffer {
        UpdateOffer {
            version: version.into(),
            target: "x86_64-unknown-linux-musl".into(),
            sha256: data_encoding::HEXLOWER.encode(&Sha256::digest(bytes)),
            size: bytes.len() as u64,
        }
    }

    #[cfg(unix)]
    async fn version_of(p: &Path) -> String {
        // "Text file busy" for a moment when another test forks while the script is still
        // open for writing here; `self_check` retries the same way.
        let mut attempt = 0;
        let out = loop {
            match tokio::process::Command::new(p)
                .arg("version")
                .output()
                .await
            {
                Ok(out) => break out,
                Err(e) if e.raw_os_error() == Some(26) && attempt < 40 => {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(e) => panic!("run: {e}"),
            }
        };
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_verified_update_replaces_the_binary_and_keeps_the_previous_one() {
        let dir = tempfile::tempdir().expect("dir");
        let exe = script(dir.path(), "probeward", "0.1.0", true);
        let src = script(dir.path(), "new-build", "0.2.0", true);
        let bytes = std::fs::read(&src).expect("read");
        let mut d = Download::start(&exe, offer_for(&bytes, "0.2.0")).expect("start");
        for c in bytes.chunks(7) {
            d.chunk(c).expect("chunk");
        }
        d.install(&exe).await.expect("install");
        assert_eq!(version_of(&exe).await, "probeward 0.2.0");
        assert_eq!(version_of(&previous_path(&exe)).await, "probeward 0.1.0");
        roll_back(&exe).expect("roll back");
        assert_eq!(version_of(&exe).await, "probeward 0.1.0");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_corrupt_or_broken_update_leaves_the_old_binary_in_place() {
        let dir = tempfile::tempdir().expect("dir");
        let exe = script(dir.path(), "probeward", "0.1.0", true);
        let good = std::fs::read(script(dir.path(), "good", "0.2.0", true)).expect("read");

        // Hash mismatch: one byte changed in transit.
        let mut tampered = good.clone();
        let last = tampered.len() - 2;
        tampered[last] ^= 1;
        let mut d = Download::start(&exe, offer_for(&good, "0.2.0")).expect("start");
        d.chunk(&tampered).expect("chunk");
        let e = d.install(&exe).await.expect_err("refused");
        assert!(e.contains("SHA-256"), "{e}");

        // Right hash, but the binary does not run.
        let broken = std::fs::read(script(dir.path(), "broken", "0.2.0", false)).expect("read");
        let mut d = Download::start(&exe, offer_for(&broken, "0.2.0")).expect("start");
        d.chunk(&broken).expect("chunk");
        let e = d.install(&exe).await.expect_err("refused");
        assert!(e.contains("reported"), "{e}");

        // Right hash, runs, but is another version.
        let other = std::fs::read(script(dir.path(), "other", "0.3.0", true)).expect("read");
        let mut d = Download::start(&exe, offer_for(&other, "0.2.0")).expect("start");
        d.chunk(&other).expect("chunk");
        assert!(d.install(&exe).await.is_err());

        // Larger than offered.
        let mut d = Download::start(&exe, offer_for(b"abc", "0.2.0")).expect("start");
        assert!(d.chunk(b"abcd").is_err());
        drop(d);

        assert_eq!(version_of(&exe).await, "probeward 0.1.0");
        assert!(!previous_path(&exe).exists());
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .expect("dir")
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".probeward-update")
            })
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn the_manifest_offers_only_newer_versions_for_the_right_target() {
        let dir = tempfile::tempdir().expect("dir");
        std::fs::write(dir.path().join("pw-x86"), b"binary").expect("write");
        std::fs::write(
            dir.path().join("manifest.json"),
            br#"{"version":"0.2.0","files":{"x86_64-unknown-linux-musl":"pw-x86"}}"#,
        )
        .expect("write");
        let a = available(
            dir.path(),
            "x86_64-unknown-linux-musl",
            "0.1.0",
            &HashCache::default(),
        )
        .expect("read")
        .expect("offered");
        assert_eq!(a.offer.size, 6);
        assert_eq!(a.offer.version, "0.2.0");
        assert!(
            available(
                dir.path(),
                "x86_64-unknown-linux-musl",
                "0.2.0",
                &HashCache::default()
            )
            .expect("read")
            .is_none()
        );
        assert!(
            available(
                dir.path(),
                "aarch64-unknown-linux-musl",
                "0.1.0",
                &HashCache::default()
            )
            .expect("read")
            .is_none()
        );
        std::fs::write(
            dir.path().join("manifest.json"),
            br#"{"version":"0.2.0","files":{"x86_64-unknown-linux-musl":"../etc/passwd"}}"#,
        )
        .expect("write");
        assert!(
            available(
                dir.path(),
                "x86_64-unknown-linux-musl",
                "0.1.0",
                &HashCache::default()
            )
            .is_err()
        );
        assert!(!newer("garbage", "0.1.0"));
    }
}
