//! SSH host keys of the hosts a Warden works on.
//!
//! When the core gives a host's recorded fingerprint (`SessionHost::host_key`), that is the key
//! the host must present. Otherwise the first key a host presents to this Warden is pinned in
//! `host-keys.json` in the state directory, per device, and enforced from then on. A changed key
//! fails the call before any credential is sent (the SSH client checks it during the handshake)
//! and is reported as an event.

use crate::probe::state::write_private;
use probeward_model::DeviceId;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const FILE_NAME: &str = "host-keys.json";

/// The key a host must present, if one is known: the core's record wins over the local pin.
pub fn expected_key(recorded: Option<&str>, pinned: Option<&str>) -> Option<String> {
    recorded.or(pinned).map(str::to_owned)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyCheck {
    /// The host presented the expected key.
    Matches,
    /// Nothing was known; this key is now pinned.
    Pin(String),
    /// The host presented another key than the one expected.
    Changed { expected: String, seen: String },
}

/// Compare what a host presented with what was expected.
pub fn check(expected: Option<&str>, seen: &str) -> KeyCheck {
    match expected {
        None => KeyCheck::Pin(seen.to_owned()),
        Some(e) if e == seen => KeyCheck::Matches,
        Some(e) => KeyCheck::Changed {
            expected: e.to_owned(),
            seen: seen.to_owned(),
        },
    }
}

/// The pins on disk, one file for all devices.
pub struct HostKeyPins {
    path: PathBuf,
    lock: Mutex<()>,
}

impl HostKeyPins {
    pub fn new(state_dir: &Path) -> HostKeyPins {
        HostKeyPins {
            path: state_dir.join(FILE_NAME),
            lock: Mutex::new(()),
        }
    }

    fn read(&self) -> Result<BTreeMap<String, String>, String> {
        match std::fs::read(&self.path) {
            Ok(b) => {
                serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", self.path.display()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(e) => Err(format!("{}: {e}", self.path.display())),
        }
    }

    pub fn get(&self, device: DeviceId) -> Result<Option<String>, String> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        Ok(self.read()?.remove(&device.to_string()))
    }

    /// Pin `fingerprint` for `device` unless a key is pinned already; the pinned one is kept and
    /// returned, so two calls that race cannot replace each other's pin.
    pub fn pin(&self, device: DeviceId, fingerprint: &str) -> Result<String, String> {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut all = self.read()?;
        if let Some(existing) = all.get(&device.to_string()) {
            return Ok(existing.clone());
        }
        all.insert(device.to_string(), fingerprint.to_owned());
        let bytes = serde_json::to_vec_pretty(&all).map_err(|e| e.to_string())?;
        write_private(&self.path, &bytes)?;
        Ok(fingerprint.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_core_record_wins_and_otherwise_the_pin() {
        assert_eq!(
            expected_key(Some("SHA256:a"), Some("SHA256:b")).as_deref(),
            Some("SHA256:a")
        );
        assert_eq!(
            expected_key(None, Some("SHA256:b")).as_deref(),
            Some("SHA256:b")
        );
        assert_eq!(expected_key(None, None), None);
    }

    #[test]
    fn a_first_key_is_pinned_and_a_different_one_is_a_change() {
        assert_eq!(check(None, "SHA256:a"), KeyCheck::Pin("SHA256:a".into()));
        assert_eq!(check(Some("SHA256:a"), "SHA256:a"), KeyCheck::Matches);
        assert_eq!(
            check(Some("SHA256:a"), "SHA256:b"),
            KeyCheck::Changed {
                expected: "SHA256:a".into(),
                seen: "SHA256:b".into()
            }
        );
    }

    #[test]
    fn pins_are_kept_per_device_privately_and_never_replaced() {
        let dir = tempfile::tempdir().expect("dir");
        let pins = HostKeyPins::new(dir.path());
        let (a, b) = (DeviceId::new(), DeviceId::new());
        assert_eq!(pins.get(a).expect("read"), None);
        assert_eq!(pins.pin(a, "SHA256:one").expect("pin"), "SHA256:one");
        assert_eq!(pins.pin(a, "SHA256:two").expect("pin"), "SHA256:one");
        assert_eq!(pins.get(a).expect("read").as_deref(), Some("SHA256:one"));
        assert_eq!(pins.get(b).expect("read"), None);
        let again = HostKeyPins::new(dir.path());
        assert_eq!(again.get(a).expect("read").as_deref(), Some("SHA256:one"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join(FILE_NAME))
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
