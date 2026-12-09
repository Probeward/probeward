//! The probe's state directory. Everything in it is private to the probe's user: the directory
//! is created with mode 0700 and every file with 0600, and a directory that others can read is
//! refused, as the vault key file is on the core. On Windows the directory gets a protected
//! access list instead (see [`super::acl`]) and files inherit it.
//!
//! ```text
//! <state>/identity.json   probe id, client certificate and key, pinned core CA
//! <state>/assignment.json sensors to poll, without credentials (those stay in memory)
//! <state>/sensor-state.json opaque per-sensor state (counter baselines, SSH host keys)
//! <state>/clock.json      last estimate of the offset to the core's clock
//! <state>/update.json     the outcome of the last self-update, reported at the next connect
//! <state>/buffer/         the disk buffer
//! ```

use super::protocol::{AssignedSensor, Assignment};
use probeward_model::SensorId;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use uuid::Uuid;
use zeroize::Zeroizing;

#[cfg(windows)]
pub fn create_private_dir(dir: &Path) -> Result<(), String> {
    super::acl::private_dir(dir)
}

#[cfg(unix)]
pub fn create_private_dir(dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    let mode = std::fs::metadata(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(format!(
            "{} is accessible to other users (mode {:o}); run `chmod 700` on it",
            dir.display(),
            mode & 0o777
        ));
    }
    Ok(())
}

/// Write a file atomically (temporary file, sync, rename) with mode 0600.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Option<T>, String> {
    match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Who this probe is and whom it trusts.
#[derive(Clone, Serialize, Deserialize)]
pub struct Identity {
    pub probe_id: Uuid,
    pub probe_name: String,
    /// Client certificate, DER, base64.
    pub certificate: String,
    /// Private key, PKCS#8 DER, base64.
    pub key: String,
    /// The core's probe CA pinned at pairing, DER, base64.
    pub ca: String,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("probe_id", &self.probe_id)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ClockState {
    /// Core clock minus probe clock.
    pub offset_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateRecord {
    pub from: String,
    pub to: String,
    pub ok: bool,
    pub message: String,
    pub reported: bool,
    /// Starts of the new version that have not yet reached the core; see
    /// [`super::update::MAX_STARTS_BEFORE_ROLLBACK`].
    #[serde(default)]
    pub starts: u32,
}

pub struct StateDir {
    root: PathBuf,
}

impl StateDir {
    pub fn open(root: &Path) -> Result<StateDir, String> {
        create_private_dir(root)?;
        Ok(StateDir {
            root: root.to_owned(),
        })
    }

    pub fn buffer_dir(&self) -> PathBuf {
        self.root.join("buffer")
    }

    pub fn identity(&self) -> Result<Option<Identity>, String> {
        read_json(&self.root.join("identity.json"))
    }

    pub fn save_identity(&self, id: &Identity) -> Result<(), String> {
        let bytes = Zeroizing::new(serde_json::to_vec_pretty(id).map_err(|e| e.to_string())?);
        write_private(&self.root.join("identity.json"), &bytes)
    }

    /// The last assignment. Credentials are never on disk, so this one has none.
    pub fn assignment(&self) -> Result<Option<Assignment>, String> {
        read_json(&self.root.join("assignment.json"))
    }

    pub fn save_assignment(&self, a: &Assignment) -> Result<(), String> {
        let stripped = Assignment {
            revision: a.revision,
            sensors: a.sensors.clone(),
            concurrency: a.concurrency,
            credentials: Vec::new(),
            // Where to read a credential is not secret, and lets a restarted probe poll before
            // the core is back.
            references: a.references.clone(),
        };
        let bytes = serde_json::to_vec(&stripped).map_err(|e| e.to_string())?;
        write_private(&self.root.join("assignment.json"), &bytes)
    }

    pub fn sensor_states(&self) -> Result<HashMap<SensorId, Value>, String> {
        Ok(read_json(&self.root.join("sensor-state.json"))?.unwrap_or_default())
    }

    pub fn save_sensor_states(&self, s: &HashMap<SensorId, Value>) -> Result<(), String> {
        let bytes = serde_json::to_vec(s).map_err(|e| e.to_string())?;
        write_private(&self.root.join("sensor-state.json"), &bytes)
    }

    pub fn clock(&self) -> Result<ClockState, String> {
        Ok(read_json(&self.root.join("clock.json"))?.unwrap_or_default())
    }

    pub fn save_clock(&self, c: &ClockState) -> Result<(), String> {
        let bytes = serde_json::to_vec(c).map_err(|e| e.to_string())?;
        write_private(&self.root.join("clock.json"), &bytes)
    }

    pub fn update_record(&self) -> Result<Option<UpdateRecord>, String> {
        read_json(&self.root.join("update.json"))
    }

    pub fn save_update_record(&self, r: &UpdateRecord) -> Result<(), String> {
        let bytes = serde_json::to_vec(r).map_err(|e| e.to_string())?;
        write_private(&self.root.join("update.json"), &bytes)
    }

    /// A pairing token left by the installer, which keeps it out of the service's
    /// configuration and the registry. Removed once the probe has paired.
    pub fn pairing_token_file(&self) -> PathBuf {
        self.root.join("pairing-token")
    }

    pub fn pairing_token(&self) -> Result<Option<Zeroizing<String>>, String> {
        let p = self.pairing_token_file();
        match std::fs::read_to_string(&p) {
            Ok(t) => {
                let t = Zeroizing::new(t);
                let trimmed = t.trim();
                Ok((!trimmed.is_empty()).then(|| Zeroizing::new(trimmed.to_owned())))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", p.display())),
        }
    }
}

/// Sensors in an assignment, by id.
pub fn by_id(a: &Assignment) -> HashMap<SensorId, AssignedSensor> {
    a.sensors.iter().map(|s| (s.id, s.clone())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use probeward_model::{Credential, CredentialId};

    #[test]
    fn credentials_never_reach_the_disk() {
        let dir = tempfile::tempdir().expect("dir");
        let root = dir.path().join("state");
        let st = StateDir::open(&root).expect("open");
        let a = Assignment {
            revision: 3,
            sensors: vec![],
            concurrency: 4,
            credentials: vec![super::super::protocol::AssignedCredential {
                id: CredentialId::new(),
                credential: Credential::SnmpV2c {
                    community: "NeverOnDisk-42".into(),
                },
            }],
            references: vec![],
        };
        st.save_assignment(&a).expect("save");
        let raw = std::fs::read_to_string(root.join("assignment.json")).expect("read");
        assert!(!raw.contains("NeverOnDisk-42"));
        let back = st.assignment().expect("load").expect("some");
        assert!(back.credentials.is_empty());
        #[cfg(unix)]
        {
            let mode = std::fs::metadata(root.join("assignment.json"))
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    /// A directory made by hand inherits its parent's permissions and is refused; one the probe
    /// creates itself is protected and accepted.
    #[cfg(windows)]
    #[test]
    fn a_state_directory_open_to_others_is_refused() {
        let dir = tempfile::tempdir().expect("dir");
        let root = dir.path().join("state");
        std::fs::create_dir(&root).expect("mkdir");
        let e = StateDir::open(&root).err().expect("refused");
        assert!(e.contains("inherits"), "{e}");
        let fresh = dir.path().join("fresh");
        StateDir::open(&fresh).expect("created private");
        let sddl = super::super::acl::read(&fresh).expect("read");
        assert!(sddl.contains("D:P"), "{sddl}");
    }

    #[cfg(unix)]
    #[test]
    fn a_state_directory_open_to_others_is_refused() {
        let dir = tempfile::tempdir().expect("dir");
        let root = dir.path().join("state");
        std::fs::create_dir(&root).expect("mkdir");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let e = StateDir::open(&root).err().expect("refused");
        assert!(e.contains("chmod 700"), "{e}");
    }
}
