//! Credential vault with envelope encryption.
//!
//! Each credential is serialised and encrypted with its own random 256-bit data key using
//! XChaCha20-Poly1305. The data key is encrypted ("wrapped") with the master key. The master key
//! lives in a file outside PostgreSQL; the database only stores its id and a key-check value.
//!
//! Associated data binds every ciphertext to its credential id (and the wrapped key also to the
//! master key id), so swapping ciphertexts between rows makes decryption fail instead of handing
//! the poller the wrong secret.
//!
//! Nothing in this module puts plaintext or key material in an error message or `Debug` output.

use crate::error::{Error, Result};
use chacha20poly1305::aead::{Aead, Generate, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use probeward_model::{Credential, CredentialId, CredentialReference, Timestamp, UserId};
use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgPool};
use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
/// First byte of every stored blob, so the format can change later without guessing.
const FORMAT_V1: u8 = 1;
const CHECK_PLAINTEXT: &[u8] = b"probeward vault key check";

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error(
        "vault key file {path} is missing, but this database holds credentials encrypted under key \
         {key_id}; restore the original key file (it is part of every backup) or point \
         PROBEWARD_VAULT_KEY_FILE at it"
    )]
    KeyFileMissing { path: PathBuf, key_id: String },
    #[error(
        "vault key file {path} is readable by group or others (mode {mode:o}); run `chmod 600` on it"
    )]
    KeyFilePermissions { path: PathBuf, mode: u32 },
    #[error("vault key file {path} is not a valid key: {reason}")]
    KeyFileInvalid { path: PathBuf, reason: &'static str },
    #[error("vault key file {path}: {source}")]
    KeyFileIo {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "vault key file {path} does not match this database: the credentials were encrypted under \
         key {expected_key_id}, the file holds key {found_key_id}. Start with the key file that \
         belongs to this database"
    )]
    WrongKey {
        path: PathBuf,
        expected_key_id: String,
        found_key_id: String,
    },
    #[error(
        "the vault key check value in this database does not verify under key {key_id}; the key file \
         or the vault_keys table has been altered"
    )]
    KeyCheckFailed { key_id: String },
    #[error(
        "credential {id} failed to decrypt: it was altered, moved between rows, or encrypted under \
         another key"
    )]
    Tampered { id: CredentialId },
    #[error("credential {id} is encrypted under key {key_id}, which is not the active vault key")]
    ForeignKey { id: CredentialId, key_id: String },
    #[error(
        "the probe certificate authority's key failed to decrypt: it was altered or encrypted under \
         another vault key"
    )]
    ProbeCaTampered,
    #[error("encryption failed")]
    Encrypt,
}

/// The vault master key. Zeroed on drop; `Debug` shows only its id.
pub struct MasterKey {
    key: Zeroizing<[u8; KEY_LEN]>,
    id: String,
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MasterKey(id={}, <redacted>)", self.id)
    }
}

impl MasterKey {
    /// A fresh random key.
    pub fn generate() -> MasterKey {
        let mut k = Key::generate();
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        bytes.copy_from_slice(k.as_slice());
        k.as_mut_slice().zeroize();
        MasterKey::from_bytes(bytes)
    }

    fn from_bytes(key: Zeroizing<[u8; KEY_LEN]>) -> MasterKey {
        let mut h = Sha256::new();
        h.update(b"probeward vault key id v1\0");
        h.update(key.as_slice());
        let digest = h.finalize();
        let id = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
        MasterKey { key, id }
    }

    /// Short public identifier derived from the key (a truncated hash). Safe to log.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Read a key file: exactly 32 raw bytes, not readable by group or others.
    pub fn load(path: &Path) -> Result<MasterKey, VaultError> {
        let io = |source| VaultError::KeyFileIo {
            path: path.to_owned(),
            source,
        };
        let mut file = std::fs::File::open(path).map_err(io)?;
        check_permissions(path, &file)?;
        let mut buf = Zeroizing::new(Vec::with_capacity(KEY_LEN + 1));
        (&mut file)
            .take(KEY_LEN as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(io)?;
        if buf.len() != KEY_LEN {
            return Err(VaultError::KeyFileInvalid {
                path: path.to_owned(),
                reason: "it must contain exactly 32 bytes",
            });
        }
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        key.copy_from_slice(&buf);
        Ok(MasterKey::from_bytes(key))
    }

    /// Write this key to a new file with mode 0600. Fails if the file already exists, so an
    /// existing key is never overwritten. A missing directory is created, readable by the owner
    /// only, so the default `./data/vault.key` works in a fresh working directory.
    pub fn write_new(&self, path: &Path) -> Result<(), VaultError> {
        let io = |source| VaultError::KeyFileIo {
            path: path.to_owned(),
            source,
        };
        if let Some(dir) = path
            .parent()
            .filter(|d| !d.as_os_str().is_empty() && !d.exists())
        {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(dir).map_err(io)?;
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path).map_err(io)?;
        file.write_all(self.key.as_slice()).map_err(io)?;
        file.sync_all().map_err(io)?;
        Ok(())
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        let mut key = Key::from(*self.key);
        let cipher = XChaCha20Poly1305::new(&key);
        key.as_mut_slice().zeroize();
        cipher
    }
}

#[cfg(unix)]
fn check_permissions(path: &Path, file: &std::fs::File) -> Result<(), VaultError> {
    use std::os::unix::fs::PermissionsExt;
    let meta = file.metadata().map_err(|source| VaultError::KeyFileIo {
        path: path.to_owned(),
        source,
    })?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(VaultError::KeyFilePermissions {
            path: path.to_owned(),
            mode,
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_permissions(_path: &Path, _file: &std::fs::File) -> Result<(), VaultError> {
    Ok(())
}

fn seal(cipher: &XChaCha20Poly1305, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, VaultError> {
    let nonce = XNonce::generate();
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VaultError::Encrypt)?;
    let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
    out.push(FORMAT_V1);
    out.extend_from_slice(nonce.as_slice());
    out.extend_from_slice(&ct);
    Ok(out)
}

/// `None` on any failure: wrong format, wrong key, altered bytes or wrong associated data.
fn open(cipher: &XChaCha20Poly1305, blob: &[u8], aad: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if blob.len() < 1 + NONCE_LEN || blob[0] != FORMAT_V1 {
        return None;
    }
    let nonce = XNonce::try_from(&blob[1..1 + NONCE_LEN]).ok()?;
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &blob[1 + NONCE_LEN..],
                aad,
            },
        )
        .ok()
        .map(Zeroizing::new)
}

fn check_aad(key_id: &str) -> Vec<u8> {
    format!("probeward/vault-check/v1/{key_id}").into_bytes()
}
fn data_aad(id: CredentialId) -> Vec<u8> {
    format!("probeward/credential/v1/{id}").into_bytes()
}
fn wrap_aad(id: CredentialId, key_id: &str) -> Vec<u8> {
    format!("probeward/data-key/v1/{id}/{key_id}").into_bytes()
}
fn parse_reference(v: serde_json::Value) -> Result<CredentialReference> {
    serde_json::from_value(v)
        .map_err(|e| Error::Invalid(format!("a stored credential reference does not read: {e}")))
}

const PROBE_CA_AAD: &[u8] = b"probeward/probe-ca-key/v1";
fn probe_ca_wrap_aad(key_id: &str) -> Vec<u8> {
    format!("probeward/probe-ca-data-key/v1/{key_id}").into_bytes()
}

/// What may be shown about a credential: never its value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialMeta {
    pub id: CredentialId,
    pub name: String,
    pub kind: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    /// Node settings, sensor parameters, notification destinations and active discovery jobs
    /// that refer to this credential.
    pub in_use: i64,
    /// An administrator allows handing it to a Warden for a maintenance session. Only SSH
    /// credentials with this flag are ever released.
    pub warden_release: bool,
    /// `vault` when the value is held here, otherwise the external store it is read from.
    pub source: String,
    /// Where the value is read from, for a credential kept in an external store.
    pub reference: Option<CredentialReference>,
    /// When the core last read it from the external store.
    pub resolved_at: Option<Timestamp>,
}

/// A credential as the vault holds it: the value itself, or where to read it.
pub enum Stored {
    Held(Credential),
    Reference(CredentialReference),
}

impl fmt::Debug for Stored {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Stored::Held(c) => write!(f, "Held({c:?})"),
            Stored::Reference(r) => write!(f, "Reference({r:?})"),
        }
    }
}

/// A new value for a credential.
#[derive(Clone, Copy, Debug)]
pub enum NewValue<'a> {
    Held(&'a Credential),
    Reference(&'a CredentialReference),
}

impl NewValue<'_> {
    pub fn kind(&self) -> &str {
        match self {
            NewValue::Held(c) => c.kind(),
            NewValue::Reference(r) => &r.kind,
        }
    }

    fn source(&self) -> &'static str {
        match self {
            NewValue::Held(_) => "vault",
            NewValue::Reference(r) => r.store.as_str(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RotationReport {
    pub credentials_rewrapped: u64,
    /// 1 when the probe certificate authority's key was re-wrapped too.
    pub probe_ca_rewrapped: u64,
}

/// cert_der, key_id, wrapped_key, ciphertext of the `probe_ca` row.
type CaRow = (Vec<u8>, String, Vec<u8>, Vec<u8>);

/// The probe certificate authority: its certificate and private key, both DER. The key is
/// zeroised when this is dropped and never shown by `Debug`.
pub struct ProbeCa {
    pub cert_der: Vec<u8>,
    pub key_der: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for ProbeCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProbeCa").finish_non_exhaustive()
    }
}

#[derive(FromRow)]
struct StoredRow {
    key_id: Option<String>,
    wrapped_key: Option<Vec<u8>>,
    ciphertext: Option<Vec<u8>>,
    reference: Option<serde_json::Value>,
}

#[derive(FromRow)]
struct SealedRow {
    key_id: String,
    wrapped_key: Vec<u8>,
    ciphertext: Vec<u8>,
}

/// References to credentials from anywhere in the schema, one row per reference.
const REFS_CTE: &str = "refs AS (
    SELECT value::uuid AS id FROM probes, jsonb_each_text(settings)
        WHERE key LIKE '%credential%' AND value ~ '^[0-9a-fA-F-]{36}$'
    UNION ALL SELECT value::uuid FROM groups, jsonb_each_text(settings)
        WHERE key LIKE '%credential%' AND value ~ '^[0-9a-fA-F-]{36}$'
    UNION ALL SELECT value::uuid FROM devices, jsonb_each_text(settings)
        WHERE key LIKE '%credential%' AND value ~ '^[0-9a-fA-F-]{36}$'
    UNION ALL SELECT value::uuid FROM sensors, jsonb_each_text(settings)
        WHERE key LIKE '%credential%' AND value ~ '^[0-9a-fA-F-]{36}$'
    UNION ALL SELECT value::uuid FROM sensors, jsonb_each_text(CASE jsonb_typeof(params)
            WHEN 'object' THEN params ELSE '{}'::jsonb END)
        WHERE key LIKE '%credential%' AND value ~ '^[0-9a-fA-F-]{36}$'
    UNION ALL SELECT credential_id FROM notification_destinations WHERE credential_id IS NOT NULL
    UNION ALL SELECT unnest(credential_ids) FROM discovery_jobs WHERE status IN ('queued', 'running')
    UNION ALL SELECT (value->>'credential_id')::uuid FROM settings
        WHERE key = 'smtp' AND value->>'credential_id' ~ '^[0-9a-fA-F-]{36}$'
)";

/// The open vault. Holds the master key in memory for the life of the process.
pub struct Vault {
    pool: PgPool,
    key: MasterKey,
    key_path: PathBuf,
}

impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault")
            .field("key", &self.key)
            .field("key_path", &self.key_path)
            .finish()
    }
}

impl Vault {
    /// Open the vault with the key file at `key_path`.
    ///
    /// - Fresh database and no key file: a new key is generated and written with mode 0600.
    /// - Database already has a key: the file must exist and hold that key, or this fails with
    ///   a message saying which key is expected. It never creates a replacement key in that case.
    pub async fn open(pool: PgPool, key_path: &Path, now: Timestamp) -> Result<Vault> {
        let active: Option<(String, Vec<u8>)> =
            sqlx::query_as("SELECT key_id, check_value FROM vault_keys WHERE active")
                .fetch_optional(&pool)
                .await?;
        let key = if key_path.exists() {
            MasterKey::load(key_path)?
        } else if let Some((key_id, _)) = &active {
            return Err(VaultError::KeyFileMissing {
                path: key_path.to_owned(),
                key_id: key_id.clone(),
            }
            .into());
        } else {
            let k = MasterKey::generate();
            k.write_new(key_path)?;
            tracing::info!(key_id = k.id(), path = %key_path.display(), "created vault master key");
            k
        };
        match active {
            Some((key_id, check)) => {
                if key_id != key.id {
                    return Err(VaultError::WrongKey {
                        path: key_path.to_owned(),
                        expected_key_id: key_id,
                        found_key_id: key.id.clone(),
                    }
                    .into());
                }
                if open(&key.cipher(), &check, &check_aad(&key.id))
                    .as_deref()
                    .map(Vec::as_slice)
                    != Some(CHECK_PLAINTEXT)
                {
                    return Err(VaultError::KeyCheckFailed { key_id }.into());
                }
            }
            None => {
                let check = seal(&key.cipher(), CHECK_PLAINTEXT, &check_aad(&key.id))?;
                sqlx::query(
                    "INSERT INTO vault_keys (key_id, check_value, active, created_at)
                     VALUES ($1, $2, true, $3)",
                )
                .bind(&key.id)
                .bind(check)
                .bind(now)
                .execute(&pool)
                .await?;
            }
        }
        Ok(Vault {
            pool,
            key,
            key_path: key_path.to_owned(),
        })
    }

    /// Id of the master key in use.
    pub fn key_id(&self) -> &str {
        self.key.id()
    }

    fn seal_credential(
        &self,
        id: CredentialId,
        credential: &Credential,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let plaintext =
            Zeroizing::new(serde_json::to_vec(credential).map_err(|_| VaultError::Encrypt)?);
        let mut data_key = Key::generate();
        let ciphertext = seal(
            &XChaCha20Poly1305::new(&data_key),
            &plaintext,
            &data_aad(id),
        );
        let wrapped = seal(
            &self.key.cipher(),
            data_key.as_slice(),
            &wrap_aad(id, &self.key.id),
        );
        data_key.as_mut_slice().zeroize();
        Ok((wrapped?, ciphertext?))
    }

    fn open_credential(&self, id: CredentialId, row: &SealedRow) -> Result<Credential> {
        if row.key_id != self.key.id {
            return Err(VaultError::ForeignKey {
                id,
                key_id: row.key_id.clone(),
            }
            .into());
        }
        let data_key = open(
            &self.key.cipher(),
            &row.wrapped_key,
            &wrap_aad(id, &self.key.id),
        )
        .filter(|k| k.len() == KEY_LEN)
        .ok_or(VaultError::Tampered { id })?;
        let cipher = XChaCha20Poly1305::new_from_slice(&data_key)
            .map_err(|_| VaultError::Tampered { id })?;
        let plaintext =
            open(&cipher, &row.ciphertext, &data_aad(id)).ok_or(VaultError::Tampered { id })?;
        // The serde error could quote part of the plaintext, so it is dropped.
        serde_json::from_slice(&plaintext).map_err(|_| VaultError::Tampered { id }.into())
    }

    /// Store a new credential. Names are unique ignoring case.
    pub async fn create(
        &self,
        name: &str,
        credential: &Credential,
        now: Timestamp,
    ) -> Result<CredentialMeta> {
        self.create_value(name, NewValue::Held(credential), now)
            .await
    }

    /// Store a new credential that is a reference to an external store. The caller has checked
    /// the reference ([`CredentialReference::problems`]).
    pub async fn create_reference(
        &self,
        name: &str,
        reference: &CredentialReference,
        now: Timestamp,
    ) -> Result<CredentialMeta> {
        self.create_value(name, NewValue::Reference(reference), now)
            .await
    }

    /// Store a new credential, held or referred to.
    pub async fn create_value(
        &self,
        name: &str,
        value: NewValue<'_>,
        now: Timestamp,
    ) -> Result<CredentialMeta> {
        let id = CredentialId::new();
        let (key_id, wrapped, ciphertext, reference) = self.columns(id, value)?;
        sqlx::query(
            "INSERT INTO credentials (id, name, kind, purpose, key_id, wrapped_key, ciphertext,
                                      source, reference, created_at, updated_at)
             VALUES ($1, $2, $3, 'general', $4, $5, $6, $7, $8, $9, $9)",
        )
        .bind(id.0)
        .bind(name)
        .bind(value.kind())
        .bind(key_id)
        .bind(wrapped)
        .bind(ciphertext)
        .bind(value.source())
        .bind(reference)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|e| {
            crate::error::on_unique(e, || format!("a credential named {name:?} already exists"))
        })?;
        self.meta(id).await
    }

    /// The columns that hold a value: the sealed value, or the reference in the clear.
    #[allow(clippy::type_complexity)]
    fn columns(
        &self,
        id: CredentialId,
        value: NewValue<'_>,
    ) -> Result<(
        Option<String>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<serde_json::Value>,
    )> {
        Ok(match value {
            NewValue::Held(c) => {
                let (w, ct) = self.seal_credential(id, c)?;
                (Some(self.key.id.clone()), Some(w), Some(ct), None)
            }
            NewValue::Reference(r) => (
                None,
                None,
                None,
                Some(serde_json::to_value(r).map_err(|e| Error::Invalid(e.to_string()))?),
            ),
        })
    }

    /// Rename and/or replace the value. A new value gets a new data key.
    pub async fn update(
        &self,
        id: CredentialId,
        name: Option<&str>,
        credential: Option<&Credential>,
        now: Timestamp,
    ) -> Result<CredentialMeta> {
        self.update_value(id, name, credential.map(NewValue::Held), now)
            .await
    }

    /// Rename and/or replace the value, which may turn a held credential into a reference or
    /// back. Replacing a held value with a reference removes the sealed value.
    pub async fn update_value(
        &self,
        id: CredentialId,
        name: Option<&str>,
        value: Option<NewValue<'_>>,
        now: Timestamp,
    ) -> Result<CredentialMeta> {
        let cols = value.map(|v| self.columns(id, v)).transpose()?;
        let replace = cols.is_some();
        let (key_id, wrapped, ciphertext, reference) = cols.unwrap_or((None, None, None, None));
        let n = sqlx::query(
            "UPDATE credentials SET name = coalesce($2, name), kind = coalesce($3, kind),
                    key_id = CASE WHEN $8 THEN $4 ELSE key_id END,
                    wrapped_key = CASE WHEN $8 THEN $5 ELSE wrapped_key END,
                    ciphertext = CASE WHEN $8 THEN $6 ELSE ciphertext END,
                    source = coalesce($9, source),
                    reference = CASE WHEN $8 THEN $7 ELSE reference END,
                    resolved_at = CASE WHEN $8 THEN NULL ELSE resolved_at END,
                    updated_at = $10
             WHERE id = $1 AND purpose = 'general'",
        )
        .bind(id.0)
        .bind(name)
        .bind(value.as_ref().map(NewValue::kind))
        .bind(key_id)
        .bind(wrapped)
        .bind(ciphertext)
        .bind(reference)
        .bind(replace)
        .bind(value.as_ref().map(NewValue::source))
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(|e| {
            crate::error::on_unique(e, || {
                format!(
                    "a credential named {:?} already exists",
                    name.unwrap_or_default()
                )
            })
        })?
        .rows_affected();
        if n == 0 {
            return Err(Error::not_found("credential", id));
        }
        self.meta(id).await
    }

    /// Delete a credential nothing refers to any more.
    pub async fn delete(&self, id: CredentialId) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let in_use: i64 = sqlx::query_scalar(&format!(
            "WITH {REFS_CTE} SELECT count(*) FROM refs WHERE id = $1"
        ))
        .bind(id.0)
        .fetch_one(&mut *tx)
        .await?;
        if in_use > 0 {
            return Err(Error::InUse {
                id: id.to_string(),
                count: in_use,
            });
        }
        let n = sqlx::query("DELETE FROM credentials WHERE id = $1 AND purpose = 'general'")
            .bind(id.0)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if n == 0 {
            return Err(Error::not_found("credential", id));
        }
        tx.commit().await?;
        Ok(())
    }

    /// Metadata of all operator-visible credentials, by name. Never the values.
    pub async fn list(&self) -> Result<Vec<CredentialMeta>> {
        self.metas(None).await
    }

    pub async fn meta(&self, id: CredentialId) -> Result<CredentialMeta> {
        self.metas(Some(id))
            .await?
            .pop()
            .ok_or_else(|| Error::not_found("credential", id))
    }

    async fn metas(&self, id: Option<CredentialId>) -> Result<Vec<CredentialMeta>> {
        #[derive(FromRow)]
        struct MetaRow {
            id: Uuid,
            name: String,
            kind: String,
            created_at: Timestamp,
            updated_at: Timestamp,
            in_use: i64,
            warden_release: bool,
            source: String,
            reference: Option<serde_json::Value>,
            resolved_at: Option<Timestamp>,
        }
        let rows: Vec<MetaRow> = sqlx::query_as(&format!(
            "WITH {REFS_CTE}
             SELECT c.id, c.name, c.kind, c.created_at, c.updated_at,
                    (SELECT count(*) FROM refs r WHERE r.id = c.id) AS in_use, c.warden_release,
                    c.source, c.reference, c.resolved_at
             FROM credentials c
             WHERE c.purpose = 'general' AND ($1::uuid IS NULL OR c.id = $1)
             ORDER BY lower(c.name), c.id"
        ))
        .bind(id.map(|i| i.0))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|r| {
                let reference = r.reference.map(parse_reference).transpose()?;
                Ok(CredentialMeta {
                    id: CredentialId(r.id),
                    name: r.name,
                    kind: r.kind,
                    created_at: r.created_at,
                    updated_at: r.updated_at,
                    in_use: r.in_use,
                    warden_release: r.warden_release,
                    source: r.source,
                    reference,
                    resolved_at: r.resolved_at,
                })
            })
            .collect()
    }

    /// Allow or stop handing a credential to a Warden. A credential that is not an SSH kind is
    /// never released whatever this says; the flag can still be set so that changing the value
    /// to an SSH kind later does not silently start releasing it.
    pub async fn set_warden_release(
        &self,
        id: CredentialId,
        release: bool,
        now: Timestamp,
    ) -> Result<CredentialMeta> {
        let n = sqlx::query(
            "UPDATE credentials SET warden_release = $2, updated_at = $3
             WHERE id = $1 AND purpose = 'general'",
        )
        .bind(id.0)
        .bind(release)
        .bind(now)
        .execute(&self.pool)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(Error::not_found("credential", id));
        }
        self.meta(id).await
    }

    /// Decrypt a credential held here. A credential kept in an external store is refused:
    /// resolving it is the server's job, so callers that may meet one use [`Vault::load`].
    pub async fn reveal(&self, id: CredentialId) -> Result<Credential> {
        match self.load(id).await? {
            Stored::Held(c) => Ok(c),
            Stored::Reference(_) => Err(Error::Invalid(format!(
                "credential {id} is kept in an external store"
            ))),
        }
    }

    /// The credential as held: decrypted when it is held here, the reference when it is kept
    /// in an external store. This is the only way a value leaves the vault; callers pass it
    /// straight to the poller or the notification sender and never log or return it.
    pub async fn load(&self, id: CredentialId) -> Result<Stored> {
        let row = sqlx::query_as::<_, StoredRow>(
            "SELECT key_id, wrapped_key, ciphertext, reference FROM credentials
             WHERE id = $1 AND purpose = 'general'",
        )
        .bind(id.0)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| Error::not_found("credential", id))?;
        match row {
            StoredRow {
                reference: Some(r), ..
            } => Ok(Stored::Reference(parse_reference(r)?)),
            StoredRow {
                key_id: Some(key_id),
                wrapped_key: Some(wrapped_key),
                ciphertext: Some(ciphertext),
                ..
            } => Ok(Stored::Held(self.open_credential(
                id,
                &SealedRow {
                    key_id,
                    wrapped_key,
                    ciphertext,
                },
            )?)),
            _ => Err(VaultError::Tampered { id }.into()),
        }
    }

    /// Note that the core has just read a credential from its external store. Only the time is
    /// written; the value never is.
    pub async fn mark_resolved(&self, id: CredentialId, at: Timestamp) -> Result<()> {
        sqlx::query(
            "UPDATE credentials SET resolved_at = $2
             WHERE id = $1 AND reference IS NOT NULL AND (resolved_at IS NULL OR resolved_at < $2)",
        )
        .bind(id.0)
        .bind(at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Store the sign-in provider's client secret. It is kept apart from the credentials
    /// operators choose from and is never listed. The caller removes the one it replaces with
    /// [`Vault::remove_oidc_secret`] in the transaction that stops referring to it.
    pub async fn add_oidc_secret(&self, secret: &str, now: Timestamp) -> Result<CredentialId> {
        let id = CredentialId::new();
        let (wrapped, ciphertext) = self.seal_credential(
            id,
            &Credential::Secret {
                value: secret.to_owned(),
            },
        )?;
        sqlx::query(
            "INSERT INTO credentials (id, name, kind, purpose, key_id, wrapped_key, ciphertext,
                                      created_at, updated_at)
             VALUES ($1, $2, 'secret', 'oidc', $3, $4, $5, $6, $6)",
        )
        .bind(id.0)
        .bind(format!("oidc:{id}"))
        .bind(&self.key.id)
        .bind(wrapped)
        .bind(ciphertext)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(id)
    }

    /// Remove a client secret on the caller's connection. Deleting a credential touches
    /// `users` (its TOTP reference), so a caller holding the users lock must do it itself:
    /// from another connection it would wait for that lock forever.
    pub async fn remove_oidc_secret(conn: &mut sqlx::PgConnection, id: CredentialId) -> Result<()> {
        sqlx::query("DELETE FROM credentials WHERE id = $1 AND purpose = 'oidc'")
            .bind(id.0)
            .execute(conn)
            .await?;
        Ok(())
    }

    pub async fn reveal_oidc_secret(&self, id: CredentialId) -> Result<Zeroizing<String>> {
        let row = sqlx::query_as::<_, SealedRow>(
            "SELECT key_id, wrapped_key, ciphertext FROM credentials WHERE id = $1 AND purpose = 'oidc'",
        )
        .bind(id.0)
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| Error::not_found("credential", id))?;
        match self.open_credential(id, &row)? {
            Credential::Secret { value } => Ok(Zeroizing::new(value)),
            _ => Err(VaultError::Tampered { id }.into()),
        }
    }

    /// The address ranges each credential may be used on, for those that have any.
    pub async fn targets(&self) -> Result<Vec<(CredentialId, Vec<ipnetwork::IpNetwork>)>> {
        let rows: Vec<(Uuid, Vec<ipnetwork::IpNetwork>)> =
            sqlx::query_as("SELECT credential_id, ranges FROM credential_targets")
                .fetch_all(&self.pool)
                .await?;
        Ok(rows
            .into_iter()
            .map(|(id, r)| (CredentialId(id), r))
            .collect())
    }

    /// Set the address ranges a credential may be used on; `None` removes the limit.
    pub async fn set_targets(
        &self,
        id: CredentialId,
        ranges: Option<&[ipnetwork::IpNetwork]>,
    ) -> Result<()> {
        match ranges {
            Some(r) => {
                sqlx::query(
                    "INSERT INTO credential_targets (credential_id, ranges) VALUES ($1, $2)
                     ON CONFLICT (credential_id) DO UPDATE SET ranges = EXCLUDED.ranges",
                )
                .bind(id.0)
                .bind(r)
                .execute(&self.pool)
                .await
                .map_err(|e| {
                    crate::error::on_foreign_key(Error::Database(e), || {
                        format!("there is no credential {id}")
                    })
                })?;
            }
            None => {
                sqlx::query("DELETE FROM credential_targets WHERE credential_id = $1")
                    .bind(id.0)
                    .execute(&self.pool)
                    .await?;
            }
        }
        Ok(())
    }

    /// Enrol (or replace) a user's TOTP secret. Two-factor login stays off until
    /// `Users::set_totp_enabled` is called after the user proves they have the secret.
    pub async fn set_totp_secret(
        &self,
        user: UserId,
        secret: &str,
        now: Timestamp,
    ) -> Result<CredentialId> {
        let id = CredentialId::new();
        let (wrapped, ciphertext) = self.seal_credential(
            id,
            &Credential::Secret {
                value: secret.to_owned(),
            },
        )?;
        let mut tx = self.pool.begin().await?;
        let previous: Option<Option<Uuid>> =
            sqlx::query_scalar("SELECT totp_credential_id FROM users WHERE id = $1 FOR UPDATE")
                .bind(user.0)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(previous) = previous else {
            return Err(Error::not_found("user", user));
        };
        sqlx::query(
            "INSERT INTO credentials (id, name, kind, purpose, key_id, wrapped_key, ciphertext,
                                      created_at, updated_at)
             VALUES ($1, $2, 'secret', 'totp', $3, $4, $5, $6, $6)",
        )
        .bind(id.0)
        .bind(format!("totp:{user}"))
        .bind(&self.key.id)
        .bind(wrapped)
        .bind(ciphertext)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE users SET totp_credential_id = $2, totp_enabled = false,
                    version = version + 1, updated_at = now()
             WHERE id = $1",
        )
        .bind(user.0)
        .bind(id.0)
        .execute(&mut *tx)
        .await?;
        if let Some(old) = previous {
            sqlx::query("DELETE FROM credentials WHERE id = $1 AND purpose = 'totp'")
                .bind(old)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(id)
    }

    /// The user's TOTP secret, if enrolled.
    pub async fn reveal_totp_secret(&self, user: UserId) -> Result<Option<Zeroizing<String>>> {
        let row: Option<(Uuid, String, Vec<u8>, Vec<u8>)> = sqlx::query_as(
            "SELECT c.id, c.key_id, c.wrapped_key, c.ciphertext
             FROM users u JOIN credentials c ON c.id = u.totp_credential_id
             WHERE u.id = $1",
        )
        .bind(user.0)
        .fetch_optional(&self.pool)
        .await?;
        let Some((id, key_id, wrapped_key, ciphertext)) = row else {
            return Ok(None);
        };
        let id = CredentialId(id);
        match self.open_credential(
            id,
            &SealedRow {
                key_id,
                wrapped_key,
                ciphertext,
            },
        )? {
            Credential::Secret { value } => Ok(Some(Zeroizing::new(value))),
            _ => Err(VaultError::Tampered { id }.into()),
        }
    }

    /// Remove a user's TOTP secret and turn two-factor login off.
    pub async fn clear_totp_secret(&self, user: UserId) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let previous: Option<Option<Uuid>> =
            sqlx::query_scalar("SELECT totp_credential_id FROM users WHERE id = $1 FOR UPDATE")
                .bind(user.0)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(previous) = previous else {
            return Err(Error::not_found("user", user));
        };
        sqlx::query(
            "UPDATE users SET totp_credential_id = NULL, totp_enabled = false,
                    version = version + 1, updated_at = now()
             WHERE id = $1",
        )
        .bind(user.0)
        .execute(&mut *tx)
        .await?;
        if let Some(old) = previous {
            sqlx::query("DELETE FROM credentials WHERE id = $1 AND purpose = 'totp'")
                .bind(old)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// The probe certificate authority, created with `make` (certificate DER, private key
    /// DER) the first time. The key is stored sealed under the master key exactly like a
    /// credential, so it is covered by the same backup (database plus vault key file) and the
    /// same key rotation. Two processes starting at once agree on one authority.
    pub async fn probe_ca(
        &self,
        now: Timestamp,
        make: impl FnOnce() -> std::result::Result<ProbeCa, String>,
    ) -> Result<ProbeCa> {
        if let Some(ca) = self.load_probe_ca().await? {
            return Ok(ca);
        }
        let ca = make().map_err(|e| Error::Invalid(format!("cannot create the probe CA: {e}")))?;
        let mut data_key = Key::generate();
        let ciphertext = seal(
            &XChaCha20Poly1305::new(&data_key),
            &ca.key_der,
            PROBE_CA_AAD,
        );
        let wrapped = seal(
            &self.key.cipher(),
            data_key.as_slice(),
            &probe_ca_wrap_aad(&self.key.id),
        );
        data_key.as_mut_slice().zeroize();
        sqlx::query(
            "INSERT INTO probe_ca (singleton, cert_der, key_id, wrapped_key, ciphertext, created_at)
             VALUES (true, $1, $2, $3, $4, $5) ON CONFLICT (singleton) DO NOTHING",
        )
        .bind(&ca.cert_der)
        .bind(&self.key.id)
        .bind(wrapped?)
        .bind(ciphertext?)
        .bind(now)
        .execute(&self.pool)
        .await?;
        self.load_probe_ca()
            .await?
            .ok_or_else(|| Error::not_found("probe CA", "-"))
    }

    async fn load_probe_ca(&self) -> Result<Option<ProbeCa>> {
        let row: Option<CaRow> = sqlx::query_as(
            "SELECT cert_der, key_id, wrapped_key, ciphertext FROM probe_ca WHERE singleton",
        )
        .fetch_optional(&self.pool)
        .await?;
        let Some((cert_der, key_id, wrapped, ciphertext)) = row else {
            return Ok(None);
        };
        if key_id != self.key.id {
            return Err(VaultError::ProbeCaTampered.into());
        }
        let data_key = open(&self.key.cipher(), &wrapped, &probe_ca_wrap_aad(&key_id))
            .filter(|k| k.len() == KEY_LEN)
            .ok_or(VaultError::ProbeCaTampered)?;
        let cipher = XChaCha20Poly1305::new_from_slice(&data_key)
            .map_err(|_| VaultError::ProbeCaTampered)?;
        let key_der =
            open(&cipher, &ciphertext, PROBE_CA_AAD).ok_or(VaultError::ProbeCaTampered)?;
        Ok(Some(ProbeCa { cert_der, key_der }))
    }

    /// Re-wrap every data key under `new_key` in one transaction; the credential ciphertexts
    /// themselves are untouched.
    ///
    /// Write the new key to its file (`MasterKey::write_new`) *before* calling this, and switch
    /// `PROBEWARD_VAULT_KEY_FILE` to it afterwards: once this commits, only the new key opens
    /// the vault. If the transaction fails nothing changes and the old key stays valid.
    pub async fn rotate_master_key(
        &mut self,
        new_key: MasterKey,
        now: Timestamp,
    ) -> Result<RotationReport> {
        let mut tx = self.pool.begin().await?;
        let active: Option<String> =
            sqlx::query_scalar("SELECT key_id FROM vault_keys WHERE active FOR UPDATE")
                .fetch_optional(&mut *tx)
                .await?;
        if active.as_deref() != Some(self.key.id.as_str()) {
            return Err(Error::Conflict(
                "the active vault key changed since this vault was opened; restart and retry"
                    .into(),
            ));
        }
        if new_key.id == self.key.id {
            return Err(Error::Invalid(
                "the new master key is the same as the current one".into(),
            ));
        }
        let rows: Vec<(Uuid, String, Vec<u8>)> = sqlx::query_as(
            "SELECT id, key_id, wrapped_key FROM credentials WHERE source = 'vault'
             ORDER BY id FOR UPDATE",
        )
        .fetch_all(&mut *tx)
        .await?;
        sqlx::query("UPDATE vault_keys SET active = false, retired_at = $2 WHERE key_id = $1")
            .bind(&self.key.id)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        let check = seal(&new_key.cipher(), CHECK_PLAINTEXT, &check_aad(&new_key.id))?;
        sqlx::query(
            "INSERT INTO vault_keys (key_id, check_value, active, created_at) VALUES ($1, $2, true, $3)
             ON CONFLICT (key_id) DO UPDATE SET check_value = $2, active = true, retired_at = NULL",
        )
        .bind(&new_key.id)
        .bind(check)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        let old_cipher = self.key.cipher();
        let new_cipher = new_key.cipher();
        let mut count = 0u64;
        for (raw_id, key_id, wrapped) in rows {
            let id = CredentialId(raw_id);
            if key_id != self.key.id {
                return Err(VaultError::ForeignKey { id, key_id }.into());
            }
            let data_key = open(&old_cipher, &wrapped, &wrap_aad(id, &self.key.id))
                .ok_or(VaultError::Tampered { id })?;
            let rewrapped = seal(&new_cipher, &data_key, &wrap_aad(id, &new_key.id))?;
            sqlx::query("UPDATE credentials SET key_id = $2, wrapped_key = $3 WHERE id = $1")
                .bind(raw_id)
                .bind(&new_key.id)
                .bind(rewrapped)
                .execute(&mut *tx)
                .await?;
            count += 1;
        }
        let ca: Option<(String, Vec<u8>)> =
            sqlx::query_as("SELECT key_id, wrapped_key FROM probe_ca WHERE singleton FOR UPDATE")
                .fetch_optional(&mut *tx)
                .await?;
        let mut probe_ca_rewrapped = 0;
        if let Some((key_id, wrapped)) = ca {
            if key_id != self.key.id {
                return Err(VaultError::ProbeCaTampered.into());
            }
            let data_key = open(&old_cipher, &wrapped, &probe_ca_wrap_aad(&self.key.id))
                .ok_or(VaultError::ProbeCaTampered)?;
            let rewrapped = seal(&new_cipher, &data_key, &probe_ca_wrap_aad(&new_key.id))?;
            sqlx::query("UPDATE probe_ca SET key_id = $1, wrapped_key = $2 WHERE singleton")
                .bind(&new_key.id)
                .bind(rewrapped)
                .execute(&mut *tx)
                .await?;
            probe_ca_rewrapped = 1;
        }
        tx.commit().await?;
        self.key = new_key;
        Ok(RotationReport {
            credentials_rewrapped: count,
            probe_ca_rewrapped,
        })
    }
}
