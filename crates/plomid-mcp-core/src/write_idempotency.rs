//
// © 2026 PLOMID Technologies INDIA
// Licensed under the Apache License, Version 2.0.
//
// Durable controlled-write idempotency reservations. Keys are hashed with
// SHA-256 before persistence, expired reservations are pruned on each claim,
// and updates are written atomically so a restart cannot double-apply a write.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Mutex,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
struct PersistedReservations {
    schema_version: u32,
    /// Lowercase SHA-256 digest of the idempotency key mapped to expiry
    /// (Unix milliseconds).
    entries: HashMap<String, i64>,
}

pub struct WriteIdempotencyStore {
    path: Option<PathBuf>,
    entries: Mutex<HashMap<String, i64>>,
}

impl std::fmt::Debug for WriteIdempotencyStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WriteIdempotencyStore")
            .field("path", &self.path)
            .field(
                "entries",
                &format_args!(
                    "<{} idempotency entries>",
                    self.entries
                        .lock()
                        .map(|entries| entries.len())
                        .unwrap_or(0)
                ),
            )
            .finish()
    }
}

fn digest_key(key: &str) -> String {
    Sha256::digest(key.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

impl WriteIdempotencyStore {
    pub fn new(path: Option<PathBuf>) -> Result<Self> {
        let entries = match &path {
            Some(path) => match std::fs::read_to_string(path) {
                Ok(contents) => {
                    let persisted: PersistedReservations = serde_json::from_str(&contents)
                        .with_context(|| {
                            format!("write idempotency store is corrupt: {}", path.display())
                        })?;
                    if persisted.schema_version != SCHEMA_VERSION {
                        bail!(
                            "unsupported write idempotency store schema version {}",
                            persisted.schema_version
                        );
                    }
                    persisted.entries
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("cannot read write idempotency store: {}", path.display())
                    });
                }
            },
            None => HashMap::new(),
        };
        Ok(Self {
            path,
            entries: Mutex::new(entries),
        })
    }

    /// Reserve `key` for `ttl`. Returns `Ok(false)` when the key is already
    /// active. The reservation is durably persisted before returning `true`;
    /// persistence failures release the in-memory reservation and remain
    /// fail-closed for the caller.
    pub fn claim(&self, key: &str, ttl: Duration) -> Result<bool> {
        let digest = digest_key(key);
        let now = chrono::Utc::now().timestamp_millis();
        let ttl_millis = i64::try_from(ttl.as_millis()).unwrap_or(i64::MAX);
        let expiry = now.saturating_add(ttl_millis);
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| anyhow::anyhow!("write idempotency store lock poisoned"))?;
        entries.retain(|_, expiry| *expiry > now);
        if entries.contains_key(&digest) {
            return Ok(false);
        }
        entries.insert(digest.clone(), expiry);
        if let Some(path) = &self.path
            && let Err(error) = persist_reservations(path, &entries)
        {
            entries.remove(&digest);
            return Err(error);
        }
        Ok(true)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries
            .lock()
            .map(|entries| entries.len())
            .unwrap_or(0)
    }
}

fn persist_reservations(path: &Path, entries: &HashMap<String, i64>) -> Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("cannot create directory for {}", path.display()))?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("write-idempotency.json");
    let temp_path = parent.join(format!(
        ".{file_name}.tmp-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    let persisted = PersistedReservations {
        schema_version: SCHEMA_VERSION,
        entries: entries.clone(),
    };
    let encoded = serde_json::to_vec_pretty(&persisted)
        .context("failed to serialize write idempotency store")?;
    if let Err(error) = std::fs::write(&temp_path, encoded) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(error).with_context(|| format!("cannot write {}", temp_path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&temp_path, std::fs::Permissions::from_mode(0o600));
    }
    if let Err(error) = std::fs::rename(&temp_path, path) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(error)
            .with_context(|| format!("cannot persist write idempotency store {}", path.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::WriteIdempotencyStore;
    use std::time::Duration;
    use tempfile::tempdir;

    #[test]
    fn reservations_survive_reopening_the_store() {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join("state/write-idempotency.json");
        let store = WriteIdempotencyStore::new(Some(path.clone())).expect("store");
        assert!(
            store
                .claim("idempotency-key-123456", Duration::from_secs(60))
                .unwrap()
        );
        assert!(
            !store
                .claim("idempotency-key-123456", Duration::from_secs(60))
                .unwrap()
        );
        assert_eq!(store.len(), 1);
        let raw = std::fs::read_to_string(&path).expect("persisted");
        assert!(!raw.contains("idempotency-key-123456"));

        let reopened = WriteIdempotencyStore::new(Some(path)).expect("reopened store");
        assert!(
            !reopened
                .claim("idempotency-key-123456", Duration::from_secs(60))
                .unwrap()
        );
        assert!(
            reopened
                .claim("another-idempotency-key", Duration::from_secs(60))
                .unwrap()
        );
        assert_eq!(reopened.len(), 2);
    }

    #[test]
    fn corrupt_store_fails_closed() {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join("write-idempotency.json");
        std::fs::write(&path, "not json").expect("write");
        assert!(WriteIdempotencyStore::new(Some(path)).is_err());
    }
}
