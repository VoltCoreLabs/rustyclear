use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read},
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use rustyclear_windows::{
    current_user_local_app_data, guard_local_storage_dir, guard_regular_storage_file,
    publish_new_storage_db,
};
use uuid::Uuid;

use crate::{
    error::{StorageError, io},
    schema::{APPLICATION_ID, MAX_DATABASE_BYTES, SCHEMA_VERSION},
};

const DB_NAME: &str = "state.sqlite3";
const QA_ENV: &str = "RUSTYCLEAR_QA_PROFILE";

/// A fixed per-user directory. Held ordinary ancestor/file handles deny delete
/// sharing, but same-SID adversarial filesystem races are not claimed solved.
pub(crate) struct Profile {
    directory: PathBuf,
    database: PathBuf,
    database_guard: Option<File>,
    _ancestors: Vec<File>,
}

pub(crate) struct Prepared {
    path: PathBuf,
    guard: File,
    staging: bool,
}

impl Prepared {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) const fn staging(&self) -> bool {
        self.staging
    }
}

impl Profile {
    pub(crate) fn current_user() -> Result<Self, StorageError> {
        let host =
            rustyclear_windows::probe_host().map_err(|_| StorageError::UnsafePath("process"))?;
        if host.elevated {
            return Err(StorageError::UnsafePath("elevated process"));
        }
        if let Some(token) = env::var_os(QA_ENV) {
            let token = token
                .to_str()
                .ok_or(StorageError::UnsafePath("QA profile"))?;
            let value = token
                .strip_prefix("qa-rustyclear-")
                .ok_or(StorageError::UnsafePath("QA profile"))?;
            let id = Uuid::parse_str(value).map_err(|_| StorageError::UnsafePath("QA profile"))?;
            if id.is_nil() || id.hyphenated().to_string() != value {
                return Err(StorageError::UnsafePath("QA profile"));
            }
            return Self::qa_profile(token);
        }
        let base =
            current_user_local_app_data().map_err(|_| StorageError::UnsafePath("LocalAppData"))?;
        let mut guards = guard_ancestors(&base)?;
        let directory = base.join("RustyClear");
        // Not create_dir_all: only one dedicated child of the validated base.
        match fs::create_dir(&directory) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(StorageError::Path {
                    stage: "create profile",
                    code: error.raw_os_error(),
                });
            }
        }
        guards.push(
            guard_local_storage_dir(&directory)
                .map_err(|_| StorageError::UnsafePath("profile directory"))?,
        );
        Ok(Self::new(directory, guards))
    }

    fn qa_profile(token: &str) -> Result<Self, StorageError> {
        let target = qa_target()?;
        let directory = target.join(token);
        // QA supplies an ordinary precreated directory. No fallback to the
        // normal profile on malformed/missing/reparse path.
        let guards = guard_ancestors(&directory)?;
        let resolved = io("QA resolve", fs::canonicalize(&directory))?;
        if resolved != directory {
            return Err(StorageError::UnsafePath("QA profile"));
        }
        Ok(Self::new(directory, guards))
    }

    fn new(directory: PathBuf, guards: Vec<File>) -> Self {
        Self {
            database: directory.join(DB_NAME),
            directory,
            database_guard: None,
            _ancestors: guards,
        }
    }

    pub(crate) fn prepare(&self) -> Result<Prepared, StorageError> {
        let existing = exists(&self.database)?;
        validate_sidecars(&self.database, existing, false)?;
        if existing {
            return prepare_existing(&self.database);
        }

        // Initial migration is done in a unique sibling. A crash before
        // publication cannot leave the canonical filename unbranded.
        let path = self
            .directory
            .join(format!("{DB_NAME}.init-{}", Uuid::new_v4()));
        validate_sidecars(&path, false, false)?;
        let new_handle = io(
            "create staging database",
            OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(3) // FILE_SHARE_READ | FILE_SHARE_WRITE, not DELETE
                .create_new(true)
                .open(&path),
        )?;
        let guard = guard_regular_storage_file(&path)
            .map_err(|_| StorageError::UnsafePath("new database file"))?;
        drop(new_handle);
        Ok(Prepared {
            path,
            guard,
            staging: true,
        })
    }

    /// The caller has committed and closed SQLite on the unique staging file.
    /// No pre-existing canonical file is ever replaced.
    pub(crate) fn publish(&self, mut prepared: Prepared) -> Result<Prepared, StorageError> {
        if !prepared.staging {
            return Err(StorageError::InvalidRecord("staging"));
        }
        verify_header(&mut prepared.guard)?;
        validate_sidecars(&prepared.path, true, true)?;
        validate_sidecars(&self.database, false, true)?;
        if exists(&self.database)? {
            return Err(StorageError::Conflict("canonical database appeared"));
        }
        // Move requires the source handle to be closed. The parent stays held.
        drop(prepared.guard);
        publish_new_storage_db(&prepared.path, &self.database)
            .map_err(|_| StorageError::UnsafePath("publish database"))?;
        prepare_existing(&self.database)
    }

    pub(crate) fn hold_existing(&mut self, prepared: Prepared) -> Result<(), StorageError> {
        if prepared.staging || prepared.path != self.database {
            return Err(StorageError::InvalidRecord("canonical database"));
        }
        self.database_guard = Some(prepared.guard);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn open_fixture(directory: &Path) -> Result<Self, StorageError> {
        let target = qa_target()?;
        let _original = guard_local_storage_dir(directory)
            .map_err(|_| StorageError::UnsafePath("fixture directory"))?;
        let resolved = io("fixture resolve", fs::canonicalize(directory))?;
        if resolved.parent() != Some(target.as_path()) {
            return Err(StorageError::UnsafePath("fixture directory"));
        }
        Ok(Self::new(resolved.clone(), guard_ancestors(&resolved)?))
    }
}

fn guard_ancestors(path: &Path) -> Result<Vec<File>, StorageError> {
    let prefixes: Vec<&Path> = path
        .ancestors()
        .filter(|prefix| prefix.is_absolute())
        .collect();
    prefixes
        .into_iter()
        .rev()
        .map(|prefix| {
            guard_local_storage_dir(prefix)
                .map_err(|_| StorageError::UnsafePath("profile ancestors"))
        })
        .collect()
}

pub(crate) fn qa_target() -> Result<PathBuf, StorageError> {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace = source
        .parent()
        .and_then(Path::parent)
        .ok_or(StorageError::UnsafePath("QA workspace"))?;
    // Verify the ordinary original path before canonicalizing it. Canonicalizing
    // first could hide a substituted target junction.
    let original = workspace.join("target");
    let _guard =
        guard_local_storage_dir(&original).map_err(|_| StorageError::UnsafePath("QA target"))?;
    let canonical_workspace = io("QA workspace", fs::canonicalize(workspace))?;
    let expected = canonical_workspace.join("target");
    let resolved = io("QA target", fs::canonicalize(&original))?;
    if resolved != expected {
        return Err(StorageError::UnsafePath("QA target"));
    }
    Ok(resolved)
}

fn prepare_existing(database: &Path) -> Result<Prepared, StorageError> {
    let mut guard = guard_regular_storage_file(database)
        .map_err(|_| StorageError::UnsafePath("database file"))?;
    verify_header(&mut guard)?;
    validate_sidecars(database, true, false)?;
    Ok(Prepared {
        path: database.to_owned(),
        guard,
        staging: false,
    })
}

fn exists(path: &Path) -> Result<bool, StorageError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(StorageError::Path {
            stage: "profile metadata",
            code: error.raw_os_error(),
        }),
    }
}

fn validate_sidecars(
    database: &Path,
    existing_db: bool,
    no_journal: bool,
) -> Result<(), StorageError> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = database.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar = PathBuf::from(sidecar);
        if exists(&sidecar)? {
            if suffix != "-journal" || !existing_db || no_journal {
                return Err(StorageError::UnsafePath("unexpected SQLite sidecar"));
            }
            // Existing rollback journal may be needed for SQLite's own atomic
            // recovery of our branded database; reject links/nonregular files.
            // Do not retain its handle, which would block legitimate deletion.
            let guard = guard_regular_storage_file(&sidecar)
                .map_err(|_| StorageError::UnsafePath("rollback journal"))?;
            if io("rollback journal size", guard.metadata())?.len() > 2 * MAX_DATABASE_BYTES {
                return Err(StorageError::Limit("rollback journal"));
            }
        }
    }
    Ok(())
}

fn verify_header(file: &mut File) -> Result<(), StorageError> {
    let length = io("database size", file.metadata())?.len();
    if length > MAX_DATABASE_BYTES {
        return Err(StorageError::Limit("database"));
    }
    if length < 100 {
        return Err(StorageError::ForeignDatabase);
    }
    let mut header = [0u8; 100];
    io("database header", file.read_exact(&mut header))?;
    if &header[..16] != b"SQLite format 3\0" {
        return Err(StorageError::ForeignDatabase);
    }
    let brand = u32::from_be_bytes([header[68], header[69], header[70], header[71]]);
    let version = u32::from_be_bytes([header[60], header[61], header[62], header[63]]);
    if brand != APPLICATION_ID {
        return Err(StorageError::ForeignDatabase);
    }
    if !(1..=SCHEMA_VERSION).contains(&version) {
        return Err(StorageError::UnsupportedVersion(version));
    }
    if header[18] != 1 || header[19] != 1 {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(())
}
