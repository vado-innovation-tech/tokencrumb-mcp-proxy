//! First-start key initialization for `serve --data-dir`.
//!
//! A gateway needs the authority public key, to verify mandates, and an audit signing key.
//! Before this module, both came from `keygen` run by hand. With a data directory, the
//! first `serve` creates whichever of them is missing and every later start reuses them:
//!
//! - `authority.key` / `authority.pub`: the root that signs mandates. Generated only when
//!   *neither* file exists. A lone `authority.pub` means the issuer holds the private key
//!   elsewhere (exchange, Keycloak, HSM): it is used as is and nothing is generated.
//! - `audit.key` / `audit.pub`: the signer of the audit chain. Generated when `audit.key`
//!   is missing; `audit.pub` is rewritten from the key when absent.
//!
//! Private keys are written 0600 in a 0700 directory, through a temporary file that is
//! never renamed over an existing one, so two gateways starting at once on the same volume
//! end up with one key each kind, not two. Initialization refuses to run when the directory
//! cannot be written. It can be turned off (`--no-key-init`), for keys provisioned from
//! outside; missing keys are then an error.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::keys;

pub const AUTHORITY_KEY: &str = "authority.key";
pub const AUTHORITY_PUB: &str = "authority.pub";
pub const AUDIT_KEY: &str = "audit.key";
pub const AUDIT_PUB: &str = "audit.pub";

/// What happened to one key at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Created by this start.
    Generated,
    /// Found in the data directory.
    Existing,
    /// The private key lives elsewhere; only its public key is here.
    PublicOnly,
}

#[derive(Debug, Clone)]
pub struct KeyFiles {
    /// The private key file, absent for a public-only authority.
    pub private: Option<PathBuf>,
    pub public: PathBuf,
    pub public_str: String,
    pub origin: Origin,
}

/// Which keys the data directory must provide: a key given by its own flag is left alone.
#[derive(Debug, Clone, Copy)]
pub struct Wanted {
    pub authority: bool,
    pub audit: bool,
}

impl Default for Wanted {
    fn default() -> Self {
        Self {
            authority: true,
            audit: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DataDirKeys {
    pub authority: Option<KeyFiles>,
    pub audit: Option<KeyFiles>,
}

impl DataDirKeys {
    /// One startup line per key, for the gateway log.
    pub fn log_lines(&self) -> Vec<String> {
        let line = |kind: &str, k: &KeyFiles| {
            let how = match k.origin {
                Origin::Generated => "generated",
                Origin::Existing => "loaded",
                Origin::PublicOnly => "public key only",
            };
            let file = k.private.as_ref().unwrap_or(&k.public);
            format!(
                "[tokencrumb] {kind} key {how}: {} — pubkey {}",
                file.display(),
                k.public_str
            )
        };
        let mut lines = Vec::new();
        if let Some(k) = &self.authority {
            lines.push(line("authority", k));
        }
        if let Some(k) = &self.audit {
            lines.push(line("audit", k));
        }
        lines
    }
}

/// Resolve, and with `init` create, the authority and audit keys of `dir`.
pub fn prepare(dir: &Path, init: bool) -> Result<DataDirKeys> {
    prepare_wanted(dir, init, Wanted::default())
}

/// [`prepare`] limited to the keys `wanted`; the others are not read or created.
pub fn prepare_wanted(dir: &Path, init: bool, wanted: Wanted) -> Result<DataDirKeys> {
    if init {
        ensure_writable_dir(dir)?;
    } else if !dir.is_dir() {
        return Err(Error::value(format!(
            "data directory {} does not exist (key initialization is off)",
            dir.display()
        )));
    }
    Ok(DataDirKeys {
        authority: wanted.authority.then(|| authority(dir, init)).transpose()?,
        audit: wanted.audit.then(|| audit(dir, init)).transpose()?,
    })
}

fn authority(dir: &Path, init: bool) -> Result<KeyFiles> {
    let (key, public) = (dir.join(AUTHORITY_KEY), dir.join(AUTHORITY_PUB));
    // The public file is checked first: a concurrent first start writes the private key
    // before the public one, so a public file seen here has its private key in place too.
    let has_public = public.exists();
    match (key.exists(), has_public) {
        (true, _) => existing_pair(&key, &public, init, "authority"),
        (false, true) => Ok(KeyFiles {
            public_str: load_checked_public(&public)?,
            private: None,
            public,
            origin: Origin::PublicOnly,
        }),
        (false, false) if init => generate_pair(&key, &public, "authority"),
        (false, false) => Err(missing(dir, AUTHORITY_PUB)),
    }
}

fn audit(dir: &Path, init: bool) -> Result<KeyFiles> {
    let (key, public) = (dir.join(AUDIT_KEY), dir.join(AUDIT_PUB));
    // Public file first, as for the authority key (see above).
    let has_public = public.exists();
    if key.exists() {
        existing_pair(&key, &public, init, "audit")
    } else if init {
        if has_public {
            // A public key without its private half cannot sign: never pair a new key
            // with it silently, the chain it verifies would stop verifying.
            return Err(Error::value(format!(
                "{} exists without {}: restore the audit key, or move the public key away \
                 to start a new chain",
                public.display(),
                key.display()
            )));
        }
        generate_pair(&key, &public, "audit")
    } else {
        Err(missing(dir, AUDIT_KEY))
    }
}

fn missing(dir: &Path, file: &str) -> Error {
    Error::value(format!(
        "{} is missing and key initialization is off (--no-key-init): provision it, \
         or drop --no-key-init to create it on first start",
        dir.join(file).display()
    ))
}

/// A private key on disk; its public key is checked against it, or written when absent.
fn existing_pair(key: &Path, public: &Path, init: bool, kind: &str) -> Result<KeyFiles> {
    let private = keys::load_private_key(key, None).map_err(|e| {
        Error::value(format!(
            "cannot load {kind} key {}: {}",
            key.display(),
            e.message
        ))
    })?;
    let derived = keys::public_from_private(&private)?;
    if public.exists() {
        let stored = load_checked_public(public)?;
        if stored != derived {
            return Err(Error::value(format!(
                "{} does not match {}",
                public.display(),
                key.display()
            )));
        }
    } else if init {
        write_public(public, &derived)?;
    }
    Ok(KeyFiles {
        private: Some(key.to_owned()),
        public: public.to_owned(),
        public_str: derived,
        origin: Origin::Existing,
    })
}

fn generate_pair(key: &Path, public: &Path, kind: &str) -> Result<KeyFiles> {
    let kp = keys::generate_keypair();
    if !create_new_private(key, kp.private_str.as_bytes())? {
        // Another process created it between our check and our write: use theirs.
        return existing_pair(key, public, true, kind);
    }
    write_public(public, &kp.public_str)?;
    Ok(KeyFiles {
        private: Some(key.to_owned()),
        public: public.to_owned(),
        public_str: kp.public_str,
        origin: Origin::Generated,
    })
}

/// Write `data` to `path` (0600) unless it already exists; `false` when it did.
fn create_new_private(path: &Path, data: &[u8]) -> Result<bool> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::io("path has no parent directory"))?;
    // tempfile creates 0600 files.
    let mut temporary = tempfile::Builder::new()
        .prefix(".secret-")
        .tempfile_in(parent)?;
    temporary.write_all(data)?;
    temporary.flush()?;
    temporary.as_file().sync_all()?;
    match temporary.persist_noclobber(path) {
        Ok(_) => {
            fs::File::open(parent)?.sync_all()?;
            Ok(true)
        }
        Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(Error::from(e.error)),
    }
}

/// Public keys are replaced atomically (0644): a concurrent start never reads half a file.
fn write_public(path: &Path, public_str: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let parent = path
        .parent()
        .ok_or_else(|| Error::io("path has no parent directory"))?;
    let mut temporary = tempfile::Builder::new()
        .prefix(".public-")
        .tempfile_in(parent)?;
    temporary.write_all(format!("{public_str}\n").as_bytes())?;
    temporary.flush()?;
    temporary
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    temporary.persist(path).map_err(|e| Error::from(e.error))?;
    Ok(())
}

fn load_checked_public(path: &Path) -> Result<String> {
    let public = keys::load_public_key(path)?;
    keys::public_raw(&public)
        .map_err(|e| Error::value(format!("{}: {}", path.display(), e.message)))?;
    Ok(public)
}

/// Create `dir` (0700) if needed and prove it can be written, before anything else.
fn ensure_writable_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if !dir.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| {
                Error::io(format!(
                    "cannot create data directory {}: {e}",
                    dir.display()
                ))
            })?;
    }
    if !dir.is_dir() {
        return Err(Error::value(format!(
            "data directory {} is not a directory",
            dir.display()
        )));
    }
    tempfile::Builder::new()
        .prefix(".write-check-")
        .tempfile_in(dir)
        .map(drop)
        .map_err(|e| {
            Error::io(format!(
                "data directory {} is not writable: {e} (mount it read-write, or provision \
                 the keys and pass --no-key-init)",
                dir.display()
            ))
        })
}
