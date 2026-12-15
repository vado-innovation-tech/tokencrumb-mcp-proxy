//! First-start key initialization (`serve --data-dir`): keys are created once, reused after,
//! never overwritten, and a directory that cannot hold them stops the start.

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use common::{bm, stderr};
use tokencrumb_mcp_proxy::key_init::{self, Origin};
use tokencrumb_mcp_proxy::keys;

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn first_start_creates_both_keys_private_and_consistent() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("data");
    let keys_ = key_init::prepare(&dir, true).unwrap();

    assert_eq!(mode(&dir), 0o700);
    for (k, kind) in [
        (keys_.authority.as_ref().unwrap(), "authority"),
        (keys_.audit.as_ref().unwrap(), "audit"),
    ] {
        assert_eq!(k.origin, Origin::Generated, "{kind}");
        let private = k.private.as_ref().unwrap();
        assert_eq!(mode(private), 0o600, "{kind}");
        let secret = keys::load_private_key(private, None).unwrap();
        assert_eq!(keys::public_from_private(&secret).unwrap(), k.public_str);
        assert_eq!(keys::load_public_key(&k.public).unwrap(), k.public_str);
    }
    assert_ne!(
        keys_.authority.as_ref().unwrap().public_str,
        keys_.audit.as_ref().unwrap().public_str
    );
    let lines = keys_.log_lines();
    assert!(
        lines[0].contains("authority key generated")
            && lines[0].contains(&keys_.authority.as_ref().unwrap().public_str)
    );
    assert!(
        lines[1].contains("audit key generated")
            && lines[1].contains(&keys_.audit.as_ref().unwrap().public_str)
    );
}

#[test]
fn later_starts_reuse_the_same_keys() {
    let dir = tempfile::tempdir().unwrap();
    let first = key_init::prepare(dir.path(), true).unwrap();
    let second = key_init::prepare(dir.path(), true).unwrap();
    assert_eq!(second.authority.as_ref().unwrap().origin, Origin::Existing);
    assert_eq!(second.audit.as_ref().unwrap().origin, Origin::Existing);
    assert_eq!(
        first.authority.as_ref().unwrap().public_str,
        second.authority.as_ref().unwrap().public_str
    );
    assert_eq!(
        first.audit.as_ref().unwrap().public_str,
        second.audit.as_ref().unwrap().public_str
    );
}

/// The issuer keeps the root private key elsewhere: a lone public key is trusted as is.
#[test]
fn a_provisioned_authority_public_key_is_used_without_generating_a_root() {
    let dir = tempfile::tempdir().unwrap();
    let issuer = keys::generate_keypair();
    keys::save_public_key(dir.path().join("authority.pub"), &issuer.public_str).unwrap();

    let k = key_init::prepare(dir.path(), true).unwrap();
    assert_eq!(k.authority.as_ref().unwrap().origin, Origin::PublicOnly);
    assert_eq!(k.authority.as_ref().unwrap().public_str, issuer.public_str);
    assert!(k.authority.as_ref().unwrap().private.is_none());
    assert!(!dir.path().join("authority.key").exists());
    assert_eq!(k.audit.as_ref().unwrap().origin, Origin::Generated);
}

#[test]
fn a_missing_public_key_is_rewritten_from_its_private_key() {
    let dir = tempfile::tempdir().unwrap();
    let first = key_init::prepare(dir.path(), true).unwrap();
    fs::remove_file(dir.path().join("audit.pub")).unwrap();
    let again = key_init::prepare(dir.path(), true).unwrap();
    assert_eq!(again.audit.as_ref().unwrap().origin, Origin::Existing);
    assert_eq!(
        keys::load_public_key(dir.path().join("audit.pub")).unwrap(),
        first.audit.as_ref().unwrap().public_str
    );
}

#[test]
fn a_public_key_that_does_not_match_its_private_key_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    key_init::prepare(dir.path(), true).unwrap();
    let other = keys::generate_keypair();
    keys::save_public_key(dir.path().join("authority.pub"), &other.public_str).unwrap();
    let error = key_init::prepare(dir.path(), true).unwrap_err();
    assert!(
        error.message.contains("does not match"),
        "{}",
        error.message
    );
}

/// Pairing a new audit key with an old public key would silently break the chain.
#[test]
fn an_audit_public_key_without_its_private_key_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    key_init::prepare(dir.path(), true).unwrap();
    fs::remove_file(dir.path().join("audit.key")).unwrap();
    let error = key_init::prepare(dir.path(), true).unwrap_err();
    assert!(error.message.contains("without"), "{}", error.message);
    assert!(!dir.path().join("audit.key").exists());
}

#[test]
fn with_initialization_off_missing_keys_are_an_error_and_nothing_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let error = key_init::prepare(dir.path(), false).unwrap_err();
    assert!(error.message.contains("--no-key-init"), "{}", error.message);
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);

    // Provisioned from outside, the same keys are accepted.
    common::keyfiles(dir.path(), "authority");
    common::keyfiles(dir.path(), "audit");
    let k = key_init::prepare(dir.path(), false).unwrap();
    assert_eq!(k.authority.as_ref().unwrap().origin, Origin::Existing);
    assert_eq!(k.audit.as_ref().unwrap().origin, Origin::Existing);
}

#[test]
fn an_unwritable_data_directory_stops_initialization() {
    let dir = tempfile::tempdir().unwrap();
    let locked = dir.path().join("locked");
    fs::create_dir(&locked).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o500)).unwrap();
    if tempfile::tempfile_in(&locked).is_ok() {
        // Running as root: permissions do not stop writes, nothing to test here.
        return;
    }
    let error = key_init::prepare(&locked, true).unwrap_err();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(error.message.contains("not writable"), "{}", error.message);
    assert_eq!(fs::read_dir(&locked).unwrap().count(), 0);
}

/// Two gateways starting together on one volume must not each write their own key.
#[test]
fn concurrent_first_starts_agree_on_one_key_per_kind() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_owned();
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let path = path.clone();
            std::thread::spawn(move || key_init::prepare(&path, true).unwrap())
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let stored = keys::load_public_key(path.join("audit.pub")).unwrap();
    let authority = keys::load_public_key(path.join("authority.pub")).unwrap();
    for r in &results {
        assert_eq!(r.audit.as_ref().unwrap().public_str, stored);
        assert_eq!(r.authority.as_ref().unwrap().public_str, authority);
    }
    let leftovers: Vec<_> = fs::read_dir(&path)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with('.'))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

/// Through the CLI: keys are created and logged before the runtime loads anything else.
#[test]
fn cli_serve_initializes_the_data_directory_before_starting() {
    let dir = tempfile::tempdir().unwrap();
    let output = bm(
        dir.path(),
        &[
            "serve",
            "--data-dir",
            "state",
            "--policy",
            "absent.yaml",
            "--audience",
            "gw",
            "--listen",
            "127.0.0.1:0",
        ],
    );
    let err = stderr(&output);
    assert!(!output.status.success());
    let authority = keys::load_public_key(dir.path().join("state/authority.pub")).unwrap();
    let audit = keys::load_public_key(dir.path().join("state/audit.pub")).unwrap();
    assert!(
        err.contains(&format!(
            "authority key generated: state/authority.key — pubkey {authority}"
        )),
        "{err}"
    );
    assert!(
        err.contains(&format!(
            "audit key generated: state/audit.key — pubkey {audit}"
        )),
        "{err}"
    );
    // Past the keys, the missing policy is what stops this start.
    assert!(err.contains("error: cannot start proxy: "), "{err}");
}

#[test]
fn cli_serve_without_key_initialization_refuses_missing_keys() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("state")).unwrap();
    let output = bm(
        dir.path(),
        &[
            "serve",
            "--data-dir",
            "state",
            "--no-key-init",
            "--policy",
            "absent.yaml",
            "--audience",
            "gw",
            "--listen",
            "127.0.0.1:0",
        ],
    );
    let err = stderr(&output);
    assert!(
        err.starts_with("error: cannot prepare data directory: "),
        "{err}"
    );
    assert_eq!(fs::read_dir(dir.path().join("state")).unwrap().count(), 0);
}

#[test]
fn cli_serve_needs_an_authority_key_or_a_data_directory() {
    let dir = tempfile::tempdir().unwrap();
    let output = bm(
        dir.path(),
        &["serve", "--policy", "p.yaml", "--audience", "gw"],
    );
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("--authority-pub"),
        "{}",
        stderr(&output)
    );
}

/// Keys given by their own flags win, and the data directory does not grow unused ones.
#[test]
fn cli_serve_flags_take_precedence_over_the_data_directory() {
    let dir = tempfile::tempdir().unwrap();
    common::keyfiles(dir.path(), "issuer");
    let output = bm(
        dir.path(),
        &[
            "serve",
            "--data-dir",
            "state",
            "--authority-pub",
            "issuer.pub",
            "--ephemeral-audit-key",
            "--policy",
            "absent.yaml",
            "--audience",
            "gw",
            "--listen",
            "127.0.0.1:0",
        ],
    );
    assert!(!output.status.success());
    assert_eq!(fs::read_dir(dir.path().join("state")).unwrap().count(), 0);
    assert!(
        !stderr(&output).contains("key generated"),
        "{}",
        stderr(&output)
    );
}
