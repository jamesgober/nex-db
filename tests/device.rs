//! Device-bound sessions: a session bound to a device validates only while
//! a proof of the device's key holds, a challenge works once and only in
//! the process that made it, and removing a device ends its sessions.

#![cfg(feature = "device")]

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use crypt_io::sign::{EcdsaP256SigningKey, Ed25519SigningKey};
use nex_db::{
    AccountId, Database, DeviceAlgorithm, DeviceId, DeviceKey, Error, Observer, RevokeReason,
    SecurityEvent, SessionSpec, Token, Validation,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-device-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const PASSWORD: &str = "correct horse battery staple";

#[derive(Clone, Default)]
struct Events(Arc<Mutex<Vec<SecurityEvent>>>);

impl Observer for Events {
    fn on_security_event(&self, event: &SecurityEvent) {
        self.0.lock().unwrap().push(*event);
    }
}

impl Events {
    fn failed(&self) -> usize {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|e| matches!(e, SecurityEvent::DeviceProofFailed))
            .count()
    }
}

/// A device's key pair, either algorithm.
enum Signer {
    P256(EcdsaP256SigningKey),
    Ed25519(Ed25519SigningKey),
}

impl Signer {
    fn ed25519(seed: u8) -> Self {
        Signer::Ed25519(Ed25519SigningKey::from_seed(&[seed; 32]).unwrap())
    }

    fn p256() -> Self {
        Signer::P256(EcdsaP256SigningKey::generate().unwrap())
    }

    fn key(&self) -> DeviceKey {
        match self {
            Signer::P256(k) => DeviceKey::p256(&k.public_key_sec1()).unwrap(),
            Signer::Ed25519(k) => DeviceKey::ed25519(&k.public_key()).unwrap(),
        }
    }

    fn sign(&self, message: &[u8; 32]) -> [u8; 64] {
        match self {
            Signer::P256(k) => k.sign_sha256_fixed(message),
            Signer::Ed25519(k) => k.sign(message),
        }
    }
}

fn sign_up(db: &Database, who: &str) -> AccountId {
    let hash = db.auth().hash_password(PASSWORD).unwrap();
    db.auth().create_account(who, &hash).unwrap()
}

/// Ask for a challenge for `token` and prove it with `signer`.
fn prove(db: &Database, token: &Token, signer: &Signer) -> Validation {
    let challenge = db.auth().device_challenge(token).unwrap().unwrap();
    db.auth()
        .prove_device(
            token,
            challenge.as_bytes(),
            &signer.sign(challenge.as_bytes()),
        )
        .unwrap()
}

/// Challenges carry the millisecond they were made: wait for the next.
fn next_ms() {
    std::thread::sleep(Duration::from_millis(3));
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.file_name().is_some_and(|n| n == "LOCK") {
            continue;
        }
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&path, &to.join(entry.file_name()));
        } else {
            let _ = std::fs::copy(&path, to.join(entry.file_name())).unwrap();
        }
    }
}

#[test]
fn test_a_device_proves_its_session_with_either_algorithm() {
    let t = TempDir::new("flow");
    let db = Database::open(&t.0).unwrap();
    let ann = sign_up(&db, "ann@example.com");
    for (signer, algorithm) in [
        (Signer::p256(), DeviceAlgorithm::P256),
        (Signer::ed25519(1), DeviceAlgorithm::Ed25519),
    ] {
        let device = db.auth().bind_device(ann, &signer.key()).unwrap();
        let info = db.auth().devices(ann).unwrap().pop().unwrap();
        assert_eq!(info.id(), device);
        assert_eq!(info.algorithm(), algorithm);
        assert!(info.created_at() <= std::time::SystemTime::now());

        let spec = SessionSpec::web().device(device);
        assert_eq!(spec.bound_device(), Some(device));
        assert_eq!(spec.proof_interval(), Duration::from_secs(600));
        let token = db.auth().issue_session(ann, spec).unwrap();
        // Bound, never proved: the caller is a guest.
        assert_eq!(db.auth().validate(&token).unwrap(), Validation::ProofNeeded);
        assert!(matches!(
            prove(&db, &token, &signer),
            Validation::Valid(s) if s.device() == Some(device) && s.account() == ann
        ));
        assert!(matches!(
            db.auth().validate(&token).unwrap(),
            Validation::Valid(s) if s.device() == Some(device)
        ));
    }
    assert_eq!(db.auth().devices(ann).unwrap().len(), 2);
}

#[test]
fn test_a_challenge_works_once_for_its_own_session() {
    let t = TempDir::new("once");
    let events = Events::default();
    let db = Database::builder(&t.0)
        .observer(events.clone())
        .open()
        .unwrap();
    let ann = sign_up(&db, "ann@example.com");
    let signer = Signer::ed25519(2);
    let device = db.auth().bind_device(ann, &signer.key()).unwrap();
    let token = db
        .auth()
        .issue_session(ann, SessionSpec::web().device(device))
        .unwrap();
    let other = db
        .auth()
        .issue_session(ann, SessionSpec::web().device(device))
        .unwrap();
    let refused = |challenge: &[u8; 32], signature: &[u8]| {
        db.auth()
            .prove_device(&token, challenge, signature)
            .unwrap()
            == Validation::ProofNeeded
    };

    // A wrong signature, and a signature of another key.
    let first = db.auth().device_challenge(&token).unwrap().unwrap();
    assert!(refused(first.as_bytes(), &[0; 64]));
    assert!(refused(
        first.as_bytes(),
        &Signer::ed25519(3).sign(first.as_bytes())
    ));
    assert!(refused(
        first.as_bytes(),
        &signer.sign(first.as_bytes())[..63]
    ));
    // A forged MAC.
    let mut forged = *first.as_bytes();
    forged[20] ^= 1;
    assert!(refused(&forged, &signer.sign(&forged)));
    // A time changed under the MAC.
    let mut moved = *first.as_bytes();
    moved[0] ^= 1;
    assert!(refused(&moved, &signer.sign(&moved)));
    // Another session's challenge.
    let theirs = db.auth().device_challenge(&other).unwrap().unwrap();
    assert!(refused(theirs.as_bytes(), &signer.sign(theirs.as_bytes())));
    assert_eq!(events.failed(), 6);

    // An older challenge after a newer one was accepted.
    next_ms();
    let newer = db.auth().device_challenge(&token).unwrap().unwrap();
    assert!(!refused(newer.as_bytes(), &signer.sign(newer.as_bytes())));
    assert!(refused(first.as_bytes(), &signer.sign(first.as_bytes())));
    // The same challenge again.
    assert!(refused(newer.as_bytes(), &signer.sign(newer.as_bytes())));
    assert_eq!(events.failed(), 8);
    // A failed proof takes nothing away from the one that holds.
    assert!(matches!(
        db.auth().validate(&token).unwrap(),
        Validation::Valid(_)
    ));
    // The other session is still unproved.
    assert_eq!(db.auth().validate(&other).unwrap(), Validation::ProofNeeded);

    // An unbound session gets no challenge, and a proof for it fails.
    let plain = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
    assert!(db.auth().device_challenge(&plain).unwrap().is_none());
    assert_eq!(
        db.auth()
            .prove_device(&plain, newer.as_bytes(), &signer.sign(newer.as_bytes()))
            .unwrap(),
        Validation::ProofNeeded
    );
    assert_eq!(events.failed(), 9);

    // A token that names no session: what `validate` gives, no event.
    assert_eq!(
        db.auth()
            .prove_device("not a token", newer.as_bytes(), &[0; 64])
            .unwrap(),
        Validation::Malformed
    );
    assert!(db.auth().device_challenge("not a token").unwrap().is_none());
    assert_eq!(events.failed(), 9);
}

#[test]
fn test_a_session_binds_only_a_device_of_its_own_account() {
    let t = TempDir::new("own");
    let db = Database::open(&t.0).unwrap();
    let ann = sign_up(&db, "ann@example.com");
    let bob = sign_up(&db, "bob@example.com");
    let bobs = db
        .auth()
        .bind_device(bob, &Signer::ed25519(4).key())
        .unwrap();
    assert!(matches!(
        db.auth()
            .issue_session(ann, SessionSpec::web().device(bobs)),
        Err(Error::Invalid { .. })
    ));
    // An id no account has.
    let none: DeviceId = "00112233445566778899aabbccddeeff".parse().unwrap();
    assert!(matches!(
        db.auth()
            .issue_session(ann, SessionSpec::web().device(none)),
        Err(Error::Invalid { .. })
    ));
    // An unknown account binds nothing.
    let ghost = AccountId::from_bytes([9; 16]);
    assert!(matches!(
        db.auth().bind_device(ghost, &Signer::ed25519(5).key()),
        Err(Error::Invalid { .. })
    ));
    // An unbound session is as before.
    let token = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
    assert!(matches!(
        db.auth().validate(&token).unwrap(),
        Validation::Valid(s) if s.device().is_none()
    ));
}

#[test]
fn test_an_account_binds_at_most_32_devices() {
    let t = TempDir::new("limit");
    let db = Database::open(&t.0).unwrap();
    let ann = sign_up(&db, "ann@example.com");
    let key = Signer::ed25519(6).key();
    let mut first = None;
    for _ in 0..32 {
        let id = db.auth().bind_device(ann, &key).unwrap();
        first.get_or_insert(id);
    }
    assert!(matches!(
        db.auth().bind_device(ann, &key),
        Err(Error::Invalid { .. })
    ));
    // Within one commit too.
    assert!(matches!(
        db.commit(|tx| {
            let _ = tx.auth().remove_device(ann, first.unwrap())?;
            let _ = tx.auth().bind_device(ann, &key)?;
            tx.auth().bind_device(ann, &key)
        }),
        Err(Error::Invalid { .. })
    ));
    assert!(db.auth().remove_device(ann, first.unwrap()).unwrap());
    let _ = db.auth().bind_device(ann, &key).unwrap();
    assert_eq!(db.auth().devices(ann).unwrap().len(), 32);
}

#[test]
fn test_removing_a_device_ends_only_its_sessions() {
    let t = TempDir::new("remove");
    let db = Database::open(&t.0).unwrap();
    let ann = sign_up(&db, "ann@example.com");
    let (one, two) = (Signer::ed25519(7), Signer::p256());
    let first = db.auth().bind_device(ann, &one.key()).unwrap();
    let second = db.auth().bind_device(ann, &two.key()).unwrap();
    let on_first = db
        .auth()
        .issue_session(ann, SessionSpec::web().device(first))
        .unwrap();
    let on_second = db
        .auth()
        .issue_session(ann, SessionSpec::web().device(second))
        .unwrap();
    let unbound = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
    assert!(matches!(prove(&db, &on_first, &one), Validation::Valid(_)));
    assert!(matches!(prove(&db, &on_second, &two), Validation::Valid(_)));

    assert!(db.auth().remove_device(ann, first).unwrap());
    assert!(!db.auth().remove_device(ann, first).unwrap());
    assert_eq!(
        db.auth().validate(&on_first).unwrap(),
        Validation::Revoked {
            reason: RevokeReason::Revoked
        }
    );
    assert!(matches!(
        db.auth().validate(&on_second).unwrap(),
        Validation::Valid(_)
    ));
    assert!(matches!(
        db.auth().validate(&unbound).unwrap(),
        Validation::Valid(_)
    ));
    let left = db.auth().devices(ann).unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].id(), second);
    // A removed device binds no new session.
    assert!(
        db.auth()
            .issue_session(ann, SessionSpec::web().device(first))
            .is_err()
    );
}

#[test]
fn test_a_binding_survives_a_reopen_and_needs_a_new_proof() {
    for checkpointing in [false, true] {
        let t = TempDir::new(if checkpointing { "ckpt" } else { "reopen" });
        let open = || {
            let builder = Database::builder(&t.0);
            if checkpointing {
                builder.checkpoint_every(1).open().unwrap()
            } else {
                builder.open().unwrap()
            }
        };
        let signer = Signer::p256();
        let (ann, device, token, unbound, challenge) = {
            let db = open();
            let ann = sign_up(&db, "ann@example.com");
            let device = db.auth().bind_device(ann, &signer.key()).unwrap();
            let token = db
                .auth()
                .issue_session(ann, SessionSpec::web().device(device))
                .unwrap();
            let unbound = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
            assert!(matches!(prove(&db, &token, &signer), Validation::Valid(_)));
            next_ms();
            let challenge = db.auth().device_challenge(&token).unwrap().unwrap();
            // One more commit, so a checkpoint after it holds the sessions.
            let _ = sign_up(&db, "bob@example.com");
            (ann, device, token, unbound, *challenge.as_bytes())
        };
        let db = open();
        let devices = db.auth().devices(ann).unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].id(), device);
        assert_eq!(devices[0].algorithm(), DeviceAlgorithm::P256);
        // The proof was this process's: the session needs a new one.
        assert_eq!(db.auth().validate(&token).unwrap(), Validation::ProofNeeded);
        // A challenge from before the reopen is refused.
        assert_eq!(
            db.auth()
                .prove_device(&token, &challenge, &signer.sign(&challenge))
                .unwrap(),
            Validation::ProofNeeded
        );
        assert!(matches!(
            prove(&db, &token, &signer),
            Validation::Valid(s) if s.device() == Some(device)
        ));
        assert!(matches!(
            db.auth().validate(&unbound).unwrap(),
            Validation::Valid(s) if s.device().is_none()
        ));
    }
}

#[test]
fn test_a_challenge_works_only_in_the_process_that_made_it() {
    let t = TempDir::new("instance");
    let copy = TempDir::new("instance-copy");
    let signer = Signer::ed25519(8);
    let token = {
        let db = Database::open(&t.0).unwrap();
        let ann = sign_up(&db, "ann@example.com");
        let device = db.auth().bind_device(ann, &signer.key()).unwrap();
        db.auth()
            .issue_session(ann, SessionSpec::web().device(device))
            .unwrap()
    };
    copy_dir(&t.0, &copy.0);
    // The same keys, the same sessions, another instance.
    let a = Database::open(&t.0).unwrap();
    let b = Database::open(&copy.0).unwrap();
    let from_a = a.auth().device_challenge(&token).unwrap().unwrap();
    let from_b = b.auth().device_challenge(&token).unwrap().unwrap();
    for (db, theirs) in [(&b, &from_a), (&a, &from_b)] {
        assert_eq!(
            db.auth()
                .prove_device(&token, theirs.as_bytes(), &signer.sign(theirs.as_bytes()))
                .unwrap(),
            Validation::ProofNeeded
        );
    }
    for (db, own) in [(&a, &from_a), (&b, &from_b)] {
        assert!(matches!(
            db.auth()
                .prove_device(&token, own.as_bytes(), &signer.sign(own.as_bytes()))
                .unwrap(),
            Validation::Valid(_)
        ));
    }
}

#[test]
fn test_rotation_keeps_the_binding_and_the_proof() {
    let t = TempDir::new("rotate");
    let db = Database::open(&t.0).unwrap();
    let ann = sign_up(&db, "ann@example.com");
    let signer = Signer::ed25519(10);
    let device = db.auth().bind_device(ann, &signer.key()).unwrap();
    let token = db
        .auth()
        .issue_session(ann, SessionSpec::web().device(device))
        .unwrap();
    // Unproved, a bound session is not renewed.
    assert!(matches!(
        db.auth().rotate(&token),
        Err(Error::Invalid { .. })
    ));
    assert!(matches!(prove(&db, &token, &signer), Validation::Valid(_)));
    let rotated = db.auth().rotate(&token).unwrap();
    assert_eq!(
        db.auth().validate(&token).unwrap(),
        Validation::Revoked {
            reason: RevokeReason::Rotated
        }
    );
    assert!(matches!(
        db.auth().validate(&rotated).unwrap(),
        Validation::Valid(s) if s.device() == Some(device)
    ));
    // The challenge sequence carries over: the new session proves again.
    next_ms();
    assert!(matches!(
        prove(&db, &rotated, &signer),
        Validation::Valid(_)
    ));
}

#[test]
fn test_erasing_an_account_removes_its_devices() {
    let t = TempDir::new("erase");
    let db = Database::open(&t.0).unwrap();
    let ann = sign_up(&db, "ann@example.com");
    let bob = sign_up(&db, "bob@example.com");
    let signer = Signer::ed25519(11);
    let device = db.auth().bind_device(ann, &signer.key()).unwrap();
    let _ = db.auth().bind_device(ann, &Signer::p256().key()).unwrap();
    let _ = db.auth().bind_device(bob, &signer.key()).unwrap();
    let token = db
        .auth()
        .issue_session(ann, SessionSpec::web().device(device))
        .unwrap();
    db.auth().erase_account(ann).unwrap();
    assert!(db.auth().devices(ann).unwrap().is_empty());
    assert_eq!(db.auth().devices(bob).unwrap().len(), 1);
    assert_eq!(
        db.auth().validate(&token).unwrap(),
        Validation::Revoked {
            reason: RevokeReason::Erased
        }
    );
    drop(db);
    let db = Database::open(&t.0).unwrap();
    assert!(db.auth().devices(ann).unwrap().is_empty());
    assert_eq!(db.auth().devices(bob).unwrap().len(), 1);
}

#[test]
fn test_keys_and_intervals_are_checked_when_made() {
    let signer = EcdsaP256SigningKey::generate().unwrap();
    let point = signer.public_key_sec1();
    assert!(DeviceKey::p256(&point).is_ok());
    // Not 65 bytes, compressed, not uncompressed, not on the curve.
    assert!(DeviceKey::p256(&point[..64]).is_err());
    let mut compressed = [0u8; 33];
    compressed[0] = 2 + (point[64] & 1);
    compressed[1..].copy_from_slice(&point[1..33]);
    assert!(DeviceKey::p256(&compressed).is_err());
    let mut tagged = point;
    tagged[0] = 6;
    assert!(DeviceKey::p256(&tagged).is_err());
    let mut off = point;
    off[64] ^= 1;
    assert!(DeviceKey::p256(&off).is_err());

    let spec = SessionSpec::web();
    assert!(spec.prove_every(Duration::from_secs(59)).is_err());
    assert!(spec.prove_every(Duration::from_secs(86_401)).is_err());
    for every in [60, 86_400] {
        assert_eq!(
            spec.prove_every(Duration::from_secs(every))
                .unwrap()
                .proof_interval(),
            Duration::from_secs(every)
        );
    }
    assert_eq!(spec.bound_device(), None);
}
