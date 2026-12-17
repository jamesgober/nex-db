//! Write the database `tests/upgrade.rs` opens as the fixture with every
//! one-way step taken, and print what the test checks.
//!
//! ```text
//! cargo run --release --all-features --example write_fixture -- <directory>
//! cargo run --release --all-features --example write_fixture -- <directory> --stop
//! ```
//!
//! `<directory>` must not exist. It receives `db` (the database),
//! `db.backup` (the backup `enable_value_files` takes), and `audit.bin` (a
//! signed audit export of the default realm). With `--stop` the program
//! exits without closing the database after a last few commits, so the log
//! holds commits the stores have not taken.
//!
//! The steps, in order: commit keys and every `Feature` but value files
//! enabled; accounts in two realms (one with a listing budget), a session,
//! API keys, recovery codes, a role, an external identity, and an account
//! with TOTP, a passkey, a bound device, and a device-bound session; pages
//! published, published twice, drafted over, deleted, translated, and kept
//! to a revision policy; a released and a scheduled release; an asset and
//! a variant; a keyed commit; a page in a second space; a re-key from the
//! key in the directory to `Keys::secret`; then value files, and a page
//! with a value large enough to go to them.

use std::{
    env,
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use nex_db::{
    Action, Asset, AuditExport, CommitOptions, Database, DeviceKey, Entity, Feature, Keys, Locale,
    PasskeyRegistration, Patch, RealmPolicy, RelyingParty, Revisions, Role, SessionSpec, SpaceSpec,
    Type,
};

/// The root key the database is re-keyed to. A test key, made for this
/// fixture; the test opens the database with it.
pub const ROOT_KEY: [u8; 32] = [
    0x6e, 0x65, 0x78, 0x2d, 0x64, 0x62, 0x20, 0x66, 0x69, 0x78, 0x74, 0x75, 0x72, 0x65, 0x20, 0x6b,
    0x65, 0x79, 0x2c, 0x20, 0x74, 0x65, 0x73, 0x74, 0x73, 0x20, 0x6f, 0x6e, 0x6c, 0x79, 0x21, 0x0a,
];

const ANN: (&str, &str) = ("ann@example.com", "correct horse battery staple");
const BOB: (&str, &str) = ("bob@example.com", "staff password one");
const DAN: (&str, &str) = ("dan@example.com", "second factor password");
const ORIGIN: &str = "https://example.com";
const DEVICE_SEED: [u8; 32] = [9; 32];
const PASSKEY_SEED: [u8; 32] = [7; 32];

type Res<T> = Result<T, Box<dyn std::error::Error>>;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let stop = args.iter().any(|a| a == "--stop");
    let Some(out) = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .map(PathBuf::from)
    else {
        eprintln!("usage: write_fixture <directory> [--stop]");
        return ExitCode::FAILURE;
    };
    if out.exists() {
        eprintln!("{} exists", out.display());
        return ExitCode::FAILURE;
    }
    match write(&out, stop) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn days(n: u64) -> Duration {
    Duration::from_secs(n * 24 * 60 * 60)
}

fn write(out: &Path, stop: bool) -> Res<()> {
    std::fs::create_dir_all(out)?;
    let dir = out.join("db");
    let db = Database::open(&dir)?;

    // The explicit steps, before anything uses them.
    db.enable_commit_keys()?;
    for feature in [
        Feature::Releases,
        Feature::SealedAudit,
        Feature::DraftReferences,
        Feature::RevisionPolicy,
    ] {
        db.enable(feature)?;
    }

    // Auth, default realm.
    let auth = db.auth();
    let ann = auth.sign_up(ANN.0, ANN.1)?;
    let token = auth.issue_session(ann, SessionSpec::new(days(400))?)?;
    let key = auth.create_api_key(ann, &["read"], None)?;
    let revoked = auth.create_api_key(ann, &["write"], None)?;
    let _ = auth.revoke_api_key(revoked.id())?;
    let codes = auth.new_recovery_codes(ann)?;
    let editor = auth.define_role(Role::new("editor").permission("publish"))?;
    auth.assign_roles(ann, &[editor])?;
    auth.link_external(ann, "github", "1234567")?;

    // An account with every second factor and a bound device.
    let dan = auth.sign_up(DAN.0, DAN.1)?;
    let enrollment = auth.add_totp(dan)?;
    let secret = base32_decode(&enrollment.secret());
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let code = format!("{:06}", crypt_io::otp::totp(&secret, now, 6)?);
    if !auth.confirm_totp(dan, &code)? {
        return Err("the TOTP code was refused".into());
    }
    let passkey = crypt_io::sign::Ed25519SigningKey::from_seed(&PASSKEY_SEED)?;
    let rp = RelyingParty::new("example.com", ORIGIN);
    let challenge = auth.passkey_registration(dan)?;
    let (data, client) = passkey_registration(&passkey, &challenge);
    let _ = auth.add_passkey(dan, &rp, &PasskeyRegistration::new(&client, &data))?;
    let device = crypt_io::sign::Ed25519SigningKey::from_seed(&DEVICE_SEED)?;
    let device = auth.bind_device(dan, &DeviceKey::ed25519(&device.public_key())?)?;
    let bound = auth.issue_session(dan, SessionSpec::new(days(400))?.device(device))?;

    // A second realm, with a listing budget other than the default.
    db.define_realm("staff", RealmPolicy::new().listing_budget(50))?;
    let bob = db.auth_realm("staff")?.sign_up(BOB.0, BOB.1)?;

    // Content in the default space.
    let content = db.content();
    content.define(Type::new("post").revisions(Revisions::Keep(2)))?;
    content.set_default_revisions(Revisions::Keep(5))?;
    let profile = content.create(
        Entity::new("page")
            .field("display_name", "Ann")
            .path("/u/ann"),
    )?;
    let _ = content.publish(profile)?;
    content.save_draft(profile, Patch::new().set("display_name", "Ann B"))?;
    let _ = content.publish(profile)?;
    let about = content.create(Entity::new("page").field("title", "About").path("/about"))?;
    let _ = content.publish(about)?;
    content.save_draft(about, Patch::new().set("title", "About us (draft)"))?;
    let fr = Locale::new("fr")?;
    db.commit(|tx| {
        tx.content().translate(
            about,
            fr,
            Patch::new().set("title", "A propos").path("/fr/about"),
        )?;
        tx.content().publish_in(about, &[fr]).map(|_| ())
    })?;
    let old = content.create(Entity::new("page").field("title", "Old").path("/old"))?;
    let _ = content.publish(old)?;
    content.delete(old)?;
    let post = content.create(Entity::new("post").field("title", "v1").path("/post"))?;
    for n in 1..=3 {
        content.save_draft(post, Patch::new().set("title", format!("v{n}")))?;
        let _ = content.publish(post)?;
    }

    // Releases: one published, one scheduled far ahead.
    let launch = content.create(Entity::new("page").field("title", "Launch").path("/launch"))?;
    let released = content.create_release("launch")?;
    content.add_to_release(released, launch, &[Locale::EN], Action::Publish)?;
    let _ = content.publish_release(released)?;
    let later = content.create(Entity::new("page").field("title", "Later").path("/later"))?;
    let scheduled = content.create_release("later")?;
    content.add_to_release(scheduled, later, &[Locale::EN], Action::Publish)?;
    content.schedule_release(scheduled, SystemTime::now() + days(36_500))?;

    // An asset and a variant of it.
    let image = content.create(
        Asset::new("image/png", 4_096, [0x11; 32])
            .dimensions(640, 480)
            .alt("A test image")
            .into(),
    )?;
    let thumb = content.create(
        Asset::new("image/png", 512, [0x22; 32])
            .dimensions(64, 48)
            .variant_of(image, "thumb")
            .into(),
    )?;

    // A keyed commit.
    let nex_db::Committed::New(keyed) = db.commit_with(
        CommitOptions::new().idempotency_key(b"fixture-commit-1"),
        |tx| {
            let rid = tx
                .content()
                .create(Entity::new("page").field("title", "Keyed").path("/keyed"))?;
            let _ = tx.content().publish(rid)?;
            Ok(rid)
        },
    )?
    else {
        return Err("a new idempotency key was a duplicate".into());
    };

    // A second space.
    db.define_space("docs", SpaceSpec::new(Locale::EN))?;
    let docs = db.content_space("docs")?;
    let guide = docs.create(Entity::new("page").field("title", "Guide").path("/guide"))?;
    let _ = docs.publish(guide)?;

    // Re-key from the key in the directory to a key held by the caller,
    // then write under the new keys.
    let mut root = ROOT_KEY;
    db.rekey(Keys::secret(&mut root))?;
    let carol = db
        .auth()
        .sign_up("carol@example.com", "written after the re-key")?;
    let after = content.create(Entity::new("page").field("title", "After").path("/after"))?;
    let _ = content.publish(after)?;
    // A checkpoint and a full merge, so the stores hold all of it.
    db.compact()?;

    // A signed export of the default realm's audit chain.
    let export = db.auth().audit_export(..)?;
    std::fs::write(out.join("audit.bin"), export.to_bytes())?;
    let public = db.auth().audit_public_key()?;
    let _ = AuditExport::from_bytes(&export.to_bytes(), &public)?;

    // Value files, then a value large enough to go to them.
    let _ = db.enable_value_files(out.join("db.backup"))?;
    // Value files are used from the next open.
    drop(db);
    let mut root = ROOT_KEY;
    let db = Database::builder(&dir)
        .keys(Keys::secret(&mut root))
        .open()?;
    let content = db.content();
    let body = "nex-db value file ".repeat(1_024);
    let big = content.create(
        Entity::new("page")
            .field("title", "Big")
            .field("body", body.as_str())
            .path("/big"),
    )?;
    let _ = content.publish(big)?;
    // Flushed and merged, so the value is in a value file.
    db.compact()?;

    let mut last = None;
    if stop {
        // Commits after the last checkpoint, left in the log.
        let tail = content.create(Entity::new("page").field("title", "Tail").path("/tail"))?;
        let _ = content.publish(tail)?;
        let _ = db.auth().sign_up("erin@example.com", "only in the log")?;
        last = Some(tail);
    }

    println!("// Written by nex-db {}.", env!("CARGO_PKG_VERSION"));
    println!("ann: \"{ann}\",");
    println!("bob: \"{bob}\",");
    println!("dan: \"{dan}\",");
    println!("carol: \"{carol}\",");
    println!("token: \"{}\",", token.as_str());
    println!("bound: \"{}\",", bound.as_str());
    println!("key: \"{}\",", key.as_str());
    println!("revoked: \"{}\",", revoked.as_str());
    println!(
        "recovery: \"{}\",",
        codes.codes().next().ok_or("no recovery codes")?
    );
    println!("totp: \"{}\",", enrollment.secret().as_str());
    println!("profile: \"{profile}\",");
    println!("about: \"{about}\",");
    println!("old: \"{old}\",");
    println!("post: \"{post}\",");
    println!("launch: \"{launch}\",");
    println!("later: \"{later}\",");
    println!("scheduled: \"{scheduled}\",");
    println!("image: \"{image}\",");
    println!("thumb: \"{thumb}\",");
    println!("keyed: \"{keyed}\",");
    println!("guide: \"{guide}\",");
    println!("after: \"{after}\",");
    println!("big: \"{big}\",");
    println!("audit_key: {public:?},");
    if let Some(tail) = last {
        println!("tail: \"{tail}\",");
        std::process::exit(0);
    }
    drop(db);
    Ok(())
}

/// `authenticatorData` and `clientDataJSON` of a passkey registration by a
/// software authenticator holding `key` under the credential id
/// `credential-1`.
fn passkey_registration(
    key: &crypt_io::sign::Ed25519SigningKey,
    challenge: &nex_db::PasskeyChallenge,
) -> (Vec<u8>, Vec<u8>) {
    // COSE_Key: {1: 1 (OKP), 3: -8 (EdDSA), -1: 6 (Ed25519), -2: x}.
    let mut cose = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
    cose.extend_from_slice(&key.public_key());
    let id = b"credential-1";
    let mut data = crypt_io::hash::sha256(b"example.com").to_vec();
    data.push(0x45); // user present, user verified, attested credential
    data.extend_from_slice(&0u32.to_be_bytes());
    data.extend_from_slice(&[0; 16]);
    data.extend_from_slice(&(id.len() as u16).to_be_bytes());
    data.extend_from_slice(id);
    data.extend_from_slice(&cose);
    let client = format!(
        r#"{{"type":"webauthn.create","challenge":"{}","origin":"{ORIGIN}","crossOrigin":false}}"#,
        challenge.to_base64url()
    );
    (data, client.into_bytes())
}

/// RFC 4648 base32 without padding.
fn base32_decode(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut bits, mut acc) = (0u32, 0u64);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => continue,
        };
        acc = (acc << 5) | u64::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}
