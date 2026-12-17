//! Write the fixtures `tests/upgrade.rs` opens as databases with every
//! one-way step taken, and print the values the test checks.
//!
//! From the repository root, with Rust 1.87 or later (feature `device`):
//!
//! ```text
//! cargo run --release --features totp,passkey,device,audit-export --example write_fixture -- tests/fixtures
//! ```
//!
//! It writes, for the version `V` it is built from, and refuses to start
//! if any of them exists:
//!
//! - `steps-V`: the database, closed.
//! - `steps-V-stopped`: the same steps in another database, then a few
//!   commits after the last checkpoint, and the process exits without
//!   closing it, so its log holds commits the stores have not taken.
//! - `steps-V-backup`: the backup `enable_value_files` took of `steps-V`.
//! - `steps-V-audit.bin`: a signed export of `steps-V`'s default realm's
//!   audit chain.
//!
//! - `shipment-V-backup` and `shipment-V.bin`: a backup of another new
//!   database, and the replica shipment of its commits after the backup,
//!   for a replica restored from it (see `write_shipment`).
//!
//! Then it prints the two `Written` constants and the `SHIPPED` constant
//! for `tests/upgrade.rs`; paste them over the ones there. With
//! `--shipment <fixtures directory>` it writes and prints only the
//! shipment fixtures. The test passes straight after: TOTP
//! is confirmed with the previous step's code. The content is made up for
//! the test, and the root key the databases are re-keyed to is
//! [`ROOT_KEY`], a test key that protects nothing else.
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
    path::Path,
    process::ExitCode,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use nex_db::{
    Action, Asset, AuditExport, CommitOptions, Database, DeviceKey, Entity, Feature, Keys, Locale,
    PasskeyRegistration, Patch, RealmPolicy, RelyingParty, RestorePoint, Revisions, Role,
    SessionSpec, SpaceSpec, Type,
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
const GIL: (&str, &str) = ("gil@example.com", "shipped to the replica");
const EVE: (&str, &str) = ("eve@example.com", "erased before shipping");
const ORIGIN: &str = "https://example.com";
const DEVICE_SEED: [u8; 32] = [9; 32];
const PASSKEY_SEED: [u8; 32] = [7; 32];

type Res<T> = Result<T, Box<dyn std::error::Error>>;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let outcome = match args.as_slice() {
        [dir] => write_all(Path::new(dir)).and_then(|()| write_shipment(Path::new(dir))),
        [flag, dir] if flag == "--shipment" => write_shipment(Path::new(dir)),
        // The stopped fixture, run as a child process that exits without
        // closing: `--stopped <database> <scratch>`.
        [flag, db, scratch] if flag == "--stopped" => {
            let scratch = Path::new(scratch);
            std::fs::create_dir_all(scratch)
                .map_err(Into::into)
                .and_then(|()| {
                    write(
                        Path::new(db),
                        &scratch.join("backup"),
                        &scratch.join("audit.bin"),
                        true,
                    )
                })
                .map(|_| ())
        }
        _ => Err("usage: write_fixture [--shipment] <fixtures directory>".into()),
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Write the four fixtures into `dir` and print the two constants.
fn write_all(dir: &Path) -> Res<()> {
    let name = format!("steps-{}", env!("CARGO_PKG_VERSION"));
    let closed = dir.join(&name);
    let stopped = dir.join(format!("{name}-stopped"));
    let backup = dir.join(format!("{name}-backup"));
    let audit = dir.join(format!("{name}-audit.bin"));
    let scratch = dir.join(format!(".{name}-scratch"));
    for path in [&closed, &stopped, &backup, &audit, &scratch] {
        if path.exists() {
            return Err(format!("{} exists", path.display()).into());
        }
    }
    let closed_values = write(&closed, &backup, &audit, false)?;
    let child = std::process::Command::new(env::current_exe()?)
        .arg("--stopped")
        .arg(&stopped)
        .arg(&scratch)
        .output()?;
    std::fs::remove_dir_all(&scratch)?;
    if !child.status.success() {
        return Err(String::from_utf8_lossy(&child.stderr).into_owned().into());
    }
    println!("    // Written by nex-db {}.", env!("CARGO_PKG_VERSION"));
    print_written("CLOSED", &name, &closed_values);
    print_written(
        "STOPPED",
        &format!("{name}-stopped"),
        &String::from_utf8(child.stdout)?,
    );
    Ok(())
}

/// Write the shipment fixtures into `dir` and print the `SHIPPED`
/// constant. A new database under [`ROOT_KEY`] with commit keys: an
/// account and a published page, then the backup (`shipment-V-backup`);
/// then an account with recovery codes and a session, an account made and
/// erased, and a published page. A replica restored from the backup
/// receives the shipment of the commits after it (`shipment-V.bin`) before
/// it is written.
fn write_shipment(dir: &Path) -> Res<()> {
    let name = format!("shipment-{}", env!("CARGO_PKG_VERSION"));
    let backup = dir.join(format!("{name}-backup"));
    let shipment = dir.join(format!("{name}.bin"));
    let scratch = dir.join(format!(".{name}-scratch"));
    for path in [&backup, &shipment, &scratch] {
        if path.exists() {
            return Err(format!("{} exists", path.display()).into());
        }
    }
    let written = ship_into(&backup, &shipment, &scratch);
    std::fs::remove_dir_all(&scratch)?;
    let values = written?;
    println!("    // Written by nex-db {}.", env!("CARGO_PKG_VERSION"));
    println!("    const SHIPPED: Shipped = Shipped {{");
    println!("        name: \"{name}\",");
    for line in values.lines() {
        println!("        {line}");
    }
    println!("    }};");
    Ok(())
}

fn ship_into(backup: &Path, shipment: &Path, scratch: &Path) -> Res<String> {
    let open = |path: &Path| {
        let mut root = ROOT_KEY;
        Database::builder(path).keys(Keys::secret(&mut root))
    };
    let db = open(&scratch.join("primary")).open()?;
    db.enable_commit_keys()?;
    let ann = db.auth().sign_up(ANN.0, ANN.1)?;
    let before = db
        .content()
        .create(Entity::new("page").field("title", "Before").path("/before"))?;
    let _ = db.content().publish(before)?;
    let _ = db.backup(backup)?;

    let gil = db.auth().sign_up(GIL.0, GIL.1)?;
    let codes = db.auth().new_recovery_codes(gil)?;
    let token = db.auth().issue_session(gil, SessionSpec::new(days(400))?)?;
    let eve = db.auth().sign_up(EVE.0, EVE.1)?;
    db.auth().erase_account(eve)?;
    let page = db.content().create(
        Entity::new("page")
            .field("title", "Shipped")
            .path("/shipped"),
    )?;
    let _ = db.content().publish(page)?;

    let replica = scratch.join("replica");
    let _ = nex_db::restore(backup, &replica, RestorePoint::Latest)?;
    let follower = open(&replica).open_replica()?;
    let mut bytes = Vec::new();
    let last = db.ship(follower.position(), &mut bytes)?;
    if last != db.position() || follower.receive(&mut bytes.as_slice())? != last {
        return Err("the shipment did not reach the primary's position".into());
    }
    if follower.auth().account(gil)?.is_none() {
        return Err("the replica does not read the shipped account".into());
    }
    std::fs::write(shipment, &bytes)?;

    use std::fmt::Write as _;
    let mut v = String::new();
    let recovery = codes.codes().next().ok_or("no recovery codes")?.to_owned();
    writeln!(v, "position: {},", last.get())?;
    for (field, value) in [
        ("ann", ann.to_string()),
        ("gil", gil.to_string()),
        ("eve", eve.to_string()),
        ("token", token.as_str().to_owned()),
        ("recovery", recovery),
        ("page", page.to_string()),
    ] {
        writeln!(v, "{field}: \"{value}\",")?;
    }
    Ok(v)
}

fn print_written(constant: &str, name: &str, values: &str) {
    println!("    const {constant}: Written = Written {{");
    println!("        name: \"{name}\",");
    for line in values.lines() {
        println!("        {line}");
    }
    println!("    }};");
}

fn days(n: u64) -> Duration {
    Duration::from_secs(n * 24 * 60 * 60)
}

/// Take every step in a new database at `dir`, with the switch's backup
/// at `backup` and the audit export at `audit`, and return the values the
/// test checks, one field a line. With `stop`, write a few commits more and
/// exit without closing the database.
fn write(dir: &Path, backup: &Path, audit: &Path, stop: bool) -> Res<String> {
    let db = Database::open(dir)?;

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
    // Confirmed with the previous step's code (inside the one step of drift
    // a check allows), so the step the test signs in with is later than the
    // last one taken even straight after this run. Not in a step's last two
    // seconds, so the check runs in the step the code was made for.
    let mut now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    if now.as_secs() % 30 >= 28 {
        std::thread::sleep(Duration::from_secs(3));
        now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    }
    let previous = now.as_secs() - 30;
    let code = format!("{:06}", crypt_io::otp::totp(&secret, previous, 6)?);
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
    std::fs::write(audit, export.to_bytes())?;
    let public = db.auth().audit_public_key()?;
    let _ = AuditExport::from_bytes(&export.to_bytes(), &public)?;

    // Value files, then a value large enough to go to them.
    let _ = db.enable_value_files(backup)?;
    // Value files are used from the next open.
    drop(db);
    let mut root = ROOT_KEY;
    let db = Database::builder(dir)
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

    use std::fmt::Write as _;
    let mut v = String::new();
    let recovery = codes.codes().next().ok_or("no recovery codes")?.to_owned();
    for (field, value) in [
        ("ann", ann.to_string()),
        ("bob", bob.to_string()),
        ("dan", dan.to_string()),
        ("carol", carol.to_string()),
        ("token", token.as_str().to_owned()),
        ("bound", bound.as_str().to_owned()),
        ("key", key.as_str().to_owned()),
        ("revoked", revoked.as_str().to_owned()),
        ("recovery", recovery),
        ("totp", enrollment.secret().as_str().to_owned()),
        ("profile", profile.to_string()),
        ("about", about.to_string()),
        ("old", old.to_string()),
        ("post", post.to_string()),
        ("launch", launch.to_string()),
        ("later", later.to_string()),
        ("image", image.to_string()),
        ("thumb", thumb.to_string()),
        ("keyed", keyed.to_string()),
        ("guide", guide.to_string()),
        ("after", after.to_string()),
        ("big", big.to_string()),
    ] {
        writeln!(v, "{field}: \"{value}\",")?;
    }
    writeln!(v, "audit_key: {public:?},")?;
    match last {
        Some(tail) => {
            writeln!(v, "tail: Some(\"{tail}\"),")?;
            print!("{v}");
            std::process::exit(0);
        }
        None => writeln!(v, "tail: None,")?,
    }
    drop(db);
    Ok(v)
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
