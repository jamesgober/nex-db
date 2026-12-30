//! Random account operations before and after a restore point, in two
//! realms (enrol and remove a TOTP secret, passkeys, devices, sessions,
//! API keys, recovery codes, identifiers, new passwords, roles, bans,
//! erasures, and backups between them), then a restore to each point and
//! an open. Every open succeeds, nothing taken away after the point is
//! back, what was never taken away still works, and
//! `RestoreRemovedSecondFactor` names exactly the accounts still there
//! whose TOTP secret or passkey was removed after the point. Shared by
//! `backup.rs` and `split.rs`; bounded, with fixed seeds.

use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use nex_db::{
    AccountId, ApiKeyCheck, Auth, Database, PasswordCheck, Position, RealmPolicy, RestorePoint,
    Role, RoleId, SecurityEvent, SessionSpec, Standing, Validation,
};

const PASSWORD: &str = "correct horse battery staple";

/// The seeds every run takes, and more from `NEX_RESTORE_SEEDS` (numbers
/// separated by commas) for a longer run by hand.
pub(crate) fn seeds(fixed: &[u64]) -> Vec<u64> {
    let mut seeds = fixed.to_vec();
    if let Ok(more) = std::env::var("NEX_RESTORE_SEEDS") {
        seeds.extend(more.split(',').filter_map(|s| s.trim().parse::<u64>().ok()));
    }
    seeds
}

/// The security events an open raised.
#[derive(Clone, Default)]
pub(crate) struct Events(Arc<Mutex<Vec<SecurityEvent>>>);

impl nex_db::Observer for Events {
    fn on_security_event(&self, event: &SecurityEvent) {
        self.0.lock().unwrap().push(*event);
    }
}

/// A small generator with a fixed sequence for each seed.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// What gives an account access, and how to tell that it still does.
enum What {
    Account,
    Password(String),
    Identifier(String),
    #[cfg(feature = "totp")]
    Totp(Vec<u8>),
    #[cfg(feature = "passkey")]
    Passkey(nex_db::PasskeyId),
    #[cfg(feature = "device")]
    Device(nex_db::DeviceId),
    Session(String),
    ApiKey(String),
    Code(String),
    Role(RoleId),
}

impl What {
    fn name(&self) -> &'static str {
        match self {
            What::Account => "account",
            What::Password(_) => "password",
            What::Identifier(_) => "identifier",
            #[cfg(feature = "totp")]
            What::Totp(_) => "totp secret",
            #[cfg(feature = "passkey")]
            What::Passkey(_) => "passkey",
            #[cfg(feature = "device")]
            What::Device(_) => "device",
            What::Session(_) => "session",
            What::ApiKey(_) => "api key",
            What::Code(_) => "recovery code",
            What::Role(_) => "role",
        }
    }
}

/// One thing that gave access: made at point `made`, taken away at point
/// `gone` (each point is the position after that step; 0 is the first
/// backup).
struct Item {
    account: usize,
    what: What,
    made: usize,
    gone: Option<usize>,
}

struct Account {
    realm: usize,
    id: AccountId,
    primary: String,
    passwords: Vec<String>,
    banned: bool,
    erased: bool,
}

#[derive(Default)]
struct Model {
    accounts: Vec<Account>,
    items: Vec<Item>,
    made: u32,
    /// The two roles of each realm, defined before the first backup.
    roles: Vec<[RoleId; 2]>,
}

impl Model {
    fn add(&mut self, account: usize, what: What, made: usize) {
        self.items.push(Item {
            account,
            what,
            made,
            gone: None,
        });
    }

    /// Take away, at `step`, every live item of `account` that `which`
    /// picks.
    fn take(&mut self, account: usize, step: usize, which: impl Fn(&What) -> bool) {
        for item in &mut self.items {
            if item.account == account && item.gone.is_none() && which(&item.what) {
                item.gone = Some(step);
            }
        }
    }

    /// A live account that `ok` accepts, at random.
    fn account(&self, rng: &mut Rng, ok: impl Fn(&Account) -> bool) -> Option<usize> {
        let found: Vec<usize> = (0..self.accounts.len())
            .filter(|&n| !self.accounts[n].erased && ok(&self.accounts[n]))
            .collect();
        (!found.is_empty()).then(|| found[rng.below(found.len())])
    }

    /// A live item that `which` picks, of an account `ok` accepts, at
    /// random.
    fn item(
        &self,
        rng: &mut Rng,
        which: impl Fn(&What) -> bool,
        ok: impl Fn(&Account) -> bool,
    ) -> Option<usize> {
        let found: Vec<usize> = (0..self.items.len())
            .filter(|&n| {
                let item = &self.items[n];
                item.gone.is_none() && which(&item.what) && ok(&self.accounts[item.account])
            })
            .collect();
        (!found.is_empty()).then(|| found[rng.below(found.len())])
    }

    fn live(&self, account: usize, which: impl Fn(&What) -> bool) -> usize {
        self.items
            .iter()
            .filter(|i| i.account == account && i.gone.is_none() && which(&i.what))
            .count()
    }

    fn next(&mut self) -> u32 {
        self.made += 1;
        self.made
    }
}

fn auth_of(db: &Database, realm: usize) -> Auth<'_> {
    if realm == 0 {
        db.auth()
    } else {
        db.auth_realm("staff").unwrap()
    }
}

fn accepted(auth: &Auth<'_>, identifier: &str, password: &str) -> bool {
    matches!(
        auth.verify_password(identifier, password),
        Ok(PasswordCheck::Verified(_) | PasswordCheck::NeedsSecondFactor { .. })
    )
}

fn new_account(db: &Database, m: &mut Model, realm: usize, step: usize) {
    let n = m.next();
    let primary = format!("user{n}@example.com");
    let auth = auth_of(db, realm);
    let hash = auth.hash_password(PASSWORD).unwrap();
    let id = auth.create_account(&primary, &hash).unwrap();
    m.accounts.push(Account {
        realm,
        id,
        primary,
        passwords: vec![PASSWORD.to_owned()],
        banned: false,
        erased: false,
    });
    let a = m.accounts.len() - 1;
    m.add(a, What::Account, step);
    m.add(a, What::Password(PASSWORD.to_owned()), step);
}

#[cfg(feature = "totp")]
fn unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[cfg(feature = "totp")]
fn base32_decode(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut buffer, mut bits) = (0u32, 0);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => panic!("not base32"),
        };
        buffer = (buffer << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    out
}

#[cfg(feature = "totp")]
fn code_at(secret: &[u8], at: u64) -> String {
    format!("{:06}", crypt_io::otp::totp(secret, at, 6).unwrap())
}

/// Register a passkey with credential id `n`.
#[cfg(feature = "passkey")]
fn add_passkey(auth: &Auth<'_>, account: AccountId, n: u32) -> nex_db::PasskeyId {
    use nex_db::{PasskeyRegistration, RelyingParty};
    let origin = "https://example.com";
    let rp = RelyingParty::new("example.com", origin);
    let key = crypt_io::sign::Ed25519SigningKey::from_seed(&[7; 32]).unwrap();
    let challenge = auth.passkey_registration(account).unwrap();
    let id = format!("credential-{n}");
    // COSE_Key: {1: 1 (OKP), 3: -8 (EdDSA), -1: 6 (Ed25519), -2: x}.
    let mut cose = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
    cose.extend_from_slice(&key.public_key());
    let mut data = crypt_io::hash::sha256(b"example.com").to_vec();
    data.push(0x45);
    data.extend_from_slice(&0u32.to_be_bytes());
    data.extend_from_slice(&[0; 16]);
    data.extend_from_slice(&(id.len() as u16).to_be_bytes());
    data.extend_from_slice(id.as_bytes());
    data.extend_from_slice(&cose);
    let client = format!(
        r#"{{"type":"webauthn.create","challenge":"{}","origin":"{origin}","crossOrigin":false}}"#,
        challenge.to_base64url()
    );
    auth.add_passkey(
        account,
        &rp,
        &PasskeyRegistration::new(client.as_bytes(), &data),
    )
    .unwrap()
}

/// A role change on an account at random: its roles replaced by a random
/// set of its realm's two. Drawn from a generator of its own, so the
/// other operations of a seed stay as they were.
fn change_roles(db: &Database, m: &mut Model, rng: &mut Rng, step: usize) {
    let Some(a) = m.account(rng, |a| !a.banned) else {
        return;
    };
    let realm = m.accounts[a].realm;
    let pick = rng.below(4);
    let roles: Vec<RoleId> = (0..2)
        .filter(|bit| pick & (1 << bit) != 0)
        .map(|bit| m.roles[realm][bit])
        .collect();
    auth_of(db, realm)
        .assign_roles(m.accounts[a].id, &roles)
        .unwrap();
    m.take(
        a,
        step,
        |w| matches!(w, What::Role(r) if !roles.contains(r)),
    );
    for role in roles {
        if m.live(a, |w| matches!(w, What::Role(r) if *r == role)) == 0 {
            m.add(a, What::Role(role), step);
        }
    }
}

/// One operation at random, on an account it applies to; false when the
/// one drawn applies to none (the caller draws again).
fn step_once(db: &Database, m: &mut Model, rng: &mut Rng, step: usize, backup: &Path) -> bool {
    // A banned account is only erased.
    let usable = |a: &Account| !a.banned;
    match rng.below(20) {
        0 => {
            new_account(db, m, rng.below(2), step);
            true
        }
        #[cfg(feature = "totp")]
        1 | 2 => {
            let Some(a) = m.account(rng, usable) else {
                return false;
            };
            if m.live(a, |w| matches!(w, What::Totp(_))) > 0 {
                return false;
            }
            let account = &m.accounts[a];
            let auth = auth_of(db, account.realm);
            let secret = base32_decode(&auth.add_totp(account.id).unwrap().secret());
            assert!(
                auth.confirm_totp(account.id, &code_at(&secret, unix()))
                    .unwrap()
            );
            m.add(a, What::Totp(secret), step);
            true
        }
        #[cfg(feature = "totp")]
        3 | 4 => {
            let Some(i) = m.item(rng, |w| matches!(w, What::Totp(_)), usable) else {
                return false;
            };
            let a = m.items[i].account;
            let account = &m.accounts[a];
            assert!(auth_of(db, account.realm).remove_totp(account.id).unwrap());
            m.items[i].gone = Some(step);
            true
        }
        5 => {
            let Some(a) = m.account(rng, |_| true) else {
                return false;
            };
            let account = &m.accounts[a];
            auth_of(db, account.realm)
                .erase_account(account.id)
                .unwrap();
            m.accounts[a].erased = true;
            m.take(a, step, |_| true);
            true
        }
        6 => {
            let Some(a) = m.account(rng, usable) else {
                return false;
            };
            let password = format!("a password made at step {step}");
            let account = &m.accounts[a];
            let auth = auth_of(db, account.realm);
            let hash = auth.hash_password(&password).unwrap();
            auth.set_password(account.id, &hash).unwrap();
            m.take(a, step, |w| {
                matches!(w, What::Password(_) | What::Session(_))
            });
            m.accounts[a].passwords.push(password.clone());
            m.add(a, What::Password(password), step);
            true
        }
        #[cfg(feature = "passkey")]
        7 => {
            let Some(a) = m.account(rng, usable) else {
                return false;
            };
            let n = m.next();
            let account = &m.accounts[a];
            let id = add_passkey(&auth_of(db, account.realm), account.id, n);
            m.add(a, What::Passkey(id), step);
            true
        }
        #[cfg(feature = "passkey")]
        8 => {
            let Some(i) = m.item(rng, |w| matches!(w, What::Passkey(_)), usable) else {
                return false;
            };
            let What::Passkey(id) = m.items[i].what else {
                return false;
            };
            let account = &m.accounts[m.items[i].account];
            assert!(
                auth_of(db, account.realm)
                    .remove_passkey(account.id, id)
                    .unwrap()
            );
            m.items[i].gone = Some(step);
            true
        }
        #[cfg(feature = "device")]
        9 => {
            let Some(a) = m.account(rng, usable) else {
                return false;
            };
            let n = m.next();
            let signer =
                crypt_io::sign::Ed25519SigningKey::from_seed(&[(n % 250) as u8 + 1; 32]).unwrap();
            let account = &m.accounts[a];
            let id = auth_of(db, account.realm)
                .bind_device(
                    account.id,
                    &nex_db::DeviceKey::ed25519(&signer.public_key()).unwrap(),
                )
                .unwrap();
            m.add(a, What::Device(id), step);
            true
        }
        #[cfg(feature = "device")]
        10 => {
            let Some(i) = m.item(rng, |w| matches!(w, What::Device(_)), usable) else {
                return false;
            };
            let What::Device(id) = m.items[i].what else {
                return false;
            };
            let account = &m.accounts[m.items[i].account];
            assert!(
                auth_of(db, account.realm)
                    .remove_device(account.id, id)
                    .unwrap()
            );
            m.items[i].gone = Some(step);
            true
        }
        11 => {
            // Two sessions at most, well under the per-account limit: an
            // eviction is not a removal.
            let Some(a) = m.account(rng, usable) else {
                return false;
            };
            if m.live(a, |w| matches!(w, What::Session(_))) >= 2 {
                return false;
            }
            let account = &m.accounts[a];
            let token = auth_of(db, account.realm)
                .issue_session(account.id, SessionSpec::web())
                .unwrap();
            m.add(a, What::Session(token.as_str().to_owned()), step);
            true
        }
        12 => {
            let Some(i) = m.item(rng, |w| matches!(w, What::Session(_)), usable) else {
                return false;
            };
            let What::Session(token) = &m.items[i].what else {
                return false;
            };
            let account = &m.accounts[m.items[i].account];
            assert!(auth_of(db, account.realm).revoke(token).unwrap());
            m.items[i].gone = Some(step);
            true
        }
        13 => {
            let Some(a) = m.account(rng, usable) else {
                return false;
            };
            let account = &m.accounts[a];
            let key = auth_of(db, account.realm)
                .create_api_key(account.id, &["read"], None)
                .unwrap();
            m.add(a, What::ApiKey(key.as_str().to_owned()), step);
            true
        }
        14 => {
            let Some(i) = m.item(rng, |w| matches!(w, What::ApiKey(_)), usable) else {
                return false;
            };
            let What::ApiKey(text) = &m.items[i].what else {
                return false;
            };
            let account = &m.accounts[m.items[i].account];
            let auth = auth_of(db, account.realm);
            let Ok(ApiKeyCheck::Valid { id, .. }) = auth.validate_api_key(text) else {
                return false;
            };
            assert!(auth.revoke_api_key(id).unwrap());
            m.items[i].gone = Some(step);
            true
        }
        15 => {
            let Some(a) = m.account(rng, usable) else {
                return false;
            };
            let account = &m.accounts[a];
            let codes = auth_of(db, account.realm)
                .new_recovery_codes(account.id)
                .unwrap();
            m.take(a, step, |w| matches!(w, What::Code(_)));
            for code in codes.codes().take(2) {
                m.add(a, What::Code(code.to_owned()), step);
            }
            true
        }
        16 => {
            let Some(i) = m.item(rng, |w| matches!(w, What::Code(_)), usable) else {
                return false;
            };
            let What::Code(code) = &m.items[i].what else {
                return false;
            };
            let account = &m.accounts[m.items[i].account];
            assert!(
                auth_of(db, account.realm)
                    .use_recovery_code(account.id, code)
                    .unwrap()
            );
            m.items[i].gone = Some(step);
            true
        }
        17 => {
            // An identifier added, or one added before taken off.
            if rng.below(2) == 0 {
                let Some(a) = m.account(rng, usable) else {
                    return false;
                };
                let identifier = format!("extra{}@example.com", m.next());
                let account = &m.accounts[a];
                auth_of(db, account.realm)
                    .add_identifier(account.id, &identifier)
                    .unwrap();
                m.add(a, What::Identifier(identifier), step);
            } else {
                let Some(i) = m.item(rng, |w| matches!(w, What::Identifier(_)), usable) else {
                    return false;
                };
                let What::Identifier(identifier) = &m.items[i].what else {
                    return false;
                };
                let account = &m.accounts[m.items[i].account];
                assert!(
                    auth_of(db, account.realm)
                        .remove_identifier(account.id, identifier)
                        .unwrap()
                );
                m.items[i].gone = Some(step);
            }
            true
        }
        18 => {
            // A ban, or a sign-out everywhere.
            let Some(a) = m.account(rng, usable) else {
                return false;
            };
            let account = &m.accounts[a];
            let auth = auth_of(db, account.realm);
            if rng.below(2) == 0 {
                auth.set_standing(account.id, Standing::Banned { reason: 7 }, None)
                    .unwrap();
                m.accounts[a].banned = true;
                m.take(a, step, |w| {
                    matches!(w, What::Password(_) | What::Session(_) | What::ApiKey(_))
                });
            } else {
                let _ = auth.revoke_all(account.id).unwrap();
                m.take(a, step, |w| matches!(w, What::Session(_)));
            }
            true
        }
        19 => {
            let _ = db.backup(backup).unwrap();
            true
        }
        _ => false,
    }
}

/// True when `item` still gives access in the restored `db`.
fn works(db: &Database, m: &Model, item: &Item) -> bool {
    let account = &m.accounts[item.account];
    let auth = auth_of(db, account.realm);
    match &item.what {
        What::Account => auth.account(account.id).is_ok_and(|a| a.is_some()),
        What::Password(password) => accepted(&auth, &account.primary, password),
        What::Identifier(identifier) => account
            .passwords
            .iter()
            .any(|password| accepted(&auth, identifier, password)),
        #[cfg(feature = "totp")]
        What::Totp(secret) => {
            // The next step's code first: the one of its confirmation's step
            // is refused as used.
            let now = unix();
            [now + 30, now, now.saturating_sub(30)].iter().any(|at| {
                auth.check_totp(account.id, &code_at(secret, *at))
                    .is_ok_and(|ok| ok)
            })
        }
        #[cfg(feature = "passkey")]
        What::Passkey(id) => auth
            .passkeys(account.id)
            .is_ok_and(|keys| keys.iter().any(|k| k.id() == *id)),
        #[cfg(feature = "device")]
        What::Device(id) => auth
            .devices(account.id)
            .is_ok_and(|devices| devices.iter().any(|d| d.id() == *id)),
        What::Session(token) => matches!(auth.validate(token), Ok(Validation::Valid(_))),
        What::ApiKey(text) => matches!(auth.validate_api_key(text), Ok(ApiKeyCheck::Valid { .. })),
        What::Code(code) => auth
            .use_recovery_code(account.id, code)
            .is_ok_and(|used| used),
        What::Role(role) => auth
            .roles(account.id)
            .is_ok_and(|roles| roles.contains(role)),
    }
}

/// True when `works` tells for `item` whether it was kept: a ban takes
/// away the password and what signs in with it, a TOTP check, and the
/// recovery codes, so of a banned account only what is listed is asked.
fn told_when_kept(m: &Model, item: &Item) -> bool {
    let account = &m.accounts[item.account];
    if account.erased {
        return false;
    }
    if !account.banned {
        return true;
    }
    match &item.what {
        What::Account | What::Role(_) => true,
        #[cfg(feature = "passkey")]
        What::Passkey(_) => true,
        #[cfg(feature = "device")]
        What::Device(_) => true,
        _ => false,
    }
}

/// Run `steps` random operations after a first backup, back up again, and
/// restore to every `every`-th point (and the last), each opened with
/// `open`.
pub(crate) fn run(
    root: &Path,
    seed: u64,
    steps: usize,
    every: usize,
    open: &dyn Fn(&Path, Events) -> nex_db::Result<Database>,
) {
    let (live, backup) = (root.join("live"), root.join("backup"));
    let mut rng = Rng::new(seed);
    let mut role_rng = Rng::new(seed ^ 0x0005_EED0_F0E5);
    let mut m = Model::default();
    let mut points: Vec<Position> = Vec::new();
    {
        let db = open(&live, Events::default()).unwrap();
        db.define_realm("staff", RealmPolicy::new()).unwrap();
        for realm in 0..2 {
            let auth = auth_of(&db, realm);
            m.roles.push([
                auth.define_role(Role::new("editor").permission("post.publish"))
                    .unwrap(),
                auth.define_role(Role::new("admin").permission("site.manage"))
                    .unwrap(),
            ]);
        }
        // Never touched: signs in at every point.
        let hash = db.auth().hash_password(PASSWORD).unwrap();
        let _ = db
            .auth()
            .create_account("keeper@example.com", &hash)
            .unwrap();
        for realm in [0, 0, 1, 1] {
            new_account(&db, &mut m, realm, 0);
        }
        points.push(db.backup(&backup).unwrap().position());
        for step in 1..=steps {
            for _ in 0..16 {
                if step_once(&db, &mut m, &mut rng, step, &backup) {
                    break;
                }
            }
            if role_rng.below(3) == 0 {
                change_roles(&db, &mut m, &mut role_rng, step);
            }
            points.push(db.position());
        }
        let _ = db.backup(&backup).unwrap();
    }
    let last = points.len() - 1;
    for (k, point) in points.iter().enumerate() {
        if k % every != 0 && k != last {
            continue;
        }
        let at = format!("seed {seed}, point {k} of {last}");
        let into = root.join(format!("restored-{k}"));
        if let Err(err) = nex_db::restore(&backup, &into, RestorePoint::Position(*point)) {
            panic!("{at}: restore: {err}");
        }
        let events = Events::default();
        let db = match open(&into, events.clone()) {
            Ok(db) => db,
            Err(err) => panic!("{at}: open: {err}"),
        };
        // What was never taken away still works: asked first, since the
        // passwords tried below for what should be gone count as failures.
        let lost: Vec<String> = m
            .items
            .iter()
            .filter(|item| item.made <= k && item.gone.is_none() && told_when_kept(&m, item))
            .filter(|item| !works(&db, &m, item))
            .map(|item| {
                format!(
                    "{} of account {} (made at {})",
                    item.what.name(),
                    item.account,
                    item.made
                )
            })
            .collect();
        assert!(
            lost.is_empty(),
            "{at}: removed though nobody removed it: {lost:?}"
        );
        let back: Vec<String> = m
            .items
            .iter()
            .filter(|item| item.made <= k && item.gone.is_some_and(|gone| gone > k))
            .filter(|item| works(&db, &m, item))
            .map(|item| {
                format!(
                    "{} of account {} (made at {}, gone at {:?})",
                    item.what.name(),
                    item.account,
                    item.made,
                    item.gone
                )
            })
            .collect();
        assert!(back.is_empty(), "{at}: came back: {back:?}");
        assert!(
            accepted(&db.auth(), "keeper@example.com", PASSWORD),
            "{at}: an untouched account no longer signs in"
        );
        // Every account still there whose TOTP secret or passkey was
        // removed after the point is named, and no other.
        let mut named: Vec<AccountId> = events
            .0
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                SecurityEvent::RestoreRemovedSecondFactor { account } => Some(*account),
                _ => None,
            })
            .collect();
        named.sort_unstable();
        named.dedup();
        let mut expected: Vec<AccountId> = m
            .items
            .iter()
            .filter(|item| item.made <= k && item.gone.is_some_and(|gone| gone > k))
            .filter(|item| second_factor(&item.what) && !m.accounts[item.account].erased)
            .map(|item| m.accounts[item.account].id)
            .collect();
        expected.sort_unstable();
        expected.dedup();
        assert_eq!(
            named, expected,
            "{at}: the accounts named as having lost a second factor"
        );
        for event in events.0.lock().unwrap().iter() {
            if let SecurityEvent::RestoreRemovedSecondFactor { account } = event {
                let a = m
                    .accounts
                    .iter()
                    .find(|a| a.id == *account)
                    .unwrap_or_else(|| panic!("{at}: an event names an unknown account"));
                assert!(
                    auth_of(&db, a.realm).account(*account).unwrap().is_some(),
                    "{at}: an event names an account that is gone"
                );
            }
        }
        drop(db);
        let _ = std::fs::remove_dir_all(&into);
    }
}

/// A TOTP secret or a passkey: what `RestoreRemovedSecondFactor` is raised
/// for when a restore removes it again.
fn second_factor(what: &What) -> bool {
    match what {
        #[cfg(feature = "totp")]
        What::Totp(_) => true,
        #[cfg(feature = "passkey")]
        What::Passkey(_) => true,
        _ => false,
    }
}
