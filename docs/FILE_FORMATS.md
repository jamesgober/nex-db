<h1 align="center">
        <img width="99" alt="Rust logo" src="https://raw.githubusercontent.com/jamesgober/rust-collection/72baabd71f00e14aa9184efcb16fa3deddda3a0a/assets/rust-logo.svg">
    <br><b>nex-db</b><br>
    <sub><sup>FILE FORMATS</sup></sub>
</h1>
<div align="center">
    <sup>
        <a href="../README.md" title="Project Home"><b>HOME</b></a>
        <span>&nbsp;│&nbsp;</span>
        <a href="./README.md" title="Documentation"><b>DOCS</b></a>
        <span>&nbsp;│&nbsp;</span>
        <a href="./API.md" title="API"><b>API</b></a>
        <span>&nbsp;│&nbsp;</span>
        <a href="./LOG_FORMAT.md" title="Log format"><b>LOG FORMAT</b></a>
        <span>&nbsp;│&nbsp;</span>
        <span>FILE FORMATS</span>
    </sup>
</div>
<br>

What a database directory holds, and the bytes of each file nex-db writes
itself. The commit log has its own document, [LOG_FORMAT.md](./LOG_FORMAT.md).

**Status:** draft, with the same rules as the log format: formats may change
before 1.0 behind a format number, and are frozen for the 1.x line from 1.0.

All integers are little endian unless a field says big endian. Strings are
`str16` (a `u16` length, then UTF-8) and byte strings `bytes32` (a `u32`
length, then the bytes).

## The directory

```text
<database>/
├─ LOCK                  ownership of the directory
├─ core/
│   ├─ log/              the commit log (wal-db segments)
│   └─ catalog.ckpt      the catalog
├─ auth/
│   ├─ LOCK              ownership of the auth files (0.5)
│   ├─ keys              the root key (default key source only)
│   ├─ key.check         a check of the root key
│   ├─ keyring           the key ring of a re-keyed database (0.9.15)
│   ├─ sessions.ckpt     sessions and epochs, as of the last checkpoint
│   ├─ account-keys      each account's data key (0.5)
│   ├─ audit.chain       the audit chain
│   ├─ sealed            present while the database is sealed (0.9.13)
│   ├─ accounts/         the account store (lsm-db)
│   └─ realms/<id>/      each further realm (0.4): its own sessions.ckpt,
│                        account-keys, audit.chain, and accounts/
├─ content/
│   ├─ store/            the content store (lsm-db)
│   └─ spaces/<id>/store/  each further space's store (0.4)
└─ keys/
    └─ store/            the commit keys store (lsm-db), once
                         `enable_commit_keys` has run (0.9.29)
```

A further realm's keys derive from the root key with the label `nex-db 2026
realm root` and its collection id (big-endian `u32`). A realm's catalog
definition is its policy, empty for the defaults, else: `format u8 (1)`,
`lockout failures u32`, `lockout window ms u64`, `lockout ms u64`, `max
session ms u64`, `max idle ms u64` (0 for none), `pending verification u8`.
Since 0.9.14 a policy whose listing budget is not the default (10,000 items a
minute) is written as format 2: the same fields, then `listing budget u32`
(0 for no limit). Versions before 0.9.14 do not open a database with a
format 2 policy: they report the realm definition corrupt. A space's
definition is the settings it starts with, encoded as the `'m'` record
below, or empty.

Three more entries can appear:

- `core/SYNC_FAILED` (0.9.40): left when a write or sync to disk failed
  while the database was open. It holds a short text note; only its
  presence counts. An open that finds it, or `core/SYNC_FAILED.next` alone
  (a crash between its two renames), fails with `Error::SyncFailed` until
  it is removed (see `RECOVERY.md`).
- `core/reapply/` (0.5): a restored database holds it until it first
  opens (or, opened sealed, until its unseal): see [Backups](#backups).
  `core/reapply/DONE` (0.9.59) marks it applied; `core/reapply.done/`
  (0.9.59) is the folder renamed for its removal. Neither is read.
- Value files (0.9.44): once the catalog holds feature bit 5 (value files),
  each content store (`content/store/`, `content/spaces/<id>/store/`) opens
  with lsm-db's value files. Each value of 8 KiB or more, as stored
  (sealed), goes to a value file of the store, `val-<sequence>.vlog`, with
  a pointer to it in the store's runs, and the store writes lsm-db's
  version 2 `MANIFEST`, which lists the value files. Older versions do
  not read such a store; they refuse the catalog before they reach it
  (see [core/catalog.ckpt](#corecatalogckpt)).

A file that can be rebuilt from the log is rebuilt when it is missing or
fails its check; every other file that fails its check keeps the database
closed.

Every file nex-db writes whole (`catalog.ckpt`, `keys`, `key.check`,
`keyring`, `sessions.ckpt`, `sealed`, `core/SYNC_FAILED`, a backup's
`BACKUP` and `SWITCH`, and `account-keys` when sealed again) is written to
a temporary file, synced, and renamed over the old one, so a crash leaves the old file or the new one,
never a mix. Since 0.9.22 the synced file is first renamed to the file's
name with `.next` added (`account-keys.next` since 0.9.21), and a read that
finds no file but a `.next` copy takes the copy: on FAT and exFAT a rename
over a file removes the old one first, and a crash between the two steps
leaves the new file only there. A `.tmp` file is never read.

## LOCK

Holds the owning process id as decimal text. It is a marker, not the lock
itself: the lock is the operating system's lock on the open file, released
when the process ends however it ends. With Rust 1.89 or later nex-db uses
the standard file lock; with older compilers it opens the file without
sharing on Windows, and on Unix treats the file as held while the process it
names is alive.

`auth/LOCK` (0.5) is the same kind of lock on the auth files, held by the
process that opens the auth stores: the database's own process, or with
split auth its auth process. A database opening waits up to ten seconds for
it, for an auth process of the same database that is still ending.

## auth/sealed

Present while the database is sealed (0.9.13, `Database::seal`). It holds
the text `sealed` and a newline; only its presence counts. A seal writes it
(the file synced, then the directory) after its checkpoint and before it
drops the keys; an unseal removes it (then syncs the directory) after every
realm has its keys again and has written its `sessions.ckpt`. A database
that finds it opens sealed: it checks the root key against `key.check`, then
opens every realm without it. Earlier versions ignore the file and open
unsealed.

## core/catalog.ckpt

The whole catalog, rewritten after each change.

```text
format u16                2, or 3 when the catalog holds the commit keys
                          collection (0.9.29), or 4 when a feature other than
                          commit keys is enabled (0.9.30)
features u64              format 4 only: bit 0 commit keys, bit 1 releases,
                          bit 2 sealed audit records (0.9.31), bit 3 draft
                          references (0.9.39), bit 4 revision policy
                          (0.9.40), bit 5 value files (0.9.44)
sealed from u64           only when bit 2 is set: the sequence number of the
                          commit that set it; audit records of later commits
                          are sealed
backup path str16         only when bit 5 is set: the absolute path of the
                          backup taken before value files were enabled
backup position u64       only when bit 5 is set: the last commit that
                          backup holds
through u64               the sequence number of the last catalog change it holds
count u32
count times:
    id u32
    engine u16
    name str16
    definition bytes32
checksum [32]             BLAKE3 of every byte before it
```

A checkpoint whose checksum fails, or whose format is unknown, keeps the
database closed. A format above the newest a version knows (3 in 0.9.29, 4
from 0.9.30) is reported as made by a newer nex-db (`NewerFormat`, from
0.9.29); 0 and 1 as corrupt. From 0.9.30 a feature bit the version does not
know is reported the same way, so 0.9.30 refuses a database with sealed
audit records (bit 2) as made by a newer nex-db. Format 4 is what keeps
versions before 0.9.30 from opening a database with releases enabled; a database with only
commit keys enabled stays in format 3. Format 3 is laid out as format 2; its number is what keeps
versions before 0.9.29 from opening a database with commit keys enabled. A checkpoint with an empty log means the log was lost and
also keeps it closed.

Bit 0 is set in the stored mask whenever the catalog holds the commit keys
collection; it is never enabled on its own. A version from 0.9.29 on that
does not know a bit reports the database as made by a newer nex-db: bit 3
in 0.9.29 to 0.9.38, bit 4 in 0.9.29 to 0.9.39, bit 5 in 0.9.29 to 0.9.43.
0.9.28 and older report any format 4 checkpoint as corrupt. Bit 3 lets
entity heads be written in format 7, bit 4 lets types and space settings
carry revision policies (types format 4, space settings format 2, content
operation 16 in the log), and bit 5 turns on value files in content stores
(see [The directory](#the-directory)).

## auth/keys

The root key from which the auth engine derives its keys, when the database
uses the default key source (`Keys::in_directory()`). With `Keys::file(path)`
the same file lives at `path`, outside the directory; with `Keys::env(var)`
the key is 64 hexadecimal characters in an environment variable and no file
holds it.

```text
format u16       1
key [32]         random
checksum [32]    BLAKE3 of format and key
```

Created once, with the database. A database whose key file is missing or
damaged stays closed (`Error::KeyUnavailable`): a new key would make every
stored digest and sealed record useless. On Unix the file is readable by its
owner only. A re-key (0.9.15) from `Keys::in_directory()` to another source
deletes this file once the key ring is written.

## auth/key.check

`keyed BLAKE3(root key, "nex-db 2026 root key check")`, 32 bytes, written
with the database (or at the first open of a 0.1 or 0.2 database). Opening
with a root key whose check differs fails with `Error::KeyUnavailable` before
anything is decrypted. It reveals nothing about the key.

Derived keys are `keyed BLAKE3(root key, label)`:

| Label | Use |
|---|---|
| `nex-db 2026 auth token digest` | session token digests |
| `nex-db 2026 auth single-use token digest` | single-use token digests (0.4), held in the session table with a 4-byte payload: `S`, the purpose, and a custom code |
| `nex-db 2026 auth identifier digest` | identifier digests |
| `nex-db 2026 auth log seal` | sealed auth sections in the log (0.3) |
| `nex-db 2026 auth file` | sealed account records (0.3) |

Every key in the table except the log seal key and the file key is a
*lasting* key: a re-key keeps it (see [auth/keyring](#authkeyring)).

## auth/keyring

Written by the first re-key (0.9.15, `Database::rekey`) and rewritten by
each later one; a database never re-keyed has none. It holds what the
current root key does not give.

```text
magic "NXDBRING" [8]
format u16                2; 3 on a replica during a re-key (0.9.57);
                          1 before 0.9.20, still read
generation u32            the number of re-keys
nonce [24]
ciphertext
tag [16]
```

Format 2 was first written by 0.9.20; 0.9.15 to 0.9.19 read format 1 only
and report a format 2 key ring as corrupt. Format 3 (0.9.57) is format 2
with one byte more at the end of the plaintext, written only by a read
replica's re-key and replaced by format 2 when the re-key finishes or
`reauthenticate` makes the directory a primary's; 0.9.56 and earlier
report it as corrupt.

XChaCha20-Poly1305 under `keyed BLAKE3(root key, "nex-db 2026 key ring")`,
the first 14 bytes as associated data. The plaintext:

```text
shipment key [32]         as derived from the first root key; since
                          0.9.59 a primary's re-key writes the one it
                          takes from the new root key (see "Replica
                          shipments"), and a replica the one its primary
                          uses
realm count u16           at most 64
realm count times:        collection u32, then the realm's nine lasting keys
                          [32] each, in this order: token digest,
                          single-use token digest, session id, API key
                          digest, recovery code digest, passkey credential
                          digest, identifier digest, audit chain, audit
                          export signing seed
retiring count u16        0 once the previous keys are retired
retiring count times:     collection u32, generation u32, log seal key [32],
                          file key [32] (a realm's, or from 0.9.18 a
                          space's, its collection id with the top bit
                          set: see Content keys)
content index key [32]    formats 2 and 3 (see Keyed store keys)
flags u8                  format 3 only: 1, the re-key of a read replica
                          that has not learned where its primary switched
                          (the ring still holds the previous log seal
                          keys); no other value is valid
```

A realm's lasting keys are those its first root key derived; a realm
defined after a re-key derives them from the root key of that time and is
added at the next re-key. When the ring is present, opening it is the key
check: a root key that does not open it fails with `Error::KeyUnavailable`,
and `auth/key.check` is rewritten after it. Generation `g`'s log seal key and
file key derive from the root key of generation `g` as in the table above;
their key id is `g << 8 | 1` (1 for generation 0). Data keys (key id 2) are
random per account and do not belong to a generation.

## The engine stores

The account store and the content store are
[lsm-db](https://github.com/jamesgober/lsm-db) databases (nex-db requires
lsm-db 1.14) with lsm-db's own log turned off: the commit log already holds
every change. Each commit's
changes reach a store as one batch that also writes the store's mark:

| Key | Value |
|---|---|
| `\0meta/applied` | `u64`: the last commit sequence number the store holds |

On open, recovery replays the commit log from the lowest mark of all engines
(from its start while a collection defined since the last truncation has no
mark yet; see `LOG_FORMAT.md`); a store skips the commits it already holds. A checkpoint writes `upto` (every
commit visible when it started) as the mark, flushes the store, and syncs its
directory, so a store no recent commit touched does not hold the log back. A store whose mark is above the
end of the log means the log lost records, and the database stays closed.

Keys start with the collection id (`u32`, **big endian**, so a collection's
keys sort together), then a one-byte tag.

### Account store (`auth/accounts/`)

| Key | Value |
|---|---|
| `collection, 'a', account [16]` | account record, sealed (from 0.3) or plain |
| `collection, 'i', identifier digest [32]` | `account [16]` |

An external identity (0.9.28) has an identifier digest too, under the same
key, of `0x00`, `external`, `0x00`, the provider's length (u8), the provider,
and the subject. A normalized identifier holds no control character, so no
identifier has the digest of an external identity. It is stored as any other
identifier digest: an `i` row and an entry of the account record.

| `collection, 'c', account [16]` | credential record, plain accounts only |
| `collection, 'k', key digest [32]` | an API key record (0.4), sealed as an account record is: `format u8 (1)`, `account [16]`, `id [16]`, `created ms u64`, `expires ms u64` (0 never), `revoked ms u64` (0 live), `scope count u8`, `scope str16` each |
| `collection, 'K', key id [16]` | the key's digest [32] |
| `collection, 'r', account [16]` | the account's unused recovery codes (0.4), sealed: `format u8 (1)`, `count u8`, `digest [32]` each |
| `collection, 'w', credential digest [32]` | a passkey (0.5), sealed: `format u8 (1)`, `account [16]`, `sign count u32`, `created ms u64`, `last used ms u64`, then the COSE public key; the digest is keyed BLAKE3 (label `nex-db 2026 auth passkey credential digest`) of the credential id |
| `collection, 'd', account [16], device [16]` | a device key (0.9.25), sealed as an account record is: `format u8 (1)`, `algorithm u8` (1 P-256, 2 Ed25519), `key length u8`, the key (65 uncompressed SEC1 bytes, or 32), `created ms u64` |
| `collection, 'W', account [16], credential digest [32]` | empty: the account's passkeys, read by a prefix scan |
| `collection, 't', account [16]` | the account's TOTP record (0.5), sealed: `format u8 (2)`, `confirmed u8`, `last step u64` (the step of the last code accepted), `secret [20]`, `pending u8`, then when 1 the pending secret [20]: a new secret from `add_totp` while the confirmed one stays in force until a code of the new one confirms it (format 2, 0.8). Format 1 (before 0.8) ends after `secret` and is still read; versions before 0.8 report a format 2 record as corrupt |
| `collection, 'p'` | the realm's roles (0.4), plain: `format u8 (1)`, `role count u16`, then per role `name str16`, `permission count u16`, `permission str16` each, `inherited count u16`, `role id u32` each. A role's id is its position |

A sealed account record (written from 0.3) is

```text
marker u8                 2
key id u32                1: XChaCha20-Poly1305 under the file key
                          (from 0.9.15, generation << 8 | 1)
nonce [24]
ciphertext
tag [16]
```

with the store key as associated data, so a record copied to another key
fails to open. From 0.5 an account's private records (the account record,
its TOTP record, and its recovery codes) are sealed with key id 2, the
account's data key from `auth/account-keys`, made when the account is
created; a record written before 0.5 stays under key id 1 until the account
next changes. The file key is `keyed BLAKE3(root key, "nex-db 2026 auth
file")`. Inside, the credential travels with the account:

```text
format u8                 3 (2 in 0.3: ends after the password hash)
created ms u64
identifier digest [32]    the first identifier
standing u8               1 active, 2 pending verification, 3 locked out,
                          4 suspended, 5 banned
until ms u64              when a lock-out or suspension ends; 0 for none
reason u32                application-defined; 0 for none
credential kind u8        1 = password
password hash str16       Argon2id, PHC format
identifier count u8       further identifiers (at most 4), then each [32]
role count u8             at most 16, then each role id u32
```

A change of standing, password, identifiers, or roles writes the whole record
again, sealed with a new nonce.
Account epochs are not in the record: they live in the log.

Records are sealed when the commit is staged, not when it is applied, and the
sealed bytes travel inside the sealed log section; applying a commit stores
them as they are, so every replay writes the same bytes.

Accounts created by 0.1 and 0.2 keep their plain records, still read:

```text
account record            format u8 (1), created ms u64, identifier digest [32],
                          standing u8, epoch u32
credential record         kind u8 (1 = password), password hash str16
```

Sessions are not stored here; see [auth/sessions.ckpt](#authsessionsckpt).

## auth/account-keys

Each account's data key (0.5), in fixed slots that are overwritten in place:

```text
header    "NXDBKEYS" [8], format u16 (1 or 2), slot size u16 (96),
          generation u32 (format 2; zero in format 1)
slot      account [16], created ms u64, nonce [24], key [32], tag [16]
```

An all-zero slot is free. The 32-byte key is random, sealed with
XChaCha20-Poly1305 under the file key with the account id as associated
data. A key is written and synced while the commit that first uses it is
staged, before that commit reaches the log; it never travels in the log.
Erasing an account overwrites its slot with zeros and syncs. A key whose
account was never created (its commit did not land) is dropped at a
checkpoint a minute or more later. Format 2 (0.9.15) is written when a
re-key seals every slot again, whole, under the file key of the generation
its header names; format 1 is under generation 0. That re-key writes
`account-keys.next`, syncs it, closes the old file, and renames the new one
over it. Where a crash leaves `account-keys.next` and no `account-keys` (a
file system whose rename over a file is not one step, such as exFAT), the
next open takes `account-keys.next` (0.9.21). 0.5 to 0.9.14 read format 1
only and report a format 2 file as corrupt.

## auth/sessions.ckpt

Sessions and account epochs live in memory. A checkpoint writes them here,
whole, with the sequence number they hold through; at open they are loaded
and the log after that number is replayed.

```text
format u16                2; 3 (0.9.25) when a live session is bound
through u64               the checkpoint holds every commit up to this one
sealed bytes32            as a sealed account record (marker, key id, nonce,
                          ciphertext, tag) under the file key, with
                          "sessions.ckpt" and `through` as associated data
```

The plaintext:

```text
audit chain tail          file length u64, next record id u64, last hash [32],
                          last time ns u64 (see auth/audit.chain)
epoch count u32
epoch count times:        account [16], epoch u32
slot count u32
slot count times:         token digest [32], kind u8, then by kind:
    1 live session        account [16], created ms u64, expires ms u64, epoch u32,
                          idle ms u64, recheck ms u64, payload bytes16,
                          last used ms u64, then in format 3: bound u8,
                          and when 1, device [16], proof interval ms u64
    2 revoked             kept until ms u64, reason u8 (1 revoked, 2 rotated,
                          3 signed out everywhere, 4 erased,
                          5 displaced (0.9.16))
    3 decoy (0.7)         nothing more
```

Format 2 adds the lock-outs after the slots (`count u32`, then `account [16]`,
`until ms u64` each); format 1 (0.1 to 0.7) has none. Format 3 is written only
while a live session is bound to a device, so a database that binds none
keeps format 2, which 0.9.24 reads. Format 3 was first written by 0.9.25;
0.8 to 0.9.24 report a format 3 checkpoint as corrupt. A proof of a device key is never saved:
after a restart every bound session needs a new one.

Each checkpoint first drops sessions that have expired and tombstones whose
session would have expired (a tombstone of a session whose expiry is unknown
is kept a day), so the table stays bounded.

## auth/audit.chain

The realm's audit chain, in the [audit-trail](https://github.com/jamesgober/audit-trail)
file format: a 16-byte header, then one length-prefixed record per security
write (account created, session issued, revoked, or rotated, signed out
everywhere, standing changed). Each record's hash covers the previous one's,
with keyed BLAKE3 under `keyed BLAKE3(root key, "nex-db 2026 auth audit")`.
The actor of a record is `commit <seq>.<n>`, the n-th operation of commit
`seq`; its time is the one the operation carries.

From the commit after the one that enabled sealed audit records (0.9.31,
the catalog's `sealed from`), each record is sealed:

```text
actor                     commit <seq>.<n>, as before
action                    sealed
target                    lowercase hex of AES-256-GCM-SIV(key, nonce, aad,
                          action, 0x00, target, zeros to a multiple of 64)
key                       keyed BLAKE3("nex-db 2026 auth audit seal") under
                          the chain key
nonce [12]                record id u64, then four zero bytes
aad                       "nex-db audit", 0x00, record id u64, time ns u64,
                          actor
```

The record's time and the hash links are as for any record. The same
record seals to the same bytes, so replay and a replica write the file as
it was first written.

Records are appended as commits apply and synced by each checkpoint, which
stores the chain's tail. At open the file is cut back to that length and
replay appends the rest again, the same bytes. A file shorter than its
checkpoint keeps the database closed. A damaged file keeps the database
closed: the log below its mark may be gone, so nothing else holds those
sessions.

### Content store (`content/store/`)

| Key | Value |
|---|---|
| `collection, 'e', rid [16]` | entity head (format 6, or format 7 (0.9.39) once catalog feature bit 3 is set; format 5 from 0.4 and formats 2 to 4 from builds before 0.4.0 still read), or a 0.1 to 0.3 entity record (format 1) |
| `collection, 'v', rid [16], number u32 (big-endian)` | a fixed revision |
| `collection, 'R', digest [32]` | a route (0.9.20); the digest is of its site and path (Keyed store keys, below) |
| `collection, 'r', site, 0, path` | a route, before 0.9.20; moved to `'R'` at the first open with 0.9.20 |
| `collection, 'U', digest [32]` | a unique value (0.9.20): `rid [16]`, the published entity that holds it |
| `collection, 'I', digest [32], inverted ms u64 (big-endian), rid [16]` | a listing row (0.9.20): empty, or `1` for the ordinary row of a sticky entity |
| `collection, 'D', digest [32], rid [16]` | empty: a draft of `rid` sets the path (0.9.24); the digest is of its site and path under the tag `D`, so it is not the route row's digest of the same path. One row per distinct path an entity's drafts set, while it is being written, waiting for review, or published; `resolve_draft` reads the digest's range. In a store without an index key: `collection, 'd', site len u16, site, path len u16, path, rid [16]` |
| `collection, 'H', rid [16], digest [32]` | `site str16`, `path str16`: a route names `rid` (0.9.27): its page, a redirect to it, or a path it left gone; never a canary. The digest is of the site and path under the tag `H`. Written with each route write; a route that passes to another entity drops the old entity's row when the store held the route before the commit. `routes(id)` reads the entity's range and keeps a row only when the route at its path names the entity. In a store without an index key: `collection, 'h', rid [16], site len u16, site, path len u16, path` |
| `collection, 'A', digest [32], rid [16]` | empty: a draft of asset `rid`, in some locale, holds the media hash (0.9.32); the digest is keyed BLAKE3 of the 32-byte hash under the tag `A`. One row per distinct hash an asset's drafts hold, in any status; `assets_with_hash` reads the digest's range. In a store without an index key: `collection, 'a', hash [32], rid [16]` |
| `collection, 'b', target rid [16], source rid [16]` | empty: `source` refers to `target` (a draft or published field); `referenced_by` reads the target's prefix |
| `collection, 'm'` | the space's settings: `format u8 (1, or 2)`, `default locale`, `chain count u8`, then per chain `locale`, `count u8`, and that many `locale`; in format 2 (0.9.40) then the space's default revision policy (below, never 0). Format 2 is written only when the space has a default policy, which needs catalog feature bit 4 |
| `collection, 't'` | the space's types: `format u8 (3, or 4)`, `type count u16`, then per type `name str16`, `singleton u8`, `field count u16`, per field `name str16`, `kind u8` (1 text, 2 int, 3 bool, 4 account, 5 entity, 6 list, 7 terms), `flags u8` (bit 0 unique; bits 1 and 2 the reference rule of an entity or terms field: 0 none, 1 restrict, 2 detach, 3 cascade), then `taxonomy count u16` and per terms field `name str16`, `taxonomy str16`, then `searchable count u16` and per searchable field `name str16`, `weight u8` (1 to 10), then in format 4 (0.9.40) the type's revision policy. Format 4 is written only when a type has a policy, which needs catalog feature bit 4. Format 1 has no taxonomies; formats 1 and 2 have no searchable fields; all four are read |
| `collection, 'i', site len u16 (big-endian), site, type len u16 (big-endian), type, filter, order u8, inverted ms u64 (big-endian), rid [16]` | a listing row as the `'I'` row, under its names: before 0.9.20, and in a store without an index key. The filter and order are as in the `'I'` digest's part (Keyed store keys, below) |
| `collection, 'u', type, 0, field, 0, value kind u8, value` | a unique value as the `'U'` row (`rid [16]`), under the unique key itself: before 0.9.20, and in a store without an index key |
| `collection, 's', at ms u64 (big-endian), rid [16], action u8, locale tag` | empty: a schedule of the head (action 1 publish, 2 unpublish), written with the head; the locale tag is its ASCII bytes, with no length |
| `collection, 'c', parent rid [16], order u64 (big-endian), rid [16]` | empty: the page tree, one row per entity with a parent, written with its head; the order is the head's `order` with its top bit flipped, so rows sort as the signed number |

A revision policy is `policy u8`: 0 none (the space's default applies), 1
all revisions, 2 keep the newest, then `count u32` (at least 1). Space
settings format 2 and types format 4 were first written by 0.9.40; versions
before 0.9.40 do not open a database with catalog feature bit 4: they refuse
its catalog (see [core/catalog.ckpt](#corecatalogckpt)).

A locale is stored as `length u8` and its ASCII tag (at most 15 bytes).

From 0.9.18 the values of the `e`, `v`, `r` (`R` from 0.9.20), `m`, and
`t` rows, and from 0.9.27 the `H` and `h` rows, are sealed
(content keys, below):

```text
0xE0 u8                   no plaintext value starts with it (they start
                          with their format byte, 1 to 7)
key id u32                generation << 8 | 2
nonce [24]
ciphertext                the value as above, encrypted
tag [16]
```

XChaCha20-Poly1305 under the space's file key, with the row's store key as
associated data, so a value moved to another key fails to open. A sealed
value is 45 bytes longer than its plaintext. The other rows (listing, page
tree, schedule, unique value, and reference rows) hold ids or flags in
their values and are not sealed. From 0.9.20 route, unique value, and
listing keys hold keyed digests in place of names (below). What stays
readable in keys: entity ids, revision numbers, a listing row's time, a
schedule row's time, locale, and action, a page tree row's order, and which
entity refers to which. So do the sizes of values and log sections, and the
catalog (collection names and space settings).

| Key | Value |
|---|---|
| `\0meta/applied` | in a store under keyed digests (0.9.20), 9 bytes: the `u64`, then `1`. Versions before 0.9.20 read this mark first at every open and refuse anything but 8 bytes as damage, so they do not open such a store |
| `\0meta/keyed` | `1`: every route, unique value, and listing row is under keyed digests (0.9.20). Written by the open that moves them, after the rows |
| `\0meta/due` | one byte (0.9.23): bit 0, rows were moved to keyed digests or dropped under their names; bit 1, plaintext values were sealed or are still to be. Written in the first batch of the move, in the pass's batch that seals plaintext, by an open that finds plaintext, and by the first open from 0.9.23 on (both bits for a store holding content that is keyed and under keys, as nothing records what an earlier version converted); cleared by `compact` after its merge, bit 1 only once the store is marked sealed on disk. Absent before 0.9.23; other bits are damage |
| `\0meta/lists` | `u64`: the sequence number the listing rows were last written at, written with `\0meta/applied`. An open that finds another value or none (a store from before the rows, or one a build without them wrote to) builds the rows again from the heads |
| `\0meta/indexes` | `u64`: the sequence number the page tree, schedule, and unique value rows were last written at, written with `\0meta/applied`, except while the unique value rows are written again for changed types (it is written once they are done). An open that finds another value or none builds those rows again from the heads |
| `\0meta/drafts` | `u64` (0.9.24): the sequence number the draft route rows were last written at, written with `\0meta/applied`. An open that finds another value or none (a store from before 0.9.24, or one such a build wrote to) drops the rows and builds them from the heads |
| `\0meta/paths` | `u64` (0.9.27): the sequence number the path rows were last written at, written with `\0meta/applied`. An open that finds another value or none (a store from before 0.9.27, or one such a build wrote to) keeps the rows, drops those no key will open again (an older build does not seal them again in a re-key; an open that holds no keys leaves the mark behind instead), and adds rows for the paths every head holds (published, draft, and gone) and every revision was published at. A redirect such a build added with `add_redirect`, or left at a path served only between two moves, gets no row |
| `\0meta/assets` | `u64` (0.9.32): the sequence number the asset hash rows were last written at, written with `\0meta/applied`. An open that finds another value or none (a store from before 0.9.32, or one such a build wrote to) drops the rows and builds them from the heads |
| `\0meta/sealed` | sealed under the file key as above, its key as associated data: `u64`, the sequence number from which every content section is sealed. Written by the checkpoint after a pass finds no plaintext value left and the store's mark is past every plaintext section; from then on a plaintext value in a sealed row, or a plaintext section after that sequence number, is damage |

A store written before 0.9.18 holds plaintext values until a pass seals
them: checkpoints run it 16 batches of 256 values at a time, and
`Database::encrypt_content` runs it to the end. The pass reads a batch
again under the store's write lock before it writes, so no commit applies in
between. Old plaintext copies stay in the store's older files until
compaction rewrites them, and plaintext log sections in the log until a
checkpoint drops them; since 0.9.19 both are overwritten with zeros as they
go, and `Database::compact` does both at once.

### Content keys (0.9.18)

```text
content root   = keyed BLAKE3(root key of generation g, "nex-db 2026 content root")
space root     = keyed BLAKE3(content root, "nex-db 2026 content space " || collection u32 big-endian)
log seal key   = keyed BLAKE3(space root, "nex-db 2026 content log seal")   key id g << 8 | 1
file key       = keyed BLAKE3(space root, "nex-db 2026 content file")       key id g << 8 | 2
```

The content root derives no auth key, so a sealed database keeps it in
memory: spaces go on, and can be defined, while sealed. A re-key writes each
space's previous log seal key and file key into `auth/keyring`'s retiring
list under the space's collection id with its top bit set (`id | 1 << 31`),
beside the realms' entries, and drops them once every space's values are
sealed again under the new keys and the log holds no section under the old
ones. The content root takes only the marked entries, so it never holds a
realm's key. With split auth the auth process derives the content root and
hands it, with the marked entries, to the application process, and takes
nothing unmarked from it.

### Keyed store keys (0.9.20)

```text
content index key = keyed BLAKE3(root key, "nex-db 2026 content index")
space index key   = keyed BLAKE3(content index key, "nex-db 2026 content index space " || collection u32 big-endian)
digest            = keyed BLAKE3(space index key, tag u8 || for each part: length u32 || part)
```

| Row | Tag | Parts |
|---|---|---|
| route | `'R'` | site, path |
| unique value | `'U'` | the unique key: `'u'`, type, 0, field, 0, value kind u8, value |
| listing group | `'I'` | one part: site and type each as `length u16` (big-endian) and bytes, the filter (0 none; `'a'` author [16]; `'t'` entity [16]; `'o'`, locale length u8, locale), then the order u8 |

The content index key is the same in every key generation. The first
re-key writes it into `auth/keyring` (format 2) and each later one carries
it. A key ring of format 1, written by a re-key before 0.9.20, has none: the
current root key gives it, and the next re-key keeps that one. With split
auth the auth process hands it to the application process with the content
root (32 more bytes in that message).

At the first open with 0.9.20 each space's store writes its 9-byte applied
mark, moves its route rows from `'r'` to `'R'` (each page of 4,096 written
under the digests and deleted under the names in one batch, each value
opened under its old key and sealed under the new one), drops its listing
and unique value rows of either form and writes them again from the heads,
then writes `\0meta/keyed`. A crash at any point leaves a store the next
open finishes. A store under keyed digests opened without the content keys
stays closed (`Error::KeyUnavailable`).

Routes are read from the route records; memory holds a bounded cache of
them, empty at open. Format 1 entity records have no route record: one is
written at open from the record's path, unless a route record holds the path
already. Reference records of format 1 and format 2 heads, which have none,
are written at open from the heads (format 2 published references taken from
the drafts).

### Entity head (formats 6 and 7)

```text
format u8                 6, or 7 (0.9.39)
rid [16]
created ms u64
updated ms u64
type str16
site str16
status u8                 1 draft, 2 review, 3 published, 4 archived, 5 trashed
visibility u8             1 public, 2 members, 3 private
last revision u32         the newest of any locale; 0 before the first
first published ms u64    0 when never published
locale count u8           at least 1; the first is the entity's own locale
locale count times:
    locale
    source revision u32   for a translation, the revision it was made from
    published revision u32  0 when this locale is not published
    published ms u64
    published path str16  empty for none
    published refs u16    entities the published body refers to, then
                          each rid [16], sorted (format 2: absent)
    draft path str16      empty for none
    draft mark u8         format 7 only: 0 the draft fields follow, 1 the
                          draft's fields are the published revision's and
                          none follow (only for a published locale)
    draft fields          as in the entity record below (absent after mark 1)
    schedule u8           0 none, 1 publish, 2 unpublish; then at ms u64
                          (format 4: absent)
gone count u16            paths left gone (410) by a trash, then each:
    locale
    path str16
author count u8           at most 16, then each account [16], in order
has parent u8             1, then parent rid [16]; 0 for none
order i64                 its place among its parent's children
flags u8                  bit 0: sticky; the other bits 0 (format 5: absent)
```

Format 3 ends after the gone paths (no authors, no parent, order 0).

Format 7 is written once catalog feature bit 3 (draft references) is set;
until then heads are written in format 6. Versions before 0.9.39 do not
open a database that has the bit: they refuse its catalog (see
[core/catalog.ckpt](#corecatalogckpt)).

A format 1 record reads as an entity in `en`. When one is first rewritten,
its body is stored as the revision its head points at.

### Revision

```text
format u8                 1
locale
at ms u64
message str16             at most 1,024 bytes
path str16                empty for none
fields                    as in the entity record below
```

### Route

```text
format u8                 1
kind u8                   1 page, 2 redirect, 3 gone, 4 canary (0.6)
status u16                the redirect's HTTP status; 0 otherwise
target [16]               the entity a redirect points at
entity [16]
revision u32
visibility u8             as in the head
locale                    the locale the path serves
```

### Entity record (format 1, 0.1 to 0.3)

Read as an entity published at revision 1 whose draft is the same.

```text
format u8                 1
rid [16]
created ms u64
revision u32
type str16
site str16
path str16                empty when the entity has no route
field count u16
field count times:
    name str16
    tag u8
    value                 by tag:
        1 text            bytes32, UTF-8
        2 int             i64
        3 bool            u8, 0 or 1
        4 account         [16]
        5 entity          [16]
        6 list            count u16 (at most 1,000), then each value
                          as tag and value, none a list (0.4)
```

### Releases (0.9.30)

A release's rows, in its space's store:

| Key | Value |
|---|---|
| `'g'`, release id [16] | the head, sealed like an entity head: `format u8` (1), `created ms u64`, `state u8` (0 open, 1 scheduled, 2 published, 3 failed), `at ms u64` (the schedule, publish, or failure time; 0 when open), `items u32`, `bytes u64` (the items' size estimates, summed), `name str16`, `reason str16` (failed only, else empty) |
| `'G'`, release id [16], entity id [16] | an item: `format u8` (1), `action u8` (1 publish, 2 unpublish), `bytes u32` (its size estimate), `count u8`, then each locale as `len u8` and its tag |
| `'S'`, time ms `u64` (big endian), release id [16] | empty: a scheduled release, written with its head, so the scheduling thread reads them in time order |

### Commit keys store (`keys/store/`, 0.9.29)

The idempotency keys of `commit_with`, in the store of the commit keys
collection (`.commit-keys`, engine 6). Its catalog definition is one byte,
`format u8 (1)`; any other definition is refused. Its keys carry no
collection id.

| Key | Value |
|---|---|
| `'k'`, digest [32] | `seq u64`, `time ms u64`: the commit that used the key, and when |
| `'x'`, time ms `u64` (big endian), digest [32] | empty: the keys in time order, for expiry |
| `\0meta/applied` | as for every store |

The digest is BLAKE3 over `nex-db 2026 commit key`, a zero byte, and the key
as the application gave it. A key is used when its `'k'` row is younger than
the idempotency window. A checkpoint deletes the rows of keys older than the
window, at most 4,096 a checkpoint, in time order.

## Backups

A backup directory (0.5) holds:

```text
<backup>/
├─ BACKUP           the manifest
├─ base/            the database's files: each store as at the base
│   │                commit, the other files as the last checkpoint
│   │                before it wrote them
│   └─ <store>.dump   each store's keys and values, one log record each
└─ log/             the commit log from the archive's start on (wal-db
                    segments, records as in LOG_FORMAT.md)
```

Each file the base holds keeps its path in the database directory under
`base/`, and each store's dump is a wal-db log at `base/<path>.dump`, where
`<path>` is the store directory's path in the database directory (for
example `base/content/store.dump`, `base/auth/accounts.dump`). Two more
files can be present:

- `LOCK`: the same kind of lock as the database's own (see [LOCK](#lock)),
  taken by a backup into the directory and by a read-back of it, and left
  in place.
- `SWITCH` (0.9.44): written by `enable_value_files` after its backup is
  written and read back, before the commit that enables value files. It
  holds the text `value files` and a newline; only its presence counts. A
  directory that holds a backup and no `SWITCH` file is refused by
  `enable_value_files`; one that holds both is brought up to date and used
  again.

The manifest, written last and atomically: `"NXDBBKUP" [8]`, `format u16
(1 or 2)`, `base seq u64`, in format 2 `archive start seq u64`, then
`holds key u8`, `item count u16`, then per item `kind u8` (1 a file, 2 a
store, 3 a data key file, copied again by each later backup) and its path
in the database directory, `/`-separated (`str16`). A path that is empty,
absolute, or holds `.` or `..` parts fails the check.

In format 1 the archive starts at the base commit. Format 2 (0.9.52) is
written by a first backup that copied the stores while writes went on: its
archive starts at the first record the database's log held, at or below
the lowest mark of every store, and an archive start above the base fails
the check. Each store's dump holds its own marks, as a store flushed at
the base would, and the first open replays each store from its mark. A
restore point before the base is refused. Later backups keep the format
the first one wrote.

A store dump is a wal-db log whose records are `key bytes32`, `value
bytes32`. The base holds `core/catalog.ckpt`, `auth/key.check`, `auth/keys`
(only for a database whose key lives in its directory), and per realm
`sessions.ckpt`, `audit.chain`, and `account-keys`, and from 0.9.15
`auth/keyring` when there is one. From 0.9.53 a backup taken while the
database is sealed also holds `auth/sealed`, so the restored database opens
sealed. A later backup into the same directory
is refused once the database has been re-keyed (its `auth/key.check`
differs).

A restore writes the archived records up to its point as the new log, and
the records after it of the priority class into `core/reapply/` (a wal-db
log of whole records). The first open applies their revocations again in
one commit and then removes the directory. Since 0.9.59 the removal is in
steps: once that commit is synced, the file `DONE` (a short text note;
only its presence counts) is written into `core/reapply/` and synced, with
the directory synced where the system can, before anyone is served. A
`core/reapply/` holding `DONE` is never read again: it is renamed to
`core/reapply.done/`, `core/` is synced, and that directory is removed.
An open (for a database opened sealed, its unseal) finishes a removal a
stop or a held file left: it removes `core/reapply.done/` and renames a
`core/reapply/` that holds `DONE`.
0.9.58 and earlier know neither name: they ignore `core/reapply.done/`,
and read a `core/reapply/` holding `DONE` as removals waiting (wal-db
lists only segment files), so they would apply its records again. Before
going back, open the database once with 0.9.59, unsealed, and close it.
A `core/reapply.done/` still there after that may be deleted at any time.
A `core/reapply/` that holds `DONE` is renamed to `core/reapply.done/`
(delete a `core/reapply.done/` that is there first, or the rename is
refused), never deleted in place: a deletion that stops part way can
remove `DONE` first and leave records that would be applied again. While
another program holds one of its files the rename is refused and nothing
changes. A `core/reapply/`
without `DONE` is never removed by hand.

## Replica shipments

What `Database::ship` writes and `Replica::receive` reads (0.8): the
commits after a position, for a replica to commit in order. A shipment is
not a file nex-db keeps; the application carries the bytes.

```text
magic "NXDBSHIP" [8]
version u16               2 (1 before 0.9.49), or 3 under a shipment
                          key a re-key took (0.9.59), the same layout
shipment id [16]          random, new for each shipment
frames, one after another:
    length u32            of what follows: nonce, ciphertext, and tag
    nonce [24]
    ciphertext
    tag [16]
```

Each frame is XChaCha20-Poly1305 under the shipment key, with associated
data the 26 bytes before the frames and the frame's number (`u64`, from 0).
The shipment key is `keyed BLAKE3(root key, "nex-db replication stream
v1")`; once a database has been re-keyed it is the one `auth/keyring`
holds. Up to 0.9.58 a re-key kept it. Since 0.9.59 a primary's re-key
writes `keyed BLAKE3(new root key, "nex-db replication stream v2")` there,
and shipments under it are version 3: a replica that cannot open frame 0 of
a version 3 shipment answers `KeyUnavailable` (it needs the same re-key),
of a version 2 shipment `Invalid` (another database). A re-keyed replica
opens frame 0 under the key its ring holds and, if that fails, under the
"v2" key of its own root key; the first shipment that opens under the
second writes it to the ring in place of the first. A frame's length is at
least 40 and at most 16 MiB plus 40.

Frame 0's plaintext is `after u64` (the position the shipment continues
from), `hash [32]` (BLAKE3 of the primary's record at that position), and
`count u32` (the records that follow). In version 2, frame 1 holds the
keys the records need that the log never carries: the data key of each
account whose private records (account record, recovery codes, TOTP
secret) the records write and which the primary still holds, once each:

```text
count u32
count entries:
    engine u16            1, the auth engine
    collection u32        the realm's collection
    seq u64               the first record in the shipment that needs it
    account [16]
    key [32]
```

Every later frame holds one commit record, as in `LOG_FORMAT.md`. A
shipment holds at most about 16 MiB of records, and fewer when frame 1
would pass 16 MiB. A replica refuses another magic or a version other
than 1 or 2, checks `hash` against its own record at `after`, writes the
keys of frame 1 whose `seq` it does not hold yet to its own
`auth/account-keys` (a key it holds is kept), and stops at a frame cut
short; the records before it are committed. Version 1 has no keys frame:
a replica reads it, but cannot read an account a version 1 shipment
created (0.9.48 and earlier; see the changelog for 0.9.49).

## Signed audit exports

What `Auth::audit_export` returns and `AuditExport::to_bytes` writes
(0.8, feature `audit-export`): a realm's audit records in a range of ids,
signed. It is not a file nex-db keeps.

```text
magic "NXDBAUDT" [8]
version u16               1
realm u32                 the realm's collection id
chain length u64          records in the chain when the export was made
first u64                 the first id exported
end u64                   the id after the last one exported
link before [32]          the chain's hash link before record `first`
link after [32]           the chain's hash link before record `end`, or the
                          last record's hash when `end` is past it
count u32
count times:
    id u64
    time ns u64
    commit u64            the commit sequence number of the record's actor
    n u32                 the operation's number in that commit
    action str32          a `u32` length, then UTF-8
    target str32
signature [64]            Ed25519 over every byte before it
```

An empty chain links to 32 zero bytes. The signing key's seed is a
lasting key of the realm, derived with the label `nex-db audit export
signing v1` from the realm's root (the root key for the default realm) and
kept by a re-key (see [auth/keyring](#authkeyring)), and
`Auth::audit_public_key` gives its public key. `AuditExport::from_bytes`
checks the signature first, then refuses another magic or version.

## Ids

`AccountId` and `Rid` are 16-byte ULIDs, stored as their bytes and shown as
26 characters of Crockford base32. Ids are never reused.

## Tokens

A session token is 36 bytes, shown as 48 characters of URL-safe base64
without padding:

```text
version u8          1
routing [3]         0 in this version; never trusted
random [32]         from the operating system
```

The database stores only `keyed BLAKE3(token digest key, random)`.
