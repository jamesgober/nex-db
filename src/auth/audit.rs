//! The audit chain: every security write of a realm, hash-chained.
//!
//! Each auth operation a commit applies (an account created, a session
//! issued or revoked, a sign-out everywhere, a standing changed) adds one
//! record to `auth/audit.chain` through audit-trail, in the same `apply`
//! that installs the operation. Records are linked by a keyed BLAKE3 hash
//! (the key derived from the root key), so a record changed, removed, or
//! inserted breaks the chain for anyone who verifies it with the key.
//!
//! The chain is the history the log no longer holds once a checkpoint
//! truncates it. Its records come only from the log, deterministically: the
//! actor is the commit (`commit <seq>.<n>`, the n-th event of the commit) and
//! the time is the one the operation carries. So a replay appends the same
//! bytes again: at open the file is cut back to the length the last
//! checkpoint recorded, and replay re-appends everything after it.
//!
//! The file is synced by each checkpoint, before the checkpoint that records
//! its length is written.
//!
//! Sealed records (0.9.31, once [`Feature::SealedAudit`] is enabled): the
//! action and target are sealed together with AES-256-GCM-SIV under a key
//! derived from the chain key, and the record carries the action `sealed`
//! and the ciphertext, in hex, as its target. The nonce is the record's id
//! and the associated data its id, time, and actor, so a replay that
//! appends a record again writes the same bytes, and a sealed body moved to
//! another record does not open. The plaintext is padded to a multiple of
//! 64 bytes, so every event of the auth engine seals to the same size. The
//! actor (`commit <seq>.<n>`) and the time stay readable: the chain orders
//! by them.
//!
//! [`Feature::SealedAudit`]: crate::Feature::SealedAudit

use std::{
    cell::Cell,
    fs::{File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::{Mutex, PoisonError},
};

use audit_trail::{
    Action, Actor, Chain, Clock, Digest, Hasher, Outcome, Record, RecordId, Sink, SinkError,
    Target, Timestamp,
    codec::{self, FILE_HEADER_LEN},
};
use crypt_io::{Zeroizing, aead::AesGcmSiv};

use crate::{
    core::{
        codec::{Reader, Writer},
        record::Seq,
    },
    error::{Error, Result},
};

/// The chain file, inside `auth/`.
pub(crate) const AUDIT_FILE: &str = "audit.chain";

/// The action of a sealed record; no event of the auth engine has it.
pub(crate) const SEALED_ACTION: &str = "sealed";

/// The label that derives the seal key from the chain key.
const SEAL_LABEL: &[u8] = b"nex-db 2026 auth audit seal";

/// A sealed record's plaintext is padded to a multiple of this.
const SEAL_BLOCK: usize = 64;

/// Seals and opens the action and target of the chain's records.
struct Sealer(AesGcmSiv);

impl Sealer {
    /// The seal key: keyed BLAKE3 of [`SEAL_LABEL`] under the chain key, so
    /// it lasts as the chain key does (a re-key keeps both).
    fn new(chain_key: &[u8; 32]) -> Sealer {
        let key = Zeroizing::new(crypt_io::mac::blake3_keyed(chain_key, SEAL_LABEL));
        Sealer(AesGcmSiv::new(&key))
    }

    fn nonce(id: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&id.to_le_bytes());
        nonce
    }

    fn aad(id: u64, nanos: u64, actor: &str) -> Vec<u8> {
        let mut aad = Vec::with_capacity(32 + actor.len());
        aad.extend_from_slice(b"nex-db audit\0");
        aad.extend_from_slice(&id.to_le_bytes());
        aad.extend_from_slice(&nanos.to_le_bytes());
        aad.extend_from_slice(actor.as_bytes());
        aad
    }

    /// The target of the sealed record `id`: the action, a zero byte, the
    /// target, padded with zeros, sealed, in lowercase hex.
    fn seal(&self, id: u64, nanos: u64, actor: &str, action: &str, target: &str) -> Result<String> {
        let len = action.len() + 1 + target.len();
        let mut plain = Zeroizing::new(Vec::with_capacity(len.div_ceil(SEAL_BLOCK) * SEAL_BLOCK));
        plain.extend_from_slice(action.as_bytes());
        plain.push(0);
        plain.extend_from_slice(target.as_bytes());
        plain.resize(len.div_ceil(SEAL_BLOCK).max(1) * SEAL_BLOCK, 0);
        let sealed = self
            .0
            .seal(&Self::nonce(id), &Self::aad(id, nanos, actor), &plain)
            .map_err(|e| Error::storage("sealing an audit record", e))?;
        Ok(hex(&sealed))
    }

    /// The action and target of the sealed record `id`.
    #[cfg_attr(not(any(test, feature = "audit-export")), allow(dead_code))]
    fn open(&self, id: u64, nanos: u64, actor: &str, sealed: &str) -> Result<(String, String)> {
        let corrupt = || Error::corrupt("a sealed audit record", id);
        let bytes = unhex(sealed).ok_or_else(corrupt)?;
        let plain = self
            .0
            .open(&Self::nonce(id), &Self::aad(id, nanos, actor), &bytes)
            .map_err(|_| corrupt())?;
        let split = plain.iter().position(|&b| b == 0).ok_or_else(corrupt)?;
        let end = plain.iter().rposition(|&b| b != 0).map_or(split, |i| i + 1);
        if end < split || plain.len() % SEAL_BLOCK != 0 {
            return Err(corrupt());
        }
        let text = |b: &[u8]| String::from_utf8(b.to_vec()).map_err(|_| corrupt());
        let target = if end > split {
            text(&plain[split + 1..end])?
        } else {
            String::new()
        };
        Ok((text(&plain[..split])?, target))
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0xF)]));
    }
    out
}

#[cfg_attr(not(any(test, feature = "audit-export")), allow(dead_code))]
fn unhex(text: &str) -> Option<Vec<u8>> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let bytes = text.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    bytes
        .chunks_exact(2)
        .map(|p| Some((digit(p[0])? << 4) | digit(p[1])?))
        .collect()
}

/// Where a chain stood at a checkpoint: enough to resume it without reading
/// the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Tail {
    /// The file's length.
    pub(crate) len: u64,
    pub(crate) next_id: u64,
    pub(crate) last_hash: [u8; 32],
    pub(crate) last_nanos: u64,
}

impl Tail {
    /// An empty chain: just the file header.
    const EMPTY: Tail = Tail {
        len: FILE_HEADER_LEN as u64,
        next_id: 0,
        last_hash: [0; 32],
        last_nanos: 0,
    };

    pub(crate) fn encode(&self, w: &mut Writer<'_>) {
        w.u64(self.len);
        w.u64(self.next_id);
        w.bytes(&self.last_hash);
        w.u64(self.last_nanos);
    }

    pub(crate) fn decode(r: &mut Reader<'_>) -> Result<Tail> {
        Ok(Tail {
            len: r.u64()?,
            next_id: r.u64()?,
            last_hash: r.fixed()?,
            last_nanos: r.u64()?,
        })
    }
}

/// Keyed BLAKE3 for the chain links.
struct KeyedHasher {
    key: Zeroizing<[u8; 32]>,
    input: Vec<u8>,
}

impl Hasher for KeyedHasher {
    fn reset(&mut self) {
        self.input.clear();
    }

    fn update(&mut self, bytes: &[u8]) {
        self.input.extend_from_slice(bytes);
    }

    fn finalize(&mut self, out: &mut Digest) {
        *out = Digest::from_bytes(crypt_io::mac::blake3_keyed(&self.key, &self.input));
    }
}

/// Appends encoded records to the chain file.
struct FileSink {
    file: File,
    len: u64,
    buf: Vec<u8>,
    /// Records past the checkpoint's tail, cut at the first write or sync
    /// rather than at the open: an open refused after it leaves the file
    /// as it was. Replay writes them again.
    cut: bool,
}

impl FileSink {
    /// Cut what lies past `len`, once.
    fn cut(&mut self) -> std::io::Result<()> {
        if self.cut {
            self.file.set_len(self.len)?;
            self.cut = false;
        }
        Ok(())
    }
}

impl Sink for FileSink {
    fn write(&mut self, record: &Record<'_>) -> std::result::Result<(), SinkError> {
        self.buf.clear();
        codec::encode_record(record, &mut self.buf).map_err(|_| SinkError::Other)?;
        self.cut().map_err(|_| SinkError::Io)?;
        self.file.write_all(&self.buf).map_err(|_| SinkError::Io)?;
        self.len += self.buf.len() as u64;
        Ok(())
    }
}

/// The time of the record being appended, set before each append.
struct GivenClock(Cell<u64>);

impl Clock for GivenClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_nanos(self.0.get())
    }
}

/// One realm's audit chain.
pub(crate) struct AuditChain {
    path: PathBuf,
    chain: Mutex<Option<Chain<KeyedHasher, FileSink, GivenClock>>>,
    /// Seals the records of commits after sealing was enabled.
    sealer: Sealer,
    /// The chain key, to verify the file for an export.
    #[cfg(feature = "audit-export")]
    key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for AuditChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditChain")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl AuditChain {
    /// Open the chain in `auth_dir` at `tail` (from the last checkpoint, or
    /// an empty chain when there is none). Records written after that
    /// checkpoint are cut at the first write or sync; replay writes them
    /// again.
    ///
    /// # Errors
    ///
    /// [`Error::Unreadable`] when the file is shorter than the checkpoint says
    /// or its header is wrong; [`Error::Storage`] when it cannot be opened.
    pub(crate) fn open(
        auth_dir: &Path,
        key: Zeroizing<[u8; 32]>,
        tail: Option<Tail>,
    ) -> Result<Self> {
        let path = auth_dir.join(AUDIT_FILE);
        let tail = tail.unwrap_or(Tail::EMPTY);
        let sealer = Sealer::new(&key);
        #[cfg(feature = "audit-export")]
        let verify_key = key.clone();
        let storage = |e| Error::storage("opening the audit chain", e);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(storage)?;
        let on_disk = file.metadata().map_err(storage)?.len();
        if on_disk == 0 && tail == Tail::EMPTY {
            let mut header = Vec::with_capacity(FILE_HEADER_LEN);
            codec::write_file_header(&mut header);
            file.write_all(&header).map_err(storage)?;
            file.sync_all().map_err(storage)?;
        } else {
            if on_disk < tail.len {
                return Err(Error::corrupt(
                    "the audit chain (shorter than its checkpoint)",
                    on_disk,
                ));
            }
            let mut header = [0u8; FILE_HEADER_LEN];
            std::io::Read::read_exact(&mut file, &mut header).map_err(storage)?;
            codec::verify_file_header(&header)
                .map_err(|_| Error::corrupt("the audit chain header", 0))?;
        }
        let cut = on_disk > tail.len;
        std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(tail.len)).map_err(storage)?;
        let chain = Chain::resume(
            KeyedHasher {
                key,
                input: Vec::new(),
            },
            FileSink {
                file,
                len: tail.len,
                buf: Vec::new(),
                cut,
            },
            GivenClock(Cell::new(0)),
            RecordId::from_u64(tail.next_id),
            Digest::from_bytes(tail.last_hash),
            Timestamp::from_nanos(tail.last_nanos),
        );
        Ok(AuditChain {
            path,
            chain: Mutex::new(Some(chain)),
            sealer,
            #[cfg(feature = "audit-export")]
            key: verify_key,
        })
    }

    /// Every record the chain holds, read from the file and verified from
    /// the first: what an export signs. Appends wait only while the length
    /// written so far is read; the file is read up to it without the lock.
    ///
    /// # Errors
    ///
    /// [`Error::Unreadable`] at the first record that does not verify;
    /// [`Error::Storage`] when the file cannot be read.
    #[cfg(feature = "audit-export")]
    pub(crate) fn verified(&self) -> Result<Vec<super::export::Verified>> {
        let (len, last) = {
            let mut guard = self.chain.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(chain) = guard.as_mut() else {
                return Err(Error::storage(
                    "reading the audit chain",
                    "the chain was closed",
                ));
            };
            (chain.sink_mut().len, chain.last_hash().into_bytes())
        };
        let storage = |e| Error::storage("reading the audit chain", e);
        let mut bytes = Vec::new();
        let file = File::open(&self.path).map_err(storage)?;
        let _ = std::io::Read::read_to_end(&mut std::io::Read::take(file, len), &mut bytes)
            .map_err(storage)?;
        codec::verify_file_header(&bytes)
            .map_err(|_| Error::corrupt("the audit chain header", 0))?;
        let mut verifier = audit_trail::Verifier::new(KeyedHasher {
            key: self.key.clone(),
            input: Vec::new(),
        });
        let mut at = FILE_HEADER_LEN;
        let mut out = Vec::new();
        while at < bytes.len() {
            let (record, used) = codec::decode_record(&bytes[at..])
                .map_err(|_| Error::corrupt("an audit record", at as u64))?;
            verifier
                .verify(&record.as_record())
                .map_err(|_| Error::corrupt("the audit chain", at as u64))?;
            let (id, nanos) = (record.id.as_u64(), record.timestamp.as_nanos());
            let (action, target) = if record.action == SEALED_ACTION {
                self.sealer.open(id, nanos, &record.actor, &record.target)?
            } else {
                (record.action, record.target)
            };
            out.push(super::export::Verified {
                id,
                nanos,
                actor: record.actor,
                action,
                target,
                prev_hash: record.prev_hash.into_bytes(),
                hash: record.hash.into_bytes(),
            });
            at += used;
        }
        // The end the chain holds in memory, which the session checkpoint
        // keeps under the current keys: a chain written again from its
        // start with an older root key (a re-key keeps the chain's key)
        // ends in another hash, and a file emptied of its records gives no
        // end where the chain has one.
        let end = out.last().map_or([0u8; 32], |record| record.hash);
        if end != last {
            return Err(Error::corrupt("the audit chain (its end)", len));
        }
        Ok(out)
    }

    /// Append the `n`-th event of commit `seq`, at `at_ms` (moved forward
    /// when needed so times strictly increase), its action and target
    /// sealed when `sealed`.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] when the file cannot be written.
    pub(crate) fn append(
        &self,
        seq: Seq,
        n: u32,
        at_ms: u64,
        action: &str,
        target: &str,
        sealed: bool,
    ) -> Result<()> {
        let mut guard = self.chain.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(chain) = guard.as_mut() else {
            return Err(Error::storage(
                "appending to the audit chain",
                "the chain was closed",
            ));
        };
        let nanos = at_ms
            .saturating_mul(1_000_000)
            .max(chain.last_timestamp().as_nanos().saturating_add(1));
        chain.clock().0.set(nanos);
        let actor = format!("commit {seq}.{n}");
        let sealed_target;
        let (action, target) = if sealed {
            let id = chain.next_id().as_u64();
            sealed_target = self.sealer.seal(id, nanos, &actor, action, target)?;
            (SEALED_ACTION, sealed_target.as_str())
        } else {
            (action, target)
        };
        let _ = chain
            .append(
                Actor::new(&actor),
                Action::new(action),
                Target::new(target),
                Outcome::Success,
            )
            .map_err(|e| Error::storage("appending to the audit chain", e))?;
        Ok(())
    }

    /// Sync the file and return where the chain stands, for a checkpoint.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] when the sync fails.
    pub(crate) fn sync(&self) -> Result<Tail> {
        let mut guard = self.chain.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(chain) = guard.as_mut() else {
            return Err(Error::storage(
                "syncing the audit chain",
                "the chain was closed",
            ));
        };
        let tail = Tail {
            len: chain.sink_mut().len,
            next_id: chain.next_id().as_u64(),
            last_hash: chain.last_hash().into_bytes(),
            last_nanos: chain.last_timestamp().as_nanos(),
        };
        let sink = chain.sink_mut();
        sink.cut()
            .and_then(|()| sink.file.sync_all())
            .map_err(|e| Error::storage("syncing the audit chain", e))?;
        Ok(tail)
    }
}

/// Verify every record of the chain file at `path` under `key`. Returns the
/// number of records.
///
/// # Errors
///
/// [`Error::Unreadable`] at the first record that does not verify.
#[cfg(test)]
pub(crate) fn verify_file(path: &Path, key: &[u8; 32]) -> Result<u64> {
    let bytes = std::fs::read(path).map_err(|e| Error::storage("reading the audit chain", e))?;
    codec::verify_file_header(&bytes).map_err(|_| Error::corrupt("the audit chain header", 0))?;
    let mut verifier = audit_trail::Verifier::new(KeyedHasher {
        key: Zeroizing::new(*key),
        input: Vec::new(),
    });
    let mut at = FILE_HEADER_LEN;
    let mut count = 0;
    while at < bytes.len() {
        let (record, used) = codec::decode_record(&bytes[at..])
            .map_err(|_| Error::corrupt("an audit record", at as u64))?;
        verifier
            .verify(&record.as_record())
            .map_err(|_| Error::corrupt("the audit chain", at as u64))?;
        at += used;
        count += 1;
    }
    Ok(count)
}

/// Tests only: each record of the chain at `path` as its time, actor,
/// action and target (opened when sealed).
#[cfg(all(test, feature = "audit-export"))]
pub(crate) fn read_all(path: &Path, key: &[u8; 32]) -> Vec<(u64, String, String, String)> {
    let bytes = std::fs::read(path).unwrap();
    let mut at = FILE_HEADER_LEN;
    let mut out = Vec::new();
    while at < bytes.len() {
        let (r, used) = codec::decode_record(&bytes[at..]).unwrap();
        at += used;
        assert!(r.action != SEALED_ACTION, "plain records");
        out.push((r.timestamp.as_nanos(), r.actor, r.action, r.target));
    }
    let _ = key;
    out
}

/// Opens `data` as a sealed record's target, for fuzzing and tests.
#[cfg(any(fuzzing, test))]
pub(crate) fn fuzz(data: &[u8]) {
    let sealer = Sealer::new(&[0; 32]);
    let _ = sealer.open(0, 0, "", &String::from_utf8_lossy(data));
    let _ = unhex(&String::from_utf8_lossy(data));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A sealed event opens to its action and target, the same bytes each
    /// time; under another id, time, or actor, or changed, it does not.
    #[test]
    fn test_sealed_events_are_deterministic_and_bound_to_their_record() {
        let sealer = Sealer::new(&[7; 32]);
        let actor = "commit 12.0";
        let a = sealer
            .seal(
                4,
                99,
                actor,
                "session.issued",
                "account 01ARZ3NDEKTSV4RRFFQ69G5FAV",
            )
            .unwrap();
        let b = sealer
            .seal(
                4,
                99,
                actor,
                "session.issued",
                "account 01ARZ3NDEKTSV4RRFFQ69G5FAV",
            )
            .unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 2 * (SEAL_BLOCK + 16));
        assert!(!a.contains("session") && !a.contains("01ARZ"));
        assert_eq!(
            sealer.open(4, 99, actor, &a).unwrap(),
            (
                "session.issued".to_owned(),
                "account 01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned()
            )
        );
        // Every event of the engine seals to one size.
        let longest = sealer
            .seal(
                4,
                99,
                actor,
                "account.signed_out_everywhere",
                "account 01ARZ3NDEKTSV4RRFFQ69G5FAV",
            )
            .unwrap();
        let shortest = sealer
            .seal(4, 99, actor, "keys.rekeyed", "generation 1")
            .unwrap();
        assert_eq!(longest.len(), a.len());
        assert_eq!(shortest.len(), a.len());
        assert_eq!(
            sealer.open(4, 99, actor, &shortest).unwrap().1,
            "generation 1"
        );
        assert!(sealer.open(5, 99, actor, &a).is_err());
        assert!(sealer.open(4, 98, actor, &a).is_err());
        assert!(sealer.open(4, 99, "commit 12.1", &a).is_err());
        assert!(Sealer::new(&[8; 32]).open(4, 99, actor, &a).is_err());
        let mut flipped = a.clone().into_bytes();
        flipped[0] = if flipped[0] == b'0' { b'1' } else { b'0' };
        assert!(
            sealer
                .open(4, 99, actor, &String::from_utf8(flipped).unwrap())
                .is_err()
        );
        assert!(sealer.open(4, 99, actor, "zz").is_err());
        assert!(sealer.open(4, 99, actor, "abc").is_err());
        // An empty target opens empty.
        let empty = sealer.seal(1, 1, actor, "x.y", "").unwrap();
        assert_eq!(sealer.open(1, 1, actor, &empty).unwrap().1, "");
    }

    #[test]
    fn test_hex_round_trip() {
        let bytes: Vec<u8> = (0..=255).collect();
        assert_eq!(unhex(&hex(&bytes)).unwrap(), bytes);
        assert!(unhex("0G").is_none());
        assert!(unhex("AB").is_none(), "lowercase only");
    }
}
