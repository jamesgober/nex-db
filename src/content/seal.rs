//! Content at rest: each space's log sections and the values of its store
//! that hold content are sealed with XChaCha20-Poly1305 under keys of the
//! space's own, derived from the root key of the current key generation.
//!
//! A section body is `key id u32 | nonce [24] | ciphertext | tag [16]`, with
//! its sequence number, engine, collection, and format as associated data,
//! so a body copied to another commit or space fails to open. It is not
//! padded: a section's size stays visible.
//!
//! A value is `0xE0 | key id u32 | nonce [24] | ciphertext | tag [16]`, with
//! its store key as associated data, so a value moved to another key fails
//! to open. No plaintext value format starts with `0xE0` (they start with
//! their format byte, 1 to 6).
//!
//! Key ids are `generation << 8 | kind`, as for the auth engine's keys.

use crypt_io::{Crypt, Zeroizing};

#[cfg(feature = "split-auth")]
use crate::core::codec::{Reader, Writer};
use crate::{
    core::{
        keys::{RealmKeys, Retiring, Root, RootKey, generation_id, key_of},
        record::{Section, Seq},
    },
    engine::EngineId,
    error::{Error, Result},
};

/// First byte of a sealed store value.
const VALUE_SEALED: u8 = 0xE0;

/// Kind of the key that seals log sections.
const SEAL_KEY_ID: u32 = 1;
/// Kind of the key that seals store values.
const FILE_KEY_ID: u32 = 2;

/// Label of the content root key, derived from the database's root key.
const CONTENT_ROOT_LABEL: &[u8] = b"nex-db 2026 content root";
/// Label of a space's root key, followed by its collection id.
const SPACE_ROOT_LABEL: &[u8] = b"nex-db 2026 content space ";
const SEAL_KEY_LABEL: &[u8] = b"nex-db 2026 content log seal";
const FILE_KEY_LABEL: &[u8] = b"nex-db 2026 content file";

/// Marks a space's entry in the key ring's list of retiring keys, which it
/// shares with the realms' (collection ids stay far below it). The content
/// root takes only marked entries, so it never holds a realm's key.
pub(crate) const SPACE_TAG: u32 = 1 << 31;

/// Bytes a sealed value adds to its plaintext: the marker, the key id, the
/// nonce, and the tag.
#[cfg(test)]
pub(crate) const VALUE_OVERHEAD: usize = 1 + 4 + 24 + 16;

/// The content root key of one key generation, and the previous
/// generation's space keys the key ring holds. It derives every space's
/// keys and nothing else: no auth key comes from it, so it stays in memory
/// while the database is sealed and spaces go on (and can be defined).
pub(crate) struct ContentRoot {
    key: RootKey,
    generation: u32,
    retiring: Vec<(u32, Retiring)>,
}

impl std::fmt::Debug for ContentRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContentRoot")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl ContentRoot {
    /// The content root of the database's root key and key ring.
    pub(crate) fn of(root: &Root) -> ContentRoot {
        ContentRoot {
            key: root.key.sub(CONTENT_ROOT_LABEL),
            generation: root.generation(),
            retiring: root
                .ring
                .as_ref()
                .map(|ring| {
                    ring.retiring
                        .iter()
                        .filter(|(id, _)| id & SPACE_TAG != 0)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default(),
        }
    }

    /// The same keys after the previous generation's left the key ring.
    #[cfg(feature = "auth")]
    pub(crate) fn without_retiring(&self) -> ContentRoot {
        ContentRoot {
            key: self.key.clone(),
            generation: self.generation,
            retiring: Vec::new(),
        }
    }

    /// The keys of space `collection`.
    pub(crate) fn space(&self, collection: u32) -> SpaceKeys {
        let mut label = SPACE_ROOT_LABEL.to_vec();
        label.extend_from_slice(&collection.to_be_bytes());
        SpaceKeys::of(&RealmKeys {
            root: self.key.sub(&label),
            generation: self.generation,
            lasting: None,
            retiring: self
                .retiring
                .iter()
                .find(|(c, _)| *c == collection | SPACE_TAG)
                .map(|(_, r)| r.clone()),
        })
    }

    /// Write the content root for the application process: its key, its
    /// generation, and the spaces' previous keys.
    #[cfg(feature = "split-auth")]
    pub(crate) fn put(&self, w: &mut Writer<'_>) -> Result<()> {
        w.bytes(self.key.secret());
        w.u32(self.generation);
        put_retiring(w, &self.retiring)
    }

    /// Read a content root [`put`](Self::put) wrote.
    #[cfg(feature = "split-auth")]
    pub(crate) fn get(r: &mut Reader<'_>) -> Result<ContentRoot> {
        let key = RootKey::from_secret(Zeroizing::new(r.fixed::<32>()?));
        let generation = r.u32()?;
        Ok(ContentRoot {
            key,
            generation,
            retiring: get_retiring(r)?,
        })
    }
}

/// Write spaces' previous keys, each under its marked id.
#[cfg(feature = "split-auth")]
pub(crate) fn put_retiring(w: &mut Writer<'_>, retiring: &[(u32, Retiring)]) -> Result<()> {
    let count = u16::try_from(retiring.len())
        .map_err(|_| Error::invalid("content keys", "too many spaces"))?;
    w.u16(count);
    for (id, keys) in retiring {
        w.u32(*id);
        w.u32(keys.generation);
        w.bytes(&keys.seal[..]);
        w.bytes(&keys.file[..]);
    }
    Ok(())
}

/// Read spaces' previous keys [`put_retiring`] wrote. An id without the
/// space mark is refused: neither process takes a realm's key this way.
#[cfg(feature = "split-auth")]
pub(crate) fn get_retiring(r: &mut Reader<'_>) -> Result<Vec<(u32, Retiring)>> {
    let count = usize::from(r.u16()?);
    let mut retiring = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        let id = r.u32()?;
        if id & SPACE_TAG == 0 {
            return Err(Error::invalid("content keys", "not a space's key"));
        }
        retiring.push((
            id,
            Retiring {
                generation: r.u32()?,
                seal: Zeroizing::new(r.fixed::<32>()?),
                file: Zeroizing::new(r.fixed::<32>()?),
            },
        ));
    }
    Ok(retiring)
}

/// A space's keys of one key generation, and the previous generation's
/// while values or sections sealed under them may remain.
#[derive(Clone)]
pub(crate) struct SpaceKeys {
    pub(crate) generation: u32,
    seal: Zeroizing<[u8; 32]>,
    file: Zeroizing<[u8; 32]>,
    pub(crate) retiring: Option<Retiring>,
}

impl std::fmt::Debug for SpaceKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpaceKeys")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl SpaceKeys {
    /// The keys of a space whose root key and ring entry are `keys`.
    pub(crate) fn of(keys: &RealmKeys) -> SpaceKeys {
        SpaceKeys {
            generation: keys.generation,
            seal: keys.root.derive(SEAL_KEY_LABEL),
            file: keys.root.derive(FILE_KEY_LABEL),
            retiring: keys.retiring.clone(),
        }
    }

    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    /// What a re-key keeps of these keys in the key ring.
    pub(crate) fn to_retire(&self) -> Retiring {
        Retiring {
            generation: self.generation,
            seal: self.seal.clone(),
            file: self.file.clone(),
        }
    }

    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    /// The same keys without the previous generation's.
    pub(crate) fn retired(&self) -> SpaceKeys {
        SpaceKeys {
            retiring: None,
            ..self.clone()
        }
    }

    fn seal_for(&self, id: u32) -> Result<&[u8; 32]> {
        key_of(
            id,
            SEAL_KEY_ID,
            self.generation,
            &self.seal,
            self.retiring.as_ref().map(|r| (r.generation, &*r.seal)),
        )
    }

    fn file_for(&self, id: u32) -> Result<&[u8; 32]> {
        key_of(
            id,
            FILE_KEY_ID,
            self.generation,
            &self.file,
            self.retiring.as_ref().map(|r| (r.generation, &*r.file)),
        )
    }

    /// Seal the operations in `plain` as the body of the section at `seq`
    /// for `collection`, in section format `format`, onto `out`.
    pub(crate) fn seal_section(
        &self,
        seq: Seq,
        collection: u32,
        format: u16,
        plain: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let id = generation_id(SEAL_KEY_ID, self.generation);
        let sealed = Crypt::xchacha20_poly1305()
            .encrypt_with_aad(&self.seal[..], plain, &section_aad(seq, collection, format))
            .map_err(|e| Error::storage("sealing a content section", e))?;
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&sealed);
        Ok(())
    }

    /// Open a sealed section body, returning its operations and the
    /// generation of the key that sealed it. [`Error::KeyUnavailable`] for a
    /// generation these keys do not hold; any change to the body or to its
    /// place fails as damage.
    pub(crate) fn open_section(
        &self,
        seq: Seq,
        section: &Section<'_>,
    ) -> Result<(Zeroizing<Vec<u8>>, u32)> {
        let corrupt = || Error::corrupt("a sealed content section", seq);
        let id = section_key_id(seq, section.body)?;
        let key = self.seal_for(id).map_err(|e| match e {
            Error::KeyUnavailable => e,
            _ => corrupt(),
        })?;
        Crypt::xchacha20_poly1305()
            .decrypt_with_aad(
                &key[..],
                &section.body[4..],
                &section_aad(seq, section.collection, section.format),
            )
            .map(|plain| (Zeroizing::new(plain), id >> 8))
            .map_err(|_| corrupt())
    }

    /// Check that these keys hold the key a sealed section names.
    pub(crate) fn can_open(&self, seq: Seq, section: &Section<'_>) -> Result<()> {
        let id = section_key_id(seq, section.body)?;
        self.seal_for(id).map(|_| ()).map_err(|e| match e {
            Error::KeyUnavailable => e,
            _ => Error::corrupt("a sealed content section", seq),
        })
    }

    /// Seal a store value at `store_key` under the current file key.
    pub(crate) fn seal_value(&self, store_key: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
        let id = generation_id(FILE_KEY_ID, self.generation);
        let sealed = Crypt::xchacha20_poly1305()
            .encrypt_with_aad(&self.file[..], plain, store_key)
            .map_err(|e| Error::storage("sealing a content value", e))?;
        let mut out = Vec::with_capacity(5 + sealed.len());
        out.push(VALUE_SEALED);
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// Open a sealed store value at `store_key`.
    pub(crate) fn open_value(&self, store_key: &[u8], value: &[u8]) -> Result<Vec<u8>> {
        let corrupt = || Error::corrupt("a sealed content value", 0);
        let id = value_key_id(value).ok_or_else(corrupt)?;
        let key = self.file_for(id).map_err(|e| match e {
            Error::KeyUnavailable => e,
            _ => corrupt(),
        })?;
        Crypt::xchacha20_poly1305()
            .decrypt_with_aad(&key[..], &value[5..], store_key)
            .map_err(|_| corrupt())
    }

    /// True when `value` is sealed under the current file key.
    pub(crate) fn is_current(&self, value: &[u8]) -> bool {
        value_key_id(value) == Some(generation_id(FILE_KEY_ID, self.generation))
    }
}

/// True when a store value is sealed.
pub(crate) fn is_sealed(value: &[u8]) -> bool {
    value.first() == Some(&VALUE_SEALED)
}

/// The id of the key a sealed value names, when it is one.
fn value_key_id(value: &[u8]) -> Option<u32> {
    let rest = value.strip_prefix(&[VALUE_SEALED])?;
    let id = u32::from_le_bytes(rest.get(..4)?.try_into().ok()?);
    (id & 0xff == FILE_KEY_ID && rest.len() >= 4 + 24 + 16).then_some(id)
}

/// The key id of a sealed section body.
fn section_key_id(seq: Seq, body: &[u8]) -> Result<u32> {
    let id = body
        .get(..4)
        .ok_or_else(|| Error::corrupt("a sealed content section", seq))?;
    Ok(u32::from_le_bytes([id[0], id[1], id[2], id[3]]))
}

/// Associated data of a sealed section: its place in the log.
fn section_aad(seq: Seq, collection: u32, format: u16) -> [u8; 16] {
    let mut aad = [0u8; 16];
    aad[..8].copy_from_slice(&seq.to_le_bytes());
    aad[8..10].copy_from_slice(&EngineId::CONTENT.0.to_le_bytes());
    aad[10..14].copy_from_slice(&collection.to_le_bytes());
    aad[14..].copy_from_slice(&format.to_le_bytes());
    aad
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::keys::RootKey;

    fn keys(generation: u32, byte: u8) -> SpaceKeys {
        SpaceKeys::of(&RealmKeys {
            root: RootKey::from_bytes([byte; 32]),
            generation,
            lasting: None,
            retiring: None,
        })
    }

    fn section(collection: u32, body: &[u8]) -> Section<'_> {
        Section {
            engine: EngineId::CONTENT,
            flags: 1,
            format: 2,
            collection,
            body,
        }
    }

    #[test]
    fn test_a_section_opens_only_in_its_place() {
        let k = keys(0, 7);
        let mut body = Vec::new();
        k.seal_section(9, 2, 2, b"ops", &mut body).unwrap();
        let (plain, generation) = k.open_section(9, &section(2, &body)).unwrap();
        assert_eq!((&plain[..], generation), (&b"ops"[..], 0));
        for (seq, collection) in [(10, 2), (9, 3)] {
            assert!(matches!(
                k.open_section(seq, &section(collection, &body)),
                Err(Error::Corrupt { .. })
            ));
        }
        let mut flipped = body.clone();
        *flipped.last_mut().unwrap() ^= 1;
        assert!(k.open_section(9, &section(2, &flipped)).is_err());
    }

    #[test]
    fn test_a_value_opens_only_at_its_key() {
        let k = keys(0, 7);
        let sealed = k.seal_value(b"key-a", b"value").unwrap();
        assert!(is_sealed(&sealed));
        assert!(k.is_current(&sealed));
        assert_eq!(sealed.len(), 5 + VALUE_OVERHEAD);
        assert_eq!(k.open_value(b"key-a", &sealed).unwrap(), b"value");
        assert!(k.open_value(b"key-b", &sealed).is_err());
        assert!(keys(0, 8).open_value(b"key-a", &sealed).is_err());
    }

    #[test]
    fn test_the_previous_generation_opens_while_it_is_kept() {
        let old = keys(0, 7);
        let sealed = old.seal_value(b"k", b"v").unwrap();
        let mut body = Vec::new();
        old.seal_section(4, 2, 2, b"ops", &mut body).unwrap();
        let mut new = keys(1, 9);
        assert!(!new.is_current(&sealed));
        assert!(matches!(
            new.open_value(b"k", &sealed),
            Err(Error::KeyUnavailable)
        ));
        assert!(matches!(
            new.can_open(4, &section(2, &body)),
            Err(Error::KeyUnavailable)
        ));
        new.retiring = Some(old.to_retire());
        assert_eq!(new.open_value(b"k", &sealed).unwrap(), b"v");
        assert_eq!(new.open_section(4, &section(2, &body)).unwrap().1, 0);
        assert!(new.retired().open_value(b"k", &sealed).is_err());
    }

    #[cfg(feature = "auth")]
    fn retiring(byte: u8) -> Retiring {
        Retiring {
            generation: 0,
            seal: Zeroizing::new([byte; 32]),
            file: Zeroizing::new([byte; 32]),
        }
    }

    #[cfg(feature = "auth")]
    #[test]
    fn test_the_content_root_holds_no_realm_key() {
        let root = Root {
            key: RootKey::from_bytes([3; 32]),
            ring: Some(crate::core::keys::KeyRing {
                generation: 1,
                ship: Zeroizing::new([0; 32]),
                lasting: Vec::new(),
                // Realm 1 and space 3 share the list.
                retiring: vec![(1, retiring(1)), (3 | SPACE_TAG, retiring(3))],
            }),
        };
        let content = ContentRoot::of(&root);
        assert_eq!(content.retiring.len(), 1);
        assert_eq!(content.retiring[0].0, 3 | SPACE_TAG);
        assert!(content.space(3).retiring.is_some());
        assert!(content.space(1).retiring.is_none());
        assert!(content.without_retiring().space(3).retiring.is_none());
    }

    #[cfg(feature = "split-auth")]
    #[test]
    fn test_content_keys_cross_the_channel_and_refuse_a_realm_key() {
        let root = Root {
            key: RootKey::from_bytes([4; 32]),
            ring: Some(crate::core::keys::KeyRing {
                generation: 2,
                ship: Zeroizing::new([0; 32]),
                lasting: Vec::new(),
                retiring: vec![(5 | SPACE_TAG, retiring(5))],
            }),
        };
        let content = ContentRoot::of(&root);
        let mut buf = Vec::new();
        content.put(&mut Writer::new(&mut buf)).unwrap();
        let mut r = Reader::new(&buf, "test", 0);
        let read = ContentRoot::get(&mut r).unwrap();
        r.finish().unwrap();
        let (a, b) = (content.space(5), read.space(5));
        let sealed = a.seal_value(b"k", b"v").unwrap();
        assert_eq!(b.open_value(b"k", &sealed).unwrap(), b"v");
        assert_eq!(read.generation, 2);
        assert!(b.retiring.is_some());
        // An entry without the space mark is refused.
        let mut buf = Vec::new();
        put_retiring(&mut Writer::new(&mut buf), &[(5, retiring(5))]).unwrap();
        assert!(get_retiring(&mut Reader::new(&buf, "test", 0)).is_err());
    }
}
