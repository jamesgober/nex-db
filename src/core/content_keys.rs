//! The content root key: derived from the database's root key in each key
//! generation, it derives every space's keys and no auth key. It lives
//! here, beside the root key, because both processes of split auth handle
//! it: the auth process derives it and hands it over, and the application
//! process seals content with it.

use crypt_io::Zeroizing;

#[cfg(feature = "split-auth")]
use crate::core::codec::{Reader, Writer};
use crate::core::keys::{DbId, RealmKeys, Retiring, Root, RootKey, StateKeys};
#[cfg(feature = "split-auth")]
use crate::error::{Error, Result};

/// Label of a space's root key, followed by its collection id.
const SPACE_ROOT_LABEL: &[u8] = b"nex-db 2026 content space ";
pub(crate) use crate::core::keys::INDEX_LABEL;
/// Label of a space's index key, followed by its collection id.
const SPACE_INDEX_LABEL: &[u8] = b"nex-db 2026 content index space ";

/// Marks a space's entry in the key ring's list of retiring keys, which it
/// shares with the realms' (collection ids stay far below it). The content
/// root takes only marked entries, so it never holds a realm's key.
pub(crate) const SPACE_TAG: u32 = 1 << 31;

/// The content root key of one key generation, and the previous
/// generation's space keys the key ring holds. It derives every space's
/// keys and nothing else: no auth key comes from it, so it stays in memory
/// while the database is sealed and spaces go on (and can be defined).
pub(crate) struct ContentRoot {
    key: RootKey,
    /// The content index key: the same in every generation, as the stores'
    /// keyed digests cannot be computed again.
    index: RootKey,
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
            key: root.content_root_key(),
            index: RootKey::from_derived(root.index_key(INDEX_LABEL)),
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

    /// The state keys of database `id` ([`StateKeys::of`]): this
    /// generation's, from the content root key both processes of split
    /// auth hold.
    pub(crate) fn state_keys(&self, id: &DbId) -> StateKeys {
        StateKeys::of(&self.key, id, self.generation)
    }

    /// The content root key itself, for tests.
    #[cfg(all(test, feature = "auth"))]
    pub(crate) fn root_key(&self) -> &RootKey {
        &self.key
    }

    /// The same keys after the previous generation's left the key ring.
    #[cfg(feature = "auth")]
    pub(crate) fn without_retiring(&self) -> ContentRoot {
        ContentRoot {
            key: self.key.clone(),
            index: self.index.clone(),
            generation: self.generation,
            retiring: Vec::new(),
        }
    }

    /// The root key of space `collection`, which its log seal key and
    /// file key come from, and its previous keys while the ring holds them.
    pub(crate) fn space(&self, collection: u32) -> RealmKeys {
        let mut label = SPACE_ROOT_LABEL.to_vec();
        label.extend_from_slice(&collection.to_be_bytes());
        RealmKeys {
            root: self.key.sub(&label),
            id: DbId::default(),
            generation: self.generation,
            lasting: None,
            retiring: self
                .retiring
                .iter()
                .find(|(c, _)| *c == collection | SPACE_TAG)
                .map(|(_, r)| r.clone()),
        }
    }

    /// The index key of space `collection`: the key of its stores' keyed
    /// digests, the same in every key generation.
    pub(crate) fn space_index(&self, collection: u32) -> Zeroizing<[u8; 32]> {
        let mut label = SPACE_INDEX_LABEL.to_vec();
        label.extend_from_slice(&collection.to_be_bytes());
        self.index.derive(&label)
    }

    /// Write the content root for the application process: its key, its
    /// index key, its generation, and the spaces' previous keys.
    #[cfg(feature = "split-auth")]
    pub(crate) fn put(&self, w: &mut Writer<'_>) -> Result<()> {
        w.bytes(self.key.secret());
        w.bytes(self.index.secret());
        w.u32(self.generation);
        put_retiring(w, &self.retiring)
    }

    /// Read a content root [`put`](Self::put) wrote.
    #[cfg(feature = "split-auth")]
    pub(crate) fn get(r: &mut Reader<'_>) -> Result<ContentRoot> {
        let key = RootKey::from_secret(Zeroizing::new(r.fixed::<32>()?));
        let index = RootKey::from_secret(Zeroizing::new(r.fixed::<32>()?));
        let generation = r.u32()?;
        Ok(ContentRoot {
            key,
            index,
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

#[cfg(all(test, feature = "auth"))]
mod tests {
    use crypt_io::Zeroizing;

    use super::*;
    use crate::core::keys::KeyRing;

    fn retiring(byte: u8) -> Retiring {
        Retiring {
            generation: 0,
            seal: Zeroizing::new([byte; 32]),
            file: Zeroizing::new([byte; 32]),
        }
    }

    #[test]
    fn test_the_content_root_holds_no_realm_key() {
        let root = Root {
            key: RootKey::from_bytes([3; 32]),
            id: DbId::default(),
            ring: Some(KeyRing {
                generation: 1,
                ship: Zeroizing::new([0; 32]),
                index: Some(Zeroizing::new([9; 32])),
                lasting: Vec::new(),
                // Realm 1 and space 3 share the list.
                retiring: vec![(1, retiring(1)), (3 | SPACE_TAG, retiring(3))],
                replica: false,
            }),
        };
        let content = ContentRoot::of(&root);
        assert_eq!(content.retiring.len(), 1);
        assert_eq!(content.retiring[0].0, 3 | SPACE_TAG);
        assert!(content.space(3).retiring.is_some());
        assert!(content.space(1).retiring.is_none());
        assert!(content.without_retiring().space(3).retiring.is_none());
        // Each space has a root of its own, and an index key of its own,
        // which the ring's index key gives.
        assert!(!content.space(3).root.same(&content.space(4).root));
        assert_ne!(*content.space_index(3), *content.space_index(4));
        let mut label = SPACE_INDEX_LABEL.to_vec();
        label.extend_from_slice(&3u32.to_be_bytes());
        assert_eq!(
            *content.space_index(3),
            crypt_io::mac::blake3_keyed(&[9; 32], &label)
        );
    }

    #[cfg(feature = "split-auth")]
    #[test]
    fn test_content_keys_cross_the_channel_and_refuse_a_realm_key() {
        let root = Root {
            key: RootKey::from_bytes([4; 32]),
            id: DbId::default(),
            ring: Some(KeyRing {
                generation: 2,
                ship: Zeroizing::new([0; 32]),
                index: Some(Zeroizing::new([9; 32])),
                lasting: Vec::new(),
                retiring: vec![(5 | SPACE_TAG, retiring(5))],
                replica: false,
            }),
        };
        let content = ContentRoot::of(&root);
        let mut buf = Vec::new();
        content.put(&mut Writer::new(&mut buf)).unwrap();
        let mut r = Reader::new(&buf, "test", 0);
        let read = ContentRoot::get(&mut r).unwrap();
        r.finish().unwrap();
        assert!(content.space(5).root.same(&read.space(5).root));
        assert_eq!(*content.space_index(5), *read.space_index(5));
        assert_eq!(read.generation, 2);
        assert!(read.space(5).retiring.is_some());
        // An entry without the space mark is refused.
        let mut buf = Vec::new();
        put_retiring(&mut Writer::new(&mut buf), &[(5, retiring(5))]).unwrap();
        assert!(get_retiring(&mut Reader::new(&buf, "test", 0)).is_err());
    }
}
