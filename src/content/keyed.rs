//! Keyed digests in place of the names in store keys.
//!
//! A route's site and path (published, or set by a draft), a unique
//! value's type, field, and value, and a listing group's site, type, and
//! filter are found by exact match only: nothing scans a range of them. So
//! a store key holds a keyed BLAKE3 digest of them, under the space's index
//! key, in place of the names themselves. A copy of the store files then
//! shows which rows share a route, a value, or a group, and nothing of the
//! names. A draft route row has the entity after the digest, so the files
//! show which entities' drafts set the same path. The values of
//! route rows are sealed (`content::seal`) with the stored key as
//! associated data, so a route value moved to another digest fails to open.
//!
//! The index key is the same in every key generation (the digests cannot be
//! computed again under another key): a re-key changes the keys that seal
//! values and log sections, and not this one. Holding the index key and
//! the files, a guessed path or value can be checked against the digests;
//! without it, nothing can.
//!
//! What stays readable in store keys: entity ids, revision numbers, the
//! times listing rows and schedules sort by, schedule locales and actions,
//! page tree order, and which entity refers to which. They are the parts
//! scans order or range over.
//!
//! Cost: one keyed BLAKE3 of a few dozen bytes per key built (measured in
//! `docs/release/v0.9.20.md`). A route read the route cache answers builds
//! no key.

use crypt_io::{Zeroizing, mac::Blake3Mac};

/// Store tag of route rows under keyed digests (`r` before them).
pub(crate) const ROUTE_TAG: u8 = b'R';
/// Store tag of unique value rows under keyed digests (`u` before them).
pub(crate) const UNIQUE_TAG: u8 = b'U';
/// Store tag of listing rows under keyed digests (`i` before them).
pub(crate) const LIST_TAG: u8 = b'I';
/// Store tag of draft route rows under keyed digests (`d` without an
/// index key).
pub(crate) const DRAFT_TAG: u8 = b'D';
/// Store tag of asset hash rows under keyed digests (`a` without an index
/// key).
pub(crate) const ASSET_TAG: u8 = b'A';

/// Bytes of a digest.
pub(crate) const DIGEST: usize = 32;

/// A store key of a route row: collection, tag, digest.
pub(crate) const ROUTE_KEY: usize = 4 + 1 + DIGEST;

/// A space's index key, which its store keys' digests are taken under.
pub(crate) struct IndexKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for IndexKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IndexKey(..)")
    }
}

impl IndexKey {
    pub(crate) fn new(key: Zeroizing<[u8; 32]>) -> IndexKey {
        IndexKey(key)
    }

    /// The digest of `parts` for rows of tag `tag`: the tag first, then
    /// each part after its length, so no two lists of parts (nor the same
    /// parts under another tag) give the same input.
    pub(crate) fn digest(&self, tag: u8, parts: &[&[u8]]) -> [u8; DIGEST] {
        let mut mac = Blake3Mac::new(&self.0);
        let _ = mac.update(&[tag]);
        for part in parts {
            // A part longer than 4 GiB is never built (keys are bounded
            // far below), and its length would still differ.
            let _ = mac.update(&(part.len() as u32).to_le_bytes());
            let _ = mac.update(part);
        }
        mac.finalize()
    }

    /// The store key of the route at `path` on `site` in `collection`.
    pub(crate) fn route_key(&self, collection: u32, site: &str, path: &str) -> [u8; ROUTE_KEY] {
        let mut key = [0u8; ROUTE_KEY];
        key[..4].copy_from_slice(&collection.to_be_bytes());
        key[4] = ROUTE_TAG;
        key[5..].copy_from_slice(&self.digest(ROUTE_TAG, &[site.as_bytes(), path.as_bytes()]));
        key
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> IndexKey {
        IndexKey::new(Zeroizing::new([byte; 32]))
    }

    #[test]
    fn test_a_digest_depends_on_every_part_its_tag_and_the_key() {
        let k = key(1);
        let a = k.digest(ROUTE_TAG, &[b"site", b"/path"]);
        assert_eq!(a, k.digest(ROUTE_TAG, &[b"site", b"/path"]));
        // Moving bytes between parts changes it.
        assert_ne!(a, k.digest(ROUTE_TAG, &[b"sit", b"e/path"]));
        assert_ne!(a, k.digest(ROUTE_TAG, &[b"site/path"]));
        assert_ne!(a, k.digest(UNIQUE_TAG, &[b"site", b"/path"]));
        assert_ne!(a, key(2).digest(ROUTE_TAG, &[b"site", b"/path"]));
    }

    #[test]
    fn test_a_route_key_holds_no_part_of_the_path() {
        let k = key(3);
        let stored = k.route_key(7, "example.org", "/private/plans");
        assert_eq!(&stored[..4], &7u32.to_be_bytes());
        assert_eq!(stored[4], ROUTE_TAG);
        for part in [&b"example"[..], b"private", b"plans"] {
            assert!(!stored.windows(part.len()).any(|w| w == part));
        }
        assert_ne!(stored, k.route_key(8, "example.org", "/private/plans"));
    }
}
