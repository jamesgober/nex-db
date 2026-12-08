//! Draft routes: the paths entities' working drafts would be served at.
//!
//! Derived, like the page tree: an entity that is being written, waiting
//! for review, or published has one row per distinct path its drafts set,
//! written in the same batch as its head, so the index holds no memory. A
//! row's key: collection, tag, a keyed digest of the site and path (the two
//! with their lengths when the store has no index key), and the entity.
//! The rows of one path are one range of keys, oldest entity first.
//!
//! The rows are apart from the route rows: `resolve` never reads them, so
//! a draft is never served at its path before it is published.

use super::{
    keyed::{self, IndexKey},
    store::{Batch, Store},
};

use super::entity::{Head, Status};
use crate::{
    error::{Error, Result},
    ids::EntityId,
};

/// Store tag of draft route rows without an index key.
const PLAIN_TAG: u8 = b'd';

/// Most rows one lookup reads: entities whose drafts set the same path.
pub(crate) const MAX_CLAIMS: usize = 16;

/// The key prefix of every draft route row of `collection`: under keyed
/// digests when `keyed`.
pub(crate) fn prefix(collection: u32, keyed: bool) -> Vec<u8> {
    let mut key = Vec::with_capacity(4 + 1 + keyed::DIGEST + 16);
    key.extend_from_slice(&collection.to_be_bytes());
    key.push(if keyed { keyed::DRAFT_TAG } else { PLAIN_TAG });
    key
}

/// The key prefix of the rows of `path` on `site`.
fn path_prefix(index: Option<&IndexKey>, collection: u32, site: &str, path: &str) -> Vec<u8> {
    let mut key = prefix(collection, index.is_some());
    match index {
        Some(index) => key.extend_from_slice(
            &index.digest(keyed::DRAFT_TAG, &[site.as_bytes(), path.as_bytes()]),
        ),
        None => {
            // Sites and paths are checked far below 64 KiB.
            for part in [site, path] {
                key.extend_from_slice(&(part.len() as u16).to_be_bytes());
                key.extend_from_slice(part.as_bytes());
            }
        }
    }
    key
}

/// True when the drafts of an entity in `status` are previewed: being
/// written, waiting for review, or published. Archived and trashed
/// entities are not.
pub(crate) fn previewed(status: Status) -> bool {
    matches!(status, Status::Draft | Status::Review | Status::Published)
}

/// `head`'s rows: one per distinct path its drafts set, sorted.
fn rows(index: Option<&IndexKey>, collection: u32, head: &Head) -> Vec<Vec<u8>> {
    if !previewed(head.status) {
        return Vec::new();
    }
    let mut rows: Vec<Vec<u8>> = head
        .variants
        .iter()
        .filter_map(|v| v.draft.path.as_deref())
        .map(|path| {
            let mut key = path_prefix(index, collection, &head.site, path);
            key.extend_from_slice(head.rid.as_bytes());
            key
        })
        .collect();
    rows.sort_unstable();
    rows.dedup();
    rows
}

/// Write into `batch` the row changes of a head changing from `old` to
/// `new` (`None`: none, or deleted).
pub(crate) fn change(
    batch: &mut Batch,
    index: Option<&IndexKey>,
    collection: u32,
    old: Option<&Head>,
    new: Option<&Head>,
) {
    let before = old.map_or_else(Vec::new, |h| rows(index, collection, h));
    let after = new.map_or_else(Vec::new, |h| rows(index, collection, h));
    if before == after {
        return;
    }
    for key in before.iter().filter(|k| !after.contains(k)) {
        batch.delete(key);
    }
    for key in after.iter().filter(|k| !before.contains(k)) {
        batch.put(key, []);
    }
}

/// Put `head`'s rows into `batch` (a rebuild). Returns how many.
pub(crate) fn put(
    batch: &mut Batch,
    index: Option<&IndexKey>,
    collection: u32,
    head: &Head,
) -> usize {
    let rows = rows(index, collection, head);
    let count = rows.len();
    for key in rows {
        batch.put(key, []);
    }
    count
}

/// The entities whose drafts set `path` on `site`, oldest first, at most
/// [`MAX_CLAIMS`].
pub(crate) fn at(store: &Store, collection: u32, site: &str, path: &str) -> Result<Vec<EntityId>> {
    let start = path_prefix(store.index(), collection, site, path);
    let mut end = start.clone();
    end.extend_from_slice(&[0xFF; 17]);
    store
        .lsm()
        .scan_limit(start.clone()..end, MAX_CLAIMS)?
        .map(|(key, _)| {
            key.get(start.len()..)
                .and_then(|b| <[u8; 16]>::try_from(b).ok())
                .map(EntityId::from_bytes)
                .ok_or_else(|| Error::corrupt("a draft route key", 0))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content::{entity::Entity, locale::Locale};
    use crypt_io::Zeroizing;

    fn head(n: u8, path: Option<&str>) -> Head {
        let mut entity = Entity::new("page");
        if let Some(path) = path {
            entity = entity.path(path);
        }
        entity
            .into_head(EntityId::from_bytes([n; 16]), 0, Locale::EN)
            .unwrap()
    }

    #[test]
    fn test_rows_follow_draft_paths_and_status() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-drafts-{}-{}",
            std::process::id(),
            crate::core::now_ms()
        ));
        let store = Store::open(lsm_db::Lsm::open(&dir).unwrap(), 1, None).unwrap();
        let apply = |old: Option<&Head>, new: Option<&Head>| {
            let mut batch = Batch::new();
            change(&mut batch, None, 1, old, new);
            store.write(batch).unwrap();
        };
        let ids = |path: &str| {
            at(&store, 1, crate::DEFAULT_SITE, path)
                .unwrap()
                .iter()
                .map(|r| r.as_bytes()[0])
                .collect::<Vec<_>>()
        };
        apply(None, Some(&head(2, Some("/a"))));
        apply(None, Some(&head(1, Some("/a"))));
        apply(None, Some(&head(3, None)));
        assert_eq!(ids("/a"), [1, 2]);
        assert!(ids("/a/").is_empty() && ids("/").is_empty());
        // A move, then trash.
        apply(Some(&head(2, Some("/a"))), Some(&head(2, Some("/b"))));
        assert_eq!((ids("/a"), ids("/b")), (vec![1], vec![2]));
        let mut trashed = head(2, Some("/b"));
        trashed.status = Status::Trashed;
        apply(Some(&head(2, Some("/b"))), Some(&trashed));
        assert!(ids("/b").is_empty());
        apply(Some(&head(1, Some("/a"))), None);
        assert!(ids("/a").is_empty());
        // Another collection's rows are apart.
        apply(None, Some(&head(4, Some("/c"))));
        assert!(at(&store, 2, crate::DEFAULT_SITE, "/c").unwrap().is_empty());
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_a_keyed_row_holds_no_part_of_the_path() {
        let index = IndexKey::new(Zeroizing::new([7; 32]));
        let rows = rows(Some(&index), 3, &head(5, Some("/private/plans")));
        assert_eq!(rows.len(), 1);
        let key = &rows[0];
        assert_eq!(key.len(), 4 + 1 + keyed::DIGEST + 16);
        assert_eq!(key[4], keyed::DRAFT_TAG);
        for part in [&b"private"[..], b"plans", crate::DEFAULT_SITE.as_bytes()] {
            assert!(!key.windows(part.len()).any(|w| w == part));
        }
        // Not the route row's digest of the same path.
        assert_ne!(
            key[5..5 + keyed::DIGEST],
            index.route_key(3, crate::DEFAULT_SITE, "/private/plans")[5..]
        );
    }
}
