//! Paths of an entity: which routes name it, for `routes(id)`.
//!
//! A route row's key holds a keyed digest of its site and path, and its
//! value names the entity but not the path, so route rows cannot be listed
//! by entity. Each route write therefore also puts a row under the entity
//! it names (the page's entity, a redirect's target, a gone marker's
//! entity; never a canary's): collection, tag, the entity, then a keyed
//! digest of the site and path (the two with their lengths when the store
//! has no index key). Its value holds the site and the path and is sealed
//! like a route's.
//!
//! The rows are candidates, not the truth: a reader keeps a row only when
//! the route at its path names the entity now. A route that passes to
//! another entity drops the old entity's row when the store held it before
//! the commit; one a single commit wrote twice may leave a row the reader
//! skips. Versions before 0.9.27 write no rows: a store opened after one of
//! them wrote gets rows from its heads (their published, draft, and gone
//! paths) and their revisions (the paths each was published at, which a
//! later move leaves as a 301). A redirect that version added with
//! `add_redirect`, or left at a path it served only between two moves with
//! no publish between, is in no head or revision, and is not listed: route
//! rows hold a digest of the path, not the path.

use super::{
    entity::{Head, RouteEntry, RouteKind},
    keyed::{self, IndexKey},
    store::{Batch, Store},
};
use crate::{
    core::codec::{Reader, Writer},
    error::{Error, Result},
    ids::EntityId,
};

/// Store tag of path rows under keyed digests.
pub(crate) const KEYED_TAG: u8 = b'H';
/// Store tag of path rows without an index key.
pub(crate) const PLAIN_TAG: u8 = b'h';

/// The key prefix of every path row of `collection`: under keyed digests
/// when `keyed`.
pub(crate) fn prefix(collection: u32, keyed: bool) -> Vec<u8> {
    let mut key = Vec::with_capacity(4 + 1 + 16 + keyed::DIGEST);
    key.extend_from_slice(&collection.to_be_bytes());
    key.push(if keyed { KEYED_TAG } else { PLAIN_TAG });
    key
}

/// The key prefix of `rid`'s path rows.
fn entity_prefix(keyed: bool, collection: u32, rid: EntityId) -> Vec<u8> {
    let mut key = prefix(collection, keyed);
    key.extend_from_slice(rid.as_bytes());
    key
}

/// The key of `rid`'s row for `path` on `site`.
fn row_key(
    index: Option<&IndexKey>,
    collection: u32,
    rid: EntityId,
    site: &str,
    path: &str,
) -> Vec<u8> {
    let mut key = entity_prefix(index.is_some(), collection, rid);
    match index {
        Some(index) => {
            key.extend_from_slice(&index.digest(KEYED_TAG, &[site.as_bytes(), path.as_bytes()]))
        }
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

/// A row's value: the site, then the path.
fn value(site: &str, path: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(4 + site.len() + path.len());
    let mut w = Writer::new(&mut out);
    w.str16(site)?;
    w.str16(path)?;
    Ok(out)
}

/// The entity a route names, whose row it goes under: none for a canary.
pub(crate) fn owner(entry: &RouteEntry) -> Option<EntityId> {
    match entry.kind {
        RouteKind::Page => Some(entry.entity),
        RouteKind::Redirect { to, .. } => Some(to),
        RouteKind::Gone if entry.canary => None,
        RouteKind::Gone => Some(entry.entity),
    }
}

/// Write into `batch` the row changes of the route at `path` on `site`
/// changing from `old` (the store's, before the commit) to `new`.
pub(crate) fn change(
    batch: &mut Batch,
    index: Option<&IndexKey>,
    collection: u32,
    site: &str,
    path: &str,
    old: Option<&RouteEntry>,
    new: Option<&RouteEntry>,
) -> Result<()> {
    let before = old.and_then(owner);
    let after = new.and_then(owner);
    if let Some(rid) = before.filter(|rid| Some(*rid) != after) {
        batch.delete(row_key(index, collection, rid, site, path));
    }
    if let Some(rid) = after {
        batch.put(
            row_key(index, collection, rid, site, path),
            value(site, path)?,
        );
    }
    Ok(())
}

/// Put into `batch` rows for the paths `head` sets, published, in a draft,
/// or left gone by a trash, and for `recorded` (the paths its revisions were
/// published at, where a move leaves a 301): a rebuild, so the reader keeps
/// only those a route names. Returns how many.
pub(crate) fn put(
    batch: &mut Batch,
    index: Option<&IndexKey>,
    collection: u32,
    head: &Head,
    recorded: &[String],
) -> Result<usize> {
    let mut paths: Vec<&str> = head
        .variants
        .iter()
        .flat_map(|v| {
            [
                v.draft.path.as_deref(),
                v.published.as_ref().and_then(|p| p.path.as_deref()),
            ]
        })
        .flatten()
        .chain(head.gone.iter().map(|(_, path)| path.as_str()))
        .chain(recorded.iter().map(String::as_str))
        .collect();
    paths.sort_unstable();
    paths.dedup();
    for path in &paths {
        batch.put(
            row_key(index, collection, head.rid, &head.site, path),
            value(&head.site, path)?,
        );
    }
    Ok(paths.len())
}

/// Delete from the store's rows of `collection` those whose value no key
/// will open again: sealed under a generation a version before 0.9.27
/// retired in a re-key (it does not seal these rows again), or damaged.
/// The rows are derived, so the open adds rows for the heads' paths after.
///
/// Returns false, deleting nothing, when this process holds no keys and a
/// row needs them: the next open that holds them checks again.
pub(crate) fn drop_unreadable(store: &Store, collection: u32) -> Result<bool> {
    let held = store.keys().is_some();
    let mut batch = Batch::new();
    let mut dropped = 0;
    for keyed in [true, false] {
        for (key, _) in store.lsm().scan_prefix(&prefix(collection, keyed))? {
            match store.get(&key) {
                Ok(_) => {}
                Err(Error::KeyUnavailable) if !held => return Ok(false),
                Err(Error::Corrupt { .. } | Error::KeyUnavailable) => {
                    batch.delete(key);
                    dropped += 1;
                }
                Err(e) => return Err(e),
            }
        }
    }
    if dropped > 0 {
        store.write(batch)?;
    }
    Ok(true)
}

/// Move the rows of `collection` stored under their names (`h`, a store
/// that had no index key) to keyed digests (`H`): the value holds the site
/// and path. Each page of rows is written with the deletes of the rows it
/// replaces, so a crash between pages leaves rows of both kinds, and the
/// next open moves the rest.
pub(crate) fn key_rows(store: &Store, collection: u32) -> Result<()> {
    let Some(index) = store.index() else {
        return Ok(());
    };
    let plain = prefix(collection, false);
    let mut end = plain.clone();
    // The tag is the last byte: the next tag ends the range.
    if let Some(tag) = end.last_mut() {
        *tag += 1;
    }
    loop {
        let page: Vec<_> = store
            .lsm()
            .scan_limit(plain.clone()..end.clone(), MOVE_PAGE)?
            .map(|(key, _)| key)
            .collect();
        if page.is_empty() {
            return Ok(());
        }
        let mut batch = Batch::new();
        for key in &page {
            let rid = key
                .get(plain.len()..plain.len() + 16)
                .and_then(|b| <[u8; 16]>::try_from(b).ok())
                .map(EntityId::from_bytes)
                .ok_or_else(|| Error::corrupt("a path row key", 0))?;
            let value = store
                .get(key)?
                .ok_or_else(|| Error::corrupt("a path row", 0))?;
            let (site, path) = read_value(&value)?;
            batch.put(row_key(Some(index), collection, rid, &site, &path), value);
            batch.delete(key);
        }
        store.write(batch)?;
        if page.len() < MOVE_PAGE {
            return Ok(());
        }
    }
}

/// Rows moved at a time by [`key_rows`].
const MOVE_PAGE: usize = 1024;

fn read_value(value: &[u8]) -> Result<(String, String)> {
    let mut r = Reader::new(value, "a path row", 0);
    let site = r.str16()?.to_owned();
    let path = r.str16()?.to_owned();
    r.finish()?;
    Ok((site, path))
}

/// The sites and paths `rid`'s rows hold: candidates for its routes.
pub(crate) fn candidates(
    store: &Store,
    collection: u32,
    rid: EntityId,
) -> Result<Vec<(String, String)>> {
    let start = entity_prefix(store.index().is_some(), collection, rid);
    store
        .scan_prefix(&start)?
        .map(|(_, value)| read_value(&value))
        .collect()
}
