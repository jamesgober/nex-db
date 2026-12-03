//! The route index, behind the route-index seam.
//!
//! This version keeps routes in standard `HashMap`s (site, then path) behind
//! an `RwLock`. Each path keeps the versions of its route that running
//! snapshots may still read: a route set or removed at seq `s` is seen by
//! snapshots at `s` and later. The snapshot index with a perfect hash, a
//! radix trie, and lock-free reads replaces it behind the same calls.

use std::{
    collections::HashMap,
    sync::{PoisonError, RwLock},
};

use super::entity::RouteEntry;
use crate::core::record::Seq;

/// One version of a path's route: from `seq` on, the route (or none, after
/// a removal).
type Version = (Seq, Option<RouteEntry>);

/// The versions of one path's route, oldest first. Almost every path has
/// one, kept in the map's own slot; a second (while a snapshot or a commit
/// not yet visible still needs the first) moves them to a vector, and a
/// prune that leaves one moves it back. Cost: a slot of 80 bytes instead of
/// 24, against a vector that reserved room for four versions (288 bytes)
/// and a pointer to follow on every read.
#[derive(Debug)]
enum Versions {
    One(Version),
    Many(Vec<Version>),
}

impl Versions {
    fn as_slice(&self) -> &[Version] {
        match self {
            Versions::One(version) => std::slice::from_ref(version),
            Versions::Many(versions) => versions,
        }
    }

    /// Set the route from `since` on. A version at the same seq (one commit
    /// setting a path twice) is replaced.
    fn set(&mut self, since: Seq, entry: Option<RouteEntry>) {
        match self {
            Versions::One(version) if version.0 == since => version.1 = entry,
            Versions::One(version) => {
                let mut versions = vec![*version, (since, entry)];
                versions.sort_by_key(|(s, _)| *s);
                *self = Versions::Many(versions);
            }
            Versions::Many(versions) => {
                versions.retain(|(s, _)| *s != since);
                versions.push((since, entry));
                versions.sort_by_key(|(s, _)| *s);
            }
        }
    }

    /// Drop what no snapshot at or after `watermark` reads: the versions
    /// older than the newest one at or below it. False when nothing is left
    /// worth keeping (a removal every snapshot sees).
    fn prune(&mut self, watermark: Seq) -> bool {
        if let Versions::Many(versions) = self {
            if let Some(keep) = versions.iter().rposition(|(s, _)| *s <= watermark) {
                let _ = versions.drain(..keep);
            }
            if let [only] = versions.as_slice() {
                *self = Versions::One(*only);
            }
        }
        !matches!(self, Versions::One((s, None)) if *s <= watermark)
    }
}

/// A site's routes by path.
type Paths = HashMap<Box<str>, Versions>;

/// Routes by site, then by path.
#[derive(Debug, Default)]
pub(crate) struct RouteTable {
    sites: RwLock<HashMap<Box<str>, Paths>>,
}

impl RouteTable {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// The route at `path` on `site`. Allocates nothing.
    pub(crate) fn get(&self, site: &str, path: &str) -> Option<RouteEntry> {
        self.get_at(site, path, Seq::MAX)
    }

    /// The route at `path` on `site` as a snapshot at `at` sees it.
    pub(crate) fn get_at(&self, site: &str, path: &str, at: Seq) -> Option<RouteEntry> {
        self.get_visible(site, path, || at)
    }

    /// The route at `path` on `site` as of the last visible commit, which
    /// `visible` reads. A commit's routes are set before it is visible, so
    /// the newest version can belong to a commit readers must not see yet.
    /// `visible` is read under the table's lock: a prune, which drops the
    /// versions older than a watermark at or below the visible commit,
    /// then cannot run between that read and this lookup. Allocates
    /// nothing.
    pub(crate) fn get_visible(
        &self,
        site: &str,
        path: &str,
        visible: impl FnOnce() -> Seq,
    ) -> Option<RouteEntry> {
        let sites = self.sites.read().unwrap_or_else(PoisonError::into_inner);
        let at = visible();
        sites
            .get(site)
            .and_then(|paths| paths.get(path))
            .and_then(|versions| {
                versions
                    .as_slice()
                    .iter()
                    .rev()
                    .find(|(since, _)| *since <= at)
            })
            .and_then(|(_, entry)| *entry)
    }

    /// Set (or, with `None`, remove) the route at `path` on `site` from
    /// `since` on.
    pub(crate) fn set(&self, site: &str, path: &str, since: Seq, entry: Option<RouteEntry>) {
        let mut sites = self.sites.write().unwrap_or_else(PoisonError::into_inner);
        let paths = match sites.get_mut(site) {
            Some(paths) => paths,
            None => sites.entry(Box::from(site)).or_default(),
        };
        match paths.get_mut(path) {
            Some(versions) => versions.set(since, entry),
            None => {
                let _ = paths.insert(Box::from(path), Versions::One((since, entry)));
            }
        }
    }

    /// Drop versions no snapshot at or after `watermark` can read: for each
    /// path, those older than its newest version at or below the mark, and
    /// paths whose only version left is a removal.
    pub(crate) fn prune(&self, watermark: Seq) {
        let mut sites = self.sites.write().unwrap_or_else(PoisonError::into_inner);
        for paths in sites.values_mut() {
            paths.retain(|_, versions| versions.prune(watermark));
        }
        sites.retain(|_, paths| !paths.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        content::entity::{RouteKind, Visibility},
        ids::EntityId,
    };

    fn entry(revision: u32) -> RouteEntry {
        RouteEntry {
            entity: EntityId::from_bytes([1; 16]),
            revision,
            kind: RouteKind::Page,
            visibility: Visibility::Public,
            locale: crate::content::locale::Locale::EN,
            canary: false,
        }
    }

    #[test]
    fn test_set_then_get_finds_only_that_site_and_path() {
        let table = RouteTable::new();
        table.set("example.com", "/a", 4, Some(entry(1)));
        assert_eq!(table.get("example.com", "/a"), Some(entry(1)));
        assert_eq!(table.get_at("example.com", "/a", 3), None);
        assert_eq!(table.get_at("example.com", "/a", 4), Some(entry(1)));
        assert_eq!(table.get("example.com", "/b"), None);
        assert_eq!(table.get("other.com", "/a"), None);
    }

    /// A commit's routes are set before it is visible: a plain read sees
    /// the version of the last visible commit, not the newest.
    #[test]
    fn test_a_plain_read_sees_the_visible_commit_not_the_newest() {
        let table = RouteTable::new();
        table.set("s", "/a", 2, Some(entry(1)));
        table.set("s", "/a", 3, None);
        assert_eq!(table.get_visible("s", "/a", || 2), Some(entry(1)));
        assert_eq!(table.get_visible("s", "/a", || 3), None);
        table.set("s", "/b", 4, Some(entry(2)));
        assert_eq!(table.get_visible("s", "/b", || 3), None);
        assert_eq!(table.get_visible("s", "/b", || 4), Some(entry(2)));
    }

    /// A path keeps one version in its slot, more while snapshots need
    /// them, and goes back to one when pruned.
    #[test]
    fn test_a_path_holds_one_version_inline_and_more_only_while_needed() {
        let table = RouteTable::new();
        table.set("s", "/a", 2, Some(entry(1)));
        table.set("s", "/a", 2, Some(entry(2)));
        let one =
            |table: &RouteTable| matches!(table.sites.read().unwrap()["s"]["/a"], Versions::One(_));
        assert!(one(&table));
        assert_eq!(table.get("s", "/a"), Some(entry(2)));
        table.set("s", "/a", 5, Some(entry(3)));
        assert!(!one(&table));
        assert_eq!(table.get_at("s", "/a", 4), Some(entry(2)));
        assert_eq!(table.get_at("s", "/a", 5), Some(entry(3)));
        table.prune(4);
        assert!(!one(&table));
        table.prune(5);
        assert!(one(&table));
        assert_eq!(table.get_at("s", "/a", 4), None);
        assert_eq!(table.get("s", "/a"), Some(entry(3)));
        // A removal every snapshot sees leaves nothing behind.
        table.set("s", "/a", 7, None);
        table.prune(7);
        assert!(table.sites.read().unwrap().is_empty());
    }

    #[test]
    fn test_snapshots_see_the_version_of_their_time_until_pruned() {
        let table = RouteTable::new();
        table.set("s", "/a", 2, Some(entry(1)));
        table.set("s", "/a", 5, Some(entry(2)));
        table.set("s", "/a", 8, None);
        assert_eq!(table.get_at("s", "/a", 4), Some(entry(1)));
        assert_eq!(table.get_at("s", "/a", 6), Some(entry(2)));
        assert_eq!(table.get("s", "/a"), None);
        table.prune(6);
        assert_eq!(table.get_at("s", "/a", 6), Some(entry(2)));
        assert_eq!(table.get_at("s", "/a", 2), None);
        table.prune(9);
        assert!(table.sites.read().unwrap().is_empty());
    }
}
