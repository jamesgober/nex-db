//! Listings: published entities by site and type, newest first.
//!
//! Each listing row is a key in the content store, written in the same batch
//! as the head it comes from, so a listing holds no memory and a page is a
//! bounded scan from its cursor. Two orders per site and type: by first
//! publication (`latest`) and by the last publish (`updated`), and the same
//! per author and per entity referred to (a term), and translations older
//! than their source per locale.
//!
//! Sticky entities have a second row in each order with the top bit of the
//! inverted time cleared, so they sort ahead of every other row. A listing
//! that is not sticky-first starts at the top bit; one that is skips the
//! ordinary rows of sticky entities, which carry a mark in their value.
//!
//! A row's key: collection, `i`, the group (site and type with their
//! lengths, then the filter), the order, the inverted time (big-endian),
//! and the entity id. The lengths keep each group's rows contiguous.

use std::{collections::HashMap, fmt, ops::Bound};

use super::store::{Batch, Store};

use super::{
    entity::Head,
    keyed::{self, IndexKey},
    locale::Locale,
};
use crate::{
    error::{Error, Result},
    ids::{AccountId, EntityId},
};

/// The most entries one page holds.
pub(crate) const MAX_PAGE: usize = 1000;
/// Entries in a page when no limit is set.
const DEFAULT_PAGE: usize = 100;

const ORDER_LATEST: u8 = 1;
const ORDER_UPDATED: u8 = 2;
/// The top bit of an inverted time: set in every ordinary row (a time in
/// milliseconds is below 2^63), cleared in the rows of sticky entities.
const TOP: u64 = 1 << 63;

/// A listing to read with [`Content::list`](crate::Content::list).
///
/// ```
/// use nex_db::Listing;
/// let recent = Listing::latest("post").site("example.com").limit(10);
/// # let _ = recent;
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct Listing {
    pub(crate) kind: String,
    pub(crate) site: String,
    pub(crate) order: u8,
    pub(crate) limit: usize,
    pub(crate) filter: Option<Filter>,
    pub(crate) sticky: bool,
}

/// What a listing keeps: entities of an author, entities whose published
/// body refers to an entity (a term), or entities whose translation into a
/// locale is older than their published source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Filter {
    Author(AccountId),
    Refers(EntityId),
    Outdated(Locale),
}

impl Listing {
    /// Published entities of type `kind`, the most recently first published
    /// first, on the default site.
    pub fn latest(kind: impl Into<String>) -> Listing {
        Listing {
            kind: kind.into(),
            site: crate::DEFAULT_SITE.to_owned(),
            order: ORDER_LATEST,
            limit: DEFAULT_PAGE,
            filter: None,
            sticky: false,
        }
    }

    /// Entities of every type whose translation into `locale` was made
    /// from an older revision than the one their own locale publishes, the
    /// most recently published source first. Its entries are the
    /// translations' working drafts, for translators. Any status.
    pub fn outdated(locale: Locale) -> Listing {
        Listing {
            kind: String::new(),
            site: crate::DEFAULT_SITE.to_owned(),
            order: ORDER_UPDATED,
            limit: DEFAULT_PAGE,
            filter: Some(Filter::Outdated(locale)),
            sticky: false,
        }
    }

    /// Sticky entities ([`Entity::sticky`](crate::Entity::sticky)) first,
    /// in the listing's order, then the others.
    pub fn sticky_first(mut self) -> Listing {
        self.sticky = true;
        self
    }

    /// The order code a cursor carries: 1 and 2, or 3 and 4 when sticky
    /// entities come first.
    fn code(&self) -> u8 {
        self.order + if self.sticky { 2 } else { 0 }
    }

    /// Only entities `account` is an author of
    /// ([`Entity::author`](crate::Entity::author)). Replaces a
    /// [`term`](Self::term) filter.
    pub fn by_author(mut self, account: AccountId) -> Listing {
        self.filter = Some(Filter::Author(account));
        self
    }

    /// Only entities whose published body refers to `term`: a term in a
    /// terms field ([`Type::terms`](crate::Type::terms)), or any entity
    /// referred to, for "posts in this series". Replaces a
    /// [`by_author`](Self::by_author) filter.
    pub fn term(mut self, term: EntityId) -> Listing {
        self.filter = Some(Filter::Refers(term));
        self
    }

    /// Order by the last publish instead: an edit that is published moves
    /// the entity to the front.
    pub fn updated(mut self) -> Listing {
        self.order = ORDER_UPDATED;
        self
    }

    /// Entities of `site` (default [`DEFAULT_SITE`](crate::DEFAULT_SITE)).
    pub fn site(mut self, site: impl Into<String>) -> Listing {
        self.site = site.into();
        self
    }

    /// At most `n` entries per page (1 to 1,000; default 100).
    pub fn limit(mut self, n: usize) -> Listing {
        self.limit = n.clamp(1, MAX_PAGE);
        self
    }
}

/// Where a listing goes on: give it to
/// [`Content::next_page`](crate::Content::next_page). Its text form
/// (`to_string`, [`Cursor::parse`]) can travel in a URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    pub(crate) listing: Listing,
    /// The last entry of the page: its inverted time and id.
    pub(crate) after: (u64, [u8; 16]),
}

impl fmt::Display for Cursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{}.{:x}.",
            self.listing.code(),
            self.listing.limit,
            self.after.0
        )?;
        for b in self.after.1 {
            write!(f, "{b:02x}")?;
        }
        f.write_str(".")?;
        for b in self.listing.site.as_bytes() {
            write!(f, "{b:02x}")?;
        }
        f.write_str(".")?;
        for b in self.listing.kind.as_bytes() {
            write!(f, "{b:02x}")?;
        }
        let (tag, id): (char, &[u8]) = match &self.listing.filter {
            None => return Ok(()),
            Some(Filter::Author(a)) => ('a', a.as_bytes()),
            Some(Filter::Refers(r)) => ('t', r.as_bytes()),
            Some(Filter::Outdated(l)) => ('o', l.as_str().as_bytes()),
        };
        write!(f, ".{tag}")?;
        for b in id {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

impl Cursor {
    /// A cursor from its text form.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `text` is not a cursor.
    pub fn parse(text: &str) -> Result<Cursor> {
        let bad = || Error::invalid("cursor", "not a cursor");
        let parts: Vec<&str> = text.split('.').collect();
        let (order, limit, inv, rid, site, kind, filter) = match parts.as_slice() {
            [order, limit, inv, rid, site, kind] => (order, limit, inv, rid, site, kind, None),
            [order, limit, inv, rid, site, kind, filter] => {
                (order, limit, inv, rid, site, kind, Some(filter))
            }
            _ => return Err(bad()),
        };
        let filter = match filter {
            Some(text) => {
                let id = |hex: &str| -> Result<[u8; 16]> {
                    unhex(hex).and_then(|b| b.try_into().ok()).ok_or_else(bad)
                };
                match text.split_at_checked(1) {
                    Some(("a", hex)) => Some(Filter::Author(AccountId::from_bytes(id(hex)?))),
                    Some(("t", hex)) => Some(Filter::Refers(EntityId::from_bytes(id(hex)?))),
                    Some(("o", hex)) => {
                        let tag =
                            String::from_utf8(unhex(hex).ok_or_else(bad)?).map_err(|_| bad())?;
                        Some(Filter::Outdated(Locale::new(&tag).map_err(|_| bad())?))
                    }
                    _ => return Err(bad()),
                }
            }
            None => None,
        };
        let code: u8 = order.parse().map_err(|_| bad())?;
        if !(1..=4).contains(&code) {
            return Err(bad());
        }
        let (order, sticky) = ((code - 1) % 2 + 1, code > 2);
        let limit: usize = limit.parse().map_err(|_| bad())?;
        let inv = u64::from_str_radix(inv, 16).map_err(|_| bad())?;
        let rid: [u8; 16] = unhex(rid).and_then(|b| b.try_into().ok()).ok_or_else(bad)?;
        let site = String::from_utf8(unhex(site).ok_or_else(bad)?).map_err(|_| bad())?;
        let kind = String::from_utf8(unhex(kind).ok_or_else(bad)?).map_err(|_| bad())?;
        Ok(Cursor {
            listing: Listing {
                kind,
                site,
                order,
                limit: limit.clamp(1, MAX_PAGE),
                filter,
                sticky,
            },
            after: (inv, rid),
        })
    }
}

/// One page of a listing.
#[derive(Debug, Clone)]
pub struct Page<T> {
    pub(crate) items: Vec<T>,
    pub(crate) next: Option<Cursor>,
}

impl<T> Page<T> {
    /// The entries of the page.
    #[must_use]
    pub fn items(&self) -> &[T] {
        &self.items
    }

    /// The entries, owned.
    #[must_use]
    pub fn into_items(self) -> Vec<T> {
        self.items
    }

    /// Where the listing goes on, or `None` on its last page.
    #[must_use]
    pub fn next(&self) -> Option<&Cursor> {
        self.next.as_ref()
    }
}

/// Store tag of listing rows.
const TAG: u8 = b'i';

/// Value of the ordinary row of a sticky entity: a sticky-first listing
/// skips it (the entity is listed ahead already).
const STICKY: &[u8] = &[1];

/// Rows a page scan asks for at a time beyond the page, when sticky rows
/// are skipped.
const SKIP_BATCH: usize = 64;

/// The key prefix of every listing row of `collection`: under keyed
/// digests when `keyed`, or as stored before them.
pub(crate) fn prefix(collection: u32, keyed: bool) -> Vec<u8> {
    let mut key = Vec::with_capacity(48);
    key.extend_from_slice(&collection.to_be_bytes());
    key.push(if keyed { keyed::LIST_TAG } else { TAG });
    key
}

/// The key prefix of one group and order: its site, type, filter, and
/// order under a keyed digest when there is an index key, or as they are.
fn group_key(
    index: Option<&IndexKey>,
    collection: u32,
    site: &str,
    kind: &str,
    filter: Option<Filter>,
    order: u8,
) -> Result<Vec<u8>> {
    let len = |text: &str| {
        u16::try_from(text.len()).map_err(|_| Error::invalid("listing", "a name is too long"))
    };
    let mut key = prefix(collection, false);
    key.extend_from_slice(&len(site)?.to_be_bytes());
    key.extend_from_slice(site.as_bytes());
    key.extend_from_slice(&len(kind)?.to_be_bytes());
    key.extend_from_slice(kind.as_bytes());
    match filter {
        None => key.push(0),
        Some(Filter::Author(a)) => {
            key.push(b'a');
            key.extend_from_slice(a.as_bytes());
        }
        Some(Filter::Refers(r)) => {
            key.push(b't');
            key.extend_from_slice(r.as_bytes());
        }
        Some(Filter::Outdated(l)) => {
            let tag = l.as_str();
            key.push(b'o');
            key.push(
                u8::try_from(tag.len())
                    .map_err(|_| Error::invalid("listing", "a locale is too long"))?,
            );
            key.extend_from_slice(tag.as_bytes());
        }
    }
    key.push(order);
    if let Some(index) = index {
        let digest = index.digest(keyed::LIST_TAG, &[&key[5..]]);
        key.truncate(4);
        key.push(keyed::LIST_TAG);
        key.extend_from_slice(&digest);
    }
    Ok(key)
}

fn row_key(group: &[u8], inv: u64, rid: &[u8; 16]) -> Vec<u8> {
    let mut key = Vec::with_capacity(group.len() + 24);
    key.extend_from_slice(group);
    key.extend_from_slice(&inv.to_be_bytes());
    key.extend_from_slice(rid);
    key
}

/// The rows `head` is listed under, with their values: none unless it is
/// published.
pub(crate) fn rows(
    index: Option<&IndexKey>,
    collection: u32,
    head: &Head,
) -> Result<HashMap<Vec<u8>, &'static [u8]>> {
    let mut out = HashMap::new();
    if !head.is_published() {
        return Ok(out);
    }
    let rid = *head.rid.as_bytes();
    let latest = u64::MAX - head.first_published_ms;
    let updated = u64::MAX - head.last_published_ms();
    // Every entity a published body refers to.
    let refers = super::entity::ref_set(
        head.variants
            .iter()
            .filter_map(|v| v.published.as_ref())
            .flat_map(|p| p.refs.iter().copied()),
    );
    let filters = std::iter::once(None)
        .chain(head.authors.iter().map(|a| Some(Filter::Author(*a))))
        .chain(refers.into_iter().map(|r| Some(Filter::Refers(r))));
    let mut places: Vec<(Vec<u8>, u64)> = Vec::with_capacity(2 + 2 * head.authors.len());
    for filter in filters {
        let group = |order| group_key(index, collection, &head.site, &head.kind, filter, order);
        places.push((group(ORDER_LATEST)?, latest));
        places.push((group(ORDER_UPDATED)?, updated));
    }
    // Translations made from an older revision than the source publishes.
    if let Some(source) = head.base().published.as_ref() {
        for v in head.variants.iter().skip(1) {
            if v.source < source.revision {
                let filter = Some(Filter::Outdated(v.locale));
                let group = group_key(index, collection, &head.site, "", filter, ORDER_UPDATED)?;
                places.push((group, updated));
            }
        }
    }
    let ordinary: &'static [u8] = if head.sticky { STICKY } else { &[] };
    for (group, inv) in &places {
        let _ = out.insert(row_key(group, *inv, &rid), ordinary);
        if head.sticky {
            let _ = out.insert(row_key(group, inv & !TOP, &rid), &[][..]);
        }
    }
    Ok(out)
}

/// Write into `batch` the change of an entity's rows from `old` to `new`
/// (either `None` for no head): rows that go are deleted, rows that come or
/// change are put, rows that stay are left alone.
pub(crate) fn change(
    batch: &mut Batch,
    index: Option<&IndexKey>,
    collection: u32,
    old: Option<&Head>,
    new: Option<&Head>,
) -> Result<()> {
    let before = match old {
        Some(head) => rows(index, collection, head)?,
        None => HashMap::new(),
    };
    let after = match new {
        Some(head) => rows(index, collection, head)?,
        None => HashMap::new(),
    };
    for key in before.keys() {
        if !after.contains_key(key) {
            batch.delete(key.clone());
        }
    }
    for (key, value) in after {
        if before.get(&key) != Some(&value) {
            batch.put(key, value);
        }
    }
    Ok(())
}

/// A row's place in its order: inverted time and entity id.
pub(crate) type Place = (u64, [u8; 16]);

/// Up to `listing.limit` entity ids after `after`, and the place of the last
/// one when more may follow: one scan of `limit + 1` rows, more only when a
/// sticky-first listing skips the ordinary rows of sticky entities.
pub(crate) fn page(
    store: &Store,
    collection: u32,
    listing: &Listing,
    after: Option<Place>,
) -> Result<(Vec<EntityId>, Option<Place>)> {
    let group = group_key(
        store.index(),
        collection,
        &listing.site,
        &listing.kind,
        listing.filter,
        listing.order,
    )?;
    let first = if listing.sticky { 0 } else { TOP };
    let mut start = match after {
        Some((inv, rid)) => Bound::Excluded(row_key(&group, inv.max(first), &rid)),
        None => Bound::Included(row_key(&group, first, &[0; 16])),
    };
    let end = Bound::Included(row_key(&group, u64::MAX, &[u8::MAX; 16]));
    let at = group.len();
    let mut ids = Vec::with_capacity(listing.limit);
    let mut last = None;
    loop {
        let want = listing.limit + 1 - ids.len();
        let ask = if listing.sticky {
            want + SKIP_BATCH
        } else {
            want
        };
        let scan = store.scan_limit((start.clone(), end.clone()), ask)?;
        let got = scan.len();
        let mut tail = None;
        for (key, value) in scan {
            let corrupt = || Error::corrupt("a listing row", 0);
            let inv = u64::from_be_bytes(
                key.get(at..at + 8)
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(corrupt)?,
            );
            let rid: [u8; 16] = key
                .get(at + 8..)
                .and_then(|b| b.try_into().ok())
                .ok_or_else(corrupt)?;
            tail = Some(key);
            // The ordinary row of a sticky entity, already listed ahead.
            if listing.sticky && inv & TOP != 0 && value == STICKY {
                continue;
            }
            if ids.len() == listing.limit {
                return Ok((ids, last));
            }
            ids.push(EntityId::from_bytes(rid));
            last = Some((inv, rid));
        }
        match tail {
            Some(key) if got == ask => start = Bound::Excluded(key),
            _ => return Ok((ids, None)),
        }
    }
}

/// The entities of `site` and `kind` whose published body refers to
/// `term`, the most recently first published first, at most `max`, each
/// with its inverted time of first publication: one scan of the term's
/// ordinary rows, so a sticky entity comes once.
pub(crate) fn referring(
    store: &Store,
    collection: u32,
    site: &str,
    kind: &str,
    term: EntityId,
    max: usize,
) -> Result<Vec<(u64, EntityId)>> {
    let group = group_key(
        store.index(),
        collection,
        site,
        kind,
        Some(Filter::Refers(term)),
        ORDER_LATEST,
    )?;
    let start = Bound::Included(row_key(&group, TOP, &[0; 16]));
    let end = Bound::Included(row_key(&group, u64::MAX, &[u8::MAX; 16]));
    let at = group.len();
    let corrupt = || Error::corrupt("a listing row", 0);
    store
        .keys_limit((start, end), max)?
        .map(|key| {
            let inv = key
                .get(at..at + 8)
                .and_then(|b| b.try_into().ok())
                .map(u64::from_be_bytes)
                .ok_or_else(corrupt)?;
            let rid: [u8; 16] = key
                .get(at + 8..)
                .and_then(|b| b.try_into().ok())
                .ok_or_else(corrupt)?;
            Ok((inv, EntityId::from_bytes(rid)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content::entity::{Entity, Published};

    fn head(n: u8, first: u64, last: u64) -> Head {
        let mut head = Entity::new("post")
            .into_head(
                EntityId::from_bytes([n; 16]),
                0,
                crate::content::locale::Locale::EN,
            )
            .unwrap();
        head.first_published_ms = first;
        head.variants[0].published = Some(Published {
            revision: 1,
            at_ms: last,
            path: None,
            refs: Vec::new(),
        });
        head
    }

    /// A store in a fresh directory, and the heads written to it, to apply
    /// changes as the engine does.
    struct Store {
        dir: std::path::PathBuf,
        lsm: Option<crate::content::store::Store>,
        heads: HashMap<EntityId, Head>,
    }

    impl Store {
        fn new(name: &str) -> Store {
            let dir =
                std::env::temp_dir().join(format!("nex-db-lists-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let keys = crate::content::seal::SpaceKeys::of(
                &crate::core::keys::RealmKeys {
                    root: crate::core::keys::RootKey::from_bytes([3; 32]),
                    generation: 0,
                    lasting: None,
                    retiring: None,
                    id: Default::default(),
                },
                crypt_io::Zeroizing::new([4; 32]),
            );
            let lsm = Some(
                crate::content::store::Store::open(lsm_db::Lsm::open(&dir).unwrap(), 1, Some(keys))
                    .unwrap(),
            );
            Store {
                dir,
                lsm,
                heads: HashMap::new(),
            }
        }

        fn lsm(&self) -> &crate::content::store::Store {
            self.lsm.as_ref().unwrap()
        }

        fn update(&mut self, head: &Head) {
            let mut batch = Batch::new();
            let index = self.lsm().index();
            change(&mut batch, index, 1, self.heads.get(&head.rid), Some(head)).unwrap();
            self.lsm().write(batch).unwrap();
            let _ = self.heads.insert(head.rid, head.clone());
        }

        fn remove(&mut self, rid: EntityId) {
            let mut batch = Batch::new();
            let index = self.lsm().index();
            change(&mut batch, index, 1, self.heads.get(&rid), None).unwrap();
            self.lsm().write(batch).unwrap();
            let _ = self.heads.remove(&rid);
        }

        fn page(
            &self,
            listing: &Listing,
            after: Option<(u64, [u8; 16])>,
        ) -> (Vec<EntityId>, Option<(u64, [u8; 16])>) {
            page(self.lsm(), 1, listing, after).unwrap()
        }

        fn rows(&self) -> usize {
            assert!(
                self.lsm()
                    .scan_prefix(&prefix(1, false))
                    .unwrap()
                    .next()
                    .is_none()
            );
            self.lsm().scan_prefix(&prefix(1, true)).unwrap().len()
        }
    }

    impl Drop for Store {
        fn drop(&mut self) {
            drop(self.lsm.take());
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn test_pages_follow_each_order_and_drop_unpublished() {
        let mut index = Store::new("orders");
        index.update(&head(1, 10, 50));
        index.update(&head(2, 20, 20));
        index.update(&head(3, 30, 30));
        let ids = |index: &Store, listing: &Listing| index.page(listing, None).0;
        let n = |v: Vec<EntityId>| v.iter().map(|r| r.as_bytes()[0]).collect::<Vec<_>>();
        assert_eq!(n(ids(&index, &Listing::latest("post"))), [3, 2, 1]);
        assert_eq!(
            n(ids(&index, &Listing::latest("post").updated())),
            [1, 3, 2]
        );
        assert!(ids(&index, &Listing::latest("page")).is_empty());
        assert!(ids(&index, &Listing::latest("post").site("other")).is_empty());
        // A type whose name extends another's is its own group.
        assert!(ids(&index, &Listing::latest("pos")).is_empty());

        let first = Listing::latest("post").limit(2);
        let (page, after) = index.page(&first, None);
        assert_eq!(n(page), [3, 2]);
        let (page, after) = index.page(&first, after);
        assert_eq!(n(page), [1]);
        assert!(after.is_none());
        // A page that ends exactly at the last row has no cursor.
        let (page, after) = index.page(&Listing::latest("post").limit(3), None);
        assert_eq!(n(page), [3, 2, 1]);
        assert!(after.is_none());

        // By author.
        let ann = AccountId::from_bytes([9; 16]);
        let mut by_ann = head(4, 40, 40);
        by_ann.authors = vec![ann];
        index.update(&by_ann);
        assert_eq!(n(ids(&index, &Listing::latest("post").by_author(ann))), [4]);
        assert_eq!(n(ids(&index, &Listing::latest("post"))), [4, 3, 2, 1]);
        by_ann.authors.clear();
        index.update(&by_ann);
        assert!(ids(&index, &Listing::latest("post").by_author(ann)).is_empty());
        // By an entity a published body refers to.
        let tag = EntityId::from_bytes([7; 16]);
        if let Some(p) = by_ann.variants[0].published.as_mut() {
            p.refs = vec![tag];
        }
        index.update(&by_ann);
        assert_eq!(n(ids(&index, &Listing::latest("post").term(tag))), [4]);
        index.remove(by_ann.rid);
        assert!(ids(&index, &Listing::latest("post").term(tag)).is_empty());

        let mut gone = head(2, 20, 20);
        gone.variants[0].published = None;
        index.update(&gone);
        assert_eq!(n(ids(&index, &Listing::latest("post"))), [3, 1]);
    }

    /// Every row an update or a removal must take out is taken out.
    #[test]
    fn test_every_row_leaves_with_its_entity() {
        let mut index = Store::new("rows");
        let plain = head(1, 10, 20);
        let mut busy = head(2, 30, 40);
        busy.authors = vec![AccountId::from_bytes([9; 16])];
        busy.sticky = true;
        index.update(&plain);
        index.update(&busy);
        // Two rows for the plain one; two orders in two groups, and the
        // sticky copies, for the other.
        assert_eq!(index.rows(), 2 + 8);
        busy.sticky = false;
        index.update(&busy);
        assert_eq!(index.rows(), 2 + 4);
        index.remove(busy.rid);
        index.remove(plain.rid);
        assert_eq!(index.rows(), 0);
    }

    /// Sticky entities come first in a sticky-first listing, once, across
    /// pages, and in their place otherwise.
    #[test]
    fn test_sticky_rows_list_once() {
        let mut index = Store::new("sticky");
        for n in 1..=100u8 {
            let mut h = head(n, u64::from(n), u64::from(n));
            h.sticky = n % 10 == 0;
            index.update(&h);
        }
        let n = |v: &[EntityId]| v.iter().map(|r| r.as_bytes()[0]).collect::<Vec<_>>();
        let mut seen = Vec::new();
        let listing = Listing::latest("post").sticky_first().limit(7);
        let mut after = None;
        loop {
            let (page, next) = index.page(&listing, after);
            seen.extend(n(&page));
            match next {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        let mut want: Vec<u8> = (1..=100u8).rev().filter(|n| n % 10 == 0).collect();
        want.extend((1..=100u8).rev().filter(|n| n % 10 != 0));
        assert_eq!(seen, want);
        let (plain, _) = index.page(&Listing::latest("post").limit(3), None);
        assert_eq!(n(&plain), [100, 99, 98]);
    }

    #[test]
    fn test_cursor_text_round_trips_and_rejects_junk() {
        let cursor = Cursor {
            listing: Listing::latest("post").site("a.example").limit(7).updated(),
            after: (99, [5; 16]),
        };
        assert_eq!(Cursor::parse(&cursor.to_string()).unwrap(), cursor);
        let by = Cursor {
            listing: Listing::latest("post").by_author(AccountId::from_bytes([3; 16])),
            after: (1, [2; 16]),
        };
        assert_eq!(Cursor::parse(&by.to_string()).unwrap(), by);
        let term = Cursor {
            listing: Listing::latest("post").term(EntityId::from_bytes([4; 16])),
            after: (1, [2; 16]),
        };
        assert_eq!(Cursor::parse(&term.to_string()).unwrap(), term);
        assert!(Cursor::parse(&format!("{term}").replace(".t", ".x")).is_err());
        for junk in ["", "1.2.3", "9.1.0.00.00.00", "x.y.z.w.v.u"] {
            assert!(Cursor::parse(junk).is_err(), "{junk}");
        }
    }
}
