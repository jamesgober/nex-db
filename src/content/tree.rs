//! The page tree: each entity's children, in order.
//!
//! Derived, like the listings: each entity with a parent has one row in the
//! content store, written in the same batch as its head, so the tree holds
//! no memory. A row's key: collection, `c`, the parent, the order (as a key
//! that sorts like the signed number), and the child. The children of one
//! parent are one range of keys, so `children` never scans entities.

use super::store::{Batch, Store};

use super::entity::Head;
use crate::{
    error::{Error, Result},
    ids::EntityId,
};

const TAG: u8 = b'c';
/// Bytes of a row's key after its prefix: parent, order, child.
const ROW: usize = 16 + 8 + 16;

/// An order as a key that sorts like the signed number.
fn order_key(order: i64) -> u64 {
    (order as u64) ^ (1 << 63)
}

/// The key prefix of every row of `collection`.
pub(crate) fn prefix(collection: u32) -> Vec<u8> {
    let mut key = Vec::with_capacity(5 + ROW);
    key.extend_from_slice(&collection.to_be_bytes());
    key.push(TAG);
    key
}

/// The key prefix of the rows of `parent`'s children.
fn parent_prefix(collection: u32, parent: EntityId) -> Vec<u8> {
    let mut key = prefix(collection);
    key.extend_from_slice(parent.as_bytes());
    key
}

/// `head`'s row, if it has a parent.
fn row(collection: u32, head: &Head) -> Option<Vec<u8>> {
    let parent = head.parent?;
    let mut key = parent_prefix(collection, parent);
    key.extend_from_slice(&order_key(head.order).to_be_bytes());
    key.extend_from_slice(head.rid.as_bytes());
    Some(key)
}

/// Write into `batch` the row change of a head changing from `old` to
/// `new` (`None`: none, or deleted). True when a row changed.
pub(crate) fn change(
    batch: &mut Batch,
    collection: u32,
    old: Option<&Head>,
    new: Option<&Head>,
) -> bool {
    let before = old.and_then(|h| row(collection, h));
    let after = new.and_then(|h| row(collection, h));
    if before == after {
        return false;
    }
    if let Some(key) = before {
        batch.delete(key);
    }
    if let Some(key) = after {
        batch.put(key, []);
    }
    true
}

/// Put `head`'s row into `batch`, when it has one (a rebuild).
pub(crate) fn put(batch: &mut Batch, collection: u32, head: &Head) {
    if let Some(key) = row(collection, head) {
        batch.put(key, []);
    }
}

/// The children of `parent`, lowest order first, ties by record id.
pub(crate) fn children(store: &Store, collection: u32, parent: EntityId) -> Result<Vec<EntityId>> {
    let start = parent_prefix(collection, parent);
    store
        .scan_prefix(&start)?
        .map(|(key, _)| {
            key.get(start.len() + 8..)
                .and_then(|b| <[u8; 16]>::try_from(b).ok())
                .map(EntityId::from_bytes)
                .ok_or_else(|| Error::corrupt("a page tree key", 0))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content::{entity::Entity, locale::Locale};

    fn head(n: u8, parent: Option<u8>, order: i64) -> Head {
        let mut entity = Entity::new("page").order(order);
        if let Some(p) = parent {
            entity = entity.parent(EntityId::from_bytes([p; 16]));
        }
        entity
            .into_head(EntityId::from_bytes([n; 16]), 0, Locale::EN)
            .unwrap()
    }

    #[test]
    fn test_children_follow_order_then_id_and_moves() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-tree-{}-{}",
            std::process::id(),
            crate::core::now_ms()
        ));
        let store = Store::open(lsm_db::Lsm::open(&dir).unwrap(), 1, None).unwrap();
        let apply = |old: Option<&Head>, new: Option<&Head>| {
            let mut batch = Batch::new();
            let _ = change(&mut batch, 1, old, new);
            store.write(batch).unwrap();
        };
        let ids = |p: u8| {
            children(&store, 1, EntityId::from_bytes([p; 16]))
                .unwrap()
                .iter()
                .map(|r| r.as_bytes()[0])
                .collect::<Vec<_>>()
        };
        apply(None, Some(&head(1, None, 0)));
        apply(None, Some(&head(2, Some(1), 5)));
        apply(None, Some(&head(3, Some(1), -5)));
        apply(None, Some(&head(4, Some(1), 5)));
        assert_eq!(ids(1), [3, 2, 4]);
        apply(Some(&head(3, Some(1), -5)), Some(&head(3, Some(2), 0)));
        assert_eq!(ids(1), [2, 4]);
        assert_eq!(ids(2), [3]);
        apply(Some(&head(2, Some(1), 5)), None);
        assert_eq!(ids(1), [4]);
        // Another collection's rows are apart.
        assert!(
            children(&store, 2, EntityId::from_bytes([1; 16]))
                .unwrap()
                .is_empty()
        );
        assert!(order_key(-1) < order_key(0) && order_key(0) < order_key(1));
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
