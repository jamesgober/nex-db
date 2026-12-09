//! Related content: an entity's declared relations, then the published
//! entities of its type and site that share the most terms with it.
//!
//! Declared relations are the entities the published body lists in its
//! `related` field, in the order given. Shared terms come from the listing
//! rows each term already has (`Listing::term`): one bounded range read per
//! term, newest first, counted per entity. Nothing is stored for it.

use std::collections::{HashMap, HashSet};

use super::{entity::Entry, types::Types};
use crate::ids::EntityId;

/// The field holding an entity's declared relations: an entity, or a list
/// of entities, in the order they are shown.
pub(crate) const FIELD: &str = "related";

/// The most entities one call returns.
pub(crate) const MAX_LIMIT: usize = 100;

/// The most terms of the entity counted; the first in field order.
pub(crate) const MAX_TERMS: usize = 16;

/// The most entities read per term, the newest first.
pub(crate) const PER_TERM: usize = 200;

/// The entities `entry` declares related, in order, each once, never itself.
pub(crate) fn declared(entry: &Entry) -> Vec<EntityId> {
    let mut seen = HashSet::new();
    entry
        .field(FIELD)
        .into_iter()
        .flat_map(super::entity::Value::refs)
        .filter(|rid| *rid != entry.id() && seen.insert(*rid))
        .collect()
}

/// The terms of `entry`: the entities in its terms fields
/// ([`Type::terms`](crate::Type::terms)), in field order, each once, at
/// most [`MAX_TERMS`].
pub(crate) fn terms(types: &Types, entry: &Entry) -> Vec<EntityId> {
    let mut seen = HashSet::new();
    entry
        .fields()
        .filter(|(name, _)| types.taxonomy(entry.kind(), name).is_some())
        .flat_map(|(_, value)| value.refs())
        .filter(|rid| seen.insert(*rid))
        .take(MAX_TERMS)
        .collect()
}

/// Counts of shared terms per entity, with the entity's inverted time of
/// first publication.
#[derive(Default)]
pub(crate) struct Tally(HashMap<EntityId, (u32, u64)>);

impl Tally {
    /// One more term `rid` shares.
    pub(crate) fn add(&mut self, rid: EntityId, inv: u64) {
        let slot = self.0.entry(rid).or_insert((0, inv));
        slot.0 += 1;
    }

    /// The entities, the most shared terms first, then the most recently
    /// first published, then by id.
    pub(crate) fn ranked(self) -> Vec<EntityId> {
        let mut all: Vec<(EntityId, (u32, u64))> = self.0.into_iter().collect();
        all.sort_unstable_by(|(a, (an, ai)), (b, (bn, bi))| {
            bn.cmp(an).then(ai.cmp(bi)).then(a.cmp(b))
        });
        all.into_iter().map(|(rid, _)| rid).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> EntityId {
        EntityId::from_bytes([n; 16])
    }

    #[test]
    fn test_more_shared_terms_rank_first_then_the_newest() {
        let mut tally = Tally::default();
        // 1 shares two terms; 2 and 3 one each, 3 the newer (smaller
        // inverted time); 4 one, as new as 3, so by id.
        tally.add(id(1), 50);
        tally.add(id(2), 20);
        tally.add(id(1), 50);
        tally.add(id(3), 10);
        tally.add(id(4), 10);
        assert_eq!(tally.ranked(), vec![id(1), id(3), id(4), id(2)]);
        assert!(Tally::default().ranked().is_empty());
    }
}
