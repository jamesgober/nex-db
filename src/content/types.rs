//! Content types: what a space declares about the entities it holds.
//!
//! A type names its fields and their kinds; a value of the wrong kind is
//! refused when it is saved. A unique field's published values are unique
//! within the space. A singleton type has at most one entity. A reference
//! field's rule says what deleting the entity it refers to does. Fields a
//! type does not declare are stored as they are. A type is only ever
//! extended: a redefinition keeps every field it had, with the same kind.

use std::collections::{HashMap, HashSet};

use super::{
    entity::{Body, Head, Value},
    keyed::{self, IndexKey},
};
use crate::{
    core::codec::{Reader, Writer},
    error::{Error, Result},
    ids::EntityId,
};

/// Format of the stored types: 2 adds the taxonomy of each terms field, 3
/// the searchable fields and their weights.
const TYPES_FORMAT: u8 = 3;
/// As [`TYPES_FORMAT`], with each type's revision policy (0.9.40): written
/// only when a type has one, which needs
/// [`Feature::RevisionPolicy`](crate::Feature::RevisionPolicy).
const TYPES_FORMAT_REVISIONS: u8 = 4;
/// Revision policy codes, in the stored types and space settings.
const POLICY_NONE: u8 = 0;
const POLICY_ALL: u8 = 1;
const POLICY_KEEP: u8 = 2;
/// The formats before, read only.
const TYPES_FORMAT_1: u8 = 1;
const TYPES_FORMAT_2: u8 = 2;
/// The highest weight of a searchable field.
const MAX_WEIGHT: u8 = 10;
/// Most types a space declares.
const MAX_TYPES: usize = 256;
/// Most fields a type declares.
const MAX_TYPE_FIELDS: usize = 256;

const FLAG_UNIQUE: u8 = 1;
/// Bits 1 and 2 of a field's flags: its reference rule (0 for none).
const RULE_SHIFT: u8 = 1;
const RULE_MASK: u8 = 0b110;

/// What deleting an entity does to a field referring to it, for
/// [`Type::reference`]. A field no rule is declared for restricts.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rule {
    /// The delete is refused with [`Error::Restricted`] while the field
    /// refers to the entity.
    Restrict,
    /// The field is removed from the referring entity: from its drafts, and
    /// from a published body by publishing a new revision without it.
    Detach,
    /// The referring entity is deleted too.
    Cascade,
}

impl Rule {
    fn bits(self) -> u8 {
        let code = match self {
            Rule::Restrict => 1,
            Rule::Detach => 2,
            Rule::Cascade => 3,
        };
        code << RULE_SHIFT
    }

    fn of(flags: u8) -> Option<Rule> {
        match (flags & RULE_MASK) >> RULE_SHIFT {
            1 => Some(Rule::Restrict),
            2 => Some(Rule::Detach),
            3 => Some(Rule::Cascade),
            _ => None,
        }
    }
}

/// The kind of value a declared field holds.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FieldType {
    /// [`Value::Text`].
    Text,
    /// [`Value::Int`].
    Int,
    /// [`Value::Bool`].
    Bool,
    /// [`Value::Account`].
    Account,
    /// [`Value::Entity`].
    Entity,
    /// [`Value::List`].
    List,
    /// A [`Value::List`] of [`Value::Entity`] references to terms: entities
    /// of one taxonomy (declared with [`Type::terms`]).
    Terms,
}

impl FieldType {
    fn code(self) -> u8 {
        match self {
            FieldType::Text => 1,
            FieldType::Int => 2,
            FieldType::Bool => 3,
            FieldType::Account => 4,
            FieldType::Entity => 5,
            FieldType::List => 6,
            FieldType::Terms => 7,
        }
    }

    fn of(code: u8, at: u64) -> Result<FieldType> {
        Ok(match code {
            1 => FieldType::Text,
            2 => FieldType::Int,
            3 => FieldType::Bool,
            4 => FieldType::Account,
            5 => FieldType::Entity,
            6 => FieldType::List,
            7 => FieldType::Terms,
            _ => return Err(Error::corrupt("a field type", at)),
        })
    }

    fn holds(self, value: &Value) -> bool {
        matches!(
            (self, value),
            (FieldType::Text, Value::Text(_))
                | (FieldType::Int, Value::Int(_))
                | (FieldType::Bool, Value::Bool(_))
                | (FieldType::Account, Value::Account(_))
                | (FieldType::Entity, Value::Entity(_))
                | (FieldType::List, Value::List(_))
        ) || match (self, value) {
            (FieldType::Terms, Value::List(values)) => {
                values.iter().all(|v| matches!(v, Value::Entity(_)))
            }
            _ => false,
        }
    }
}

/// A content type, for [`Content::define`](crate::Content::define).
///
/// ```
/// use nex_db::{FieldType, Type};
/// let post = Type::new("post")
///     .field("title", FieldType::Text)
///     .field("slug", FieldType::Text)
///     .unique();
/// # let _ = post;
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct Type {
    pub(crate) name: String,
    pub(crate) singleton: bool,
    /// How many revisions its entities keep; the space's default when
    /// `None`.
    pub(crate) revisions: Option<Revisions>,
    pub(crate) fields: Vec<(String, FieldType, u8)>,
    /// Each terms field and the taxonomy (a type) its terms are of.
    pub(crate) taxonomies: Vec<(String, String)>,
    /// Each searchable field and its weight.
    pub(crate) search: Vec<(String, u8)>,
}

impl Type {
    /// A type named `name` (as [`Entity::new`](crate::Entity::new) takes it).
    pub fn new(name: impl Into<String>) -> Type {
        Type {
            name: name.into(),
            singleton: false,
            revisions: None,
            fields: Vec::new(),
            taxonomies: Vec::new(),
            search: Vec::new(),
        }
    }

    /// The field declared last (a [`FieldType::Text`] or
    /// [`FieldType::List`] of texts) is part of the text index
    /// ([`Content::search`](crate::Content::search)) with `weight`, 1 to
    /// 10: a word in a field of weight 3 counts three times. A
    /// redefinition may change a weight, and the index follows.
    ///
    /// ```
    /// use nex_db::{FieldType, Type};
    /// let post = Type::new("post")
    ///     .field("title", FieldType::Text)
    ///     .searchable(3)
    ///     .field("body", FieldType::Text)
    ///     .searchable(1);
    /// assert_eq!(post.weight("title"), Some(3));
    /// ```
    pub fn searchable(mut self, weight: u8) -> Type {
        if let Some((name, _, _)) = self.fields.last() {
            let name = name.clone();
            self.search.retain(|(n, _)| *n != name);
            self.search.push((name, weight.clamp(1, MAX_WEIGHT)));
        }
        self
    }

    /// The weight of searchable field `name`, if it is one.
    #[must_use]
    pub fn weight(&self, name: &str) -> Option<u8> {
        self.search.iter().find(|(n, _)| n == name).map(|(_, w)| *w)
    }

    /// Declare field `name` as a list of terms of `taxonomy`: references
    /// to entities of type `taxonomy` (a tag, a category), each checked
    /// when saved. Deleting a term removes it from the list
    /// ([`Rule::Detach`]); [`Listing::term`](crate::Listing::term) lists
    /// the entities with a term.
    ///
    /// ```
    /// use nex_db::Type;
    /// let post = Type::new("post").terms("tags", "tag");
    /// assert_eq!(post.taxonomy("tags"), Some("tag"));
    /// ```
    pub fn terms(mut self, name: impl Into<String>, taxonomy: impl Into<String>) -> Type {
        let name = name.into();
        self.taxonomies.retain(|(n, _)| *n != name);
        self.taxonomies.push((name.clone(), taxonomy.into()));
        self.fields
            .push((name, FieldType::Terms, Rule::Detach.bits()));
        self
    }

    /// The taxonomy of terms field `name`, if it is one.
    #[must_use]
    pub fn taxonomy(&self, name: &str) -> Option<&str> {
        self.taxonomies
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, t)| t.as_str())
    }

    /// At most one entity of this type in the space: site settings,
    /// navigation.
    pub fn singleton(mut self) -> Type {
        self.singleton = true;
        self
    }

    /// How many revisions its entities keep, in place of the space's
    /// default ([`Revisions`], 0.9.40). Defining a type with a policy needs
    /// [`Feature::RevisionPolicy`](crate::Feature::RevisionPolicy).
    pub fn revisions(mut self, policy: Revisions) -> Type {
        self.revisions = Some(policy);
        self
    }

    /// Declare field `name` holding values of `kind`.
    pub fn field(mut self, name: impl Into<String>, kind: FieldType) -> Type {
        self.fields.push((name.into(), kind, 0));
        self
    }

    /// Declare field `name` as a reference to another entity
    /// ([`FieldType::Entity`]) and what deleting that entity does.
    ///
    /// ```
    /// use nex_db::{Rule, Type};
    /// let post = Type::new("post")
    ///     .reference("author", Rule::Restrict)
    ///     .reference("hero", Rule::Detach);
    /// assert_eq!(post.rule("hero"), Some(Rule::Detach));
    /// ```
    pub fn reference(mut self, name: impl Into<String>, rule: Rule) -> Type {
        self.fields
            .push((name.into(), FieldType::Entity, rule.bits()));
        self
    }

    /// The rule declared for reference field `name`, if any.
    #[must_use]
    pub fn rule(&self, name: &str) -> Option<Rule> {
        self.fields
            .iter()
            .find(|(n, _, _)| n == name)
            .and_then(|(_, _, f)| Rule::of(*f))
    }

    /// The field declared last: its published values are unique within the
    /// space.
    pub fn unique(mut self) -> Type {
        if let Some(last) = self.fields.last_mut() {
            last.2 |= FLAG_UNIQUE;
        }
        self
    }

    /// The type's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Each declared field, its kind, and whether it is unique.
    pub fn fields(&self) -> impl Iterator<Item = (&str, FieldType, bool)> {
        self.fields
            .iter()
            .map(|(n, k, f)| (n.as_str(), *k, f & FLAG_UNIQUE != 0))
    }

    fn unique_fields(&self) -> impl Iterator<Item = &str> {
        self.fields
            .iter()
            .filter(|(_, _, f)| f & FLAG_UNIQUE != 0)
            .map(|(n, _, _)| n.as_str())
    }
}

/// Every type of a space.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Types {
    types: Vec<Type>,
}

impl Types {
    pub(crate) fn get(&self, name: &str) -> Option<&Type> {
        self.types.iter().find(|t| t.name == name)
    }

    /// The types with `next` defined: added, or an existing type extended.
    pub(crate) fn with(&self, mut next: Type) -> Result<Types> {
        if next.fields.len() > MAX_TYPE_FIELDS {
            return Err(Error::invalid("type", "at most 256 fields"));
        }
        let mut names = HashSet::new();
        for (name, kind, flags) in &next.fields {
            if !names.insert(name.as_str()) {
                return Err(Error::invalid("type", "declares a field twice"));
            }
            if flags & FLAG_UNIQUE != 0 && matches!(kind, FieldType::List | FieldType::Terms) {
                return Err(Error::invalid("type", "a list field cannot be unique"));
            }
        }
        for (name, _) in &next.search {
            let text = next
                .fields
                .iter()
                .any(|(n, k, _)| n == name && matches!(k, FieldType::Text | FieldType::List));
            if !text {
                return Err(Error::invalid(
                    "type",
                    "a searchable field holds text or a list",
                ));
            }
        }
        if let Some(old) = self.get(&next.name) {
            // A redefinition that sets no revision policy keeps the one
            // the type had.
            if next.revisions.is_none() {
                next.revisions = old.revisions;
            }
            // A reference rule may change; a unique flag stays.
            for (name, kind, flags) in &old.fields {
                let unique = flags & FLAG_UNIQUE;
                let kept = next
                    .fields
                    .iter()
                    .any(|(n, k, f)| n == name && k == kind && f & unique == unique);
                if !kept {
                    return Err(Error::invalid(
                        "type",
                        "a redefinition keeps every field, kind, and flag it had",
                    ));
                }
            }
            if old.singleton && !next.singleton {
                return Err(Error::invalid("type", "stays a singleton"));
            }
            for (name, taxonomy) in &old.taxonomies {
                if next.taxonomy(name) != Some(taxonomy.as_str()) {
                    return Err(Error::invalid("type", "a terms field keeps its taxonomy"));
                }
            }
        } else if self.types.len() >= MAX_TYPES {
            return Err(Error::invalid("types", "a space has at most 256"));
        }
        let mut out = self.clone();
        out.types.retain(|t| t.name != next.name);
        out.types.push(next);
        Ok(out)
    }

    /// The taxonomy of terms field `field` of type `kind`, if it is one.
    pub(crate) fn taxonomy(&self, kind: &str, field: &str) -> Option<&str> {
        self.get(kind).and_then(|t| t.taxonomy(field))
    }

    /// What deleting an entity does to field `field` of an entity of
    /// `kind` that refers to it: the declared rule, else
    /// [`Rule::Detach`] for the `related` field, else [`Rule::Restrict`].
    pub(crate) fn rule(&self, kind: &str, field: &str) -> Rule {
        // A variant goes with its original.
        if kind == super::assets::KIND && field == super::assets::VARIANT_OF {
            return Rule::Cascade;
        }
        let fallback = if field == super::related::FIELD {
            Rule::Detach
        } else {
            Rule::Restrict
        };
        self.get(kind)
            .and_then(|t| t.rule(field))
            .unwrap_or(fallback)
    }

    /// Refuse a declared field of `kind` holding a value of another kind.
    pub(crate) fn check(&self, kind: &str, body: &Body) -> Result<()> {
        let Some(ty) = self.get(kind) else {
            return Ok(());
        };
        for (name, value) in &body.fields {
            if let Some((_, want, _)) = ty.fields.iter().find(|(n, _, _)| n == name) {
                if !want.holds(value) {
                    return Err(Error::invalid(
                        "field value",
                        "not the kind its type declares",
                    ));
                }
            }
        }
        Ok(())
    }

    /// The searchable fields of type `kind` and their weights.
    pub(crate) fn searchable(&self, kind: &str) -> &[(String, u8)] {
        self.get(kind).map_or(&[][..], |t| t.search.as_slice())
    }

    /// True when the searchable fields or weights of any type differ
    /// between these types and `next`.
    pub(crate) fn search_differs(&self, next: &Types) -> bool {
        let of = |types: &Types| -> Vec<(String, Vec<(String, u8)>)> {
            let mut all: Vec<_> = types
                .types
                .iter()
                .filter(|t| !t.search.is_empty())
                .map(|t| {
                    let mut fields = t.search.clone();
                    fields.sort();
                    (t.name.clone(), fields)
                })
                .collect();
            all.sort();
            all
        };
        of(self) != of(next)
    }

    /// True when type `kind` declares a unique field.
    pub(crate) fn has_unique(&self, kind: &str) -> bool {
        self.get(kind)
            .is_some_and(|t| t.unique_fields().next().is_some())
    }

    /// The unique keys `body`, a body of an entity of `kind`, takes when it
    /// is published.
    pub(crate) fn unique_keys(&self, kind: &str, body: &Body) -> Vec<Vec<u8>> {
        let Some(ty) = self.get(kind) else {
            return Vec::new();
        };
        let mut keys = Vec::new();
        for field in ty.unique_fields() {
            if let Some((_, value)) = body.fields.iter().find(|(n, _)| n == field) {
                keys.push(unique_key(kind, field, value));
            }
        }
        keys
    }

    /// The revision policy of entities of `kind`: its type's, else none
    /// (the space's default applies).
    pub(crate) fn revisions(&self, kind: &str) -> Option<Revisions> {
        self.get(kind).and_then(|ty| ty.revisions)
    }

    /// True when a type has a revision policy.
    pub(crate) fn has_policies(&self) -> bool {
        self.types.iter().any(|ty| ty.revisions.is_some())
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut w = Writer::new(&mut out);
        let policies = self.has_policies();
        w.u8(if policies {
            TYPES_FORMAT_REVISIONS
        } else {
            TYPES_FORMAT
        });
        w.u16(self.types.len() as u16);
        for ty in &self.types {
            w.str16(&ty.name)?;
            w.u8(u8::from(ty.singleton));
            w.u16(ty.fields.len() as u16);
            for (name, kind, flags) in &ty.fields {
                w.str16(name)?;
                w.u8(kind.code());
                w.u8(*flags);
            }
            w.u16(ty.taxonomies.len() as u16);
            for (name, taxonomy) in &ty.taxonomies {
                w.str16(name)?;
                w.str16(taxonomy)?;
            }
            w.u16(ty.search.len() as u16);
            for (name, weight) in &ty.search {
                w.str16(name)?;
                w.u8(*weight);
            }
            if policies {
                write_policy(&mut w, ty.revisions);
            }
        }
        Ok(out)
    }

    pub(crate) fn decode(bytes: &[u8], at: u64) -> Result<Types> {
        let mut r = Reader::new(bytes, "the content types", at);
        let format = r.u8()?;
        if !matches!(
            format,
            TYPES_FORMAT | TYPES_FORMAT_REVISIONS | TYPES_FORMAT_1 | TYPES_FORMAT_2
        ) {
            return Err(Error::corrupt("the content types format", at));
        }
        let mut types = Vec::new();
        for _ in 0..r.u16()? {
            let name = r.str16()?.to_owned();
            let singleton = r.u8()? == 1;
            let mut fields = Vec::new();
            for _ in 0..r.u16()? {
                let field = r.str16()?.to_owned();
                let kind = FieldType::of(r.u8()?, at)?;
                let flags = r.u8()?;
                let referring = matches!(kind, FieldType::Entity | FieldType::Terms);
                if flags & !(FLAG_UNIQUE | RULE_MASK) != 0
                    || (Rule::of(flags).is_some() && !referring)
                {
                    return Err(Error::corrupt("a field's flags", at));
                }
                fields.push((field, kind, flags));
            }
            let mut taxonomies = Vec::new();
            if format != TYPES_FORMAT_1 {
                for _ in 0..r.u16()? {
                    let field = r.str16()?.to_owned();
                    taxonomies.push((field, r.str16()?.to_owned()));
                }
            }
            let mut search = Vec::new();
            if matches!(format, TYPES_FORMAT | TYPES_FORMAT_REVISIONS) {
                for _ in 0..r.u16()? {
                    let field = r.str16()?.to_owned();
                    let weight = r.u8()?;
                    if !(1..=MAX_WEIGHT).contains(&weight) {
                        return Err(Error::corrupt("a field's weight", at));
                    }
                    search.push((field, weight));
                }
            }
            let revisions = if format == TYPES_FORMAT_REVISIONS {
                read_policy(&mut r, at)?
            } else {
                None
            };
            types.push(Type {
                name,
                singleton,
                revisions,
                fields,
                taxonomies,
                search,
            });
        }
        r.finish()?;
        Ok(Types { types })
    }
}

/// How many revisions an entity keeps (0.9.40): set on a [`Type`]
/// ([`Type::revisions`]) or as a space's default
/// ([`ContentTx::set_default_revisions`](crate::ContentTx::set_default_revisions)).
/// Needs [`Feature::RevisionPolicy`](crate::Feature::RevisionPolicy).
///
/// A revision a locale publishes is never removed, whatever the policy.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Revisions {
    /// Every revision, for good (the default).
    #[default]
    All,
    /// The newest `n` (1 or more), and any older one a locale publishes.
    /// Older ones are removed in the commit that records a new revision.
    Keep(u32),
}

impl Revisions {
    /// Refuse `Keep(0)`.
    pub(crate) fn check(self) -> Result<Self> {
        match self {
            Revisions::Keep(0) => Err(Error::invalid(
                "revisions",
                "keep at least one (Revisions::Keep(1) or more)",
            )),
            policy => Ok(policy),
        }
    }
}

pub(crate) fn write_policy(w: &mut Writer<'_>, policy: Option<Revisions>) {
    match policy {
        None => w.u8(POLICY_NONE),
        Some(Revisions::All) => w.u8(POLICY_ALL),
        Some(Revisions::Keep(n)) => {
            w.u8(POLICY_KEEP);
            w.u32(n);
        }
    }
}

pub(crate) fn read_policy(r: &mut Reader<'_>, at: u64) -> Result<Option<Revisions>> {
    match r.u8()? {
        POLICY_NONE => Ok(None),
        POLICY_ALL => Ok(Some(Revisions::All)),
        POLICY_KEEP => match r.u32()? {
            0 => Err(Error::corrupt("a revision policy", at)),
            n => Ok(Some(Revisions::Keep(n))),
        },
        _ => Err(Error::corrupt("a revision policy", at)),
    }
}

/// The key a unique value takes: type, field, and the value's bytes.
pub(crate) fn unique_key(kind: &str, field: &str, value: &Value) -> Vec<u8> {
    let mut key = Vec::with_capacity(kind.len() + field.len() + 24);
    key.push(b'u');
    key.extend_from_slice(kind.as_bytes());
    key.push(0);
    key.extend_from_slice(field.as_bytes());
    key.push(0);
    match value {
        Value::Text(t) => {
            key.push(1);
            key.extend_from_slice(t.as_bytes());
        }
        Value::Int(v) => {
            key.push(2);
            key.extend_from_slice(&v.to_be_bytes());
        }
        Value::Bool(v) => key.extend_from_slice(&[3, u8::from(*v)]),
        Value::Account(a) => {
            key.push(4);
            key.extend_from_slice(a.as_bytes());
        }
        Value::Entity(r) => {
            key.push(5);
            key.extend_from_slice(r.as_bytes());
        }
        // A list field is never unique (refused when declared).
        Value::List(_) => key.push(6),
    }
    key
}

/// The key prefix of `collection`'s unique values in the content store:
/// under keyed digests when `keyed`, or as stored before them.
pub(crate) fn unique_prefix(collection: u32, keyed: bool) -> Vec<u8> {
    let mut key = Vec::with_capacity(5);
    key.extend_from_slice(&collection.to_be_bytes());
    key.push(if keyed { keyed::UNIQUE_TAG } else { b'u' });
    key
}

/// The store key of unique key `key` (which starts with `u`) in
/// `collection`: a keyed digest of it when there is an index key, or the
/// key itself. Its value is the id of the published entity holding it.
pub(crate) fn unique_store_key(index: Option<&IndexKey>, collection: u32, key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 1 + keyed::DIGEST.max(key.len()));
    out.extend_from_slice(&collection.to_be_bytes());
    match index {
        Some(index) => {
            out.push(keyed::UNIQUE_TAG);
            out.extend_from_slice(&index.digest(keyed::UNIQUE_TAG, &[key]));
        }
        None => out.extend_from_slice(key),
    }
    out
}

/// The entity a stored unique value names.
pub(crate) fn decode_holder(value: &[u8]) -> Result<EntityId> {
    <[u8; 16]>::try_from(value)
        .map(EntityId::from_bytes)
        .map_err(|_| Error::corrupt("a unique value's entity", 0))
}

/// Entities by type, counted, with one of them: for singleton types. The
/// unique values are keys in the content store.
#[derive(Debug, Default)]
pub(crate) struct TypeIndex {
    /// Counted on the write that creates an entity and on its delete, so no
    /// set of every entity is kept.
    kinds: HashMap<String, (usize, EntityId)>,
}

impl TypeIndex {
    /// Count `head`, a new entity (the store held no head for it before).
    pub(crate) fn add(&mut self, head: &Head) {
        let entry = self.kinds.entry(head.kind.clone()).or_insert((0, head.rid));
        entry.0 += 1;
    }

    /// Forget an entity of type `kind`: it was deleted.
    pub(crate) fn remove(&mut self, kind: &str) {
        if let Some(entry) = self.kinds.get_mut(kind) {
            entry.0 = entry.0.saturating_sub(1);
            if entry.0 == 0 {
                let _ = self.kinds.remove(kind);
            }
        }
    }

    /// How many entities of `kind` exist, and one of them.
    pub(crate) fn count(&self, kind: &str) -> (usize, Option<EntityId>) {
        self.kinds
            .get(kind)
            .map_or((0, None), |(n, rid)| (*n, Some(*rid)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_revision_policies_round_trip_and_are_written_only_when_set() {
        let plain = Types::default()
            .with(Type::new("post").field("title", FieldType::Text))
            .unwrap();
        let bytes = plain.encode().unwrap();
        // As 0.9.39 wrote them: format 3, one type, name, not a singleton,
        // one field (text, no flags), no taxonomies, no search fields.
        // Lengths are little-endian.
        let mut want = vec![TYPES_FORMAT, 1, 0, 4, 0];
        want.extend_from_slice(b"post");
        want.extend_from_slice(&[0, 1, 0, 5, 0]);
        want.extend_from_slice(b"title");
        want.extend_from_slice(&[FieldType::Text.code(), 0, 0, 0, 0, 0]);
        assert_eq!(bytes, want);

        let types = plain
            .with(Type::new("page").revisions(Revisions::Keep(3)))
            .unwrap()
            .with(Type::new("note").revisions(Revisions::All))
            .unwrap();
        let bytes = types.encode().unwrap();
        assert_eq!(bytes[0], TYPES_FORMAT_REVISIONS);
        let back = Types::decode(&bytes, 0).unwrap();
        assert_eq!(back, types);
        assert_eq!(back.revisions("post"), None);
        assert_eq!(back.revisions("page"), Some(Revisions::Keep(3)));
        assert_eq!(back.revisions("note"), Some(Revisions::All));
        // A redefinition with no policy keeps the type's.
        let again = back.with(Type::new("page")).unwrap();
        assert_eq!(again.revisions("page"), Some(Revisions::Keep(3)));
        // `Keep(0)` and unknown codes are refused when read.
        let mut zero = Vec::new();
        let mut w = Writer::new(&mut zero);
        write_policy(&mut w, Some(Revisions::Keep(0)));
        assert!(read_policy(&mut Reader::new(&zero, "test", 0), 0).is_err());
        assert!(read_policy(&mut Reader::new(&[3], "test", 0), 0).is_err());
        assert!(Revisions::Keep(0).check().is_err());
        assert_eq!(Revisions::Keep(1).check().unwrap(), Revisions::Keep(1));
        for cut in 1..bytes.len() {
            assert!(Types::decode(&bytes[..cut], 0).is_err());
        }
    }

    #[test]
    fn test_types_round_trip_and_only_grow() {
        let types = Types::default()
            .with(
                Type::new("post")
                    .field("title", FieldType::Text)
                    .field("slug", FieldType::Text)
                    .unique(),
            )
            .unwrap();
        assert_eq!(Types::decode(&types.encode().unwrap(), 0).unwrap(), types);
        let grown = types
            .with(
                Type::new("post")
                    .field("title", FieldType::Text)
                    .field("slug", FieldType::Text)
                    .unique()
                    .field("words", FieldType::Int),
            )
            .unwrap();
        assert_eq!(grown.get("post").unwrap().fields().count(), 3);
        assert!(
            types
                .with(Type::new("post").field("title", FieldType::Int))
                .is_err()
        );
        assert!(
            types
                .with(
                    Type::new("post")
                        .field("title", FieldType::Text)
                        .field("slug", FieldType::Text)
                )
                .is_err()
        );
        assert!(
            Types::default()
                .with(
                    Type::new("x")
                        .field("a", FieldType::Int)
                        .field("a", FieldType::Int)
                )
                .is_err()
        );
    }

    #[test]
    fn test_reference_rules_round_trip_and_may_change() {
        let types = Types::default()
            .with(Type::new("post").reference("author", Rule::Cascade))
            .unwrap();
        assert_eq!(Types::decode(&types.encode().unwrap(), 0).unwrap(), types);
        assert_eq!(types.rule("post", "author"), Rule::Cascade);
        assert_eq!(types.rule("post", "other"), Rule::Restrict);
        assert_eq!(types.rule("page", "author"), Rule::Restrict);
        let changed = types
            .with(Type::new("post").reference("author", Rule::Detach))
            .unwrap();
        assert_eq!(changed.rule("post", "author"), Rule::Detach);
        // Dropping the field is still refused.
        assert!(types.with(Type::new("post")).is_err());
    }

    #[test]
    fn test_terms_fields_round_trip_and_keep_their_taxonomy() {
        let types = Types::default()
            .with(
                Type::new("post")
                    .terms("tags", "tag")
                    .field("links", FieldType::List),
            )
            .unwrap();
        assert_eq!(Types::decode(&types.encode().unwrap(), 0).unwrap(), types);
        assert_eq!(types.taxonomy("post", "tags"), Some("tag"));
        assert_eq!(types.rule("post", "tags"), Rule::Detach);
        assert!(
            types
                .with(
                    Type::new("post")
                        .terms("tags", "category")
                        .field("links", FieldType::List)
                )
                .is_err()
        );
        assert!(
            Types::default()
                .with(Type::new("x").field("l", FieldType::List).unique())
                .is_err()
        );
        let body = |v: Value| Body {
            path: None,
            fields: vec![("tags".into(), v)],
        };
        let rid = EntityId::from_bytes([1; 16]);
        assert!(types.check("post", &body(Value::from([rid]))).is_ok());
        assert!(
            types
                .check("post", &body(Value::List(vec![Value::Int(1)])))
                .is_err()
        );
        assert!(types.check("post", &body(Value::Entity(rid))).is_err());
    }

    #[test]
    fn test_check_refuses_a_declared_field_of_the_wrong_kind() {
        let types = Types::default()
            .with(Type::new("post").field("words", FieldType::Int))
            .unwrap();
        let body = |v: Value| Body {
            path: None,
            fields: vec![("words".into(), v)],
        };
        assert!(types.check("post", &body(Value::Int(3))).is_ok());
        assert!(types.check("post", &body(Value::Text("3".into()))).is_err());
        // Undeclared types and fields are stored as they are.
        assert!(types.check("page", &body(Value::Text("3".into()))).is_ok());
    }
}
