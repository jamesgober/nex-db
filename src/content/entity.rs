//! Entities: what the content engine stores.

use std::{collections::HashSet, sync::Arc, time::SystemTime};

use super::locale::Locale;
use crate::{
    core::codec::{Reader, Writer},
    error::{Error, Result},
    ids::{AccountId, EntityId},
};

/// The site an entity's path belongs to when [`Entity::site`] is not called.
pub const DEFAULT_SITE: &str = "default";

const MAX_NAME: usize = 64;
const MAX_SITE: usize = 253;
const MAX_PATH: usize = 2048;
const MAX_FIELDS: usize = 256;
const MAX_TEXT: usize = 1024 * 1024;

/// Stored entity record format of 0.1 to 0.3: one published revision.
const RECORD_FORMAT: u8 = 1;
/// Stored entity record format of builds before 0.4.0 was released: as
/// [`HEAD_FORMAT`] without the references of published bodies. Read only.
const HEAD_FORMAT_2: u8 = 2;
/// As [`HEAD_FORMAT`] without authors, parent, and order: builds before
/// 0.4.0 was released. Read only.
const HEAD_FORMAT_3: u8 = 3;
/// As [`HEAD_FORMAT`] without schedules: builds before 0.4.0 was
/// released. Read only.
const HEAD_FORMAT_4: u8 = 4;
/// As [`HEAD_FORMAT`] without the flags: 0.4. Read only.
const HEAD_FORMAT_5: u8 = 5;
/// Stored entity record format from 0.5: per locale, the working draft,
/// what is published (with the entities the published body refers to), and
/// its schedule; then the authors, the parent, the order among its
/// siblings, and the flags (bit 0: sticky).
const HEAD_FORMAT: u8 = 6;
/// As [`HEAD_FORMAT`], where a locale's draft whose fields are its
/// published revision's stores a mark in their place, written once
/// [`Feature::DraftReferences`](crate::Feature::DraftReferences) is
/// enabled (0.9.39).
const HEAD_FORMAT_REFS: u8 = 7;
/// Draft mark of [`HEAD_FORMAT_REFS`]: the fields follow.
const DRAFT_FIELDS: u8 = 0;
/// Draft mark of [`HEAD_FORMAT_REFS`]: the fields are the published
/// revision's.
const DRAFT_PUBLISHED: u8 = 1;
/// Head flag: listed first by [`Listing::sticky_first`](crate::Listing::sticky_first).
const FLAG_STICKY: u8 = 1;
/// Most authors one entity has.
pub(crate) const MAX_AUTHORS: usize = 16;
/// Most locales one entity has.
const MAX_VARIANTS: usize = 64;
/// Format of a stored revision.
const REVISION_FORMAT: u8 = 1;
/// Format of a stored route.
const ROUTE_FORMAT: u8 = 1;
/// Longest revision message, in bytes.
const MAX_MESSAGE: usize = 1024;

const TAG_TEXT: u8 = 1;
const TAG_INT: u8 = 2;
const TAG_BOOL: u8 = 3;
const TAG_ACCOUNT: u8 = 4;
const TAG_ENTITY: u8 = 5;
const TAG_LIST: u8 = 6;
/// Most values one list holds.
const MAX_LIST: usize = 1000;

/// A field value.
///
/// ```
/// use nex_db::Value;
/// assert_eq!(Value::from("Ann").as_text(), Some("Ann"));
/// assert_eq!(Value::from(42_i64).as_int(), Some(42));
/// assert_eq!(Value::from(true).as_bool(), Some(true));
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// UTF-8 text, at most 1 MiB.
    Text(String),
    /// A signed 64-bit integer.
    Int(i64),
    /// A boolean.
    Bool(bool),
    /// A reference to an account. An opaque id: the content engine never
    /// reads the auth engine.
    Account(AccountId),
    /// A reference to another entity.
    Entity(EntityId),
    /// A list of values, none of them a list, at most 1,000: tags, related
    /// entities, several accounts. Each [`Value::Entity`] in it is a
    /// reference.
    List(Vec<Value>),
}

impl Value {
    /// The text, when this is [`Value::Text`].
    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }

    /// The integer, when this is [`Value::Int`].
    #[must_use]
    pub const fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(v) => Some(*v),
            _ => None,
        }
    }

    /// The boolean, when this is [`Value::Bool`].
    #[must_use]
    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(v) => Some(*v),
            _ => None,
        }
    }

    /// The account, when this is [`Value::Account`].
    #[must_use]
    pub const fn as_account(&self) -> Option<AccountId> {
        match self {
            Value::Account(v) => Some(*v),
            _ => None,
        }
    }

    /// The entity, when this is [`Value::Entity`].
    #[must_use]
    pub const fn as_entity(&self) -> Option<EntityId> {
        match self {
            Value::Entity(v) => Some(*v),
            _ => None,
        }
    }

    /// The values, when this is [`Value::List`].
    #[must_use]
    pub fn as_list(&self) -> Option<&[Value]> {
        match self {
            Value::List(values) => Some(values),
            _ => None,
        }
    }

    /// The entities this value refers to: itself, or those in a list.
    pub(crate) fn refs(&self) -> impl Iterator<Item = EntityId> + '_ {
        let (one, many): (Option<EntityId>, &[Value]) = match self {
            Value::Entity(rid) => (Some(*rid), &[]),
            Value::List(values) => (None, values),
            _ => (None, &[]),
        };
        one.into_iter()
            .chain(many.iter().filter_map(Value::as_entity))
    }
}

impl From<Vec<Value>> for Value {
    fn from(v: Vec<Value>) -> Self {
        Value::List(v)
    }
}

impl From<&[EntityId]> for Value {
    /// A list of references.
    fn from(v: &[EntityId]) -> Self {
        Value::List(v.iter().copied().map(Value::Entity).collect())
    }
}

impl<const N: usize> From<[EntityId; N]> for Value {
    /// A list of references.
    fn from(v: [EntityId; N]) -> Self {
        Value::from(&v[..])
    }
}

impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Value::Text(v.to_owned())
    }
}

impl From<String> for Value {
    fn from(v: String) -> Self {
        Value::Text(v)
    }
}

impl From<&String> for Value {
    fn from(v: &String) -> Self {
        Value::Text(v.clone())
    }
}

impl From<i64> for Value {
    fn from(v: i64) -> Self {
        Value::Int(v)
    }
}

impl From<bool> for Value {
    fn from(v: bool) -> Self {
        Value::Bool(v)
    }
}

impl From<AccountId> for Value {
    fn from(v: AccountId) -> Self {
        Value::Account(v)
    }
}

impl From<EntityId> for Value {
    fn from(v: EntityId) -> Self {
        Value::Entity(v)
    }
}

/// A new entity, built before it is created.
///
/// ```
/// use nex_db::{AccountId, Entity};
/// # let account = AccountId::from_bytes([1; 16]);
/// let profile = Entity::new("profile")
///     .field("account", account)
///     .field("display_name", "Ann")
///     .site("example.com")
///     .path("/u/ann");
/// # let _ = profile;
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entity {
    kind: String,
    site: Option<String>,
    path: Option<String>,
    locale: Option<Locale>,
    fields: Vec<(String, Value)>,
    authors: Vec<AccountId>,
    parent: Option<EntityId>,
    order: i64,
    sticky: bool,
}

impl Entity {
    /// A new entity of type `kind` (for example `"profile"` or `"post"`).
    #[must_use]
    pub fn new(kind: impl Into<String>) -> Self {
        Entity {
            kind: kind.into(),
            site: None,
            path: None,
            locale: None,
            fields: Vec::new(),
            authors: Vec::new(),
            parent: None,
            order: 0,
            sticky: false,
        }
    }

    /// Mark the entity sticky: listings with
    /// [`Listing::sticky_first`](crate::Listing::sticky_first) put it
    /// ahead of the others. Shared by every locale.
    #[must_use]
    pub fn sticky(mut self) -> Self {
        self.sticky = true;
        self
    }

    /// Add `account` to the entity's authors, in order (at most 16).
    /// Authors are shared by every locale; listings filter by them
    /// ([`Listing::by_author`](crate::Listing::by_author)).
    #[must_use]
    pub fn author(mut self, account: AccountId) -> Self {
        if !self.authors.contains(&account) {
            self.authors.push(account);
        }
        self
    }

    /// The entity's parent, for page trees and menus
    /// ([`Content::children`](crate::Content::children)). The parent is a
    /// reference: it cannot be deleted while it has children.
    #[must_use]
    pub fn parent(mut self, parent: EntityId) -> Self {
        self.parent = Some(parent);
        self
    }

    /// The entity's place among its parent's children, lowest first
    /// (default 0; ties go by record id).
    #[must_use]
    pub fn order(mut self, order: i64) -> Self {
        self.order = order;
        self
    }

    /// The locale the entity is written in (default: the space's default
    /// locale). Translations into other locales are added with
    /// [`translate`](crate::ContentTx::translate).
    #[must_use]
    pub fn locale(mut self, locale: Locale) -> Self {
        self.locale = Some(locale);
        self
    }

    /// Set the field `name` to `value`.
    #[must_use]
    pub fn field(mut self, name: impl Into<String>, value: impl Into<Value>) -> Self {
        self.fields.push((name.into(), value.into()));
        self
    }

    /// The site the entity's path belongs to (default [`DEFAULT_SITE`]).
    #[must_use]
    pub fn site(mut self, site: impl Into<String>) -> Self {
        self.site = Some(site.into());
        self
    }

    /// The path the entity is served at, starting with `/`. The path must be
    /// unused on its site; [`Content::resolve`](crate::Content::resolve)
    /// finds the entity by it.
    #[must_use]
    pub fn path(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }

    pub(crate) fn kind_name(&self) -> &str {
        &self.kind
    }

    pub(crate) fn site_name(&self) -> &str {
        self.site.as_deref().unwrap_or(DEFAULT_SITE)
    }

    /// Check every rule and return the new entity's head: a draft in its
    /// locale (or `default_locale`) with nothing published.
    pub(crate) fn into_head(
        self,
        rid: EntityId,
        created_ms: u64,
        default_locale: Locale,
    ) -> Result<Head> {
        check_name("type", &self.kind)?;
        let site = self.site_name().to_owned();
        check_site(&site)?;
        if self.authors.len() > MAX_AUTHORS {
            return Err(Error::invalid("authors", "at most 16"));
        }
        let body = Body {
            path: self.path,
            fields: self.fields,
        };
        body.check()?;
        Ok(Head {
            authors: self.authors,
            parent: self.parent,
            order: self.order,
            sticky: self.sticky,
            rid,
            kind: self.kind,
            site,
            created_ms,
            updated_ms: created_ms,
            status: Status::Draft,
            visibility: Visibility::Public,
            last_revision: 0,
            first_published_ms: 0,
            variants: vec![Variant {
                locale: self.locale.unwrap_or(default_locale),
                draft: body,
                same_as: None,
                left_out: false,
                source: 0,
                published: None,
                schedule: None,
            }],
            gone: Vec::new(),
        })
    }

    /// The record 0.1 to 0.3 stored for `rid` (tests read it back).
    #[cfg(test)]
    pub(crate) fn encode_v1(&self, rid: EntityId, created_ms: u64) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut w = Writer::new(&mut out);
        w.u8(RECORD_FORMAT);
        w.bytes(rid.as_bytes());
        w.u64(created_ms);
        w.u32(1);
        w.str16(&self.kind)?;
        w.str16(self.site_name())?;
        w.str16(self.path.as_deref().unwrap_or(""))?;
        write_fields(&mut w, &self.fields)?;
        Ok(out)
    }
}

/// Refuse a site name that is empty, over 253 bytes, or holds a space.
pub(crate) fn check_site(site: &str) -> Result<()> {
    if site.is_empty()
        || site.len() > MAX_SITE
        || site.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(Error::invalid(
            "site",
            "must be 1 to 253 bytes without spaces",
        ));
    }
    Ok(())
}

pub(crate) fn check_path(path: &str) -> Result<()> {
    if !path.starts_with('/')
        || path.len() > MAX_PATH
        || path.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(Error::invalid(
            "path",
            "must start with '/', be at most 2048 bytes, and hold no spaces",
        ));
    }
    Ok(())
}

/// Refuse text over 1 MiB, and a list (only where `list` allows one) that
/// is nested or longer than 1,000.
fn check_value(value: &Value, list: bool) -> Result<()> {
    match value {
        Value::Text(text) if text.len() > MAX_TEXT => {
            Err(Error::invalid("field value", "text over 1 MiB"))
        }
        Value::List(_) if !list => Err(Error::invalid("field value", "a list inside a list")),
        Value::List(values) if values.len() > MAX_LIST => {
            Err(Error::invalid("field value", "a list of more than 1,000"))
        }
        Value::List(values) => values.iter().try_for_each(|v| check_value(v, false)),
        _ => Ok(()),
    }
}

fn write_fields(w: &mut Writer<'_>, fields: &[(String, Value)]) -> Result<()> {
    w.u16(fields.len() as u16);
    for (name, value) in fields {
        w.str16(name)?;
        write_value(w, value)?;
    }
    Ok(())
}

fn write_value(w: &mut Writer<'_>, value: &Value) -> Result<()> {
    match value {
        Value::Text(text) => {
            w.u8(TAG_TEXT);
            w.bytes32(text.as_bytes())?;
        }
        Value::Int(v) => {
            w.u8(TAG_INT);
            w.i64(*v);
        }
        Value::Bool(v) => {
            w.u8(TAG_BOOL);
            w.u8(u8::from(*v));
        }
        Value::Account(v) => {
            w.u8(TAG_ACCOUNT);
            w.bytes(v.as_bytes());
        }
        Value::Entity(v) => {
            w.u8(TAG_ENTITY);
            w.bytes(v.as_bytes());
        }
        Value::List(values) => {
            w.u8(TAG_LIST);
            w.u16(values.len() as u16);
            for v in values {
                write_value(w, v)?;
            }
        }
    }
    Ok(())
}

fn read_fields(r: &mut Reader<'_>, at: u64) -> Result<Vec<(String, Value)>> {
    let count = r.u16()?;
    let mut fields = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let name = r.str16()?.to_owned();
        fields.push((name, read_value(r, at, true)?));
    }
    Ok(fields)
}

/// Read one value; a list only where `list` allows one.
fn read_value(r: &mut Reader<'_>, at: u64, list: bool) -> Result<Value> {
    Ok(match r.u8()? {
        TAG_TEXT => {
            let bytes = r.bytes32()?;
            let text = std::str::from_utf8(bytes)
                .map_err(|_| Error::corrupt("an entity text field", at))?;
            Value::Text(text.to_owned())
        }
        TAG_INT => Value::Int(r.i64()?),
        TAG_BOOL => match r.u8()? {
            0 => Value::Bool(false),
            1 => Value::Bool(true),
            _ => return Err(Error::corrupt("an entity bool field", at)),
        },
        TAG_ACCOUNT => Value::Account(AccountId::from_bytes(r.fixed()?)),
        TAG_ENTITY => Value::Entity(EntityId::from_bytes(r.fixed()?)),
        TAG_LIST if list => {
            let count = usize::from(r.u16()?);
            if count > MAX_LIST {
                return Err(Error::corrupt("an entity list field", at));
            }
            let mut values = Vec::with_capacity(count);
            for _ in 0..count {
                values.push(read_value(r, at, false)?);
            }
            Value::List(values)
        }
        _ => return Err(Error::corrupt("an entity field type", at)),
    })
}

/// Changes to an entity's working draft, for
/// [`save_draft`](crate::ContentTx::save_draft).
///
/// ```
/// use nex_db::Patch;
/// let patch = Patch::new().set("title", "Hello again").remove("subtitle");
/// # let _ = patch;
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[must_use]
pub struct Patch {
    set: Vec<(String, Value)>,
    remove: Vec<String>,
    path: Option<Option<String>>,
}

impl Patch {
    /// No changes yet.
    pub fn new() -> Patch {
        Patch::default()
    }

    /// Set field `name` to `value`.
    pub fn set(mut self, name: impl Into<String>, value: impl Into<Value>) -> Patch {
        self.set.push((name.into(), value.into()));
        self
    }

    /// Remove field `name`.
    pub fn remove(mut self, name: impl Into<String>) -> Patch {
        self.remove.push(name.into());
        self
    }

    /// Serve the draft at `path` once it is published.
    pub fn path(mut self, path: impl Into<String>) -> Patch {
        self.path = Some(Some(path.into()));
        self
    }

    /// Serve the draft at no path once it is published.
    pub fn no_path(mut self) -> Patch {
        self.path = Some(None);
        self
    }

    pub(crate) fn apply(self, body: &mut Body) -> Result<()> {
        for name in &self.remove {
            body.fields.retain(|(n, _)| n != name);
        }
        for (name, value) in self.set {
            match body.fields.iter_mut().find(|(n, _)| *n == name) {
                Some(slot) => slot.1 = value,
                None => body.fields.push((name, value)),
            }
        }
        if let Some(path) = self.path {
            body.path = path;
        }
        body.check()
    }
}

/// An entity's editable part: its path and fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Body {
    pub(crate) path: Option<String>,
    pub(crate) fields: Vec<(String, Value)>,
}

impl Body {
    /// The entities the body's fields refer to, in field order.
    pub(crate) fn refs(&self) -> impl Iterator<Item = EntityId> + '_ {
        self.fields.iter().flat_map(|(_, v)| v.refs())
    }

    /// Drop every field that is a reference to `target`, and `target` from
    /// every list; true when anything was dropped.
    pub(crate) fn detach(&mut self, target: EntityId) -> bool {
        let before = self.fields.clone();
        self.fields.retain(|(_, v)| *v != Value::Entity(target));
        for (_, value) in &mut self.fields {
            if let Value::List(values) = value {
                values.retain(|v| *v != Value::Entity(target));
            }
        }
        before != self.fields
    }

    /// The names of the fields referring to `target`, alone or in a list.
    pub(crate) fn fields_referring(&self, target: EntityId) -> impl Iterator<Item = &str> + '_ {
        self.fields
            .iter()
            .filter(move |(_, v)| v.refs().any(|r| r == target))
            .map(|(n, _)| n.as_str())
    }

    fn check(&self) -> Result<()> {
        if let Some(path) = &self.path {
            check_path(path)?;
        }
        if self.fields.len() > MAX_FIELDS {
            return Err(Error::invalid("fields", "at most 256 per entity"));
        }
        let mut names = HashSet::with_capacity(self.fields.len());
        for (name, value) in &self.fields {
            check_name("field name", name)?;
            if !names.insert(name.as_str()) {
                return Err(Error::invalid("field name", "appears twice"));
            }
            check_value(value, true)?;
        }
        Ok(())
    }
}

/// What a schedule does when its time comes, for
/// [`schedule`](crate::ContentTx::schedule).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Action {
    /// Publish the locale's working draft, as
    /// [`publish_in`](crate::ContentTx::publish_in) does.
    Publish,
    /// Stop serving the locale, as
    /// [`unpublish_in`](crate::ContentTx::unpublish_in) does.
    Unpublish,
}

impl Action {
    pub(crate) fn code(self) -> u8 {
        match self {
            Action::Publish => 1,
            Action::Unpublish => 2,
        }
    }

    pub(crate) fn of(code: u8, at: u64) -> Result<Option<Action>> {
        Ok(match code {
            0 => None,
            1 => Some(Action::Publish),
            2 => Some(Action::Unpublish),
            _ => return Err(Error::corrupt("an entity's schedule", at)),
        })
    }
}

/// Where an entity is in its life.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Status {
    /// Being written; not published.
    Draft,
    /// Waiting for review; not published.
    Review,
    /// Published.
    Published,
    /// Taken down and kept.
    Archived,
    /// In the trash.
    Trashed,
}

impl Status {
    fn code(self) -> u8 {
        match self {
            Status::Draft => 1,
            Status::Review => 2,
            Status::Published => 3,
            Status::Archived => 4,
            Status::Trashed => 5,
        }
    }

    fn of(code: u8, at: u64) -> Result<Status> {
        Ok(match code {
            1 => Status::Draft,
            2 => Status::Review,
            3 => Status::Published,
            4 => Status::Archived,
            5 => Status::Trashed,
            _ => return Err(Error::corrupt("an entity status", at)),
        })
    }
}

/// Who may see a published entity. The application decides who counts as a
/// member and whom a private page is for; nex-db only stores the mark.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Visibility {
    /// Everyone.
    Public,
    /// Signed-in members.
    Members,
    /// Only the people the application allows.
    Private,
}

impl Visibility {
    fn code(self) -> u8 {
        match self {
            Visibility::Public => 1,
            Visibility::Members => 2,
            Visibility::Private => 3,
        }
    }

    fn of(code: u8, at: u64) -> Result<Visibility> {
        Ok(match code {
            1 => Visibility::Public,
            2 => Visibility::Members,
            3 => Visibility::Private,
            _ => return Err(Error::corrupt("an entity visibility", at)),
        })
    }
}

/// What is published of one locale of an entity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Published {
    pub(crate) revision: u32,
    pub(crate) at_ms: u64,
    pub(crate) path: Option<String>,
    /// The entities the published body refers to, sorted, each once.
    pub(crate) refs: Vec<EntityId>,
}

/// `refs` sorted, each once.
pub(crate) fn ref_set(refs: impl Iterator<Item = EntityId>) -> Vec<EntityId> {
    let mut out: Vec<EntityId> = refs.collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// One locale of an entity: its working draft and what is published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Variant {
    pub(crate) locale: Locale,
    /// Changed only through [`draft_mut`](Self::draft_mut) and
    /// [`set_draft`](Self::set_draft), which forget `same_as`.
    draft: Body,
    /// The revision whose fields the draft's are, set when the draft is
    /// published: while it is the published revision, the head stores a
    /// mark in place of the fields ([`HEAD_FORMAT_REFS`]).
    same_as: Option<u32>,
    /// A decode left the draft's fields out ([`DraftFields::Skip`]): they
    /// are the published revision's, and the draft is not read.
    left_out: bool,
    /// For a translation, the revision of the entity's own locale it was
    /// translated from; 0 for the entity's own locale.
    pub(crate) source: u32,
    pub(crate) published: Option<Published>,
    /// What happens to the locale at a time, in milliseconds.
    pub(crate) schedule: Option<(Action, u64)>,
}

impl Variant {
    /// The working draft.
    pub(crate) fn draft(&self) -> &Body {
        debug_assert!(!self.left_out, "a draft read whose fields were left out");
        &self.draft
    }

    /// The working draft's path, also when its fields were left out.
    pub(crate) fn draft_path(&self) -> Option<&str> {
        self.draft.path.as_deref()
    }

    /// The working draft, to change it: its fields are no longer taken to
    /// be the published revision's.
    pub(crate) fn draft_mut(&mut self) -> &mut Body {
        debug_assert!(!self.left_out, "a draft changed whose fields were left out");
        self.same_as = None;
        &mut self.draft
    }

    /// Apply `patch` to the working draft. A patch that changes only the
    /// path leaves the fields the published revision's.
    pub(crate) fn patch(&mut self, patch: Patch) -> Result<()> {
        debug_assert!(!self.left_out, "a draft changed whose fields were left out");
        if !patch.set.is_empty() || !patch.remove.is_empty() {
            self.same_as = None;
        }
        patch.apply(&mut self.draft)
    }

    /// Replace the working draft.
    pub(crate) fn set_draft(&mut self, body: Body) {
        self.same_as = None;
        self.left_out = false;
        self.draft = body;
    }

    /// Note that the draft was just published as it is: its fields are the
    /// published revision's.
    pub(crate) fn draft_is_published(&mut self) {
        self.same_as = self.published.as_ref().map(|p| p.revision);
    }

    /// The draft's fields are stored as a mark: they are the published
    /// revision's.
    fn draft_by_mark(&self) -> bool {
        match (&self.published, self.same_as) {
            (Some(p), Some(n)) => p.revision == n,
            _ => false,
        }
    }
}

/// `(entity, revision)` to the revision's fields, `None` when there is no
/// such revision.
pub(crate) type FieldsOf<'a> =
    dyn FnMut(EntityId, u32) -> Result<Option<Vec<(String, Value)>>> + 'a;

/// How [`Head::decode`] gets the fields of a draft stored as a mark
/// ([`HEAD_FORMAT_REFS`]): those of the published revision.
pub(crate) enum DraftFields<'a> {
    /// Read them.
    Load(&'a mut FieldsOf<'a>),
    /// Leave them out: the reader uses no draft's fields. The references
    /// stay right (a published draft refers to what its revision does), and
    /// such a head encodes again as it was, but no draft is read or changed.
    Skip,
}

/// What the store keeps per entity: its identity, and per locale its
/// working draft and what is published (a published body is a stored
/// revision). The first variant is the entity's own locale.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Head {
    pub(crate) rid: EntityId,
    pub(crate) kind: String,
    pub(crate) site: String,
    pub(crate) created_ms: u64,
    pub(crate) updated_ms: u64,
    pub(crate) status: Status,
    pub(crate) visibility: Visibility,
    /// The newest revision number of any locale; 0 before the first.
    pub(crate) last_revision: u32,
    pub(crate) first_published_ms: u64,
    pub(crate) variants: Vec<Variant>,
    /// Paths the entity was served at when it was trashed, now gone (410),
    /// with the locale each served.
    pub(crate) gone: Vec<(Locale, String)>,
    /// Its authors, in order, shared by every locale.
    pub(crate) authors: Vec<AccountId>,
    /// Its parent in the page tree.
    pub(crate) parent: Option<EntityId>,
    /// Its place among its parent's children.
    pub(crate) order: i64,
    /// Listed first by sticky-first listings.
    pub(crate) sticky: bool,
}

impl Head {
    /// The entity's own locale.
    pub(crate) fn base(&self) -> &Variant {
        // A head always has its own locale: decode refuses one without.
        &self.variants[0]
    }

    pub(crate) fn variant(&self, locale: Locale) -> Option<&Variant> {
        self.variants.iter().find(|v| v.locale == locale)
    }

    pub(crate) fn variant_mut(&mut self, locale: Locale) -> Option<&mut Variant> {
        self.variants.iter_mut().find(|v| v.locale == locale)
    }

    /// Add `locale` with `draft`, translated from revision `source`.
    pub(crate) fn add_variant(&mut self, locale: Locale, draft: Body, source: u32) -> Result<()> {
        if self.variants.len() >= MAX_VARIANTS {
            return Err(Error::invalid("entity", "has 64 locales already"));
        }
        self.variants.push(Variant {
            locale,
            draft,
            same_as: None,
            left_out: false,
            source,
            published: None,
            schedule: None,
        });
        Ok(())
    }

    /// True when a decode left out the fields of a draft
    /// ([`DraftFields::Skip`]).
    pub(crate) fn drafts_left_out(&self) -> bool {
        self.variants.iter().any(|v| v.left_out)
    }

    /// True when any locale is published.
    pub(crate) fn is_published(&self) -> bool {
        self.variants.iter().any(|v| v.published.is_some())
    }

    /// Every entity the head refers to: from each locale's draft and
    /// published body, sorted, each once.
    pub(crate) fn refs(&self) -> Vec<EntityId> {
        ref_set(
            self.variants
                .iter()
                .flat_map(|v| {
                    v.draft
                        .refs()
                        .chain(v.published.iter().flat_map(|p| p.refs.iter().copied()))
                })
                .chain(self.parent),
        )
    }

    /// When any locale was last published; 0 when none is.
    pub(crate) fn last_published_ms(&self) -> u64 {
        self.variants
            .iter()
            .filter_map(|v| v.published.as_ref().map(|p| p.at_ms))
            .max()
            .unwrap_or(0)
    }

    /// Encode the head: in [`HEAD_FORMAT_REFS`] when `marks` (a draft
    /// whose fields are its published revision's stores a mark in their
    /// place), else in [`HEAD_FORMAT`].
    pub(crate) fn encode(&self, marks: bool) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut w = Writer::new(&mut out);
        w.u8(if marks { HEAD_FORMAT_REFS } else { HEAD_FORMAT });
        w.bytes(self.rid.as_bytes());
        w.u64(self.created_ms);
        w.u64(self.updated_ms);
        w.str16(&self.kind)?;
        w.str16(&self.site)?;
        w.u8(self.status.code());
        w.u8(self.visibility.code());
        w.u32(self.last_revision);
        w.u64(self.first_published_ms);
        w.u8(self.variants.len() as u8);
        for v in &self.variants {
            v.locale.write(&mut w);
            w.u32(v.source);
            match &v.published {
                Some(p) => {
                    w.u32(p.revision);
                    w.u64(p.at_ms);
                    w.str16(p.path.as_deref().unwrap_or(""))?;
                    w.u16(p.refs.len() as u16);
                    for rid in &p.refs {
                        w.bytes(rid.as_bytes());
                    }
                }
                None => {
                    w.u32(0);
                    w.u64(0);
                    w.str16("")?;
                    w.u16(0);
                }
            }
            w.str16(v.draft.path.as_deref().unwrap_or(""))?;
            if marks && v.draft_by_mark() {
                w.u8(DRAFT_PUBLISHED);
            } else {
                if v.left_out {
                    // Never written without its fields.
                    return Err(Error::corrupt("a draft without its fields", 0));
                }
                if marks {
                    w.u8(DRAFT_FIELDS);
                }
                write_fields(&mut w, &v.draft.fields)?;
            }
            match v.schedule {
                Some((action, at_ms)) => {
                    w.u8(action.code());
                    w.u64(at_ms);
                }
                None => w.u8(0),
            }
        }
        w.u16(self.gone.len() as u16);
        for (locale, path) in &self.gone {
            locale.write(&mut w);
            w.str16(path)?;
        }
        w.u8(self.authors.len() as u8);
        for account in &self.authors {
            w.bytes(account.as_bytes());
        }
        match self.parent {
            Some(parent) => {
                w.u8(1);
                w.bytes(parent.as_bytes());
            }
            None => w.u8(0),
        }
        w.i64(self.order);
        w.u8(if self.sticky { FLAG_STICKY } else { 0 });
        Ok(out)
    }

    /// Decode a stored head. A record from 0.1 to 0.3 reads as an entity in
    /// [`Locale::EN`] published at revision 1, its draft the same; its body
    /// is the record's own (see [`is_legacy`](Self::is_legacy)). The
    /// fields of a draft stored as a mark come from `fields`.
    pub(crate) fn decode(bytes: &[u8], at: u64, mut fields: DraftFields<'_>) -> Result<Head> {
        let mut r = Reader::new(bytes, "an entity record", at);
        match r.u8()? {
            RECORD_FORMAT => {
                let rid = EntityId::from_bytes(r.fixed()?);
                let created_ms = r.u64()?;
                let revision = r.u32()?;
                let kind = r.str16()?.to_owned();
                let site = r.str16()?.to_owned();
                let path = Some(r.str16()?.to_owned()).filter(|p| !p.is_empty());
                let fields = read_fields(&mut r, at)?;
                r.finish()?;
                Ok(Head {
                    rid,
                    kind,
                    site,
                    created_ms,
                    updated_ms: created_ms,
                    status: Status::Published,
                    visibility: Visibility::Public,
                    last_revision: revision,
                    first_published_ms: created_ms,
                    variants: vec![Variant {
                        locale: Locale::EN,
                        same_as: None,
                        left_out: false,
                        published: Some(Published {
                            revision,
                            at_ms: created_ms,
                            path: path.clone(),
                            refs: Vec::new(),
                        }),
                        draft: Body { path, fields },
                        source: 0,
                        schedule: None,
                    }],
                    gone: Vec::new(),
                    authors: Vec::new(),
                    parent: None,
                    order: 0,
                    sticky: false,
                }
                .with_draft_refs())
            }
            format @ (HEAD_FORMAT_2 | HEAD_FORMAT_3 | HEAD_FORMAT_4 | HEAD_FORMAT_5
            | HEAD_FORMAT | HEAD_FORMAT_REFS) => {
                let rid = EntityId::from_bytes(r.fixed()?);
                let created_ms = r.u64()?;
                let updated_ms = r.u64()?;
                let kind = r.str16()?.to_owned();
                let site = r.str16()?.to_owned();
                let status = Status::of(r.u8()?, at)?;
                let visibility = Visibility::of(r.u8()?, at)?;
                let last_revision = r.u32()?;
                let first_published_ms = r.u64()?;
                let count = r.u8()?;
                if count == 0 {
                    return Err(Error::corrupt("an entity without a locale", at));
                }
                let mut variants = Vec::with_capacity(usize::from(count));
                for _ in 0..count {
                    let locale = Locale::read(&mut r, at)?;
                    let source = r.u32()?;
                    let revision = r.u32()?;
                    let published_ms = r.u64()?;
                    let published_path = Some(r.str16()?.to_owned()).filter(|p| !p.is_empty());
                    let mut refs = Vec::new();
                    if format != HEAD_FORMAT_2 {
                        for _ in 0..r.u16()? {
                            refs.push(EntityId::from_bytes(r.fixed()?));
                        }
                    }
                    let draft_path = Some(r.str16()?.to_owned()).filter(|p| !p.is_empty());
                    let mut same_as = None;
                    let mut left_out = false;
                    let mark = if format == HEAD_FORMAT_REFS {
                        r.u8()?
                    } else {
                        DRAFT_FIELDS
                    };
                    let fields = match mark {
                        DRAFT_FIELDS => read_fields(&mut r, at)?,
                        DRAFT_PUBLISHED => {
                            if revision == 0 {
                                return Err(Error::corrupt("an unpublished draft's mark", at));
                            }
                            same_as = Some(revision);
                            match &mut fields {
                                DraftFields::Load(load) => {
                                    load(rid, revision)?.ok_or_else(|| {
                                        Error::corrupt("an entity draft without its revision", at)
                                    })?
                                }
                                DraftFields::Skip => {
                                    left_out = true;
                                    Vec::new()
                                }
                            }
                        }
                        _ => return Err(Error::corrupt("an entity draft mark", at)),
                    };
                    let schedule =
                        if matches!(format, HEAD_FORMAT_5 | HEAD_FORMAT | HEAD_FORMAT_REFS) {
                            match Action::of(r.u8()?, at)? {
                                Some(action) => Some((action, r.u64()?)),
                                None => None,
                            }
                        } else {
                            None
                        };
                    variants.push(Variant {
                        locale,
                        same_as,
                        left_out,
                        schedule,
                        draft: Body {
                            path: draft_path,
                            fields,
                        },
                        source,
                        published: (revision != 0).then_some(Published {
                            revision,
                            at_ms: published_ms,
                            path: published_path,
                            refs,
                        }),
                    });
                }
                let mut gone = Vec::new();
                for _ in 0..r.u16()? {
                    let locale = Locale::read(&mut r, at)?;
                    gone.push((locale, r.str16()?.to_owned()));
                }
                let mut authors = Vec::new();
                let mut parent = None;
                let mut order = 0;
                let mut sticky = false;
                if matches!(
                    format,
                    HEAD_FORMAT_4 | HEAD_FORMAT_5 | HEAD_FORMAT | HEAD_FORMAT_REFS
                ) {
                    let count = usize::from(r.u8()?);
                    if count > MAX_AUTHORS {
                        return Err(Error::corrupt("an entity's authors", at));
                    }
                    for _ in 0..count {
                        authors.push(AccountId::from_bytes(r.fixed()?));
                    }
                    parent = match r.u8()? {
                        0 => None,
                        1 => Some(EntityId::from_bytes(r.fixed()?)),
                        _ => return Err(Error::corrupt("an entity's parent", at)),
                    };
                    order = r.i64()?;
                }
                if matches!(format, HEAD_FORMAT | HEAD_FORMAT_REFS) {
                    let flags = r.u8()?;
                    if flags & !FLAG_STICKY != 0 {
                        return Err(Error::corrupt("an entity's flags", at));
                    }
                    sticky = flags & FLAG_STICKY != 0;
                }
                r.finish()?;
                let head = Head {
                    authors,
                    parent,
                    order,
                    sticky,
                    rid,
                    kind,
                    site,
                    created_ms,
                    updated_ms,
                    status,
                    visibility,
                    last_revision,
                    first_published_ms,
                    variants,
                    gone,
                };
                Ok(if format == HEAD_FORMAT_2 {
                    head.with_draft_refs()
                } else {
                    head
                })
            }
            _ => Err(Error::corrupt("an entity record format", at)),
        }
    }

    /// For a format that does not store the references of published
    /// bodies: take them from the drafts.
    fn with_draft_refs(mut self) -> Head {
        for v in &mut self.variants {
            let refs = ref_set(v.draft.refs());
            if let Some(p) = &mut v.published {
                p.refs = refs;
            }
        }
        self
    }

    /// True for a record stored by 0.1 to 0.3, whose published body is its
    /// draft (there is no stored revision).
    pub(crate) fn is_legacy(bytes: &[u8]) -> bool {
        bytes.first() == Some(&RECORD_FORMAT)
    }

    /// True for a record of a format whose references are in the store
    /// (format 3 on).
    pub(crate) fn is_current(bytes: &[u8]) -> bool {
        matches!(
            bytes.first(),
            Some(&(HEAD_FORMAT_3 | HEAD_FORMAT_4 | HEAD_FORMAT_5 | HEAD_FORMAT | HEAD_FORMAT_REFS))
        )
    }

    /// The entry a reader sees for `body` of `locale` at `revision`;
    /// `asked` is the locale the reader asked for, when another was served.
    pub(crate) fn entry(
        &self,
        locale: Locale,
        revision: u32,
        body: Body,
        asked: Option<Locale>,
    ) -> Entry {
        let published_ms = self
            .variant(locale)
            .and_then(|v| v.published.as_ref())
            .map_or(0, |p| p.at_ms);
        let schedule = self.variant(locale).and_then(|v| v.schedule);
        Entry {
            schedule,
            rid: self.rid,
            created_ms: self.created_ms,
            updated_ms: self.updated_ms,
            revision,
            shared: Arc::new(Shared {
                kind: self.kind.clone(),
                site: self.site.clone(),
                path: body.path,
                fields: body.fields,
                authors: self.authors.clone(),
            }),
            status: self.status,
            visibility: self.visibility,
            published_ms,
            first_published_ms: self.first_published_ms,
            locale,
            fallback: asked.filter(|a| *a != locale),
            parent: self.parent,
            order: self.order,
            sticky: self.sticky,
        }
    }
}

/// A fixed revision: the body as it was, when, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Revision {
    pub(crate) locale: Locale,
    pub(crate) at_ms: u64,
    pub(crate) message: String,
    pub(crate) body: Body,
}

impl Revision {
    pub(crate) fn new(locale: Locale, at_ms: u64, message: &str, body: Body) -> Result<Revision> {
        if message.len() > MAX_MESSAGE {
            return Err(Error::invalid("revision message", "at most 1024 bytes"));
        }
        Ok(Revision {
            locale,
            at_ms,
            message: message.to_owned(),
            body,
        })
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut w = Writer::new(&mut out);
        w.u8(REVISION_FORMAT);
        self.locale.write(&mut w);
        w.u64(self.at_ms);
        w.str16(&self.message)?;
        w.str16(self.body.path.as_deref().unwrap_or(""))?;
        write_fields(&mut w, &self.body.fields)?;
        Ok(out)
    }

    pub(crate) fn decode(bytes: &[u8], at: u64) -> Result<Revision> {
        let mut r = Reader::new(bytes, "an entity revision", at);
        if r.u8()? != REVISION_FORMAT {
            return Err(Error::corrupt("an entity revision format", at));
        }
        let locale = Locale::read(&mut r, at)?;
        let at_ms = r.u64()?;
        let message = r.str16()?.to_owned();
        let path = Some(r.str16()?.to_owned()).filter(|p| !p.is_empty());
        let fields = read_fields(&mut r, at)?;
        r.finish()?;
        Ok(Revision {
            locale,
            at_ms,
            message,
            body: Body { path, fields },
        })
    }
}

/// A revision as [`revisions`](crate::Content::revisions) lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevisionInfo {
    pub(crate) number: u32,
    pub(crate) locale: Locale,
    pub(crate) at_ms: u64,
    pub(crate) message: String,
}

impl RevisionInfo {
    /// The revision number, from 1.
    #[must_use]
    pub const fn number(&self) -> u32 {
        self.number
    }

    /// The locale it is in.
    #[must_use]
    pub const fn locale(&self) -> Locale {
        self.locale
    }

    /// When it was recorded.
    #[must_use]
    pub fn at(&self) -> SystemTime {
        crate::core::time_of(self.at_ms)
    }

    /// The message it was recorded with.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Encode a route as stored.
pub(crate) fn encode_route(entry: &RouteEntry) -> Vec<u8> {
    let mut out = Vec::with_capacity(26);
    let mut w = Writer::new(&mut out);
    w.u8(ROUTE_FORMAT);
    match entry.kind {
        RouteKind::Page => {
            w.u8(1);
            w.u16(0);
            w.bytes(entry.entity.as_bytes());
        }
        RouteKind::Redirect { to, status } => {
            w.u8(2);
            w.u16(status);
            w.bytes(to.as_bytes());
        }
        RouteKind::Gone => {
            w.u8(if entry.canary { 4 } else { 3 });
            w.u16(0);
            w.bytes(entry.entity.as_bytes());
        }
    }
    w.bytes(entry.entity.as_bytes());
    w.u32(entry.revision);
    w.u8(entry.visibility.code());
    entry.locale.write(&mut w);
    out
}

pub(crate) fn decode_route(bytes: &[u8], at: u64) -> Result<RouteEntry> {
    let mut r = Reader::new(bytes, "a route record", at);
    if r.u8()? != ROUTE_FORMAT {
        return Err(Error::corrupt("a route record format", at));
    }
    let kind = r.u8()?;
    let status = r.u16()?;
    let target = EntityId::from_bytes(r.fixed()?);
    let entity = EntityId::from_bytes(r.fixed()?);
    let revision = r.u32()?;
    let visibility = Visibility::of(r.u8()?, at)?;
    let locale = Locale::read(&mut r, at)?;
    r.finish()?;
    let (kind, canary) = match kind {
        1 => (RouteKind::Page, false),
        2 => (RouteKind::Redirect { to: target, status }, false),
        3 => (RouteKind::Gone, false),
        4 => (RouteKind::Gone, true),
        _ => return Err(Error::corrupt("a route kind", at)),
    };
    Ok(RouteEntry {
        entity,
        revision,
        kind,
        visibility,
        locale,
        canary,
    })
}

pub(crate) fn check_name(what: &'static str, name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= MAX_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(Error::invalid(
            what,
            "must be 1 to 64 ASCII letters, digits, '_' or '-'",
        ))
    }
}

/// An entity as a reader sees it: the published revision from
/// [`Content::get`](crate::Content::get), or the working draft from
/// [`Content::draft`](crate::Content::draft).
///
/// Cloning is cheap: the type, route, fields, and authors are shared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    rid: EntityId,
    created_ms: u64,
    updated_ms: u64,
    revision: u32,
    shared: Arc<Shared>,
    status: Status,
    visibility: Visibility,
    published_ms: u64,
    first_published_ms: u64,
    locale: Locale,
    fallback: Option<Locale>,
    parent: Option<EntityId>,
    order: i64,
    sticky: bool,
    schedule: Option<(Action, u64)>,
}

/// The parts of an [`Entry`] that live on the heap, shared by its clones.
#[derive(Debug, PartialEq, Eq)]
struct Shared {
    kind: String,
    site: String,
    path: Option<String>,
    fields: Vec<(String, Value)>,
    authors: Vec<AccountId>,
}

impl Entry {
    /// The heap this entry and its shared parts hold, estimated: the strings'
    /// and lists' bytes plus a fixed allowance per allocation for the
    /// allocator. For bounding a cache in bytes; not exact.
    pub(crate) fn heap_estimate(&self) -> usize {
        const ALLOC: usize = 16;
        let text = |s: &str| s.len() + ALLOC;
        fn value(v: &Value) -> usize {
            std::mem::size_of::<Value>()
                + match v {
                    Value::Text(t) => t.len() + ALLOC,
                    Value::List(items) => items.iter().map(value).sum::<usize>() + ALLOC,
                    _ => 0,
                }
        }
        let shared = &self.shared;
        std::mem::size_of::<Self>()
            + std::mem::size_of::<Shared>()
            + 2 * ALLOC
            + text(&shared.kind)
            + text(&shared.site)
            + shared.path.as_deref().map_or(0, text)
            + shared
                .fields
                .iter()
                .map(|(name, v)| std::mem::size_of::<String>() + text(name) + value(v))
                .sum::<usize>()
            + shared.authors.len() * std::mem::size_of::<AccountId>()
    }

    /// What is scheduled for this entry's locale, and when.
    #[must_use]
    pub fn scheduled(&self) -> Option<(Action, SystemTime)> {
        self.schedule
            .map(|(action, at)| (action, crate::core::time_of(at)))
    }

    /// The entity's authors, in order.
    #[must_use]
    pub fn authors(&self) -> &[AccountId] {
        &self.shared.authors
    }

    /// The entity's parent in the page tree, if it has one.
    #[must_use]
    pub const fn parent(&self) -> Option<EntityId> {
        self.parent
    }

    /// The entity's place among its parent's children.
    #[must_use]
    pub const fn order(&self) -> i64 {
        self.order
    }

    /// True when the entity is sticky ([`Entity::sticky`]).
    #[must_use]
    pub const fn sticky(&self) -> bool {
        self.sticky
    }

    /// The locale of this entry.
    #[must_use]
    pub const fn locale(&self) -> Locale {
        self.locale
    }

    /// The locale asked for, when it had nothing published and this
    /// entry's locale was served in its place.
    #[must_use]
    pub const fn fallback(&self) -> Option<Locale> {
        self.fallback
    }

    /// The entity's id.
    #[must_use]
    pub const fn id(&self) -> EntityId {
        self.rid
    }

    /// The entity's id: the name of [`id`](Self::id) before 0.8.
    #[deprecated(since = "0.8.0", note = "renamed to `id`")]
    #[must_use]
    pub const fn rid(&self) -> EntityId {
        self.rid
    }

    /// The entity's type.
    #[must_use]
    pub fn kind(&self) -> &str {
        &self.shared.kind
    }

    /// The revision number: the one published, or for a draft the newest
    /// recorded (0 before the first).
    #[must_use]
    pub const fn revision(&self) -> u32 {
        self.revision
    }

    /// Where the entity is in its life.
    #[must_use]
    pub const fn status(&self) -> Status {
        self.status
    }

    /// Who may see it when published.
    #[must_use]
    pub const fn visibility(&self) -> Visibility {
        self.visibility
    }

    /// When the entity last changed.
    #[must_use]
    pub fn updated_at(&self) -> SystemTime {
        crate::core::time_of(self.updated_ms)
    }

    /// When the published revision was published, if one is.
    #[must_use]
    pub fn published_at(&self) -> Option<SystemTime> {
        (self.published_ms != 0).then(|| crate::core::time_of(self.published_ms))
    }

    /// When the entity was first published, if ever.
    #[must_use]
    pub fn first_published_at(&self) -> Option<SystemTime> {
        (self.first_published_ms != 0).then(|| crate::core::time_of(self.first_published_ms))
    }

    /// When the entity was created.
    #[must_use]
    pub fn created_at(&self) -> SystemTime {
        crate::core::time_of(self.created_ms)
    }

    /// The site and path the entity is served at, if it has a path.
    #[must_use]
    pub fn route(&self) -> Option<(&str, &str)> {
        self.shared
            .path
            .as_deref()
            .map(|p| (self.shared.site.as_str(), p))
    }

    /// The value of field `name`.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&Value> {
        self.shared
            .fields
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v)
    }

    /// The asset's fields, for an entry of type `asset` (0.9.32); `None`
    /// for any other type.
    #[must_use]
    pub fn asset(&self) -> Option<super::assets::AssetInfo> {
        super::assets::info(self.kind(), &self.shared.fields)
    }

    /// The site the entity belongs to, whether or not it has a path.
    pub(crate) fn site_name(&self) -> &str {
        &self.shared.site
    }

    /// Every field, in the order they were set.
    pub fn fields(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.shared.fields.iter().map(|(n, v)| (n.as_str(), v))
    }
}

/// What a route resolves to. A small `Copy` value.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteKind {
    /// The path serves the entity.
    Page,
    /// The path moved: answer `status` (301 when an entity's path changed)
    /// with the current path of the entity `to`, which
    /// [`Entry::route`] gives.
    Redirect {
        /// The entity the path now belongs to.
        to: EntityId,
        /// The HTTP status: 301, 302, 307, or 308.
        status: u16,
    },
    /// The entity is gone for good: answer 410.
    Gone,
}

/// A resolved route, as [`Content::resolve`](crate::Content::resolve) returns
/// it. Resolving allocates nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteEntry {
    pub(crate) entity: EntityId,
    pub(crate) revision: u32,
    pub(crate) kind: RouteKind,
    pub(crate) visibility: Visibility,
    pub(crate) locale: Locale,
    /// A canary: a path nothing is served at, whose request raises
    /// [`SecurityEvent::CanaryRequested`](crate::SecurityEvent::CanaryRequested).
    /// Resolving it answers `None`, as for any unknown path.
    pub(crate) canary: bool,
}

impl RouteEntry {
    /// The entity the path names.
    #[must_use]
    pub const fn entity(&self) -> EntityId {
        self.entity
    }

    /// The entity revision the route serves, for cache keys.
    #[must_use]
    pub const fn revision(&self) -> u32 {
        self.revision
    }

    /// What the route resolves to.
    #[must_use]
    pub const fn kind(&self) -> RouteKind {
        self.kind
    }

    /// Who may see the page. For anything but [`Visibility::Public`] the
    /// application checks the session before serving it.
    #[must_use]
    pub const fn visibility(&self) -> Visibility {
        self.visibility
    }

    /// The locale the path serves.
    #[must_use]
    pub const fn locale(&self) -> Locale {
        self.locale
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rid() -> EntityId {
        EntityId::from_bytes([9; 16])
    }

    #[test]
    fn test_head_round_trips_every_value_kind() {
        let account = AccountId::from_bytes([1; 16]);
        let entity = Entity::new("profile")
            .field("name", "Ann")
            .field("age", 40_i64)
            .field("public", true)
            .field("account", account)
            .field("parent", rid())
            .field("tags", [rid(), EntityId::from_bytes([8; 16])])
            .site("example.com")
            .path("/u/ann");
        let mut head = entity.into_head(rid(), 5, Locale::EN).unwrap();
        head.variants[0].published = Some(Published {
            revision: 2,
            at_ms: 6,
            path: Some("/u/ann".into()),
            refs: vec![rid()],
        });
        let fr = Locale::new("fr").unwrap();
        head.add_variant(fr, head.variants[0].draft.clone(), 2)
            .unwrap();
        head.last_revision = 3;
        head.authors = vec![account];
        head.parent = Some(EntityId::from_bytes([4; 16]));
        head.order = -7;
        head.sticky = true;
        head.variants[1].schedule = Some((Action::Unpublish, 99));
        head.first_published_ms = 4;
        let back = Head::decode(&head.encode(false).unwrap(), 0, DraftFields::Skip).unwrap();
        assert_eq!(back, head);
        let entry = back.entry(Locale::EN, 2, back.base().draft.clone(), Some(fr));
        assert_eq!(entry.fallback(), Some(fr));
        assert_eq!(back.variant(fr).map(|v| v.source), Some(2));
        assert_eq!(entry.id(), rid());
        assert_eq!(entry.kind(), "profile");
        assert_eq!(entry.revision(), 2);
        assert_eq!(entry.route(), Some(("example.com", "/u/ann")));
        assert_eq!(entry.field("name").and_then(Value::as_text), Some("Ann"));
        assert_eq!(entry.field("age").and_then(Value::as_int), Some(40));
        assert_eq!(entry.field("public").and_then(Value::as_bool), Some(true));
        assert_eq!(
            entry.field("account").and_then(Value::as_account),
            Some(account)
        );
        assert_eq!(
            entry.field("parent").and_then(Value::as_entity),
            Some(rid())
        );
        assert_eq!(entry.fields().count(), 6);
        assert_eq!(entry.created_at(), crate::core::time_of(5));
        assert_eq!(entry.published_at(), Some(crate::core::time_of(6)));
    }

    #[test]
    fn test_old_record_reads_as_published_revision_one() {
        let bytes = Entity::new("note")
            .field("a", "b")
            .path("/n")
            .encode_v1(rid(), 7)
            .unwrap();
        assert!(Head::is_legacy(&bytes));
        let head = Head::decode(&bytes, 0, DraftFields::Skip).unwrap();
        assert_eq!(head.status, Status::Published);
        assert_eq!(head.base().published.as_ref().map(|p| p.revision), Some(1));
        assert_eq!(head.base().draft.path.as_deref(), Some("/n"));
        assert_eq!(head.base().locale, Locale::EN);
        assert_eq!(head.site, DEFAULT_SITE);
    }

    #[test]
    fn test_into_head_rejects_bad_input() {
        let bad = [
            Entity::new(""),
            Entity::new("has space"),
            Entity::new("p").path("no-slash"),
            Entity::new("p").path("/has space"),
            Entity::new("p").site(""),
            Entity::new("p").field("dup", 1_i64).field("dup", 2_i64),
            Entity::new("p").field("bad name", 1_i64),
            Entity::new("p").field("big", "x".repeat(MAX_TEXT + 1)),
        ];
        for entity in bad {
            let shown = format!("{entity:?}");
            assert!(
                matches!(
                    entity.into_head(rid(), 0, Locale::EN),
                    Err(Error::Invalid { .. })
                ),
                "{shown}"
            );
        }
    }

    #[test]
    fn test_patch_sets_removes_and_moves() {
        let mut body = Body {
            path: Some("/a".into()),
            fields: vec![("x".into(), Value::Int(1)), ("y".into(), Value::Int(2))],
        };
        Patch::new()
            .set("x", 5_i64)
            .set("z", "new")
            .remove("y")
            .path("/b")
            .apply(&mut body)
            .unwrap();
        assert_eq!(body.path.as_deref(), Some("/b"));
        assert_eq!(
            body.fields,
            vec![
                ("x".into(), Value::Int(5)),
                ("z".into(), Value::Text("new".into()))
            ]
        );
        assert!(Patch::new().path("bad").apply(&mut body).is_err());
    }

    #[test]
    fn test_revision_and_route_round_trip_and_truncations_are_corrupt() {
        let rev = Revision::new(
            Locale::EN,
            9,
            "first",
            Body {
                path: Some("/x".into()),
                fields: vec![("a".into(), Value::Bool(true))],
            },
        )
        .unwrap();
        let bytes = rev.encode().unwrap();
        assert_eq!(Revision::decode(&bytes, 0).unwrap(), rev);
        for len in 0..bytes.len() {
            assert!(Revision::decode(&bytes[..len], 0).is_err(), "prefix {len}");
        }
        for kind in [
            RouteKind::Page,
            RouteKind::Redirect {
                to: EntityId::from_bytes([3; 16]),
                status: 301,
            },
            RouteKind::Gone,
        ] {
            for canary in [false, matches!(kind, RouteKind::Gone)] {
                let entry = RouteEntry {
                    entity: rid(),
                    revision: 4,
                    kind,
                    visibility: Visibility::Members,
                    locale: Locale::EN,
                    canary,
                };
                assert_eq!(decode_route(&encode_route(&entry), 0).unwrap(), entry);
            }
        }
        let head = Entity::new("p")
            .path("/x")
            .into_head(rid(), 0, Locale::EN)
            .unwrap();
        let bytes = head.encode(false).unwrap();
        for len in 0..bytes.len() {
            assert!(
                Head::decode(&bytes[..len], 0, DraftFields::Skip).is_err(),
                "prefix {len}"
            );
        }
    }

    /// A head with a published draft, its fields the published revision's.
    fn published_head() -> Head {
        let mut head = Entity::new("page")
            .field("title", "Hello")
            .field("n", 7_i64)
            .field("tags", [EntityId::from_bytes([8; 16])])
            .site("example.com")
            .path("/hello")
            .into_head(rid(), 5, Locale::EN)
            .unwrap();
        head.variants[0].published = Some(Published {
            revision: 2,
            at_ms: 6,
            path: Some("/hello".into()),
            refs: vec![EntityId::from_bytes([8; 16])],
        });
        head.last_revision = 2;
        head.authors = vec![AccountId::from_bytes([1; 16])];
        head.sticky = true;
        head
    }

    /// Without marks a head is written byte for byte as 0.9.38 wrote it
    /// (these bytes are that version's encoding of the same head).
    #[test]
    fn test_a_head_without_marks_is_written_as_before() {
        let golden: String = [
            "0609090909090909090909090909090909050000000000000005000000000000",
            "000400706167650b006578616d706c652e636f6d010102000000000000000000",
            "00000102656e0000000002000000060000000000000006002f68656c6c6f0100",
            "0808080808080808080808080808080806002f68656c6c6f030005007469746c",
            "65010500000048656c6c6f01006e020700000000000000040074616773060100",
            "0508080808080808080808080808080808000000010101010101010101010101",
            "010101010100000000000000000001",
        ]
        .concat();
        let mut head = published_head();
        head.variants[0].draft_is_published();
        let hex = head
            .encode(false)
            .unwrap()
            .iter()
            .fold(String::new(), |mut out, b| {
                use std::fmt::Write as _;
                let _ = write!(out, "{b:02x}");
                out
            });
        assert_eq!(hex, golden);
    }

    /// The fields the revision of [`published_head`] holds.
    fn revision_fields(entity: EntityId, n: u32) -> Result<Option<Vec<(String, Value)>>> {
        assert_eq!((entity, n), (rid(), 2));
        Ok(Some(published_head().variants[0].draft.fields.clone()))
    }

    #[test]
    fn test_a_published_draft_is_written_as_a_mark_and_read_back() {
        let mut head = published_head();
        let fr = Locale::new("fr").unwrap();
        head.add_variant(fr, head.variants[0].draft.clone(), 2)
            .unwrap();
        head.variants[0].draft_is_published();
        let unmarked = head.encode(false).unwrap();
        let marked = head.encode(true).unwrap();
        assert_eq!(marked[0], HEAD_FORMAT_REFS);
        // The own locale's fields are gone; the translation's stay.
        let fields_len = unmarked.len() - (marked.len() - 2);
        assert!(fields_len > 20, "{fields_len}");
        let back = Head::decode(&marked, 0, DraftFields::Load(&mut revision_fields)).unwrap();
        assert_eq!(back, head);
        assert_eq!(back.encode(true).unwrap(), marked);

        // Left out, the head still knows its references and encodes again
        // as it was.
        let skipped = Head::decode(&marked, 0, DraftFields::Skip).unwrap();
        assert!(skipped.drafts_left_out());
        assert_eq!(skipped.refs(), head.refs());
        assert_eq!(skipped.encode(true).unwrap(), marked);
        assert!(skipped.encode(false).is_err());
    }

    #[test]
    fn test_a_changed_draft_loses_its_mark_and_a_moved_one_keeps_it() {
        let mut head = published_head();
        head.variants[0].draft_is_published();
        let marked = head.encode(true).unwrap();

        let mut moved = head.clone();
        moved.variants[0]
            .patch(Patch::new().path("/elsewhere"))
            .unwrap();
        let bytes = moved.encode(true).unwrap();
        assert_eq!(
            bytes.len(),
            marked.len() + "/elsewhere".len() - "/hello".len()
        );

        let mut edited = head.clone();
        edited.variants[0]
            .patch(Patch::new().set("title", "Bye"))
            .unwrap();
        assert!(edited.encode(true).unwrap().len() > marked.len() + 20);
        let mut replaced = head.clone();
        replaced.variants[0].set_draft(head.variants[0].draft.clone());
        assert!(replaced.encode(true).unwrap().len() > marked.len() + 20);
        let mut touched = head.clone();
        let _ = touched.variants[0].draft_mut();
        assert!(touched.encode(true).unwrap().len() > marked.len() + 20);

        // Published again at another revision, the old mark no longer holds.
        let mut republished = head;
        if let Some(p) = &mut republished.variants[0].published {
            p.revision = 3;
        }
        assert!(republished.encode(true).unwrap().len() > marked.len() + 20);
    }

    #[test]
    fn test_a_bad_mark_or_a_missing_revision_is_refused() {
        let mut head = published_head();
        head.variants[0].draft_is_published();
        let marked = head.encode(true).unwrap();
        let mut none = |_: EntityId, _: u32| Ok(None);
        assert!(Head::decode(&marked, 0, DraftFields::Load(&mut none)).is_err());
        for len in 0..marked.len() {
            assert!(
                Head::decode(&marked[..len], 0, DraftFields::Load(&mut revision_fields)).is_err(),
                "prefix {len}"
            );
        }
        // The mark byte: after the draft's path, "/hello".
        let at = marked.windows(6).rposition(|w| w == b"/hello").unwrap() + 6;
        assert_eq!(marked[at], DRAFT_PUBLISHED);
        let mut bad = marked.clone();
        bad[at] = 2;
        assert!(Head::decode(&bad, 0, DraftFields::Skip).is_err());

        // A mark on a draft that is not published.
        let mut unpublished = published_head();
        unpublished.variants[0].published = None;
        let mut bytes = unpublished.encode(true).unwrap();
        let at = bytes.windows(6).rposition(|w| w == b"/hello").unwrap() + 6;
        assert_eq!(bytes[at], DRAFT_FIELDS);
        bytes[at] = DRAFT_PUBLISHED;
        assert!(Head::decode(&bytes, 0, DraftFields::Skip).is_err());
    }
}
