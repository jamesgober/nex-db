//! Assets: images, video, audio, and documents, as entities of type
//! `asset`.
//!
//! An asset is an entity like any other (drafts, revisions, locales,
//! routes, references); its body holds the fields below, checked at every
//! write. The media bytes are the application's: the asset holds the
//! SHA-256 (or any 32-byte) hash of them, and nex-db finds assets by it.
//!
//! The hash index is derived, like the page tree: one row per distinct
//! hash an asset's drafts hold, in any locale, written in the same batch
//! as its head. A row's key: collection, tag, a keyed digest of the hash
//! (the hash itself when the store has no index key), and the entity. The
//! rows of one hash are one range of keys, oldest entity first. Under an
//! index key the files show which assets share a hash, and not the hash:
//! a known file's hash cannot be looked for in them.
//!
//! A variant (a thumbnail, another size or format) is an asset whose
//! `variant_of` field names its original: found through the reference
//! records, and deleted with the original.

use super::{
    entity::{Body, Entity, Head, Value},
    keyed::{self, IndexKey},
    store::{Batch, Store},
};
use crate::{
    error::{Error, Result},
    ids::EntityId,
};

/// The type of every asset.
pub(crate) const KIND: &str = "asset";

/// Field: the media type, `type/subtype` in lowercase.
pub(crate) const MEDIA_TYPE: &str = "media_type";
/// Field: the size of the media in bytes.
pub(crate) const SIZE: &str = "size";
/// Field: the hash of the media, 64 lowercase hex digits.
pub(crate) const HASH: &str = "hash";
/// Fields: the width and height in pixels.
pub(crate) const WIDTH: &str = "width";
pub(crate) const HEIGHT: &str = "height";
/// Field: the duration in milliseconds.
pub(crate) const DURATION: &str = "duration_ms";
/// Fields: the focal point, in thousandths of the width and height from
/// the top left.
pub(crate) const FOCAL_X: &str = "focal_x";
pub(crate) const FOCAL_Y: &str = "focal_y";
/// Fields: text for each locale.
pub(crate) const ALT: &str = "alt";
pub(crate) const CAPTION: &str = "caption";
pub(crate) const CREDIT: &str = "credit";
/// Field: the asset this one is a variant of.
pub(crate) const VARIANT_OF: &str = "variant_of";
/// Field: the variant's name (`thumb`, `webp-800`).
pub(crate) const VARIANT: &str = "variant";

/// Longest media type, in bytes.
const MAX_MEDIA_TYPE: usize = 127;
/// Longest variant name, in bytes.
const MAX_VARIANT: usize = 64;
/// The focal point's scale: thousandths.
const FOCAL_SCALE: i64 = 1000;

/// Most rows one lookup by hash reads: assets holding the same hash.
pub(crate) const MAX_SAME: usize = 64;

/// Store tag of hash rows without an index key (`A` under one).
const PLAIN_TAG: u8 = b'a';

/// A new asset, made into an [`Entity`] to create it.
///
/// ```
/// use nex_db::{Asset, Entity};
/// # let dir = std::env::temp_dir().join(format!("nex-db-doc-asset-{}", std::process::id()));
/// # let _ = std::fs::remove_dir_all(&dir);
/// # let db = nex_db::open(&dir)?;
/// let hash = [7; 32]; // the SHA-256 of the file, computed by the application
/// let photo = Asset::new("image/jpeg", 48_213, hash)
///     .dimensions(1600, 900)
///     .focal_point(500, 400)
///     .alt("The harbour at dawn");
/// let id = db.content().create(Entity::from(photo).path("/media/harbour.jpg"))?;
/// assert_eq!(db.content().assets_with_hash(&hash)?, vec![id]);
/// let info = db.content().draft(id)?.unwrap().asset().unwrap();
/// assert_eq!(info.media_type(), "image/jpeg");
/// assert_eq!(info.dimensions(), Some((1600, 900)));
/// # drop(db);
/// # std::fs::remove_dir_all(&dir).unwrap();
/// # Ok::<(), nex_db::Error>(())
/// ```
#[derive(Debug, Clone)]
#[must_use]
pub struct Asset {
    media_type: String,
    size: u64,
    hash: [u8; 32],
    dimensions: Option<(u32, u32)>,
    duration_ms: Option<u64>,
    focal: Option<(u16, u16)>,
    alt: Option<String>,
    caption: Option<String>,
    credit: Option<String>,
    variant: Option<(EntityId, String)>,
}

impl Asset {
    /// An asset of `media_type` (`image/png`; stored in lowercase), `size`
    /// bytes, whose media has the 32-byte `hash` (SHA-256 is usual; nex-db
    /// does not see the bytes and only compares hashes).
    pub fn new(media_type: impl Into<String>, size: u64, hash: [u8; 32]) -> Asset {
        Asset {
            media_type: media_type.into().to_ascii_lowercase(),
            size,
            hash,
            dimensions: None,
            duration_ms: None,
            focal: None,
            alt: None,
            caption: None,
            credit: None,
            variant: None,
        }
    }

    /// Its width and height in pixels, each at least 1.
    pub fn dimensions(mut self, width: u32, height: u32) -> Asset {
        self.dimensions = Some((width, height));
        self
    }

    /// Its duration: audio and video.
    pub fn duration(mut self, duration: std::time::Duration) -> Asset {
        self.duration_ms = Some(u64::try_from(duration.as_millis()).unwrap_or(u64::MAX));
        self
    }

    /// The point a crop keeps in view, in thousandths of the width and the
    /// height from the top left (0 to 1000 each; `(500, 500)` is the
    /// middle).
    pub fn focal_point(mut self, x: u16, y: u16) -> Asset {
        self.focal = Some((x, y));
        self
    }

    /// Its text alternative, in the entity's locale; other locales through
    /// `translate` with a [`Patch`](crate::Patch) of `alt`.
    pub fn alt(mut self, text: impl Into<String>) -> Asset {
        self.alt = Some(text.into());
        self
    }

    /// Its caption, in the entity's locale.
    pub fn caption(mut self, text: impl Into<String>) -> Asset {
        self.caption = Some(text.into());
        self
    }

    /// Who made it, or its source, in the entity's locale.
    pub fn credit(mut self, text: impl Into<String>) -> Asset {
        self.credit = Some(text.into());
        self
    }

    /// A variant of the asset `original` (a thumbnail, another size or
    /// format), named `name` (1 to 64 printable ASCII bytes, no spaces).
    /// Deleting the original deletes it.
    pub fn variant_of(mut self, original: EntityId, name: impl Into<String>) -> Asset {
        self.variant = Some((original, name.into()));
        self
    }
}

impl From<Asset> for Entity {
    fn from(asset: Asset) -> Entity {
        let mut entity = Entity::new(KIND)
            .field(MEDIA_TYPE, asset.media_type)
            .field(SIZE, int(asset.size))
            .field(HASH, hex(&asset.hash));
        if let Some((width, height)) = asset.dimensions {
            entity = entity
                .field(WIDTH, i64::from(width))
                .field(HEIGHT, i64::from(height));
        }
        if let Some(ms) = asset.duration_ms {
            entity = entity.field(DURATION, int(ms));
        }
        if let Some((x, y)) = asset.focal {
            entity = entity
                .field(FOCAL_X, i64::from(x))
                .field(FOCAL_Y, i64::from(y));
        }
        for (name, text) in [
            (ALT, asset.alt),
            (CAPTION, asset.caption),
            (CREDIT, asset.credit),
        ] {
            if let Some(text) = text {
                entity = entity.field(name, text);
            }
        }
        if let Some((original, name)) = asset.variant {
            entity = entity
                .field(VARIANT_OF, Value::Entity(original))
                .field(VARIANT, name);
        }
        entity
    }
}

/// A size or duration as a stored integer; past `i64::MAX` it is refused
/// when saved.
fn int(n: u64) -> Value {
    i64::try_from(n).map_or(Value::Int(-1), Value::Int)
}

/// An asset's fields, read from an [`Entry`](crate::Entry) with
/// [`Entry::asset`](crate::Entry::asset).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetInfo {
    media_type: String,
    size: u64,
    hash: [u8; 32],
    dimensions: Option<(u32, u32)>,
    duration_ms: Option<u64>,
    focal: Option<(u16, u16)>,
    alt: Option<String>,
    caption: Option<String>,
    credit: Option<String>,
    variant: Option<(EntityId, String)>,
}

impl AssetInfo {
    /// Its media type, `type/subtype` in lowercase.
    #[must_use]
    pub fn media_type(&self) -> &str {
        &self.media_type
    }

    /// The size of its media in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The hash of its media.
    #[must_use]
    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }

    /// Its width and height in pixels.
    #[must_use]
    pub fn dimensions(&self) -> Option<(u32, u32)> {
        self.dimensions
    }

    /// Its duration.
    #[must_use]
    pub fn duration(&self) -> Option<std::time::Duration> {
        self.duration_ms.map(std::time::Duration::from_millis)
    }

    /// Its focal point, in thousandths of the width and the height.
    #[must_use]
    pub fn focal_point(&self) -> Option<(u16, u16)> {
        self.focal
    }

    /// Its text alternative in the entry's locale.
    #[must_use]
    pub fn alt(&self) -> Option<&str> {
        self.alt.as_deref()
    }

    /// Its caption in the entry's locale.
    #[must_use]
    pub fn caption(&self) -> Option<&str> {
        self.caption.as_deref()
    }

    /// Its credit in the entry's locale.
    #[must_use]
    pub fn credit(&self) -> Option<&str> {
        self.credit.as_deref()
    }

    /// The asset it is a variant of, and the variant's name.
    #[must_use]
    pub fn variant_of(&self) -> Option<(EntityId, &str)> {
        self.variant
            .as_ref()
            .map(|(rid, name)| (*rid, name.as_str()))
    }
}

/// The value of field `name` in `fields`.
fn get<'a>(fields: &'a [(String, Value)], name: &str) -> Option<&'a Value> {
    fields.iter().find(|(n, _)| n == name).map(|(_, v)| v)
}

/// The asset fields of an entity of type `kind` with `fields`; `None` for
/// another type, or a body the checks would refuse (one an older version
/// stored).
pub(crate) fn info(kind: &str, fields: &[(String, Value)]) -> Option<AssetInfo> {
    if kind != KIND || check(fields).is_err() {
        return None;
    }
    let text = |name| match get(fields, name) {
        Some(Value::Text(t)) => Some(t.clone()),
        _ => None,
    };
    let num = |name| match get(fields, name) {
        Some(Value::Int(n)) => Some(*n),
        _ => None,
    };
    let pair = |a, b| num(a).zip(num(b));
    Some(AssetInfo {
        media_type: text(MEDIA_TYPE)?,
        size: u64::try_from(num(SIZE)?).ok()?,
        hash: hash_of(fields)?,
        dimensions: pair(WIDTH, HEIGHT)
            .and_then(|(w, h)| Some((u32::try_from(w).ok()?, u32::try_from(h).ok()?))),
        duration_ms: num(DURATION).and_then(|n| u64::try_from(n).ok()),
        focal: pair(FOCAL_X, FOCAL_Y)
            .and_then(|(x, y)| Some((u16::try_from(x).ok()?, u16::try_from(y).ok()?))),
        alt: text(ALT),
        caption: text(CAPTION),
        credit: text(CREDIT),
        variant: match (get(fields, VARIANT_OF), text(VARIANT)) {
            (Some(Value::Entity(rid)), Some(name)) => Some((*rid, name)),
            _ => None,
        },
    })
}

/// The hash an asset body holds.
pub(crate) fn hash_of(fields: &[(String, Value)]) -> Option<[u8; 32]> {
    match get(fields, HASH) {
        Some(Value::Text(t)) => unhex(t),
        _ => None,
    }
}

/// The original a variant's body names.
pub(crate) fn original_of(fields: &[(String, Value)]) -> Option<EntityId> {
    match get(fields, VARIANT_OF) {
        Some(Value::Entity(rid)) => Some(*rid),
        _ => None,
    }
}

/// Refuse an asset body without a media type, size, and hash, or with an
/// asset field of the wrong kind or out of range.
pub(crate) fn check(fields: &[(String, Value)]) -> Result<()> {
    let bad = |reason| Err(Error::invalid("asset", reason));
    match get(fields, MEDIA_TYPE) {
        Some(Value::Text(t)) if media_type_ok(t) => {}
        _ => return bad("needs a media type, type/subtype in lowercase"),
    }
    match get(fields, SIZE) {
        Some(Value::Int(n)) if *n >= 0 => {}
        _ => return bad("needs its size in bytes"),
    }
    if hash_of(fields).is_none() {
        return bad("needs the hash of its media, 64 lowercase hex digits");
    }
    let range = |name, low: i64, high: i64| match get(fields, name) {
        None => Ok(false),
        Some(Value::Int(n)) if (low..=high).contains(n) => Ok(true),
        Some(_) => Err(()),
    };
    match (
        range(WIDTH, 1, i64::from(u32::MAX)),
        range(HEIGHT, 1, i64::from(u32::MAX)),
    ) {
        (Ok(a), Ok(b)) if a == b => {}
        _ => return bad("a width and a height together, each at least 1"),
    }
    if range(DURATION, 0, i64::MAX).is_err() {
        return bad("a duration in milliseconds, not negative");
    }
    match (
        range(FOCAL_X, 0, FOCAL_SCALE),
        range(FOCAL_Y, 0, FOCAL_SCALE),
    ) {
        (Ok(a), Ok(b)) if a == b => {}
        _ => return bad("a focal point of two values from 0 to 1000"),
    }
    for name in [ALT, CAPTION, CREDIT] {
        if !matches!(get(fields, name), None | Some(Value::Text(_))) {
            return bad("alt, caption, and credit are text");
        }
    }
    match (get(fields, VARIANT_OF), get(fields, VARIANT)) {
        (None, None) => {}
        (Some(Value::Entity(_)), Some(Value::Text(name))) if variant_name_ok(name) => {}
        _ => return bad("a variant names its original and itself (1 to 64 bytes)"),
    }
    Ok(())
}

/// `type/subtype`: each part 1 or more of the token characters, lowercase.
fn media_type_ok(t: &str) -> bool {
    let token = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"!#$&^_.+-".contains(&b))
    };
    t.len() <= MAX_MEDIA_TYPE && t.split_once('/').is_some_and(|(a, b)| token(a) && token(b))
}

fn variant_name_ok(name: &str) -> bool {
    (1..=MAX_VARIANT).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_graphic())
}

/// Lowercase hex.
pub(crate) fn hex(bytes: &[u8; 32]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0xF)]));
    }
    out
}

/// 64 lowercase hex digits; `None` for anything else.
fn unhex(t: &str) -> Option<[u8; 32]> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let t = t.as_bytes();
    if t.len() != 64 {
        return None;
    }
    let mut out = [0; 32];
    for (i, pair) in t.chunks_exact(2).enumerate() {
        out[i] = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Some(out)
}

/// The key prefix of every hash row of `collection`: under keyed digests
/// when `keyed`.
pub(crate) fn prefix(collection: u32, keyed: bool) -> Vec<u8> {
    let mut key = Vec::with_capacity(4 + 1 + keyed::DIGEST + 16);
    key.extend_from_slice(&collection.to_be_bytes());
    key.push(if keyed { keyed::ASSET_TAG } else { PLAIN_TAG });
    key
}

/// The key prefix of the rows of `hash`.
fn hash_prefix(index: Option<&IndexKey>, collection: u32, hash: &[u8; 32]) -> Vec<u8> {
    let mut key = prefix(collection, index.is_some());
    match index {
        Some(index) => key.extend_from_slice(&index.digest(keyed::ASSET_TAG, &[hash])),
        None => key.extend_from_slice(hash),
    }
    key
}

/// `head`'s rows: one per distinct hash its drafts hold, sorted.
fn rows(index: Option<&IndexKey>, collection: u32, head: &Head) -> Vec<Vec<u8>> {
    if head.kind != KIND {
        return Vec::new();
    }
    let mut hashes: Vec<[u8; 32]> = head
        .variants
        .iter()
        .filter_map(|v| hash_of(&v.draft().fields))
        .collect();
    hashes.sort_unstable();
    hashes.dedup();
    hashes
        .iter()
        .map(|hash| {
            let mut key = hash_prefix(index, collection, hash);
            key.extend_from_slice(head.rid.as_bytes());
            key
        })
        .collect()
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

/// The assets whose drafts hold `hash`, oldest first, at most
/// [`MAX_SAME`].
pub(crate) fn with_hash(store: &Store, collection: u32, hash: &[u8; 32]) -> Result<Vec<EntityId>> {
    let start = hash_prefix(store.index(), collection, hash);
    let mut end = start.clone();
    end.extend_from_slice(&[0xFF; 17]);
    store
        .lsm()
        .scan_limit(start.clone()..end, MAX_SAME)?
        .map(|(key, _)| {
            key.get(start.len()..)
                .and_then(|b| <[u8; 16]>::try_from(b).ok())
                .map(EntityId::from_bytes)
                .ok_or_else(|| Error::corrupt("an asset hash key", 0))
        })
        .collect()
}

/// True when some draft of `head` holds `hash`.
pub(crate) fn holds(head: &Head, hash: &[u8; 32]) -> bool {
    head.kind == KIND
        && head
            .variants
            .iter()
            .any(|v| hash_of(&v.draft().fields).as_ref() == Some(hash))
}

/// The variant name `head` has as a variant of `original`, in its own
/// locale.
pub(crate) fn variant_name(head: &Head, original: EntityId) -> Option<String> {
    if head.kind != KIND {
        return None;
    }
    let fields: &[(String, Value)] = &head.base().draft().fields;
    match (original_of(fields), get(fields, VARIANT)) {
        (Some(rid), Some(Value::Text(name))) if rid == original => Some(name.clone()),
        _ => None,
    }
}

/// Check every draft of an asset head.
pub(crate) fn check_head(head: &Head) -> Result<()> {
    for variant in &head.variants {
        check_body(variant.draft())?;
    }
    Ok(())
}

fn check_body(body: &Body) -> Result<()> {
    check(&body.fields)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content::locale::Locale;
    use crypt_io::Zeroizing;

    fn fields(asset: Asset) -> Vec<(String, Value)> {
        Entity::from(asset)
            .into_head(EntityId::from_bytes([1; 16]), 0, Locale::EN)
            .unwrap()
            .base()
            .draft()
            .fields
            .clone()
    }

    fn head(n: u8, hash: u8) -> Head {
        Entity::from(Asset::new("image/png", 10, [hash; 32]))
            .into_head(EntityId::from_bytes([n; 16]), 0, Locale::EN)
            .unwrap()
    }

    #[test]
    fn test_an_asset_round_trips_through_its_fields() {
        let original = EntityId::from_bytes([9; 16]);
        let asset = Asset::new("Image/WebP", 1234, [0xAB; 32])
            .dimensions(640, 480)
            .duration(std::time::Duration::from_millis(1500))
            .focal_point(0, 1000)
            .alt("alt")
            .caption("caption")
            .credit("credit")
            .variant_of(original, "w640");
        let fields = fields(asset);
        check(&fields).unwrap();
        let info = info(KIND, &fields).unwrap();
        assert_eq!(info.media_type(), "image/webp");
        assert_eq!(info.size(), 1234);
        assert_eq!(info.hash(), &[0xAB; 32]);
        assert_eq!(info.dimensions(), Some((640, 480)));
        assert_eq!(
            info.duration(),
            Some(std::time::Duration::from_millis(1500))
        );
        assert_eq!(info.focal_point(), Some((0, 1000)));
        assert_eq!(
            (info.alt(), info.caption(), info.credit()),
            (Some("alt"), Some("caption"), Some("credit"))
        );
        assert_eq!(info.variant_of(), Some((original, "w640")));
        assert!(super::info("page", &fields).is_none());
    }

    #[test]
    fn test_bad_asset_fields_are_refused() {
        let ok = fields(Asset::new("image/png", 1, [1; 32]));
        check(&ok).unwrap();
        let with = |name: &str, value: Value| {
            let mut f = ok.clone();
            f.retain(|(n, _)| n != name);
            f.push((name.to_owned(), value));
            f
        };
        let without = |name: &str| {
            let mut f = ok.clone();
            f.retain(|(n, _)| n != name);
            f
        };
        for bad in [
            without(MEDIA_TYPE),
            without(SIZE),
            without(HASH),
            with(MEDIA_TYPE, "image".into()),
            with(MEDIA_TYPE, "Image/png".into()),
            with(MEDIA_TYPE, "image/ png".into()),
            with(MEDIA_TYPE, format!("image/{}", "x".repeat(130)).into()),
            with(SIZE, Value::Int(-1)),
            with(SIZE, "1".into()),
            with(HASH, "AB".repeat(32).into()),
            with(HASH, "ab".repeat(31).into()),
            with(WIDTH, Value::Int(10)),
            with(WIDTH, Value::Int(0)),
            with(DURATION, Value::Int(-5)),
            with(FOCAL_X, Value::Int(10)),
            with(ALT, Value::Int(1)),
            with(VARIANT, "thumb".into()),
            with(VARIANT_OF, Value::Entity(EntityId::from_bytes([2; 16]))),
        ] {
            assert!(check(&bad).is_err(), "{bad:?}");
        }
        let mut both = with(FOCAL_X, Value::Int(1001));
        both.push((FOCAL_Y.to_owned(), Value::Int(0)));
        assert!(check(&both).is_err());
        let mut named = with(VARIANT_OF, Value::Entity(EntityId::from_bytes([2; 16])));
        named.push((VARIANT.to_owned(), "two words".into()));
        assert!(check(&named).is_err());
        assert!(check(&fields(Asset::new("image/png", u64::MAX, [1; 32]))).is_err());
    }

    #[test]
    fn test_hex_round_trip() {
        let bytes: [u8; 32] = std::array::from_fn(|i| (i * 37) as u8);
        assert_eq!(unhex(&hex(&bytes)), Some(bytes));
        assert_eq!(unhex("zz"), None);
    }

    #[test]
    fn test_rows_follow_the_hash() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-assets-{}-{}",
            std::process::id(),
            crate::core::now_ms()
        ));
        let store = Store::open(lsm_db::Lsm::open(&dir).unwrap(), 1, None).unwrap();
        let apply = |old: Option<&Head>, new: Option<&Head>| {
            let mut batch = Batch::new();
            change(&mut batch, None, 1, old, new);
            store.write(batch).unwrap();
        };
        let ids = |hash: u8| {
            with_hash(&store, 1, &[hash; 32])
                .unwrap()
                .iter()
                .map(|r| r.as_bytes()[0])
                .collect::<Vec<_>>()
        };
        apply(None, Some(&head(2, 5)));
        apply(None, Some(&head(1, 5)));
        let mut page = head(3, 5);
        page.kind = "page".into();
        apply(None, Some(&page));
        assert_eq!(ids(5), [1, 2]);
        apply(Some(&head(2, 5)), Some(&head(2, 6)));
        assert_eq!((ids(5), ids(6)), (vec![1], vec![2]));
        apply(Some(&head(1, 5)), None);
        assert!(ids(5).is_empty());
        assert!(with_hash(&store, 2, &[6; 32]).unwrap().is_empty());
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_a_keyed_row_holds_no_part_of_the_hash() {
        let index = IndexKey::new(Zeroizing::new([7; 32]));
        let hash: [u8; 32] = std::array::from_fn(|i| i as u8 + 100);
        let mut head = head(5, 0);
        head.variants[0]
            .draft_mut()
            .fields
            .retain(|(n, _)| n != HASH);
        head.variants[0]
            .draft_mut()
            .fields
            .push((HASH.to_owned(), hex(&hash).into()));
        let rows = rows(Some(&index), 3, &head);
        assert_eq!(rows.len(), 1);
        let key = &rows[0];
        assert_eq!(key.len(), 4 + 1 + keyed::DIGEST + 16);
        assert_eq!(key[4], keyed::ASSET_TAG);
        for part in [&hash[..4], &hash[10..14], &hash[28..]] {
            assert!(!key.windows(part.len()).any(|w| w == part));
        }
    }
}
