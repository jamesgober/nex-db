//! Assets: entities of type `asset`, found by the hash of their media.

#![cfg(feature = "content")]

use std::path::PathBuf;
use std::time::Duration;

use nex_db::{Asset, Database, Entity, EntityId, Error, Locale, Patch, Value};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-assets-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn invalid<T: std::fmt::Debug>(r: nex_db::Result<T>) -> bool {
    matches!(r, Err(Error::Invalid { field: "asset", .. }))
}

/// 64 lowercase hex digits.
fn hex(hash: [u8; 32]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(64);
    for byte in hash {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

fn with_hash(db: &Database, hash: [u8; 32]) -> Vec<EntityId> {
    db.content().assets_with_hash(&hash).unwrap()
}

/// An asset is stored, served, and read back with every field.
#[test]
fn test_an_asset_is_stored_and_read_back() {
    let t = TempDir::new("read");
    let db = Database::open(&t.0).unwrap();
    let hash = [0x5A; 32];
    let asset = Asset::new("video/mp4", 7_340_032, hash)
        .dimensions(1920, 1080)
        .duration(Duration::from_millis(93_500))
        .focal_point(500, 333)
        .alt("A walk through the market")
        .caption("Saturday morning")
        .credit("Studio Nine");
    let id = db
        .content()
        .put(Entity::from(asset).path("/media/market.mp4"))
        .unwrap();
    let entry = db.content().get(id).unwrap().unwrap();
    assert_eq!(entry.kind(), "asset");
    let info = entry.asset().unwrap();
    assert_eq!(info.media_type(), "video/mp4");
    assert_eq!(info.size(), 7_340_032);
    assert_eq!(info.hash(), &hash);
    assert_eq!(info.dimensions(), Some((1920, 1080)));
    assert_eq!(info.duration(), Some(Duration::from_millis(93_500)));
    assert_eq!(info.focal_point(), Some((500, 333)));
    assert_eq!(info.alt(), Some("A walk through the market"));
    assert_eq!(info.caption(), Some("Saturday morning"));
    assert_eq!(info.credit(), Some("Studio Nine"));
    assert_eq!(info.variant_of(), None);
    let route = db
        .content()
        .resolve(nex_db::DEFAULT_SITE, "/media/market.mp4")
        .unwrap()
        .unwrap();
    assert_eq!(route.entity(), id);
    // Its own fields beside the asset's.
    db.content()
        .save_draft(id, Patch::new().set("license", "CC BY 4.0"))
        .unwrap();
    let draft = db.content().draft(id).unwrap().unwrap();
    assert_eq!(
        draft.field("license").and_then(Value::as_text),
        Some("CC BY 4.0")
    );
    assert!(draft.asset().is_some());
    // Another type is no asset.
    let page = db.content().put(Entity::new("page").path("/p")).unwrap();
    assert!(db.content().get(page).unwrap().unwrap().asset().is_none());
    drop(db);

    let db = Database::open(&t.0).unwrap();
    assert_eq!(with_hash(&db, hash), vec![id]);
    assert_eq!(
        db.content()
            .get(id)
            .unwrap()
            .unwrap()
            .asset()
            .unwrap()
            .size(),
        7_340_032
    );
}

/// An asset body missing a field it needs, or with one out of range, is
/// refused at create, at a draft save, and in a translation.
#[test]
fn test_bad_assets_are_refused() {
    let t = TempDir::new("bad");
    let db = Database::open(&t.0).unwrap();
    let c = db.content();
    assert!(invalid(c.create(Entity::new("asset"))));
    assert!(invalid(
        c.create(
            Entity::new("asset")
                .field("media_type", "image/png")
                .field("size", 1)
        )
    ));
    assert!(invalid(c.create(Asset::new("png", 1, [1; 32]).into())));
    assert!(invalid(c.create(
        Asset::new("image/png", 1, [1; 32]).dimensions(0, 4).into()
    )));
    assert!(invalid(
        c.create(
            Asset::new("image/png", 1, [1; 32])
                .focal_point(1001, 0)
                .into()
        )
    ));
    assert!(invalid(
        c.create(Asset::new("image/png", u64::MAX, [1; 32]).into())
    ));

    let id = c
        .create(Asset::new("image/png", 1, [1; 32]).into())
        .unwrap();
    for patch in [
        Patch::new().set("hash", "not hex"),
        Patch::new().set("size", -1),
        Patch::new().set("width", 10),
        Patch::new().set("alt", 4),
        Patch::new().set("media_type", "IMAGE/PNG"),
        Patch::new().set("variant", "thumb"),
    ] {
        assert!(invalid(c.save_draft(id, patch.clone())), "{patch:?}");
    }
    let fr = Locale::new("fr").unwrap();
    assert!(invalid(db.commit(|tx| {
        tx.content()
            .translate(id, fr, Patch::new().set("duration_ms", -3))
    })));
    // Nothing of the refused writes stayed.
    let draft = c.draft(id).unwrap().unwrap();
    assert_eq!(draft.asset().unwrap().hash(), &[1; 32]);
    assert!(draft.field("width").is_none());
}

/// Alt text, caption, and credit per locale, through `translate`.
#[test]
fn test_alt_text_per_locale() {
    let t = TempDir::new("locale");
    let db = Database::open(&t.0).unwrap();
    let id = db
        .content()
        .create(
            Asset::new("image/jpeg", 10, [2; 32])
                .alt("A red door")
                .into(),
        )
        .unwrap();
    let de = Locale::new("de").unwrap();
    db.commit(|tx| {
        tx.content().translate(
            id,
            de,
            Patch::new()
                .set("alt", "Eine rote Tür")
                .set("caption", "Altstadt"),
        )
    })
    .unwrap();
    let own = db.content().draft(id).unwrap().unwrap().asset().unwrap();
    let german = db
        .content()
        .draft_in(id, de)
        .unwrap()
        .unwrap()
        .asset()
        .unwrap();
    assert_eq!((own.alt(), own.caption()), (Some("A red door"), None));
    assert_eq!(
        (german.alt(), german.caption()),
        (Some("Eine rote Tür"), Some("Altstadt"))
    );
    assert_eq!(german.hash(), own.hash());
    assert_eq!(with_hash(&db, [2; 32]), vec![id]);
}

/// The hash index follows the drafts: a new file, another locale's hash,
/// the trash, a delete, and two assets of the same file.
#[test]
fn test_assets_are_found_by_the_hash_their_drafts_hold() {
    let t = TempDir::new("hash");
    let db = Database::open(&t.0).unwrap();
    let c = db.content();
    let (a, b, z) = ([0xA0; 32], [0xB0; 32], [0x0F; 32]);
    let first = c.create(Asset::new("image/png", 1, a).into()).unwrap();
    let second = c.create(Asset::new("image/png", 1, a).into()).unwrap();
    assert_eq!(with_hash(&db, a), vec![first, second]);
    assert!(with_hash(&db, z).is_empty());

    // The first one's file replaced: found by the new hash only.
    let text = hex(b);
    c.save_draft(first, Patch::new().set("hash", text.as_str()))
        .unwrap();
    assert_eq!(with_hash(&db, a), vec![second]);
    assert_eq!(with_hash(&db, b), vec![first]);

    // A translation holding another file is found by either.
    let fr = Locale::new("fr").unwrap();
    let text = hex(z);
    db.commit(|tx| {
        tx.content()
            .translate(second, fr, Patch::new().set("hash", text.as_str()))
    })
    .unwrap();
    assert_eq!(with_hash(&db, z), vec![second]);
    assert_eq!(with_hash(&db, a), vec![second]);

    // The trash keeps it findable (the file is still stored); a delete
    // does not.
    c.trash(second).unwrap();
    assert_eq!(with_hash(&db, a), vec![second]);
    c.delete(second).unwrap();
    assert!(with_hash(&db, a).is_empty());
    assert!(with_hash(&db, z).is_empty());
    drop(db);
    let db = Database::open(&t.0).unwrap();
    assert_eq!(with_hash(&db, b), vec![first]);
    assert!(with_hash(&db, a).is_empty());
}

/// Variants are listed by name, refused for anything but an asset, and
/// deleted with their original.
#[test]
fn test_variants_go_with_their_original() {
    let t = TempDir::new("variants");
    let db = Database::open(&t.0).unwrap();
    let c = db.content();
    let original = c
        .create(
            Asset::new("image/jpeg", 900_000, [1; 32])
                .dimensions(4000, 3000)
                .into(),
        )
        .unwrap();
    let thumb = c
        .create(
            Asset::new("image/webp", 9_000, [2; 32])
                .dimensions(320, 240)
                .variant_of(original, "thumb")
                .into(),
        )
        .unwrap();
    let large = c
        .create(
            Asset::new("image/webp", 120_000, [3; 32])
                .dimensions(1600, 1200)
                .variant_of(original, "w1600")
                .into(),
        )
        .unwrap();
    // A page that refers to the original is no variant.
    let page = c
        .create(Entity::new("page").field("image", Value::Entity(original)))
        .unwrap();
    let mut variants = c.variants(original).unwrap();
    variants.sort();
    assert_eq!(
        variants,
        vec![("thumb".to_owned(), thumb), ("w1600".to_owned(), large)]
    );
    assert_eq!(
        c.draft(thumb)
            .unwrap()
            .unwrap()
            .asset()
            .unwrap()
            .variant_of(),
        Some((original, "thumb"))
    );
    assert!(c.variants(thumb).unwrap().is_empty());

    // Not a variant of a page, of nothing, or of itself.
    assert!(invalid(
        c.create(
            Asset::new("image/png", 1, [4; 32])
                .variant_of(page, "x")
                .into()
        )
    ));
    assert!(matches!(
        c.create(
            Asset::new("image/png", 1, [4; 32])
                .variant_of(EntityId::from_bytes([9; 16]), "x")
                .into()
        ),
        Err(Error::Invalid { .. })
    ));
    assert!(invalid(c.save_draft(
        thumb,
        Patch::new().set("variant_of", Value::Entity(thumb))
    )));

    // Deleting the original deletes its variants (the page refers to it
    // and keeps the default rule, so it is detached first).
    assert!(matches!(c.delete(original), Err(Error::Restricted { .. })));
    c.save_draft(page, Patch::new().remove("image")).unwrap();
    c.delete(original).unwrap();
    for id in [original, thumb, large] {
        assert!(c.draft(id).unwrap().is_none());
    }
    for hash in [[1; 32], [2; 32], [3; 32]] {
        assert!(with_hash(&db, hash).is_empty());
    }
}

/// A variant's own variant, and two assets each the other's variant: a
/// delete of either takes both.
#[test]
fn test_a_cycle_of_variants_is_deleted_whole() {
    let t = TempDir::new("cycle");
    let db = Database::open(&t.0).unwrap();
    let c = db.content();
    let a = c
        .create(Asset::new("image/png", 1, [1; 32]).into())
        .unwrap();
    let b = c
        .create(
            Asset::new("image/png", 1, [2; 32])
                .variant_of(a, "b")
                .into(),
        )
        .unwrap();
    c.save_draft(
        a,
        Patch::new()
            .set("variant_of", Value::Entity(b))
            .set("variant", "a"),
    )
    .unwrap();
    assert_eq!(c.variants(a).unwrap(), vec![("b".to_owned(), b)]);
    assert_eq!(c.variants(b).unwrap(), vec![("a".to_owned(), a)]);
    c.delete(b).unwrap();
    assert!(c.draft(a).unwrap().is_none() && c.draft(b).unwrap().is_none());
}
