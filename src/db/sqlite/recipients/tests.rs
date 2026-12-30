use super::*;
use crate::{
    db::sqlite::{
        PagedPublication,
        tests::{catalog_with, public_key, scan},
    },
    utils::hash::BlobDigest,
};
use x25519_dalek::StaticSecret;

fn setup() -> Result<(tempfile::TempDir, SqliteCatalog, i64, i64)> {
    let (dir, catalog, a, b) = catalog_with(&["/mnt/a", "/mnt/b"])?;
    catalog.save_public_key(&public_key())?;
    Ok((dir, catalog, a, b))
}

fn key(byte: u8) -> PublicKey {
    PublicKey::from(&StaticSecret::from([byte; 32]))
}

/// `count` live keys, each wrapped to the founding recipient (number 1).
fn keys(catalog: &SqliteCatalog, count: i64) -> Result<()> {
    catalog.pool.get()?.execute(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
         INSERT INTO Keys (ident, kind) SELECT randomblob(16), 'pack' FROM n",
        [count],
    )?;
    catalog.pool.get()?.execute(
        "INSERT INTO KeyWraps SELECT key_id, 1, zeroblob(32), zeroblob(61) FROM Keys",
        [],
    )?;
    Ok(())
}

fn wraps_of(catalog: &SqliteCatalog, recipient: i64) -> Result<i64> {
    Ok(catalog.pool.get()?.query_row(
        "SELECT count(*) FROM KeyWraps WHERE recipient_id = ?1",
        [recipient],
        |row| row.get(0),
    )?)
}

fn state_of(catalog: &SqliteCatalog, recipient: i64) -> Result<Option<String>> {
    Ok(catalog
        .pool
        .get()?
        .query_row(
            "SELECT state FROM Recipients WHERE recipient_id = ?1",
            [recipient],
            |row| row.get(0),
        )
        .optional()?)
}

/// Wrap every key the page gives, as the rewrap does, with a stand-in wrap.
fn rewrap_all(catalog: &SqliteCatalog, adding: i64, limit: usize) -> Result<usize> {
    let (mut after, mut pages) = (0, 0);
    loop {
        let page = catalog.unwrapped_page((1, adding), after, limit)?;
        assert!(page.len() <= limit);
        let Some(last) = page.last() else {
            return Ok(pages);
        };
        after = last.key_id;
        let wraps: Vec<_> = page
            .iter()
            .map(|key| {
                let wrap = key.wrap.clone().context("no wrap for the holder")?;
                Ok((key.key_id, wrap))
            })
            .collect::<Result<_>>()?;
        catalog.record_wraps(adding, &wraps)?;
        pages += 1;
    }
}

fn pending_publication(catalog: &SqliteCatalog, dest_id: i64) -> Result<u64> {
    let version = u64::try_from(scan(catalog, &[])?)?;
    let reservation = catalog
        .reserve_paged_generation(0)?
        .context("no generation left")?;
    let generation = reservation.generation();
    catalog.record_paged_publication(
        reservation,
        version,
        &[3; 32],
        &[PagedPublication {
            dest_id,
            head: [1; 32],
            manifest: BlobDigest {
                len: 200,
                hash: [2; 32],
            },
            state_digest: [4; 32],
            base: None,
        }],
    )?;
    Ok(generation)
}

/// An add begins with a row in state 'adding' and its slot; the same add
/// again finds it and keeps the slot. The founding recipient, an active one
/// and one being removed are refused, each with its message.
#[test]
fn an_add_begins_once_and_resumes() -> Result<()> {
    let (_dir, catalog, _, _) = setup()?;
    let made = catalog.begin_adding(&key(8), &[5; SLOT_LEN])?;
    assert!(matches!(made, Begun::Made(_)));
    assert_eq!(
        catalog.begin_adding(&key(8), &[6; SLOT_LEN])?,
        Begun::Resumed(made.id())
    );
    let row = catalog.recipient(&key(8))?.context("no row")?;
    assert_eq!(row.state, RecipientState::Adding);
    assert_eq!(row.slot, Some([5; SLOT_LEN]));
    catalog.check()?;

    let refused = |public_key: &PublicKey, told: &str| -> Result<()> {
        let err = catalog
            .begin_adding(public_key, &[5; SLOT_LEN])
            .err()
            .context("an add that cannot be was begun")?;
        assert!(err.to_string().contains(told), "{err:#}");
        Ok(())
    };
    refused(&public_key(), "founding recipient")?;
    catalog.activate(made.id())?;
    refused(&key(8), "is a recipient of the backup already")?;
    catalog.begin_removing(&key(8))?;
    refused(&key(8), "is being removed")?;
    Ok(())
}

/// Sixteen recipients are taken, the founding one and 15 more; the 17th is
/// refused with its message, and nothing is written for it.
#[test]
fn sixteen_recipients_are_taken_and_the_seventeenth_refused() -> Result<()> {
    let (_dir, catalog, _, _) = setup()?;
    for byte in 10..25 {
        catalog.begin_adding(&key(byte), &[byte; SLOT_LEN])?;
    }
    assert_eq!(catalog.recipients()?.len(), 16);
    catalog.check()?;
    let err = catalog
        .begin_adding(&key(30), &[1; SLOT_LEN])
        .err()
        .context("a 17th recipient was taken")?;
    assert!(
        err.to_string()
            .contains("has 16 recipients, the most it can have"),
        "{err:#}"
    );
    assert_eq!(catalog.recipients()?.len(), 16);
    assert!(catalog.recipient(&key(30))?.is_none());
    Ok(())
}

/// The rewrap pages through the live keys by number, never more than a
/// page at once, skips the keys wrapped already, and gives each with the
/// wrap of the recipient whose phrase opens it. Activation waits for the
/// last wrap.
#[test]
fn the_rewrap_pages_through_every_live_key_once() -> Result<()> {
    let (_dir, catalog, _, _) = setup()?;
    keys(&catalog, 3000)?;
    catalog
        .pool
        .get()?
        .execute("UPDATE Keys SET retired = 1 WHERE key_id % 100 = 0", [])?;
    let adding = catalog.begin_adding(&key(8), &[5; SLOT_LEN])?.id();

    // A first page alone, as a stop after it leaves it.
    let first = catalog.unwrapped_page((1, adding), 0, 1024)?;
    assert_eq!(first.len(), 1024);
    let wraps: Vec<_> = first
        .iter()
        .map(|key| Ok((key.key_id, key.wrap.clone().context("no wrap")?)))
        .collect::<Result<_>>()?;
    catalog.record_wraps(adding, &wraps)?;
    let err = catalog
        .activate(adding)
        .err()
        .context("activated with keys left")?;
    assert!(
        err.to_string()
            .contains("has no wrap for the recipient being added"),
        "{err:#}"
    );
    assert_eq!(state_of(&catalog, adding)?.as_deref(), Some("adding"));

    // Again from the start: the keys wrapped already are not given again.
    assert_eq!(rewrap_all(&catalog, adding, 1024)?, 2);
    assert_eq!(wraps_of(&catalog, adding)?, 2970);
    assert!(catalog.unwrapped_page((1, adding), 0, 1024)?.is_empty());
    catalog.activate(adding)?;
    assert_eq!(state_of(&catalog, adding)?.as_deref(), Some("active"));
    catalog.check()?;
    Ok(())
}

/// Activation owes a fresh publication at every destination and gives up
/// every pending one; nothing of that happens before it.
#[test]
fn activation_owes_a_fresh_publication_and_gives_up_pending_ones() -> Result<()> {
    let (_dir, catalog, a, b) = setup()?;
    keys(&catalog, 3)?;
    let generation = pending_publication(&catalog, a)?;
    let adding = catalog.begin_adding(&key(8), &[5; SLOT_LEN])?.id();
    rewrap_all(&catalog, adding, 2)?;
    let fresh = |dest: i64| -> Result<bool> {
        Ok(catalog.pool.get()?.query_row(
            "SELECT publication_fresh FROM DestinationState WHERE dest_id = ?1",
            [dest],
            |row| row.get(0),
        )?)
    };
    assert!(!fresh(a)? && !fresh(b)?);
    assert_eq!(catalog.pending_paged_publications()?.len(), 1);

    catalog.activate(adding)?;
    assert!(fresh(a)? && fresh(b)?);
    assert_eq!(catalog.pending_paged_publications()?, []);
    let (head, published): (String, String) = catalog.pool.get()?.query_row(
        "SELECT h.state, p.state FROM PublicationHeads AS h JOIN Publications AS p USING (gen)
         WHERE gen = ?1",
        [i64::try_from(generation)?],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!(
        (head.as_str(), published.as_str()),
        ("cancelled", "published")
    );
    Ok(())
}

/// What a publication is sealed to: the active recipients, founding first,
/// and the slots of the others in their order; none being added or removed.
#[test]
fn a_publication_is_sealed_to_the_active_recipients() -> Result<()> {
    let (_dir, catalog, _, _) = setup()?;
    let one = catalog.begin_adding(&key(8), &[8; SLOT_LEN])?.id();
    catalog.begin_adding(&key(9), &[9; SLOT_LEN])?;
    let three = catalog.begin_adding(&key(10), &[10; SLOT_LEN])?.id();
    catalog.activate(one)?;
    catalog.activate(three)?;
    assert_eq!(
        catalog.publication_recipients()?,
        (
            vec![public_key(), key(8), key(10)],
            vec![[8; SLOT_LEN], [10; SLOT_LEN]]
        )
    );
    catalog.begin_removing(&key(8))?;
    assert_eq!(
        catalog.publication_recipients()?,
        (vec![public_key(), key(10)], vec![[10; SLOT_LEN]])
    );
    Ok(())
}

/// A removal sets the state first (giving up pending publications when the
/// recipient was active), then removes the wraps a page of keys at a time,
/// then the row. The founding recipient and an unknown one are refused.
#[test]
fn a_removal_goes_by_pages_and_resumes() -> Result<()> {
    let (_dir, catalog, a, _) = setup()?;
    keys(&catalog, 50)?;
    let added = catalog.begin_adding(&key(8), &[8; SLOT_LEN])?.id();
    rewrap_all(&catalog, added, 16)?;
    catalog.activate(added)?;
    pending_publication(&catalog, a)?;

    let err = catalog
        .begin_removing(&public_key())
        .err()
        .context("the founding recipient was removed")?;
    assert!(
        err.to_string()
            .contains("cannot be removed. Make a new backup"),
        "{err:#}"
    );
    let err = catalog
        .begin_removing(&key(30))
        .err()
        .context("an unknown recipient was removed")?;
    assert!(
        err.to_string().contains("is not a recipient of the backup"),
        "{err:#}"
    );

    assert_eq!(catalog.begin_removing(&key(8))?, added);
    assert_eq!(catalog.pending_paged_publications()?, []);
    assert!(catalog.wrap_recipients()?.iter().all(|it| *it != key(8)));
    // A first page, then a stop: the next attempt finds it being removed.
    assert_eq!(catalog.remove_wraps_page(added, 0, 16)?, Some(16));
    assert_eq!(wraps_of(&catalog, added)?, 34);
    assert!(catalog.drop_recipient(added).is_err());
    assert_eq!(catalog.begin_removing(&key(8))?, added);
    let mut after = 0;
    while let Some(end) = catalog.remove_wraps_page(added, after, 16)? {
        after = end;
    }
    assert_eq!(wraps_of(&catalog, added)?, 0);
    catalog.drop_recipient(added)?;
    assert!(catalog.recipient(&key(8))?.is_none());
    catalog.check()?;
    Ok(())
}

/// The last active recipient cannot be removed; one being added can be
/// (the add is given up).
#[test]
fn the_last_active_recipient_stays() -> Result<()> {
    let (_dir, catalog, _, _) = setup()?;
    let adding = catalog.begin_adding(&key(8), &[8; SLOT_LEN])?.id();
    assert_eq!(catalog.begin_removing(&key(8))?, adding);
    catalog.drop_recipient(adding)?;
    // The founding recipient alone is active, and is refused as founding.
    let err = catalog
        .begin_removing(&public_key())
        .err()
        .context("removed")?;
    assert!(err.to_string().contains("founding"), "{err:#}");
    // Were it not the founding one, the last active one would be refused.
    catalog.pool.get()?.execute_batch(
        "PRAGMA foreign_keys = OFF;
         UPDATE Recipients SET slot = zeroblob(186);
         INSERT INTO Recipients (public_key, state) VALUES (zeroblob(32), 'removing');",
    )?;
    let err = catalog
        .begin_removing(&public_key())
        .err()
        .context("the last active recipient was removed")?;
    assert!(err.to_string().contains("last active recipient"), "{err:#}");
    Ok(())
}

#[test]
fn recipient_statements_use_no_temporary_btree() -> Result<()> {
    let (_dir, catalog, _, _) = setup()?;
    let conn = catalog.pool.get()?;
    crate::db::sqlite::assert_indexed_queries(
        &conn,
        [
            ("recipients", RECIPIENTS),
            ("recipient of", RECIPIENT_OF),
            ("unwrapped page", UNWRAPPED_PAGE),
            ("first unwrapped", FIRST_UNWRAPPED),
            ("key page end", KEY_PAGE_END),
            ("published to", PUBLISHED_TO),
            ("with heads", WITH_HEADS),
            ("require fresh", REQUIRE_FRESH),
            ("credited closure", CREDITED_CLOSURE_INVALID),
            ("drop recipient", DROP_RECIPIENT),
        ],
    )?;
    // The rows these write are listed first, a bounded few: the wraps of
    // one recipient of one page of keys, the pending heads of one
    // destination.
    crate::db::sqlite::assert_indexed_queries(
        &conn,
        [
            ("delete wraps", DELETE_WRAPS, true),
            ("cancel pending", CANCEL_PENDING, true),
        ],
    )
}

#[test]
fn dropping_a_recipient_seeks_its_wraps_for_the_foreign_key_check() -> Result<()> {
    let (_dir, catalog, _, _) = setup()?;
    let conn = catalog.pool.get()?;
    let plan = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {DROP_RECIPIENT}"))?
        .query_map([2], |row| row.get::<_, String>(3))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    assert!(
        plan.iter().any(|step| step.starts_with("SEARCH KeyWraps "))
            && !plan.iter().any(|step| step.starts_with("SCAN KeyWraps")),
        "{plan:?}"
    );
    Ok(())
}
