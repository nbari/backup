use anyhow::Context as _;
use tempfile::TempDir;

use super::*;
use crate::format1::{
    hpke::{Role, SessionWrap, Slot},
    text::SecretText,
    tree::{FounderRoot, Root, SessionIdent},
    words::Words,
};

pub(super) fn founder() -> Result<FounderRoot> {
    Ok(FounderRoot::from_words(Words::parse(SecretText::new(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art".to_owned(),
    ))?)?)
}

pub(super) fn credential(term: u32) -> Result<WriterCredential> {
    issue(term, term, u64::from(term))
}

fn issue(term: u32, salt: u32, first: u64) -> Result<WriterCredential> {
    Ok(founder()?.issue_writer(
        Term::new(term)?,
        TermSalt::parse(&salt.to_be_bytes().repeat(8))?,
        Generation::new(first)?,
    )?)
}

pub(super) struct Fixture {
    pub dir: TempDir,
    pub catalog: SqliteCatalog,
    pub lock: CatalogLock,
    pub dest: i64,
    pub db: Connection,
}

impl Fixture {
    pub(super) fn new() -> Result<Self> {
        let dir = crate::engine::testing::temp_config()?;
        let lock = CatalogLock::try_acquire(dir.path(), "t")?;
        let catalog = SqliteCatalog::initialize(&dir.path().join("t.db"))?;
        catalog.initialize_format1(&lock, credential(1)?, 22)?;
        let db = Connection::open(catalog.db_path())?;
        db.execute_batch("PRAGMA foreign_keys=ON")?;
        let dest = db.query_one(
            "INSERT INTO Destinations(kind,target,ident) VALUES('filesystem','/first',zeroblob(16))
             RETURNING dest_id",
            [],
            |r| r.get(0),
        )?;
        Ok(Self {
            dir,
            catalog,
            lock,
            dest,
            db,
        })
    }

    pub(super) fn writer(&self) -> Result<Format1Writer<'_>> {
        self.catalog.format1_writer(&self.lock)
    }
}

#[test]
fn contributors_open_the_same_session_and_rotation_revokes_future_grants() -> Result<()> {
    let f = Fixture::new()?;
    let writer = f.writer()?;
    let owner = Root::from_words(Words::generate()?)?;
    let reader = Root::from_words(Words::generate()?)?;
    let owner_key = owner.recipient_key()?;
    let reader_key = reader.recipient_key()?;
    let owner_id = writer.add_recipient(&owner_key, Role::CoOwner, Some("owner"), 25)?;
    let reader_id = writer.add_recipient(&reader_key, Role::Reader, Some("reader"), 26)?;

    let mut session = writer.open_session(27)?;
    let mut pack = session.begin_pack(Vec::new())?;
    pack.append(b"original chunk")?;
    let (_, pack) = pack.finish()?;
    let intent = session.propose(&pack, &[f.dest])?.remove(0);
    f.catalog
        .record_pack_copy(pack.hash(), f.dest, intent.attempt)?;
    assert!(
        writer
            .add_recipient(&reader_key, Role::Reader, None, 27)
            .is_err()
    );
    let missing = SessionGrant {
        backup: writer.credential()?.backup(),
        recipient: &owner_key.fingerprint(),
        wraps: &[],
    };
    assert!(writer.confirm_recipient(owner_id, &missing).is_err());
    for (id, key, person, role) in [
        (owner_id, &owner_key, &owner, Role::CoOwner),
        (reader_id, &reader_key, &reader, Role::Reader),
    ] {
        confirm_and_open(&f, &writer, *session.ident(), id, key, person, role)?;
    }
    f.catalog.check()?;
    let old_reader_slot = read_slot(&f.db, reader_id)?;
    let old_owner_slot = read_slot(&f.db, owner_id)?;
    assert_eq!(writer.remove_recipient(reader_id, None)?.get(), 4);
    assert!(session.begin_pack(Vec::new()).is_err());
    assert!(read_wrap(&f.db, *session.ident(), reader_id).is_err());
    let current = read_slot(&f.db, owner_id)?;
    assert!(
        owner
            .open_slot(
                &old_owner_slot,
                writer.credential()?.certificate(),
                writer.epoch()?,
                Role::CoOwner
            )
            .is_err()
    );
    assert!(
        reader
            .open_slot(
                &old_reader_slot,
                writer.credential()?.certificate(),
                writer.epoch()?,
                Role::Reader
            )
            .is_err()
    );
    owner.open_slot(
        &current,
        writer.credential()?.certificate(),
        writer.epoch()?,
        Role::CoOwner,
    )?;
    assert!(writer.remove_recipient(0, None).is_err());
    assert!(writer.remove_recipient(owner_id, None).is_err());
    f.catalog.check()?;

    assert_eq!(
        writer
            .remove_recipient(owner_id, Some(credential(2)?))?
            .get(),
        5
    );
    assert!(writer.epoch().is_err());
    assert_eq!(f.writer()?.credential()?.term().get(), 2);
    assert_eq!(f.writer()?.epoch()?.get(), 5);
    assert!(read_wrap(&f.db, *session.ident(), owner_id).is_err());
    let saved = KeyFile::load(&f.catalog.format1_key_path())?;
    assert_eq!(
        saved
            .previous()
            .context("Missing previous credential")?
            .term()
            .get(),
        1
    );
    f.catalog.check()
}

fn confirm_and_open(
    f: &Fixture,
    writer: &Format1Writer<'_>,
    ident: SessionIdent,
    id: i64,
    key: &crate::format1::kem::RecipientKey,
    person: &Root,
    role: Role,
) -> Result<()> {
    let (target, missing) = writer.sessions_to_rewrap(id)?;
    assert_eq!(target.as_bytes(), key.fingerprint().as_bytes());
    let [missing] = missing.as_slice() else {
        anyhow::bail!("Expected one missing session")
    };
    assert_eq!(missing.ident.as_bytes(), ident.as_bytes());
    assert_eq!(
        missing.sources.len(),
        if role == Role::CoOwner { 1 } else { 2 }
    );
    let wrap = writer.credential()?.rewrap_session(
        founder()?.as_recipient(),
        key,
        &missing.ident,
        &missing.sources.first().context("Missing founder wrap")?.1,
    )?;
    let repeated = SessionWrap::parse(wrap.as_bytes())?;
    let records = [(ident, wrap), (ident, repeated)];
    let grant = SessionGrant {
        backup: writer.credential()?.backup(),
        recipient: &key.fingerprint(),
        wraps: &records,
    };
    assert!(writer.confirm_recipient(id, &grant).is_err());
    assert!(read_wrap(&f.db, ident, id).is_err());
    assert!(read_slot(&f.db, id).is_err());
    let grant = SessionGrant {
        wraps: records.first_chunk::<1>().context("Missing answer")?,
        ..grant
    };
    let wrong_backup = BackupId::parse(&[99; 32])?;
    let wrong_fingerprint = Root::from_words(Words::generate()?)?
        .recipient_key()?
        .fingerprint();
    for wrong in [
        SessionGrant {
            backup: &wrong_backup,
            ..grant
        },
        SessionGrant {
            recipient: &wrong_fingerprint,
            ..grant
        },
    ] {
        refusal(
            writer.confirm_recipient(id, &wrong),
            "Rewrap answer names a different backup or recipient",
        )?;
        assert!(read_wrap(&f.db, ident, id).is_err());
        assert!(read_slot(&f.db, id).is_err());
    }
    writer.confirm_recipient(id, &grant)?;
    assert!(writer.confirm_recipient(id, &grant).is_err());
    let slot = read_slot(&f.db, id)?;
    person.open_slot(
        &slot,
        writer.credential()?.certificate(),
        writer.epoch()?,
        role,
    )?;
    let imported = read_wrap(&f.db, ident, id)?;
    writer
        .credential()?
        .backup_keys()
        .open_session(person, &ident, &imported)?;
    Ok(())
}

fn read_slot(db: &Connection, id: i64) -> Result<Slot> {
    let bytes: Vec<u8> = db.query_row(
        "SELECT slot FROM Recipients WHERE recipient_id=?1",
        [id],
        |r| r.get(0),
    )?;
    Ok(Slot::parse(&bytes)?)
}

fn read_wrap(db: &Connection, ident: SessionIdent, id: i64) -> Result<SessionWrap> {
    let (enc, wrapped): (Vec<u8>, Vec<u8>) = db.query_row(
        "SELECT enc,wrapped FROM SessionWraps JOIN Sessions USING(session_id)
         WHERE Sessions.ident=?1 AND recipient_id=?2",
        params![ident.as_bytes(), id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(SessionWrap::parse(&[enc, wrapped].concat())?)
}

#[test]
fn rejects_a_seventeenth_recipient() -> Result<()> {
    let f = Fixture::new()?;
    let writer = f.writer()?;
    for count in 1..=16 {
        let person = Root::from_words(Words::generate()?)?;
        let result = writer.add_recipient(&person.recipient_key()?, Role::Reader, None, 0);
        assert_eq!(result.is_ok(), count < 16);
    }
    f.catalog.check()
}

fn refusal<T>(result: Result<T>, expected: &str) -> Result<()> {
    assert_eq!(
        result
            .err()
            .context("Operation unexpectedly succeeded")?
            .to_string(),
        expected
    );
    Ok(())
}

#[test]
fn term_change_survives_a_stop_after_replacing_the_key_file() -> Result<()> {
    let f = Fixture::new()?;
    let writer = f.writer()?;
    let key = Root::from_words(Words::generate()?)?.recipient_key()?;
    let id = writer.add_recipient(&key, Role::CoOwner, None, 25)?;
    let reader = Root::from_words(Words::generate()?)?.recipient_key()?;
    let reader_id = writer.add_recipient(&reader, Role::Reader, None, 26)?;
    let grant = SessionGrant {
        backup: writer.credential()?.backup(),
        recipient: &reader.fingerprint(),
        wraps: &[],
    };
    let mut session = writer.open_session(27)?;
    let ident = *session.ident();
    let mut building = session.begin_pack(Vec::new())?;
    building.append(b"before removal")?;
    let (_, pack) = building.finish()?;
    let mut building = session.begin_pack(Vec::new())?;
    building.append(b"already building")?;
    refusal(
        writer.remove_with(id, Some(credential(2)?), || {
            anyhow::bail!("stop after key file")
        }),
        "stop after key file",
    )?;
    let pending = KeyFile::load(&f.catalog.format1_key_path())?;
    assert_eq!(pending.current().term().get(), 2);
    assert_eq!(
        f.db.query_one("SELECT term,open_ident FROM Format1State", [], |r| {
            Ok((r.get::<_, u32>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?,
        (1, ident.as_bytes().to_vec())
    );
    refusal(writer.open_session(28), FINISH_TERM)?;
    refusal(building.append(b"further sealing"), FINISH_TERM)?;
    refusal(building.finish(), FINISH_TERM)?;
    refusal(
        writer.remove_recipient(id, Some(issue(2, 3, 2)?)),
        FINISH_TERM,
    )?;
    refusal(writer.sessions_to_rewrap(reader_id), FINISH_TERM)?;
    refusal(writer.confirm_recipient(reader_id, &grant), FINISH_TERM)?;
    refusal(session.propose(&pack, &[f.dest]), FINISH_TERM)?;
    refusal(session.begin_pack(Vec::new()), FINISH_TERM)?;

    refusal(
        writer.note_seen_generation(Generation::new(800)?),
        FINISH_TERM,
    )?;
    let resumed = f.writer()?;
    assert_eq!(resumed.credential()?.term().get(), 2);
    assert_eq!(resumed.epoch()?.get(), 2);
    assert_eq!(
        f.db.query_one(
            "SELECT state FROM Recipients WHERE recipient_id=?1",
            [id],
            |r| r.get::<_, String>(0)
        )?,
        "removing"
    );
    let mut session = resumed.open_session(30)?;
    let mut building = session.begin_pack(Vec::new())?;
    building.append(b"after removal")?;
    let (_, pack) = building.finish()?;
    session.propose(&pack, &[f.dest])?;
    assert!(read_wrap(&f.db, *session.ident(), id).is_err());
    f.catalog.check()
}

#[test]
fn term_change_can_retry_a_stop_before_replacing_the_key_file() -> Result<()> {
    let f = Fixture::new()?;
    let writer = f.writer()?;
    let key = Root::from_words(Words::generate()?)?.recipient_key()?;
    let id = writer.add_recipient(&key, Role::CoOwner, None, 25)?;
    let temp = f.dir.path().join(".t.tmp.writer");
    std::fs::create_dir(&temp)?;
    assert!(writer.remove_recipient(id, Some(credential(2)?)).is_err());
    let file = KeyFile::load(&f.catalog.format1_key_path())?;
    assert_eq!(file.current().term().get(), 1);
    assert!(State::require(&f.db)?.change.is_some());
    let retry = f.writer()?;
    refusal(retry.open_session(28), FINISH_TERM)?;
    std::fs::remove_dir(temp)?;
    assert_eq!(retry.remove_recipient(id, Some(issue(2, 3, 2)?))?.get(), 2);
    assert_eq!(f.writer()?.credential()?.term().get(), 2);
    f.catalog.check()
}

#[test]
fn first_generation_of_a_new_term_is_above_all_published_and_seen_generations() -> Result<()> {
    let f = Fixture::new()?;
    let writer = f.writer()?;
    let key = Root::from_words(Words::generate()?)?.recipient_key()?;
    let id = writer.add_recipient(&key, Role::CoOwner, None, 25)?;
    for (term, salt, first) in [(3, 3, 2), (2, 1, 2), (2, 2, 1)] {
        refusal(
            writer.remove_recipient(id, Some(issue(term, salt, first)?)),
            "The replacement writer needs the next term, a fresh salt and a later first generation",
        )?;
    }
    f.db.execute(
        "INSERT INTO Publications(gen,image_commitment,latest_version,state)
                  VALUES(50,zeroblob(32),1,'published')",
        [],
    )?;
    let generation_error =
        "The replacement writer must start after every publication and destination floor";
    refusal(
        writer.remove_recipient(id, Some(issue(2, 2, 50)?)),
        generation_error,
    )?;
    f.db.execute(
        "UPDATE Destinations SET floor_gen=61,floor_head=zeroblob(32)",
        [],
    )?;
    refusal(
        writer.remove_recipient(id, Some(issue(2, 2, 61)?)),
        generation_error,
    )?;
    writer.note_seen_generation(Generation::new(66)?)?;
    let reserved = writer.reserve_publication(35)?;
    assert_eq!(reserved.generation.get(), 67);
    refusal(
        writer.remove_recipient(id, Some(issue(2, 2, 67)?)),
        generation_error,
    )?;
    writer.note_seen_generation(Generation::new(74)?)?;
    writer.note_seen_generation(Generation::new(71)?)?;
    refusal(
        writer.remove_recipient(id, Some(issue(2, 2, 74)?)),
        generation_error,
    )?;
    assert_eq!(writer.credential()?.term().get(), 1);
    assert_eq!(
        writer.remove_recipient(id, Some(issue(2, 2, 75)?))?.get(),
        2
    );
    assert_eq!(
        f.writer()?
            .credential()?
            .certificate()
            .first_generation()
            .get(),
        75
    );
    Ok(())
}

#[test]
fn interrupted_initialization_reuses_the_installed_founder() -> Result<()> {
    let dir = crate::engine::testing::temp_config()?;
    let lock = CatalogLock::try_acquire(dir.path(), "t")?;
    let catalog = SqliteCatalog::initialize(&dir.path().join("t.db"))?;
    let leftover = dir.path().join(".t.tmp.writer");
    std::fs::write(&leftover, b"incomplete write")?;
    refusal(
        catalog.initialize_format1_with(&lock, credential(1)?, 10, || {
            anyhow::bail!("stop after key file")
        }),
        "stop after key file",
    )?;
    assert!(!leftover.exists());
    let saved = KeyFile::load(&catalog.format1_key_path())?;
    let db = Connection::open(catalog.db_path())?;
    assert!(State::read(&db)?.is_none());
    assert_eq!(
        db.query_one("SELECT count(*) FROM Recipients WHERE suite=1", [], |r| r
            .get::<_, i64>(
            0
        ))?,
        0
    );
    refusal(
        catalog.initialize_format1(&lock, issue(1, 2, 1)?, 11),
        "A different format 1 key file exists",
    )?;
    catalog.initialize_format1(&lock, saved.into_current(), 12)?;
    assert_eq!(catalog.format1_writer(&lock)?.epoch()?.get(), 1);
    catalog.check()
}

#[test]
fn catalog_check_enforces_session_wraps_and_key_limits() -> Result<()> {
    let f = Fixture::new()?;
    let writer = f.writer()?;
    let mut session = writer.open_session(-1)?;
    let mut building = session.begin_pack(Vec::new())?;
    building.append(b"proof")?;
    let (_, pack) = building.finish()?;
    session.propose(&pack, &[f.dest])?;
    f.catalog.check()?;
    f.db.execute_batch(
        "CREATE TEMP TABLE saved_wraps AS SELECT * FROM SessionWraps; DELETE FROM SessionWraps",
    )?;
    assert!(
        format!(
            "{:#}",
            f.catalog.check().err().context("Damaged catalog passed")?
        )
        .contains("missing an active recipient")
    );
    f.db.execute_batch(
        "INSERT INTO SessionWraps SELECT * FROM saved_wraps; DROP TABLE saved_wraps",
    )?;
    f.db.execute_batch(
        "WITH RECURSIVE n(i) AS (VALUES(2) UNION ALL SELECT i+1 FROM n WHERE i<1024)
         INSERT INTO Keys(ident,kind,session_id)
         SELECT CAST(printf('%016d',i) AS BLOB),'pack',1 FROM n;",
    )?;
    f.catalog.check()?;
    f.db.execute(
        "INSERT INTO Keys(ident,kind,session_id) VALUES(zeroblob(16),'pack',1)",
        [],
    )?;
    assert!(
        format!(
            "{:#}",
            f.catalog.check().err().context("Damaged catalog passed")?
        )
        .contains("invalid number of pack keys")
    );
    Ok(())
}

#[test]
fn catalog_check_refuses_future_sessions_and_ineligible_wraps() -> Result<()> {
    let f = Fixture::new()?;
    let writer = f.writer()?;
    let key = Root::from_words(Words::generate()?)?.recipient_key()?;
    let id = writer.add_recipient(&key, Role::Reader, None, 0)?;
    let mut session = writer.open_session(0)?;
    let mut building = session.begin_pack(Vec::new())?;
    building.append(b"session under test")?;
    let (_, pack) = building.finish()?;
    session.propose(&pack, &[f.dest])?;
    writer.remove_recipient(id, None)?;
    f.catalog.check()?;
    for (change, undo, message) in [
        (
            "UPDATE Sessions SET term=2",
            "UPDATE Sessions SET term=1",
            "Format 1 session term or epoch is invalid",
        ),
        (
            "UPDATE Sessions SET epoch=3",
            "UPDATE Sessions SET epoch=1",
            "Format 1 session term or epoch is invalid",
        ),
        (
            "INSERT INTO SessionWraps SELECT session_id, 1, enc, wrapped FROM SessionWraps WHERE recipient_id=0",
            "DELETE FROM SessionWraps WHERE recipient_id=1",
            "Format 1 session has a wrap for an ineligible recipient",
        ),
    ] {
        f.db.execute(change, [])?;
        assert!(
            format!(
                "{:#}",
                f.catalog.check().err().context("Damaged catalog passed")?
            )
            .contains(message)
        );
        f.db.execute(undo, [])?;
        f.catalog.check()?;
    }
    f.catalog
        .save_public_key(&x25519_dalek::PublicKey::from([9; 32]))?;
    f.catalog.check()?;
    f.db.execute(
        "INSERT INTO KeyWraps SELECT key_id,recipient_id,zeroblob(32),zeroblob(61)
         FROM Keys CROSS JOIN Recipients WHERE session_id IS NOT NULL AND suite=0",
        [],
    )?;
    assert!(
        format!(
            "{:#}",
            f.catalog.check().err().context("Damaged catalog passed")?
        )
        .contains("Per-key wrap refers to format 1 state")
    );
    Ok(())
}
