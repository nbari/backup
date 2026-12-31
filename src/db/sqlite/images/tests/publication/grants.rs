use super::*;
use crate::{
    db::sqlite::format1::SessionGrant,
    format1::{hpke::Role, tree::Root},
};

const NAME: &str = "a retired native version label with private text";
const SOURCE: &[u8] = b"/a removed native source with private text";

#[derive(Clone, Copy, Debug)]
enum GrantChange {
    Activate,
    RemoveReader,
    RemoveOwner,
    Rotate,
}

fn native_writer(term: u32, first: u64) -> Result<WriterCredential> {
    let root = FounderRoot::from_words(Words::parse(SecretText::new(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art".to_owned(),
    ))?)?;
    Ok(root.issue_writer(
        Term::new(term)?,
        TermSalt::parse(&term.to_be_bytes().repeat(8))?,
        Generation::new(first)?,
    )?)
}

fn native_publish(
    p: &Publisher,
    generation: u64,
    previous: Option<&Baseline>,
) -> Result<(BuiltPair, CheckedPublication)> {
    let writer = p.f.catalog.format1_writer(&p.f.lock)?;
    let request = PublicationRequest {
        marker: &p.marker,
        writer: writer.credential()?,
        generation: Generation::new(generation)?,
        epoch: writer.epoch()?,
        previous,
        now: i64::try_from(generation)?,
        compact: false,
    };
    p.f.catalog
        .build_image_publication(&p.f.lock, &p.f.files, &p.meta(), &request)
}

fn has_old(bytes: &[u8], token: &[u8]) -> bool {
    bytes.windows(token.len()).any(|window| window == token)
}

fn inspect_all_pieces(
    p: &Publisher,
    publication: &CheckedPublication,
    ancestors: &[&CheckedPublication],
) -> Result<([bool; 2], usize)> {
    let mut found = [false; 2];
    let mut inherited = 0;
    for piece in publication
        .maps()
        .names()
        .pieces()
        .iter()
        .chain(publication.maps().content().pieces())
    {
        let holds = |candidate: &CheckedPublication| {
            candidate
                .pieces()
                .any(|object| &object.digest().hash == piece.hash().as_bytes())
        };
        let stored = if holds(publication) {
            publication
        } else {
            inherited += 1;
            ancestors
                .iter()
                .copied()
                .find(|old| holds(old))
                .context("Missing inherited piece ciphertext")?
        };
        let plain = piece_plain(stored, piece, p)?;
        found[0] |= has_old(&plain, NAME.as_bytes());
        found[1] |= has_old(&plain, SOURCE);
    }
    Ok((found, inherited))
}

#[test]
fn every_access_change_reseals_both_images_and_excludes_expired_text() -> Result<()> {
    for change in [
        GrantChange::Activate,
        GrantChange::RemoveReader,
        GrantChange::RemoveOwner,
        GrantChange::Rotate,
    ] {
        let p = Publisher::new()?;
        p.f.catalog
            .initialize_format1(&p.f.lock, native_writer(1, 1)?, 0)?;
        let writer = p.f.catalog.format1_writer(&p.f.lock)?;
        let key = Root::from_words(Words::generate()?)?.recipient_key()?;
        let role = if matches!(change, GrantChange::RemoveOwner) {
            Role::CoOwner
        } else {
            Role::Reader
        };
        let id = writer.add_recipient(&key, role, Some("remaining name"), 0)?;
        let grant = SessionGrant {
            backup: writer.credential()?.backup(),
            recipient: &key.fingerprint(),
            wraps: &[],
        };
        if matches!(change, GrantChange::RemoveReader | GrantChange::RemoveOwner) {
            writer.confirm_recipient(id, &grant)?;
        }
        let version = p.f.version()?;
        p.f.entry(1, b"unchanged file", version, 0)?;
        p.f.db.execute("UPDATE Versions SET label=?1", [NAME])?;
        p.f.db.execute(
            "INSERT INTO Sources(kind,path,explicit,profile) VALUES('dir',?1,1,1)",
            [SOURCE],
        )?;
        let (_, old) = native_publish(&p, 1, None)?;
        p.f.db
            .execute_batch("UPDATE Versions SET label='current label'; DELETE FROM Sources;")?;
        let (unchanged_pair, control) = native_publish(&p, 2, Some(old.baseline()))?;
        assert!(!unchanged_pair.names.rebuilt && !unchanged_pair.content.rebuilt);
        assert_eq!(inspect_all_pieces(&p, &control, &[&old])?.0, [true; 2]);

        match change {
            GrantChange::Activate => writer.confirm_recipient(id, &grant)?,
            GrantChange::Rotate => {
                writer.rotate_epoch()?;
            }
            GrantChange::RemoveReader => {
                writer.remove_recipient(id, None)?;
            }
            GrantChange::RemoveOwner => {
                writer.remove_recipient(id, Some(native_writer(2, 3)?))?;
            }
        }
        if matches!(change, GrantChange::Activate) {
            // A local-only build must invalidate the older baseline too.
            p.f.catalog
                .build_images(&p.f.lock, &p.f.files, &p.meta(), 3, false)?;
        }
        let (_, next) = native_publish(&p, 3, Some(control.baseline()))?;
        assert_eq!(
            inspect_all_pieces(&p, &next, &[&old, &control])?,
            ([false; 2], 0),
            "{change:?} carried private bytes or prior piece keys"
        );
        let prior = control.baseline().export()?.data().rebuild_id;
        assert_ne!(
            prior,
            next.baseline().export()?.data().rebuild_id,
            "{change:?}"
        );
        let (_, continued) = native_publish(&p, 4, Some(next.baseline()))?;
        let (contains, inherited) = inspect_all_pieces(&p, &continued, &[&old, &control, &next])?;
        assert_eq!(contains, [false; 2], "{change:?}");
        assert!(
            inherited > 0,
            "Normal append should reuse post-change pieces"
        );
    }
    Ok(())
}

#[test]
fn the_image_uses_the_committed_pack_session_and_wrap() -> Result<()> {
    let p = Publisher::new()?;
    p.f.catalog
        .initialize_format1(&p.f.lock, native_writer(1, 1)?, -19)?;
    p.f.db.execute(
        "INSERT INTO Destinations(kind,target,ident) VALUES('filesystem','/native',?1)",
        [p.marker.destination().as_bytes()],
    )?;
    let writer = p.f.catalog.format1_writer(&p.f.lock)?;
    let session = writer.session_sealer(&p.f.lock, 53)?;
    let mut building = session.begin_pack(Vec::new())?;
    building.append(b"native chunk")?;
    let (_, pack) = building.finish()?;
    let intent = session.propose(&pack, &[1])?.remove(0);
    p.f.catalog
        .record_pack_copy(pack.hash(), 1, intent.attempt)?;
    p.f.db.execute_batch(
        "INSERT INTO Contents(form,size,chunks,profile,chunk_id) VALUES(1,12,1,1,1);",
    )?;
    let version = p.f.version()?;
    let entry = p.f.entry(1, b"native file", version, 0)?;
    p.f.db.execute(
        "UPDATE Entries SET size=12,content_id=2 WHERE entry_id=?1",
        [entry],
    )?;
    let (pair, _) = native_publish(&p, 1, None)?;
    let content = Connection::open(&pair.content.path)?;
    let (ident, created, term, epoch) = content.query_one(
        "SELECT ident,created_at,term,epoch FROM Sessions",
        [],
        |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
            ))
        },
    )?;
    assert_eq!(
        (ident.as_slice(), created, term, epoch),
        (session.ident().as_bytes(), 53, 1, 1)
    );
    for sql in [
        "SELECT enc,wrapped FROM SessionWraps WHERE recipient_id=0",
        "SELECT ident,session_id FROM Keys",
    ] {
        let match_bytes = |db: &Connection| {
            db.query_one(sql, [], |r| {
                Ok((
                    r.get::<_, rusqlite::types::Value>(0)?,
                    r.get::<_, rusqlite::types::Value>(1)?,
                ))
            })
        };
        assert_eq!(match_bytes(&content)?, match_bytes(&p.f.db)?);
    }
    let stale = PublicationRequest {
        marker: &p.marker,
        writer: writer.credential()?,
        generation: Generation::new(2)?,
        epoch: Epoch::new(1)?,
        previous: None,
        now: 2,
        compact: false,
    };
    writer.rotate_epoch()?;
    let result =
        p.f.catalog
            .build_image_publication(&p.f.lock, &p.f.files, &p.meta(), &stale);
    assert!(
        result
            .err()
            .context("Unexpected stale publication")?
            .to_string()
            .contains("current term and epoch")
    );
    Ok(())
}

fn checked_head(
    p: &Publisher,
    writer: &WriterCredential,
    publication: &CheckedPublication,
) -> Result<(
    crate::format1::head::SealedHead,
    crate::format1::text::CatalogCode,
)> {
    use crate::format1::{
        head::{HeadDraft, Publication},
        text::CatalogCode,
    };
    let binding = publication.manifest().binding();
    let names = publication.maps().names();
    let commitment = writer.browse_credential(binding.epoch)?.commit(
        binding.generation,
        &names.digest(),
        &names.content_digest(),
    )?;
    let head = HeadDraft::new(
        writer,
        &p.marker,
        publication.manifest(),
        Publication {
            version: 1,
            commitment,
            parent: None,
        },
    )?
    .sign()?;
    Ok((
        head,
        CatalogCode::new(binding.generation, commitment.as_bytes())?,
    ))
}

#[test]
fn a_confirmed_reader_opens_only_manifests_from_their_grant_onwards() -> Result<()> {
    use crate::format1::{
        head::{Authority, Operation, SelectedHead, inspect},
        hpke::{Member, ReaderCredential},
        manifest::Manifest,
    };
    let p = Publisher::new()?;
    p.f.catalog
        .initialize_format1(&p.f.lock, native_writer(1, 1)?, 0)?;
    let writer = p.f.catalog.format1_writer(&p.f.lock)?;
    let reader = Root::from_words(Words::generate()?)?;
    let recipient = reader.recipient_key()?;
    let id = writer.add_recipient(&recipient, Role::Reader, None, 0)?;
    let version = p.f.version()?;
    p.f.entry(1, b"file", version, 0)?;
    p.f.db.execute("UPDATE Versions SET label=?1", [NAME])?;
    let (_, first) = native_publish(&p, 1, None)?;
    p.f.db.execute("UPDATE Versions SET label='current'", [])?;
    let (_, second) = native_publish(&p, 2, Some(first.baseline()))?;
    writer.confirm_recipient(
        id,
        &SessionGrant {
            backup: writer.credential()?.backup(),
            recipient: &recipient.fingerprint(),
            wraps: &[],
        },
    )?;
    let (_, next) = native_publish(&p, 3, Some(second.baseline()))?;
    let open = |mut publication: CheckedPublication, granted: Option<&ReaderCredential>| {
        let (head, code) = checked_head(&p, writer.credential()?, &publication)?;
        let admitted = inspect(
            head.as_bytes(),
            &head.name().to_string(),
            &p.marker,
            Authority::Public,
            Operation::Strict,
        )
        .admission?
        .require_clean()?;
        let selected = SelectedHead::select_by_exact_code(admitted, &code)?;
        let mut wire = Vec::new();
        publication.encode_manifest(&mut wire)?;
        let manifest = Manifest::parse(&wire, &selected)?;
        if let Some(granted) = granted {
            assert!(manifest.open_member(&p.marker, &reader).is_err());
            // The new slot itself must give no key that can read this old object.
            assert!(
                manifest.open_as_reader(granted, &p.f.files).is_err(),
                "The new credential opened generation {}",
                code.generation.get()
            );
            manifest.open_as_writer(writer.credential()?, &p.f.files)?;
            Ok(None)
        } else {
            let Member::Reader(granted) = manifest.open_member(&p.marker, &reader)? else {
                anyhow::bail!("Expected a reader slot");
            };
            let opened = manifest.open_as_reader(&granted, &p.f.files)?;
            assert!(opened.names().same_map(publication.maps().names()));
            assert!(opened.content().same_map(publication.maps().content()));
            Ok::<_, anyhow::Error>(Some(granted))
        }
    };
    let granted = open(next, None)?.context("Missing reader credential")?;
    for old in [first, second] {
        open(old, Some(&granted))?;
    }
    Ok(())
}

#[test]
fn a_rolled_back_catalog_cannot_use_the_second_writer_for_publication() -> Result<()> {
    let old = Publisher::new()?;
    let current = Publisher::new()?;
    let key = Root::from_words(Words::generate()?)?.recipient_key()?;
    let mut removed = 0;
    for p in [&old, &current] {
        p.f.catalog
            .initialize_format1(&p.f.lock, native_writer(1, 1)?, 0)?;
        let writer = p.f.catalog.format1_writer(&p.f.lock)?;
        removed = writer.add_recipient(&key, Role::CoOwner, None, 0)?;
        writer.confirm_recipient(
            removed,
            &SessionGrant {
                backup: writer.credential()?.backup(),
                recipient: &key.fingerprint(),
                wraps: &[],
            },
        )?;
    }
    let writer = current.f.catalog.format1_writer(&current.f.lock)?;
    writer.remove_recipient(removed, Some(native_writer(2, 2)?))?;
    fs::copy(
        current.f.catalog.format1_key_path(),
        old.f.catalog.format1_key_path(),
    )?;
    let writer = old.f.catalog.format1_writer(&old.f.lock)?;
    let sentence = "Ask the founder to recover the backup before writing.";
    assert_eq!(
        writer
            .session_sealer(&old.f.lock, 10)
            .err()
            .context("Old term opened a session")?
            .to_string(),
        sentence
    );
    assert_eq!(
        writer
            .credential()
            .err()
            .context("Old writer released its credential")?
            .to_string(),
        sentence
    );
    let earlier = native_writer(1, 1)?;
    let request = PublicationRequest {
        marker: &old.marker,
        writer: &earlier,
        generation: Generation::new(2)?,
        epoch: Epoch::new(2)?,
        previous: None,
        now: 2,
        compact: false,
    };
    assert_eq!(
        old.f
            .catalog
            .build_image_publication(&old.f.lock, &old.f.files, &old.meta(), &request)
            .err()
            .context("Old term built a publication")?
            .to_string(),
        sentence
    );
    assert!(!old.f.files.join("names.db").exists());
    Ok(())
}
