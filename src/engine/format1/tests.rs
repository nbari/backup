mod resume;
mod review;

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};

use anyhow::{Context as _, Result, ensure};
use rusqlite::{Connection, OptionalExtension as _, params};

use super::*;
use crate::{
    db::sqlite::{SqliteCatalog, images::Metadata},
    engine::{lock::CatalogLock, testing::TempRoot},
    format1::{
        head::Operation,
        hpke::Role,
        text::SecretText,
        tree::{FounderRoot, Generation, Root, Term, TermSalt},
        words::Words,
    },
    storage::{
        BlobStore as _, DestinationKind, Namespace, ObjectKey, Store, s3::mock, spool::Spooled,
    },
    utils::format::escaped_path,
};

const PROFILE: [(i64, [u8; 12]); 1] = [(1, [0, 4, 0, 0, 0, 16, 0, 0, 0, 64, 0, 0])];
const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

fn founder() -> Result<FounderRoot> {
    Ok(FounderRoot::from_words(Words::parse(SecretText::new(
        WORDS.to_owned(),
    ))?)?)
}

struct Fixture {
    _temp: TempRoot,
    base: PathBuf,
    catalog: SqliteCatalog,
    db: Connection,
}

impl Fixture {
    fn new() -> Result<Self> {
        let temp = TempRoot::new()?;
        let base = temp.path().to_path_buf();
        fs::create_dir(base.join("images"))?;
        let lock = CatalogLock::try_acquire(&base, "working")?;
        let path = base.join("working.db");
        let catalog = SqliteCatalog::initialize(&path)?;
        let credential = founder()?.issue_writer(
            Term::new(1)?,
            TermSalt::parse(&[89; 32])?,
            Generation::new(1)?,
        )?;
        catalog.initialize_format1(&lock, credential, 1)?;
        let db = Connection::open(path)?;
        db.execute_batch(
            "PRAGMA foreign_keys=ON;
             INSERT INTO Paths(path) VALUES (x'2f64617461');
             INSERT INTO Contents(form,size,chunks,profile) VALUES (0,0,0,1);",
        )?;
        Ok(Self {
            _temp: temp,
            base,
            catalog,
            db,
        })
    }

    fn configure(&self, kind: DestinationKind, target: &str) -> Result<i64> {
        let id: i64 = self.db.query_one(
            "INSERT INTO Destinations(kind,target,ident) VALUES(?1,?2,randomblob(16)) RETURNING dest_id",
            params![kind.tag(), target], |row| row.get(0),
        )?;
        if kind == DestinationKind::Filesystem {
            fs::create_dir_all(
                Path::new(target).join(founder()?.identity()?.backup().namespace()),
            )?;
        }
        Ok(id)
    }

    fn disk(&self, name: &str) -> Result<(i64, PathBuf)> {
        let path = self.base.join(name);
        Ok((
            self.configure(DestinationKind::Filesystem, &escaped_path(&path))?,
            path,
        ))
    }

    fn version(&self, version: i64) -> Result<()> {
        self.db.execute(
            "INSERT INTO Versions(version_id,started_at,scanned_at,completed_at,system,created_gen,needs_gen)
             VALUES(?1,1,2,3,'linux',?1,?1)",
            [version],
        )?;
        Ok(())
    }

    fn initial_files(&mut self, count: u32) -> Result<()> {
        self.version(1)?;
        let tx = self.db.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO Entries(path_id,name,kind,content_id,size,first_version,mode,uid,gid,
                  mtime_sec,mtime_nsec,state) VALUES(1,?1,'file',1,0,1,420,1,2,0,0,0)",
            )?;
            for number in 0..count {
                let name = blake3::hash(&number.to_be_bytes()).to_hex();
                stmt.execute([name.as_bytes()])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn append(&self, version: i64) -> Result<()> {
        self.version(version)?;
        self.db.execute(
            "INSERT INTO Entries(path_id,name,kind,content_id,size,first_version,mode,uid,gid,
               mtime_sec,mtime_nsec,state) VALUES(1,?1,'file',1,0,?2,420,1,2,0,0,0)",
            params![format!("extra-{version}").as_bytes(), version],
        )?;
        Ok(())
    }

    async fn provision(&self, id: i64) -> Result<()> {
        let identity = founder()?.identity()?;
        let meta = metadata(identity.backup().as_bytes().try_into()?);
        Box::pin(request(&self.catalog, &self.base, &meta)?.provision(id)).await
    }

    async fn publish(&self) -> Result<Vec<(i64, PublicationStatus)>> {
        Box::pin(publish_at(&self.catalog, &self.base)).await
    }

    fn floor(&self, id: i64) -> Result<i64> {
        Ok(self.db.query_one(
            "SELECT floor_gen FROM Destinations WHERE dest_id=?",
            [id],
            |row| row.get(0),
        )?)
    }

    fn baseline(&self, id: i64) -> Result<PathBuf> {
        let name: String = self.db.query_one(
            "SELECT stage FROM Format1PublicationHeads WHERE dest_id=?1 AND state='acknowledged' AND stage IS NOT NULL",
            [id], |row| row.get(0),
        )?;
        Ok(super::stage::directory(self.catalog.db_path())?
            .join(name)
            .join("baseline"))
    }
}

fn metadata(backup_id: &[u8; 32]) -> Metadata<'_> {
    Metadata {
        backup_id,
        created_at: 1,
        minimum_release: "0.6.0",
        profiles: &PROFILE,
    }
}

fn request<'a>(
    catalog: &'a SqliteCatalog,
    base: &Path,
    meta: &'a Metadata<'a>,
) -> Result<Publish<'a>> {
    // Tests use the same private image path across process opens.
    let images = base.join("images");
    ensure!(images.is_dir(), "Missing image directory");
    Ok(Publish {
        catalog,
        lock: Arc::new(CatalogLock::try_acquire(base, "working")?),
        images,
        metadata: meta,
        now: 10,
        compact: false,
    })
}

async fn publish_at(catalog: &SqliteCatalog, base: &Path) -> Result<Vec<(i64, PublicationStatus)>> {
    let identity = founder()?.identity()?;
    let meta = metadata(identity.backup().as_bytes().try_into()?);
    Ok(Box::pin(request(catalog, base, &meta)?.run())
        .await?
        .destinations)
}

fn acknowledged(report: &[(i64, PublicationStatus)], id: i64) -> Result<(u64, u64)> {
    match report.iter().find(|(dest, _)| *dest == id) {
        Some((_, PublicationStatus::Acknowledged { generation, bytes })) => {
            Ok((generation.get(), *bytes))
        }
        _ => anyhow::bail!("Missing acknowledgement for {id}: {report:?}"),
    }
}

async fn read_rows(
    fixture: &Fixture,
    kind: DestinationKind,
    target: &str,
    version: i64,
    count: usize,
) -> Result<()> {
    let root = founder()?;
    let destination = Box::pin(Destination::from_words(kind, target, &root)).await?;
    let credential = ReadCredential::Founder(&root);
    let head = destination
        .newest(credential.authority(), Operation::ReadOnly)
        .await?
        .context("Missing head")?;
    let opened = destination
        .open_catalog(&head, credential, &fixture.base)
        .await?;
    assert!(opened.signature_warning.is_none());
    let CatalogImages::Both(pair) = opened.images else {
        anyhow::bail!("The founding words did not open content");
    };
    if matches!(
        pair.content(2)?,
        Some(crate::format1::image::Content::Single { .. })
    ) {
        Box::pin(open_pack(fixture, &destination, &root, &pair)).await?;
    }
    let names = pair.names();
    let mut rows = names.entries(version)?;
    let entries = rows.rows().collect::<std::result::Result<Vec<_>, _>>()?;
    assert_eq!(entries.len(), count);
    let mut expected = fixture
        .db
        .prepare("SELECT name FROM Entries WHERE first_version<=? ORDER BY name")?;
    let expected = expected
        .query_map([version], |row| row.get::<_, Vec<u8>>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut actual = entries
        .iter()
        .map(|row| row.name.as_encoded_bytes())
        .collect::<Vec<_>>();
    actual.sort_unstable();
    assert_eq!(actual, expected);
    let mut versions = names.versions()?;
    assert_eq!(
        versions
            .rows()
            .collect::<std::result::Result<Vec<_>, _>>()?
            .len(),
        usize::try_from(version)?
    );
    let lock = CatalogLock::try_acquire(&fixture.base, "working")?;
    let writer = fixture.catalog.format1_writer(&lock)?;
    let browse = writer.credential()?.browse_credential(writer.epoch()?)?;
    let authority = ReadCredential::Browse(&browse);
    let head = destination
        .newest(authority.authority(), Operation::ReadOnly)
        .await?
        .context("Missing browse head")?;
    assert!(matches!(
        destination
            .open_catalog(&head, authority, &fixture.base)
            .await?
            .images,
        CatalogImages::Names(_)
    ));
    Ok(())
}

#[tokio::test]
async fn publishes_to_disk_and_bucket_and_reopens_from_words() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (local, disk) = fixture.disk("disk")?;
    let target = format!("s3://mock/bucket/f1-{:016x}", rand::random::<u64>());
    let remote = fixture.configure(DestinationKind::S3, &target)?;
    fixture.initial_files(24)?;
    fixture.provision(local).await?;
    fixture.provision(remote).await?;
    add_pack(&fixture, 1).await?;
    let report = fixture.publish().await?;
    assert_eq!(acknowledged(&report, local)?.0, 1);
    assert_eq!(acknowledged(&report, remote)?.0, 1);
    Box::pin(read_rows(
        &fixture,
        DestinationKind::Filesystem,
        &escaped_path(&disk),
        1,
        25,
    ))
    .await?;
    Box::pin(read_rows(&fixture, DestinationKind::S3, &target, 1, 25)).await?;
    fixture.append(2)?;
    let report = fixture.publish().await?;
    assert_eq!(acknowledged(&report, local)?.0, 2);
    assert_eq!(acknowledged(&report, remote)?.0, 2);
    Box::pin(read_rows(&fixture, DestinationKind::S3, &target, 2, 26)).await
}

#[tokio::test]
async fn publish_process() -> Result<()> {
    let Some(base) = std::env::var_os("BACKUP_TEST_FORMAT1_PUBLISH") else {
        return Ok(());
    };
    let base = Path::new(&base);
    let catalog = SqliteCatalog::open(&base.join("working.db"))?;
    let report = Box::pin(publish_at(&catalog, base)).await?;
    let (generation, bytes) = acknowledged(&report, 1)?;
    fs::write(base.join("receipt"), format!("{generation}\n{bytes}\n"))?;
    Ok(())
}

fn child(base: &Path) -> Result<(u64, u64)> {
    let output = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "engine::format1::tests::publish_process",
            "--nocapture",
        ])
        .env("BACKUP_TEST_FORMAT1_PUBLISH", base)
        .output()?;
    ensure!(
        output.status.success(),
        "Child failed: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let receipt = fs::read_to_string(base.join("receipt"))?;
    let (generation, bytes) = receipt
        .trim_end()
        .split_once('\n')
        .context("Invalid publication receipt")?;
    Ok((generation.parse()?, bytes.parse()?))
}

#[tokio::test]
async fn baseline_survives_processes_and_damage_forces_a_fresh_seal() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (id, disk) = fixture.disk("disk")?;
    fixture.initial_files(10_000)?;
    fixture.provision(id).await?;
    let (generation, first) = child(&fixture.base)?;
    assert_eq!(generation, 1);
    let older = zeroize::Zeroizing::new(fs::read(fixture.baseline(id)?)?);
    let namespace = disk.join(founder()?.identity()?.backup().namespace());
    let before = archive_bytes(&namespace)?;
    fixture.version(2)?;
    add_pack(&fixture, 2).await?;
    let (generation, second) = child(&fixture.base)?;
    let written = archive_bytes(&namespace)? - before;
    eprintln!(
        "Format 1 bytes for 10,000 files and one new packed file: {first}, {written} ({second} catalog bytes)"
    );
    assert_eq!(generation, 2);
    assert!(
        written < 100_000 && first > 100_000,
        "{first} then {written}"
    );
    Box::pin(read_rows(
        &fixture,
        DestinationKind::Filesystem,
        &escaped_path(&disk),
        2,
        10_001,
    ))
    .await?;
    for (version, damage) in [
        (3, Some(older.as_slice())),
        (4, Some(&b"damaged"[..])),
        (5, None),
    ] {
        let baseline = fixture.baseline(id)?;
        match damage {
            Some(data) => fs::write(baseline, data)?,
            None => fs::remove_file(baseline)?,
        }
        fixture.append(version)?;
        let (generation, bytes) = child(&fixture.base)?;
        assert_eq!(generation, u64::try_from(version)?);
        assert!(bytes > 100_000, "Fresh publication sent {bytes} bytes");
    }
    Ok(())
}

#[tokio::test]
async fn behind_destination_reuses_only_its_own_acknowledgement_and_keeps_removals() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (first, _) = fixture.disk("first")?;
    let (second, disk) = fixture.disk("second")?;
    fixture.initial_files(1200)?;
    fixture.provision(first).await?;
    fixture.provision(second).await?;
    let member = Root::from_words(Words::generate()?)?;
    let key = member.recipient_key()?;
    let recipient = {
        let lock = CatalogLock::try_acquire(&fixture.base, "working")?;
        let writer = fixture.catalog.format1_writer(&lock)?;
        let recipient = writer.add_recipient(&key, Role::Reader, Some("reader"), 1)?;
        writer.confirm_recipient(
            recipient,
            &crate::db::sqlite::format1::SessionGrant {
                backup: writer.credential()?.backup(),
                recipient: &key.fingerprint(),
                wraps: &[],
            },
        )?;
        recipient
    };
    let report = fixture.publish().await?;
    assert_eq!(acknowledged(&report, first)?.0, 1);
    assert_eq!(acknowledged(&report, second)?.0, 1);
    assert!(matches!(
        member_catalog(&member, &disk, &fixture.base).await?.images,
        CatalogImages::Both(_)
    ));
    let away = fixture.base.join("away");
    fs::rename(&disk, &away)?;
    fixture.append(2)?;
    let report = fixture.publish().await?;
    assert_eq!(acknowledged(&report, first)?.0, 2);
    assert!(
        report
            .iter()
            .any(|(id, status)| *id == second && matches!(status, PublicationStatus::Away))
    );
    assert_eq!(fixture.floor(second)?, 1);
    fs::rename(&away, &disk)?;
    fixture.append(3)?;
    let report = fixture.publish().await?;
    assert_eq!(acknowledged(&report, first)?.0, 3);
    let (generation, sent) = acknowledged(&report, second)?;
    assert_eq!(generation, 3);
    assert!(sent < 80_000, "The returned destination sent {sent} bytes");
    Box::pin(read_rows(
        &fixture,
        DestinationKind::Filesystem,
        &escaped_path(&disk),
        3,
        1202,
    ))
    .await?;
    fs::rename(&disk, &away)?;
    {
        let lock = CatalogLock::try_acquire(&fixture.base, "working")?;
        let writer = fixture.catalog.format1_writer(&lock)?;
        writer.remove_recipient(recipient, None)?;
    }
    assert_eq!(acknowledged(&fixture.publish().await?, first)?.0, 4);
    let state = || {
        fixture
            .db
            .query_row(
                "SELECT state FROM Recipients WHERE recipient_id=?",
                [recipient],
                |r| r.get::<_, String>(0),
            )
            .optional()
    };
    assert_eq!(state()?.as_deref(), Some("removing"));
    fs::rename(&away, &disk)?;
    let report = fixture.publish().await?;
    assert_eq!(acknowledged(&report, second)?.0, 5);
    assert!(state()?.is_none());
    let refused = member_catalog(&member, &disk, &fixture.base)
        .await
        .err()
        .context("Revoked member opened the newest catalog")?;
    assert!(refused.to_string().contains("slot"), "{refused:#}");
    let lock = CatalogLock::try_acquire(&fixture.base, "working")?;
    fixture
        .catalog
        .format1_writer(&lock)?
        .add_recipient(&key, Role::Reader, None, 12)?;
    Ok(())
}

async fn member_catalog(member: &Root, disk: &Path, scratch: &Path) -> Result<OpenCatalog> {
    let credential = ReadCredential::Member(member);
    let backup = *founder()?.identity()?.backup();
    let destination = Box::pin(Destination::open(
        DestinationKind::Filesystem,
        &escaped_path(disk),
        &backup,
    ))
    .await?;
    let head = destination
        .newest(credential.authority(), Operation::ReadOnly)
        .await?
        .context("Missing member head")?;
    destination.open_catalog(&head, credential, scratch).await
}

#[tokio::test]
async fn lost_answer_is_confirmed_later_without_replacing_the_newer_catalog_parent() -> Result<()> {
    use std::sync::atomic::{AtomicU8, Ordering};

    let mut fixture = Fixture::new()?;
    let (disk, _) = fixture.disk("disk")?;
    let prefix = format!("f1-{:016x}", rand::random::<u64>());
    let target = format!("s3://mock/bucket/{prefix}");
    let remote = fixture.configure(DestinationKind::S3, &target)?;
    fixture.initial_files(10)?;
    fixture.provision(disk).await?;
    fixture.provision(remote).await?;
    assert_eq!(acknowledged(&fixture.publish().await?, remote)?.0, 1);
    let mode = Arc::new(AtomicU8::new(1));
    mock::shared().0.add_hook({
        let mode = Arc::clone(&mode);
        move |request, state| {
            if !request.key.starts_with(&prefix) {
                return None;
            }
            let unavailable = || Some(mock::Answer::Reply(mock::Reply::error(403, "AccessDenied")));
            match mode.load(Ordering::Relaxed) {
                1 if request.method == "PUT" && request.key.ends_with("/00000000000000000002") => {
                    assert_eq!(state.answer(request).status, 200);
                    unavailable()
                }
                2 if request.key.ends_with("/destination") => unavailable(),
                _ => None,
            }
        }
    });
    fixture.append(2)?;
    let report = fixture.publish().await?;
    assert_eq!(acknowledged(&report, disk)?.0, 2);
    assert!(
        report
            .iter()
            .any(|(id, status)| *id == remote && matches!(status, PublicationStatus::Pending(_)))
    );
    assert_eq!(fixture.floor(remote)?, 1);

    mode.store(2, Ordering::Relaxed);
    fixture.append(3)?;
    assert_eq!(acknowledged(&fixture.publish().await?, disk)?.0, 3);
    assert_eq!(fixture.floor(remote)?, 1);

    mode.store(0, Ordering::Relaxed);
    let report = fixture.publish().await?;
    assert_eq!(acknowledged(&report, remote)?.0, 4);
    assert_eq!(acknowledged(&report, disk)?.0, 4);
    assert_eq!(fixture.floor(remote)?, 4);
    let (late, parent): (bool, bool) = fixture.db.query_one(
        "SELECT (SELECT acknowledged FROM Format1Publications WHERE gen=2),
                p.parent=(SELECT image_commitment FROM Format1Publications WHERE gen=3)
         FROM Format1Publications p WHERE gen=4",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert!(
        (late && parent),
        "The late non-root belongs in history, below the newest parent"
    );
    Box::pin(read_rows(&fixture, DestinationKind::S3, &target, 3, 12)).await?;
    Ok(())
}

#[tokio::test]
async fn immutable_conflict_leaves_the_object_and_skips_its_generation() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let prefix = format!("f1-{:016x}", rand::random::<u64>());
    let target = format!("s3://mock/bucket/{prefix}");
    let id = fixture.configure(DestinationKind::S3, &target)?;
    fixture.initial_files(12)?;
    fixture.provision(id).await?;
    let key_prefix = prefix.clone();
    mock::shared().0.add_hook(move |request, state| {
        if request.key.starts_with(&prefix)
            && request.method == "PUT"
            && request.key.ends_with("/00000000000000000001")
        {
            state
                .objects
                .entry(request.key.clone())
                .or_insert_with(|| b"foreign bytes".to_vec());
        }
        None
    });
    let report = fixture.publish().await?;
    assert_eq!(acknowledged(&report, id)?.0, 2);
    assert_eq!(fixture.floor(id)?, 2);
    assert!(mock::shared().0.state().objects.iter().any(|(key, wire)| {
        key.starts_with(&key_prefix)
            && key.ends_with("/00000000000000000001")
            && wire == b"foreign bytes"
    }));
    Box::pin(read_rows(&fixture, DestinationKind::S3, &target, 1, 12)).await
}

#[tokio::test]
async fn writer_refuses_a_rolled_back_head_and_a_replaced_marker() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (id, path) = fixture.disk("disk")?;
    fixture.initial_files(12)?;
    fixture.provision(id).await?;
    assert_eq!(acknowledged(&fixture.publish().await?, id)?.0, 1);
    fixture.append(2)?;
    assert_eq!(acknowledged(&fixture.publish().await?, id)?.0, 2);

    let root = founder()?;
    let backup = *root.identity()?.backup();
    let store = Store::open(
        DestinationKind::Filesystem,
        &escaped_path(&path),
        &Namespace::format1(&backup),
    )?
    .context("Missing store")?;
    let dest =
        Destination::from_words(DestinationKind::Filesystem, &escaped_path(&path), &root).await?;
    let head = dest
        .newest(
            ReadCredential::Founder(&root).authority(),
            Operation::ReadOnly,
        )
        .await?
        .context("Missing head")?;
    store
        .delete(&ObjectKey::Format1Head(
            crate::format1::object_name::HeadName::parse(head.name())?.into(),
        ))
        .await?;
    let report = fixture.publish().await?;
    assert!(
        matches!(report.as_slice(), [(_, PublicationStatus::Refused(reason))] if reason.contains("floor")),
        "{report:?}"
    );
    assert_eq!(fixture.floor(id)?, 2);

    store.delete(&ObjectKey::Format1Marker).await?;
    let marker = crate::format1::marker::Marker::new(
        crate::format1::tree::DestinationId::parse(&[1; 16])?,
        root.identity()?,
    );
    store
        .create_spooled(
            &ObjectKey::Format1Marker,
            &Spooled::of(marker.encode().to_vec()),
        )
        .await?;
    let report = fixture.publish().await?;
    assert!(
        matches!(report.as_slice(), [(_, PublicationStatus::Refused(reason))] if reason.contains("marker changed")),
        "{report:?}"
    );
    assert_eq!(fixture.floor(id)?, 2);
    Ok(())
}

fn archive_bytes(path: &Path) -> Result<u64> {
    let mut bytes = 0;
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let metadata = entry.metadata()?;
        if metadata.is_dir() {
            bytes += archive_bytes(&entry.path())?;
        } else if metadata.is_file() {
            bytes += metadata.len();
        }
    }
    Ok(bytes)
}

const PACK_CONTENT: &[u8] = b"format 1 source bytes in a checked pack";

async fn add_pack(fixture: &Fixture, version: i64) -> Result<()> {
    let lock = Arc::new(CatalogLock::try_acquire(&fixture.base, "working")?);
    let writer = fixture.catalog.format1_writer(&lock)?;
    let namespace = Namespace::format1(writer.credential()?.backup());
    let session = writer.session_sealer(&lock, 4)?;
    let mut building = session.begin_pack(Vec::new())?;
    building.append(PACK_CONTENT)?;
    let (wire, pack) = building.finish()?;
    let blob = Spooled::of(wire);
    let destinations = fixture.catalog.destinations()?;
    let ids = destinations
        .iter()
        .map(|destination| destination.id)
        .collect::<Vec<_>>();
    for (destination, intent) in destinations.iter().zip(session.propose(&pack, &ids)?) {
        assert_eq!(destination.id, intent.dest_id);
        let store = Store::open(destination.kind, &destination.target, &namespace)?
            .context("Missing pack destination")?
            .holding(lock.clone());
        store
            .create_spooled(&ObjectKey::Pack(pack.hash(), intent.len), &blob)
            .await?;
        fixture
            .catalog
            .record_pack_copy(pack.hash(), destination.id, intent.attempt)?;
    }
    fixture.db.execute(
        "INSERT INTO Contents(form,chunk_id,size,chunks,profile) SELECT 1,chunk_id,size,1,1 FROM Chunks",
        [],
    )?;
    fixture.db.execute(
        "INSERT INTO Entries(path_id,name,kind,content_id,size,first_version,mode,uid,gid,mtime_sec,mtime_nsec,state)
         VALUES(1,x'7061636b6564','file',2,?1,?2,420,1,2,0,0,0)",
        params![i64::try_from(PACK_CONTENT.len())?, version],
    )?;
    Ok(())
}

async fn open_pack(
    fixture: &Fixture,
    destination: &Destination,
    root: &FounderRoot,
    pair: &crate::format1::image::ImagePair,
) -> Result<()> {
    use crate::format1::{
        chunk::Encoding,
        hpke::SessionWrap,
        pack::{PackDigest, PackExtent},
        tree::{Codec, KeyIdent, SessionIdent},
    };
    let chunk = pair.chunks(2)?.rows().next().context("Missing chunk")??;
    let location = pair
        .locations(chunk.id)?
        .rows()
        .next()
        .context("Missing pack location")??;
    let rows = pair.checked_rows();
    let (enc, wrapped): (Vec<u8>, Vec<u8>) = rows.query_one(
        "SELECT enc,wrapped FROM c.SessionWraps WHERE session_id=? AND recipient_id=0",
        [location.session_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let session = root.backup_keys()?.open_session(
        root.as_recipient(),
        &SessionIdent::parse(&location.session_ident)?,
        &SessionWrap::parse(&[enc, wrapped].concat())?,
    )?;
    let body: i64 = fixture.db.query_one(
        "SELECT body_len FROM Packs WHERE pack_id=?",
        [location.pack_id],
        |row| row.get(0),
    )?;
    let digest = PackDigest {
        extent: PackExtent::new(u64::try_from(body)?, location.pack_len)?,
        hash: blake3::Hash::from_bytes(location.pack_hash),
    };
    let key = ObjectKey::Pack(
        crate::storage::PackHash::from_bytes(location.pack_hash),
        location.pack_len,
    );
    let wire = destination
        .store
        .get_whole_into(&key, location.pack_len, Vec::new())
        .await?;
    digest.verify(wire.as_slice())?;
    let mut corrupt = wire.clone();
    *corrupt.last_mut().context("Empty pack")? ^= 1;
    assert!(digest.verify(corrupt.as_slice()).is_err());
    let encoding = Encoding {
        id: blake3::Hash::from_bytes(chunk.hash),
        sequence: location.sequence,
        codec: Codec::try_from(location.codec)?,
        plain_len: usize::try_from(chunk.size)?,
        sealed_len: usize::try_from(location.encoding_len)?,
        hash: blake3::Hash::from_bytes(location.encoding_hash),
    };
    let start = usize::try_from(location.offset)?;
    let sealed = wire
        .get(start..start + encoding.sealed_len)
        .context("Missing encoding")?;
    let bytes = encoding.open(
        sealed,
        &session.pack_key(&KeyIdent::parse(&location.key_ident)?)?,
        &root.backup_keys()?.chunk_id_key()?,
    )?;
    assert_eq!(bytes.as_slice(), PACK_CONTENT);
    Ok(())
}

fn stop_at(fixture: &Fixture, stop: &str) -> Result<()> {
    let stopped = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "engine::format1::tests::publish_process",
            "--nocapture",
        ])
        .env("BACKUP_TEST_FORMAT1_PUBLISH", &fixture.base)
        .env("BACKUP_TEST_FORMAT1_STOP_AT", stop)
        .output()?;
    assert_eq!(
        stopped.status.code(),
        Some(73),
        "{stop}: {}",
        String::from_utf8_lossy(&stopped.stderr)
    );
    Ok(())
}

#[tokio::test]
async fn a_stopped_publication_reuses_its_intent_or_skips_the_unused_generation() -> Result<()> {
    for stop in [
        "reservation",
        "staging",
        "intents",
        "pieces",
        "manifest",
        "head",
        "acknowledgement",
    ] {
        let mut fixture = Fixture::new()?;
        let (id, path) = fixture.disk("disk")?;
        fixture.initial_files(2)?;
        fixture.provision(id).await?;
        stop_at(&fixture, stop)?;
        let intent: Option<Vec<u8>> = fixture
            .db
            .query_row(
                "SELECT head FROM Format1PublicationHeads WHERE dest_id=?1 AND state='pending'",
                [id],
                |row| row.get(0),
            )
            .optional()?;
        assert_eq!(
            fixture.floor(id)?,
            i64::from(stop == "acknowledgement"),
            "{stop}"
        );
        fixture.append(2)?;
        let (generation, _) = child(&fixture.base)?;
        assert_eq!(generation, 2, "{stop}");
        if let Some(intent) = intent {
            let (resident, retained, hash): (String, Option<Vec<u8>>, Vec<u8>) = fixture.db.query_one(
                "SELECT state,head,head_hash FROM Format1PublicationHeads WHERE dest_id=? AND gen=1",
                [id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
            assert_eq!(resident, "acknowledged", "{stop}");
            assert!(retained.is_none(), "{stop}");
            assert_eq!(hash, blake3::hash(&intent).as_bytes(), "{stop}");
            let namespace = path.join(founder()?.identity()?.backup().namespace());
            let name = crate::format1::object_name::HeadName::new(
                Term::new(1)?,
                &TermSalt::parse(&[89; 32])?,
                Generation::new(1)?,
            );
            assert_eq!(
                fs::read(namespace.join(name.to_string()))?,
                intent,
                "{stop}"
            );
        }
        Box::pin(read_rows(
            &fixture,
            DestinationKind::Filesystem,
            &escaped_path(&path),
            2,
            3,
        ))
        .await?;
    }
    Ok(())
}

#[tokio::test]
async fn an_oversized_manifest_and_a_missing_piece_refuse_the_selected_head() -> Result<()> {
    use crate::format1::manifest::Manifest;

    let mut fixture = Fixture::new()?;
    let (id, disk) = fixture.disk("disk")?;
    fixture.initial_files(48)?;
    fixture.provision(id).await?;
    assert_eq!(acknowledged(&fixture.publish().await?, id)?.0, 1);
    fixture.append(2)?;
    assert_eq!(acknowledged(&fixture.publish().await?, id)?.0, 2);
    let root = founder()?;
    let credential = ReadCredential::Founder(&root);
    let dest =
        Destination::from_words(DestinationKind::Filesystem, &escaped_path(&disk), &root).await?;
    let head = dest
        .newest(credential.authority(), Operation::ReadOnly)
        .await?
        .context("Missing head")?;
    let selected = head.selected(dest.marker())?;
    let extent = selected.admitted().manifest_extent();
    let root_path = disk.join(root.identity()?.backup().namespace());
    let manifest_path = root_path.join(extent.name().to_string());
    let original = fs::read(&manifest_path)?;
    fs::File::options()
        .write(true)
        .open(&manifest_path)?
        .set_len(1 << 40)?;
    let error = dest
        .open_catalog(&head, credential, &fixture.base)
        .await
        .err()
        .context("Oversized manifest accepted")?;
    assert!(error.to_string().contains("catalog manifest"), "{error:#}");
    fs::write(&manifest_path, &original)?;

    let manifest = Manifest::parse(&original, &selected)?;
    let maps = manifest.open_as_founder(&root, &fixture.base)?;
    let piece = maps.names().pieces().first().context("Missing map piece")?;
    let piece_path = root_path.join(piece.name().to_string());
    let mut corrupt = fs::read(&piece_path)?;
    *corrupt.last_mut().context("Empty piece")? ^= 1;
    fs::write(&piece_path, &corrupt)?;
    let error = dest
        .open_catalog(&head, credential, &fixture.base)
        .await
        .err()
        .context("Corrupt piece accepted")?;
    assert!(error.to_string().contains("piece hash"), "{error:#}");
    fs::remove_file(piece_path)?;
    let error = dest
        .open_catalog(&head, credential, &fixture.base)
        .await
        .err()
        .context("Missing piece accepted")?;
    assert!(
        error.to_string().contains("Cannot read catalog-pieces/"),
        "{error:#}"
    );
    Ok(())
}

#[tokio::test]
async fn a_proven_newer_term_blocks_writes_to_every_destination() -> Result<()> {
    let mut fixture = Fixture::new()?;
    let (first, _) = fixture.disk("first")?;
    let (second, disk) = fixture.disk("second")?;
    fixture.initial_files(2)?;
    fixture.provision(first).await?;
    fixture.provision(second).await?;
    assert_eq!(acknowledged(&fixture.publish().await?, second)?.0, 1);

    let root = founder()?;
    let identity = root.identity()?;
    let backup = identity.backup();
    let namespace = Namespace::format1(backup);
    let marker = Box::pin(Destination::open(
        DestinationKind::Filesystem,
        &escaped_path(&disk),
        backup,
    ))
    .await?;
    let generation = Generation::new(10)?;
    let newer = next_term_head(&fixture, &root, &marker, generation).await?;
    let key = ObjectKey::Format1Head(newer.name().into());
    let store = Store::open(
        DestinationKind::Filesystem,
        &escaped_path(&disk),
        &namespace,
    )?
    .context("Missing disk")?;
    store
        .create_spooled(&key, &Spooled::of(newer.as_bytes().to_vec()))
        .await?;
    let refused = fixture.publish().await?;
    assert_eq!(refused.len(), 2);
    assert!(
        refused
            .iter()
            .all(|(_, status)| matches!(status, PublicationStatus::Refused(_)))
    );
    let refused = PublicationReport {
        destinations: refused,
        notices: Vec::new(),
    }
    .ensure_not_refused()
    .err()
    .context("Outranked writer published")?;
    assert!(refused.to_string().contains("Term 2"), "{refused:#}");
    assert_eq!((fixture.floor(first)?, fixture.floor(second)?), (1, 1));
    store.delete(&key).await?;
    let refused = fixture
        .publish()
        .await
        .err()
        .context("Writer forgot the newer term")?;
    assert!(refused.to_string().contains("founder"), "{refused:#}");
    Ok(())
}

async fn next_term_head(
    fixture: &Fixture,
    root: &FounderRoot,
    marker: &Destination,
    generation: Generation,
) -> Result<crate::format1::head::SealedHead> {
    use crate::{
        db::sqlite::images::PublicationRequest,
        format1::head::{HeadDraft, Publication},
    };
    let lock = CatalogLock::try_acquire(&fixture.base, "working")?;
    let writer = fixture.catalog.format1_writer(&lock)?;
    let epoch = writer.epoch()?;
    let credential = writer.credential()?;
    let previous = marker
        .newest(
            ReadCredential::Writer(credential).authority(),
            Operation::Strict,
        )
        .await?
        .context("Missing known head")?;
    let commitment = previous
        .selected(marker.marker())?
        .admitted()
        .publication()
        .commitment;
    let request = PublicationRequest {
        marker: marker.marker(),
        writer: credential,
        generation,
        epoch,
        previous: None,
        now: 11,
        compact: false,
    };
    let (_, current) = fixture.catalog.build_image_publication(
        &lock,
        &fixture.base.join("images"),
        &metadata(root.identity()?.backup().as_bytes().try_into()?),
        &request,
    )?;
    let next = root.issue_writer(Term::new(2)?, TermSalt::parse(&[91; 32])?, generation)?;
    let maps = current.maps();
    let epoch = epoch.next()?;
    let manifest =
        next.seal_manifest(marker.marker(), generation, epoch, &[], maps, &fixture.base)?;
    let image = next.browse_credential(epoch)?.commit(
        generation,
        &maps.names().digest(),
        &maps.content().digest(),
    )?;
    Ok(HeadDraft::new(
        &next,
        marker.marker(),
        &manifest,
        Publication {
            version: 1,
            commitment: image,
            parent: Some(commitment),
        },
    )?
    .sign()?)
}
