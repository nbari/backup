use super::*;
use crate::{
    engine::pack::PackBuilder,
    storage::{local::LocalStore, s3},
    utils::chunk::PackKey,
};
use anyhow::Context;
use rusqlite::Connection;
use std::path::PathBuf;
use x25519_dalek::{PublicKey, StaticSecret};

struct Fixture {
    dir: tempfile::TempDir,
    catalog: SqliteCatalog,
    recorder: Recorder,
    dest: i64,
    scratch: Scratch,
    secret: StaticSecret,
}

impl Fixture {
    fn new() -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&dir.path().join("t.db"))?;
        let secret = StaticSecret::from([17; 32]);
        catalog.save_public_key(&PublicKey::from(&secret))?;
        let target = "/destination".to_owned();
        let idents = [(target.clone(), [42; 16])].into();
        catalog.save_destinations(std::slice::from_ref(&target), &idents)?;
        let dest = catalog
            .destinations()?
            .first()
            .context("missing destination")?
            .id;
        let lock = CatalogLock::try_acquire(dir.path(), "t")?;
        let recorder = Recorder::new(catalog.clone(), Arc::new(lock));
        let scratch = Scratch::new(dir.path());
        Ok(Self {
            dir,
            catalog,
            recorder,
            dest,
            scratch,
            secret,
        })
    }

    fn local(&self) -> Result<(PathBuf, Store)> {
        let path = self.dir.path().join("destination");
        std::fs::create_dir(&path)?;
        Ok((path.clone(), Store::Local(LocalStore::new(path))))
    }

    fn raw(&self) -> Result<Connection> {
        Ok(Connection::open(self.dir.path().join("t.db"))?)
    }

    fn local_pack_path(&self, key: &ObjectKey) -> Result<PathBuf> {
        let ObjectKey::Pack(hash, _) = key else {
            anyhow::bail!("missing pack key")
        };
        let name = hash.to_hex();
        let shard = name.get(..2).context("short pack hash")?;
        let path = self
            .dir
            .path()
            .join("destination/packs")
            .join(shard)
            .join(name);
        std::fs::create_dir_all(path.parent().context("missing shard")?)?;
        Ok(path)
    }

    fn propose(&self) -> Result<(Spooled, ObjectKey)> {
        let mut builder = PackBuilder::new(&self.scratch)?;
        builder.push(b"one chunk", &[9; 32])?;
        let (pack, proposal) = builder.finish(&PublicKey::from(&self.secret))?;
        self.catalog.propose_pack(&proposal, &[self.dest])?;
        Ok((pack, ObjectKey::Pack(proposal.hash, proposal.len)))
    }

    async fn reconcile(&self, store: &Store) -> Result<Vec<(i64, String)>> {
        reconcile(
            &self.recorder,
            &[Place {
                dest_id: self.dest,
                name: "destination",
                store,
            }],
            &self.scratch,
        )
        .await
    }

    fn intent(&self) -> Result<WriteIntent> {
        self.catalog
            .write_intents(&[self.dest])?
            .into_iter()
            .next()
            .context("missing pack intent")
    }

    fn copies(&self) -> Result<i64> {
        Ok(self
            .raw()?
            .query_row("SELECT count(*) FROM PackCopies", [], |row| row.get(0))?)
    }

    async fn check_stop(&self, store: &Store, key: &ObjectKey, put: bool) -> Result<()> {
        let intent = self.intent()?;
        assert!(!intent.conflict);
        assert_eq!(self.copies()?, 0);
        assert_eq!(store.head(key).await?.is_some(), put);
        assert_eq!(self.reconcile(store).await?, []);
        assert_eq!(self.catalog.write_intents(&[self.dest])?, []);
        assert_eq!(self.copies()?, i64::from(put));
        let raw = self.raw()?;
        for query in [
            "SELECT count(*) FROM Packs",
            "SELECT count(*) FROM Encodings",
            "SELECT count(*) FROM KeyWraps",
        ] {
            assert_eq!(
                raw.query_row(query, [], |row| row.get::<_, i64>(0))?,
                i64::from(put)
            );
        }
        assert!(
            self.catalog
                .record_pack_copy(intent.hash, self.dest, intent.attempt)
                .is_err()
        );
        Ok(())
    }
}

#[tokio::test]
async fn a_local_stop_at_or_after_put_is_reconciled() -> Result<()> {
    for put in [false, true] {
        let fx = Fixture::new()?;
        let (path, store) = fx.local()?;
        let (pack, key) = fx.propose()?;
        let wrote = if put {
            write_pack_using(&fx.recorder, fx.dest, &pack, async {
                store_pack(&store, &pack).await?;
                anyhow::bail!("stopped after putting the pack");
            })
            .await?
        } else {
            let staging = path.join(".tmp");
            std::fs::write(&staging, b"blocking temporary files")?;
            let wrote = write_pack(&fx.recorder, &store, fx.dest, &pack).await?;
            std::fs::remove_file(staging)?;
            wrote
        };
        assert!(matches!(wrote, Wrote::Failed(_)));
        fx.check_stop(&store, &key, put).await?;
    }
    Ok(())
}

#[tokio::test]
async fn an_s3_stop_at_or_after_put_is_reconciled() -> Result<()> {
    for put in [false, true] {
        let fx = Fixture::new()?;
        let (mock, store) = s3::mocked().await?;
        let store = Store::S3(store);
        let (pack, key) = fx.propose()?;
        mock.hook(move |request, state| {
            (request.method == "PUT").then(|| {
                if put {
                    state.answer(request);
                }
                s3::mock::Reply::error(403, "AccessDenied").into()
            })
        });
        assert!(matches!(
            write_pack(&fx.recorder, &store, fx.dest, &pack).await?,
            Wrote::Failed(_)
        ));
        if put {
            let pending = fx.intent()?;
            mock.hook(|request, _| {
                (request.method == "GET")
                    .then(|| s3::mock::Reply::error(403, "AccessDenied").into())
            });
            let troubles = fx.reconcile(&store).await?;
            assert_eq!(troubles.len(), 1);
            assert_eq!(fx.intent()?, pending);
            assert_eq!(fx.copies()?, 0);
        }
        mock.hook(|_, _| None);
        fx.check_stop(&store, &key, put).await?;
    }
    Ok(())
}

#[tokio::test]
async fn uncertain_s3_create_keeps_the_attempt_until_tagless_confirmation() -> Result<()> {
    let fx = Fixture::new()?;
    let (mock, store) = s3::mocked().await?;
    let store = Store::S3(store);
    let (pack, key) = fx.propose()?;
    store_pack(&store, &pack).await?;
    let pending = fx.intent()?;
    mock.hook(|req, state| {
        if req.method != "GET" || req.key.is_empty() {
            return None;
        }
        let mut reply = state.answer(req);
        let (_, tag) = reply
            .headers
            .iter_mut()
            .find(|(name, _)| name.eq_ignore_ascii_case("etag"))?;
        tag.insert_str(0, "W/");
        *reply.body.last_mut()? ^= 1;
        Some(reply.into())
    });

    let place = Place {
        dest_id: fx.dest,
        name: "destination",
        store: &store,
    };
    let (wrote, resalted) =
        write_pack_or_repack(&fx.recorder, &place, &fx.scratch, &pack, |_| Ok(())).await?;
    assert!(matches!(wrote, Wrote::Failed(err) if err.is::<crate::storage::Undecided>()));
    assert!(!resalted);
    assert_eq!(fx.intent()?, pending);
    assert_eq!(fx.copies()?, 0);
    assert!(matches!(key, ObjectKey::Pack(hash, _) if fx.catalog.pack_source(hash).is_ok()));
    assert_eq!(mock.state().objects.len(), 1);
    assert_eq!(fx.reconcile(&store).await?.len(), 1);
    assert_eq!(fx.intent()?, pending);

    mock.hook(|req, state| {
        if req.method != "GET" || req.key.is_empty() {
            return None;
        }
        let mut reply = state.answer(req);
        reply
            .headers
            .retain(|(name, _)| !name.eq_ignore_ascii_case("etag"));
        Some(reply.into())
    });
    fx.check_stop(&store, &key, true).await
}

#[tokio::test]
async fn a_stop_before_record_leaves_a_pack_for_reconciliation() -> Result<()> {
    let (mock, s3) = s3::mocked().await?;
    for store in [None, Some(Store::S3(s3))] {
        let fx = Fixture::new()?;
        let store = match store {
            Some(store) => store,
            None => fx.local()?.1,
        };
        let (pack, key) = fx.propose()?;
        let raw = fx.raw()?;
        raw.execute_batch(
            "CREATE TRIGGER stop_record BEFORE INSERT ON PackCopies
            BEGIN SELECT RAISE(ABORT, 'stopped before recording the pack copy'); END;",
        )?;
        let err = write_pack(&fx.recorder, &store, fx.dest, &pack)
            .await
            .err()
            .context("record succeeded")?;
        assert!(
            err.to_string()
                .contains("stopped before recording the pack copy")
        );
        raw.execute_batch("DROP TRIGGER stop_record")?;
        fx.check_stop(&store, &key, true).await?;
    }
    drop(mock);
    Ok(())
}

#[tokio::test]
async fn a_retry_sends_the_same_spooled_pack() -> Result<()> {
    let mut fx = Fixture::new()?;
    let (mock, s3) = s3::mocked().await?;
    let store = Store::S3(s3);
    fx.scratch = Scratch::with_pack_budget(fx.dir.path(), 0);
    let (pack, key) = fx.propose()?;
    assert_eq!(pack.in_memory(), None);
    let mut wanted = Vec::new();
    pack.write_to(&mut wanted)?;
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let sent = Arc::clone(&bodies);
    mock.hook(move |request, _| {
        if request.method != "PUT" {
            return None;
        }
        let mut sent = sent.lock().unwrap_or_else(PoisonError::into_inner);
        sent.push(request.body.clone());
        (sent.len() == 1).then(|| s3::mock::Reply::error(403, "AccessDenied").into())
    });
    assert!(matches!(
        write_pack(&fx.recorder, &store, fx.dest, &pack).await?,
        Wrote::Failed(_)
    ));
    let intent = fx.intent()?;
    assert!(matches!(
        write_pack(&fx.recorder, &store, fx.dest, &pack).await?,
        Wrote::Copy
    ));
    assert_eq!(
        *bodies.lock().unwrap_or_else(PoisonError::into_inner),
        vec![wanted.clone(), wanted.clone()]
    );
    assert_eq!(store.get(&key, None).await?, wanted);
    assert_eq!(fx.copies()?, 1);
    assert_eq!(fx.catalog.write_intents(&[fx.dest])?, []);
    assert!(
        fx.catalog
            .record_pack_copy(intent.hash, fx.dest, intent.attempt)
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn a_foreign_pack_is_left_in_place_until_it_is_removed() -> Result<()> {
    let fx = Fixture::new()?;
    let (_, store) = fx.local()?;
    let (pack, key) = fx.propose()?;
    let path = fx.local_pack_path(&key)?;
    std::fs::write(&path, b"foreign bytes")?;

    assert!(matches!(
        write_pack(&fx.recorder, &store, fx.dest, &pack).await?,
        Wrote::Foreign
    ));
    assert!(fx.intent()?.conflict);
    assert_eq!(fx.reconcile(&store).await?, []);
    assert_eq!(std::fs::read(&path)?, b"foreign bytes");
    assert_eq!(fx.copies()?, 0);
    std::fs::remove_file(path)?;
    assert_eq!(fx.reconcile(&store).await?, []);
    assert_eq!(fx.catalog.write_intents(&[fx.dest])?, []);
    Ok(())
}

#[tokio::test]
async fn a_pack_that_replaces_a_foreign_object_is_counted() -> Result<()> {
    let fx = Fixture::new()?;
    let (_, store) = fx.local()?;
    let (pack, key) = fx.propose()?;
    let path = fx.local_pack_path(&key)?;
    let mut wanted = Vec::new();
    pack.write_to(&mut wanted)?;
    let mut foreign = wanted.clone();
    *foreign.first_mut().context("empty pack")? ^= 1;
    std::fs::write(&path, &foreign)?;

    assert!(matches!(
        write_pack(&fx.recorder, &store, fx.dest, &pack).await?,
        Wrote::Foreign
    ));
    let conflict = fx.intent()?;
    assert!(conflict.conflict);
    assert_eq!(fx.reconcile(&store).await?, []);
    assert_eq!(fx.intent()?, conflict);
    assert_eq!(fx.copies()?, 0);
    assert_eq!(std::fs::read(&path)?, foreign);

    std::fs::write(&path, &wanted)?;
    assert_eq!(fx.reconcile(&store).await?, []);
    assert_eq!(fx.catalog.write_intents(&[fx.dest])?, []);
    assert_eq!(fx.copies()?, 1);
    let rows: (i64, i64, i64) = fx.raw()?.query_row(
        "SELECT (SELECT count(*) FROM Packs), (SELECT count(*) FROM PackEntries),
                (SELECT count(*) FROM KeyWraps)",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    assert_eq!(rows, (1, 1, 1));
    assert_eq!(std::fs::read(&path)?, wanted);
    Ok(())
}

#[test]
fn a_failed_seal_burns_its_sequence_and_the_pack_opens() -> Result<()> {
    let fx = Fixture::new()?;
    let naming_key = [2; 32];
    let mut builder = PackBuilder::new(&fx.scratch)?;
    assert!(builder.push(b"", &naming_key).is_err());
    builder.push(b"first", &naming_key)?;
    builder.push(b"first", &naming_key)?;
    builder.push(b"second", &naming_key)?;
    let (pack, proposal) = builder.finish(&PublicKey::from(&fx.secret))?;
    let [first, second] = proposal.entries.as_slice() else {
        anyhow::bail!("expected two entries")
    };
    assert_eq!((first.offset, first.seq, second.seq), (16, 1, 2));
    let [wrap] = proposal.wraps.as_slice() else {
        anyhow::bail!("expected one wrap")
    };
    let key = PackKey::unwrap(wrap, &fx.secret)?;
    for (entry, plain) in [(first, b"first".as_slice()), (second, b"second".as_slice())] {
        let mut encoding = vec![0; usize::try_from(entry.digest.len)?];
        assert_eq!(pack.read_at(&mut encoding, entry.offset)?, encoding.len());
        let opened = key.open(
            entry.seq,
            &naming_key,
            entry.chunk,
            usize::try_from(entry.size)?,
            &encoding,
        )?;
        assert_eq!(opened.plaintext.as_slice(), plain);
    }
    Ok(())
}
