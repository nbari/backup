use super::*;
use crate::{
    engine::{pack::PackBuilder, seal::SealKeys},
    format1::{
        chunk::Encoding,
        tree::{Codec, FounderRoot, Generation, Term, TermSalt},
        words::Words,
    },
    storage::{
        local::{LocalStore, take_synced_file},
        s3,
    },
};
use anyhow::Context;
use rusqlite::Connection;
use std::path::PathBuf;

struct Fixture {
    dir: tempfile::TempDir,
    catalog: SqliteCatalog,
    recorder: Recorder,
    dest: i64,
    scratch: Scratch,
    founder: FounderRoot,
    keys: Arc<SealKeys>,
}

impl Fixture {
    fn new() -> Result<Self> {
        let dir = crate::engine::testing::temp_config()?;
        let catalog = SqliteCatalog::initialize(&dir.path().join("t.db"))?;
        let lock = CatalogLock::try_acquire(dir.path(), "t")?;
        let founder = FounderRoot::from_words(Words::generate()?)?;
        let keys = SealKeys::new(&founder.backup_keys()?)?;
        let credential = founder.issue_writer(
            Term::new(1)?,
            TermSalt::parse(&[17; 32])?,
            Generation::new(1)?,
        )?;
        catalog.initialize_format1(&lock, credential, 1)?;
        let target = "/destination".to_owned();
        let idents = [(target.clone(), [42; 16])].into();
        catalog.save_destinations(std::slice::from_ref(&target), &idents)?;
        let dest = catalog
            .destinations()?
            .first()
            .context("missing destination")?
            .id;
        let recorder = Recorder::new(catalog.clone(), Arc::new(lock));
        let scratch = Scratch::new(dir.path());
        Ok(Self {
            dir,
            catalog,
            recorder,
            dest,
            scratch,
            founder,
            keys,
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

    fn builder(&self) -> Result<PackBuilder> {
        let writer = self.catalog.format1_writer(&self.recorder.lock)?;
        PackBuilder::new(
            &self.scratch,
            writer.session_sealer(&self.recorder.lock, 2)?.pack_key()?,
        )
    }

    fn propose(&self) -> Result<(Spooled, ObjectKey)> {
        let mut builder = self.builder()?;
        builder.push(b"one chunk", self.keys.chunk(b"one chunk"))?;
        let (pack, proposal) = builder.finish()?;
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

    /// Reconcile the writes at `store` as a run does or, when `repairing`,
    /// as a repair does, which reports the conflicts it leaves apart. Gives
    /// the troubles and the conflicts reported.
    async fn reconcile_as(
        &self,
        store: &Store,
        repairing: bool,
    ) -> Result<(Vec<(i64, String)>, Vec<String>)> {
        if !repairing {
            return Ok((self.reconcile(store).await?, Vec::new()));
        }
        let mut conflicts = Vec::new();
        let mut report = |conflict: String| conflicts.push(conflict);
        let troubles = reconcile_writes(
            &self.recorder,
            &[Place {
                dest_id: self.dest,
                name: "destination",
                store,
            }],
            &self.scratch,
            Some(&mut report),
        )
        .await?;
        Ok((troubles, conflicts))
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
            "SELECT count(*) FROM SessionWraps",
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

/// A pack that a stopped write left on a disk without its record is
/// created there again before it counts: a crash may have left the file
/// and the names that lead to it in the cache only, and creating it again
/// syncs the file and those names. A read that finds it whole syncs
/// nothing.
#[tokio::test]
async fn a_pack_left_on_a_disk_is_synced_again_before_it_counts() -> Result<()> {
    let fx = Fixture::new()?;
    let (path, store) = fx.local()?;
    let (pack, key) = fx.propose()?;
    let wrote = write_pack_using(&fx.recorder, fx.dest, &pack, async {
        store_pack(&store, &pack).await?;
        anyhow::bail!("stopped after putting the pack");
    })
    .await?;
    assert!(matches!(wrote, Wrote::Failed(_)));
    let ObjectKey::Pack(hash, len) = key else {
        anyhow::bail!("missing pack key")
    };
    let name = hash.to_hex();
    let shard = name.get(..2).context("short pack hash")?.to_owned();
    let packs = path.join("packs");
    let object = packs.join(&shard).join(&name);
    assert!(take_synced_file(&object)?);

    // The store of the next command, which has synced nothing yet.
    let next = LocalStore::new(path.clone());
    assert!(matches!(
        read_pack(&next, hash, len, &fx.scratch).await?,
        BlobCopy::Blob(_)
    ));
    assert_eq!(next.synced_names(), Vec::<PathBuf>::new());
    assert!(!take_synced_file(&object)?);
    fx.check_stop(&Store::Local(next.clone()), &key, true)
        .await?;
    assert!(take_synced_file(&object)?);
    assert_eq!(
        next.synced_names(),
        vec![path.clone(), packs.clone(), packs.join(shard)]
    );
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
        // The log names a request's query, not its headers: whether a read
        // was of a range is noted here. The hook answers nothing.
        let ranged = Arc::new(Mutex::new(Vec::new()));
        let noted = Arc::clone(&ranged);
        mock.hook(move |request, _| {
            if request.headers.contains_key("range") {
                noted
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(request.key.clone());
            }
            None
        });
        let from = mock.state().log.len();
        fx.check_stop(&store, &key, put).await?;
        if put {
            // The look of `check_stop`, then the one whole read that counts
            // the pack: nothing is sent to its name again.
            let ObjectKey::Pack(hash, _) = &key else {
                anyhow::bail!("missing pack key")
            };
            let name = hash.to_hex();
            let sent: Vec<String> = mock
                .state()
                .log
                .iter()
                .skip(from)
                .filter(|entry| {
                    entry
                        .split_once('?')
                        .is_some_and(|(request, _)| request.ends_with(&name))
                })
                .cloned()
                .collect();
            assert!(
                matches!(sent.as_slice(), [head, get]
                    if head.starts_with("HEAD ") && get.starts_with("GET ")),
                "{sent:?}"
            );
            assert_eq!(
                *ranged.lock().unwrap_or_else(PoisonError::into_inner),
                Vec::<String>::new()
            );
        }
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
                (SELECT count(*) FROM SessionWraps)",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    assert_eq!(rows, (1, 1, 1));
    assert_eq!(std::fs::read(&path)?, wanted);
    Ok(())
}

/// At S3, a conflict whose object now has the pack's bytes is counted, by a
/// run as by a repair, through the read that finds it whole: nothing is
/// sent to its name.
#[tokio::test]
async fn a_pack_that_replaces_a_foreign_object_at_s3_is_counted() -> Result<()> {
    for repairing in [false, true] {
        let fx = Fixture::new()?;
        let (mock, store) = s3::mocked().await?;
        let store = Store::S3(store);
        let (pack, key) = fx.propose()?;
        let ObjectKey::Pack(hash, _) = key else {
            anyhow::bail!("missing pack key")
        };
        let mut wanted = Vec::new();
        pack.write_to(&mut wanted)?;
        let mut foreign = wanted.clone();
        *foreign.first_mut().context("empty pack")? ^= 1;
        // Another object takes the pack's name just before it is put.
        let taken = foreign.clone();
        mock.hook(move |request, state| {
            if request.method == "PUT" && !state.objects.contains_key(&request.key) {
                state.objects.insert(request.key.clone(), taken.clone());
            }
            None
        });
        assert!(matches!(
            write_pack(&fx.recorder, &store, fx.dest, &pack).await?,
            Wrote::Foreign
        ));
        mock.hook(|_, _| None);
        let conflict = fx.intent()?;
        assert!(conflict.conflict);
        let name = mock
            .state()
            .objects
            .keys()
            .find(|name| name.ends_with(&hash.to_hex()))
            .cloned()
            .context("no object at the pack's name")?;

        let (troubles, conflicts) = fx.reconcile_as(&store, repairing).await?;
        assert_eq!(troubles, []);
        assert_eq!(conflicts.len(), usize::from(repairing), "{conflicts:?}");
        assert_eq!(fx.intent()?, conflict);
        assert_eq!(fx.copies()?, 0);
        assert_eq!(mock.state().objects.get(&name), Some(&foreign));

        mock.state().objects.insert(name.clone(), wanted.clone());
        let from = mock.state().log.len();
        assert_eq!(fx.reconcile_as(&store, repairing).await?, (vec![], vec![]));
        assert_eq!(fx.catalog.write_intents(&[fx.dest])?, []);
        assert_eq!(fx.copies()?, 1);
        let writes: Vec<String> = mock
            .state()
            .log
            .iter()
            .skip(from)
            .filter(|entry| entry.contains(&format!(" {name}?")))
            .filter(|entry| entry.starts_with("PUT ") || entry.starts_with("POST "))
            .cloned()
            .collect();
        assert_eq!(writes, Vec::<String>::new(), "repairing: {repairing}");
        assert_eq!(mock.state().objects.get(&name), Some(&wanted));
    }
    Ok(())
}

#[test]
fn a_failed_seal_burns_its_sequence_and_the_pack_opens() -> Result<()> {
    let fx = Fixture::new()?;
    let mut builder = fx.builder()?;
    assert!(builder.push(b"", fx.keys.chunk(b"")).is_err());
    for plain in [b"first".as_slice(), b"first", b"second"] {
        builder.push(plain, fx.keys.chunk(plain))?;
    }
    let (pack, proposal) = builder.finish()?;
    fx.catalog.propose_pack(&proposal, &[fx.dest])?;
    let [first, second] = proposal.entries.as_slice() else {
        anyhow::bail!("expected two entries")
    };
    assert_eq!((first.offset, first.seq, second.seq), (16, 1, 2));
    let keys = fx.founder.backup_keys()?;
    let opening = fx.catalog.key_opening(1, 0)?;
    let session = keys.open_session(fx.founder.as_recipient(), &opening.session, &opening.wrap)?;
    let key = session.pack_key(&opening.key)?;
    for (entry, plain) in [(first, b"first".as_slice()), (second, b"second".as_slice())] {
        let mut encoding = vec![0; usize::try_from(entry.digest.len)?];
        assert_eq!(pack.read_at(&mut encoding, entry.offset)?, encoding.len());
        let metadata = Encoding {
            id: blake3::Hash::from_bytes(*entry.chunk.as_bytes()),
            sequence: entry.seq,
            codec: Codec::try_from(entry.codec)?,
            plain_len: usize::try_from(entry.size)?,
            sealed_len: encoding.len(),
            hash: blake3::Hash::from_bytes(entry.digest.hash),
        };
        let opened = metadata.open(&encoding, &key, &keys.chunk_id_key()?)?;
        assert_eq!(opened.as_slice(), plain);
    }
    Ok(())
}
