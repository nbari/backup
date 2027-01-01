use std::{collections::BTreeSet, time::Instant};

use rand::{RngExt as _, SeedableRng as _, rngs::StdRng};
use rusqlite::{Connection, params};

use super::{
    super::{
        AttributeItems, Chunk, Content, Entry, HeadBinding, ImageKind, ImagePair, Location,
        NamesImage, Result, Version, create_empty,
    },
    Files, Test, authenticated, bindings, refused,
};
use crate::format1::{padding::padme, sealed_stream::StreamLength};

fn meta(db: &Connection, pinned: &[u8; 32], high: &[(&str, i64)]) -> Test {
    db.execute(
        "INSERT INTO Meta VALUES('backup_id',?)",
        [pinned.as_slice()],
    )?;
    db.execute_batch(
        "
        INSERT INTO Meta VALUES('format',1),('chunker','fastcdc'),('created_at',0),
             ('minimum_release','0.6.0'),('profile/1',x'000400000010000000400000');
    ",
    )?;
    for &(table, value) in high {
        db.execute(
            "INSERT INTO Meta VALUES(?,?)",
            params![format!("highwater/{table}"), value],
        )?;
    }
    Ok(())
}

#[derive(Debug)]
struct Record {
    entry: i64,
    path: i64,
    first: i64,
    last: i64,
    content: i64,
    state: u8,
}

impl Record {
    fn selects(&self, version: i64) -> bool {
        self.first <= version && version <= self.last
    }

    fn attrs(&self) -> Option<i64> {
        (self.path == 1).then_some(1)
    }

    fn name(&self) -> String {
        format!("file-{}", self.path)
    }
}

struct Model {
    kept: BTreeSet<i64>,
    records: Vec<Record>,
    small: u64,
    missing_size: u64,
    attribute_len: u64,
    attribute_multi: bool,
    attribute_data: Vec<u8>,
    accepted_at: Option<i64>,
    second_location: bool,
}

impl Model {
    fn random(rng: &mut StdRng) -> Self {
        let last = rng.random_range(5..11);
        let mut kept = BTreeSet::from([3, last]);
        for version in 4..last {
            if rng.random() {
                kept.insert(version);
            }
        }
        // The original torn read has been pruned. Version 3 carries its
        // bytes and selected metadata, while the newest version reads anew.
        let mut records = vec![
            Record {
                entry: 1,
                path: 1,
                first: 1,
                last: 2,
                content: 2,
                state: 1,
            },
            Record {
                entry: 2,
                path: 1,
                first: 3,
                last: last - 1,
                content: 2,
                state: 3,
            },
            Record {
                entry: 3,
                path: 1,
                first: last,
                last: i64::MAX,
                content: 3,
                state: 0,
            },
            Record {
                entry: 4,
                path: 2,
                first: 2,
                last: 2,
                content: 5,
                state: 0,
            },
            Record {
                entry: 5,
                path: 3,
                first: 3,
                last: i64::MAX,
                content: 1,
                state: 0,
            },
        ];
        for path in 4..rng.random_range(9..18) {
            let mut first = rng.random_range(1..=last);
            while first <= last {
                let end = rng.random_range(first..=last);
                let entry = i64::try_from(records.len()).unwrap_or_default() + 1;
                records.push(Record {
                    entry,
                    path,
                    first,
                    last: end,
                    content: rng.random_range(1..=3),
                    state: rng.random_range(0..=3),
                });
                first = end + rng.random_range(1..=2);
            }
        }
        let small = rng.random_range(1..512);
        let missing_size = rng.random_range(10..1024);
        let attribute_len = rng.random_range(65_537_u64..72_000);
        let mut attribute_data = 2_u32.to_be_bytes().to_vec();
        for (name, len, value) in [
            (b"user.large", attribute_len, None),
            (b"user.small", 1, Some(rng.random::<u8>())),
        ] {
            attribute_data.push(1);
            attribute_data.extend_from_slice(&10_u32.to_be_bytes());
            attribute_data.extend_from_slice(&len.to_be_bytes());
            attribute_data.extend_from_slice(name);
            attribute_data.extend(value);
        }
        Self {
            kept,
            records,
            small,
            missing_size,
            attribute_len,
            attribute_multi: rng.random(),
            attribute_data,
            accepted_at: rng.random::<bool>().then(|| rng.random()),
            second_location: rng.random(),
        }
    }

    fn size(&self, content: i64) -> u64 {
        match content {
            2 => self.small,
            3 => self.small + self.missing_size,
            4 => self.attribute_len,
            5 => 1,
            _ => 0,
        }
    }

    fn attribute_chunk_len(&self) -> u64 {
        if self.attribute_multi {
            self.attribute_len - self.small
        } else {
            self.attribute_len
        }
    }

    fn version(&self, id: i64) -> Version {
        let completed = self.kept.contains(&id);
        let selected = || self.records.iter().filter(|r| completed && r.selects(id));
        Version {
            id,
            started_at: -id,
            scanned_at: completed.then_some(-id),
            completed_at: completed.then_some(-id),
            as_of: (completed && id % 2 == 0).then_some(100 + id),
            label: completed.then(|| format!("v{id}")),
            pinned: id == 3,
            system: if completed { "linux" } else { "macos" }.to_owned(),
            files_read: selected().filter(|r| r.first == id && r.state <= 1).count() as u64,
            files_carried: selected().filter(|r| r.state >= 2).count() as u64,
            files_unread: 0,
            files_torn: selected().filter(|r| r.state % 2 == 1).count() as u64,
            meta_omitted: selected().filter(|r| r.state <= 1).count() as u64,
        }
    }

    fn names(&self, files: &Files) -> Test {
        let db = create_empty(&files.names, ImageKind::Names)?;
        db.execute_batch(
            "BEGIN; INSERT INTO Paths VALUES(1,x'2f6d6f64656c'),(2,x'2f7072756e6564');",
        )?;
        let max = *self.kept.last().ok_or("version")?;
        meta(
            &db,
            &files.pinned,
            &[
                ("Entries", i64::try_from(self.records.len())?),
                ("LinkGroups", 0),
                ("Names", 0),
                ("Paths", 2),
                ("Versions", max),
            ],
        )?;
        db.execute("INSERT INTO Meta VALUES('oldest_expired_at',3)", [])?;
        for id in self.kept.iter().copied().chain([2]) {
            let mut v = self.version(id);
            if id == 2 {
                v.pinned = false;
            }
            db.execute(
                "INSERT INTO Versions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                params![
                    v.id,
                    v.started_at,
                    v.scanned_at,
                    v.completed_at,
                    v.as_of,
                    v.label,
                    v.pinned,
                    v.system,
                    i64::try_from(v.files_read)?,
                    i64::try_from(v.files_carried)?,
                    i64::try_from(v.files_unread)?,
                    i64::try_from(v.files_torn)?,
                    i64::try_from(v.meta_omitted)?,
                ],
            )?;
        }
        for record in &self.records {
            db.execute(
                "
                INSERT INTO Entries VALUES(?1,?2,?3,'file',?4,?5,NULL,NULL,NULL,?6,420,1000,1000,
                    NULL,NULL,-1,0,NULL,NULL,NULL,?7,NULL,?8,?9,0,4)
            ",
                params![
                    record.entry,
                    if record.path == 2 { 2 } else { 1 },
                    record.name().as_bytes(),
                    record.content,
                    i64::try_from(self.size(record.content))?,
                    record.first,
                    record.state,
                    record.attrs(),
                    record.attrs().is_some()
                ],
            )?;
            if record.last < i64::MAX {
                db.execute(
                    "INSERT INTO Ends VALUES(?,?)",
                    params![record.last, record.entry],
                )?;
            }
        }
        db.execute_batch("COMMIT")?;
        Ok(())
    }

    fn content(&self, files: &Files) -> Test {
        let db = create_empty(&files.content, ImageKind::Content)?;
        db.execute_batch("BEGIN")?;
        meta(
            &db,
            &files.pinned,
            &[
                ("AttributeSets", 1),
                ("Chunks", 4),
                ("Contents", 5),
                ("Destinations", 0),
                ("Encodings", 9),
                ("Keys", 2),
                ("Packs", 3),
                ("Recipients", 0),
                ("Sessions", 1),
                ("Sources", 0),
            ],
        )?;
        db.execute(
            "INSERT INTO Recipients VALUES(0,1,?,0,NULL,0,'active',NULL)",
            [bindings()?.0.as_bytes()],
        )?;
        db.execute_batch(
            "
            INSERT INTO Sessions VALUES(1,zeroblob(16),0,1,1);
            INSERT INTO SessionWraps VALUES(1,0,zeroblob(1120),zeroblob(48));
            INSERT INTO Keys VALUES(1,zeroblob(16),1);
            INSERT INTO Contents VALUES(1,0,NULL,NULL,0,0,1),(5,1,NULL,99,1,1,1);
            INSERT INTO PackEntries VALUES(3,16,9);
        ",
        )?;
        db.execute(
            "INSERT INTO Contents VALUES(2,1,NULL,1,?,1,1),(3,2,?,NULL,?,2,1)",
            params![
                i64::try_from(self.small)?,
                [8_u8; 32].as_slice(),
                i64::try_from(self.size(3))?
            ],
        )?;
        db.execute(
            "INSERT INTO ContentChunks VALUES(3,0,1,0),(3,1,2,?)",
            [i64::try_from(self.small)?],
        )?;
        self.attribute_content(&db)?;
        if let Some(time) = self.accepted_at {
            db.execute("INSERT INTO LostChunks VALUES(2,?,1)", [time])?;
        }
        let encoded = StreamLength::from_plain(self.small)?.sealed();
        db.execute(
            "INSERT INTO Encodings VALUES(1,1,1,0,0,?,zeroblob(32)),(4,4,2,0,0,19,zeroblob(32))",
            [i64::try_from(encoded)?],
        )?;
        let body = 16 + encoded + 19;
        db.execute(
            "INSERT INTO Packs VALUES(1,zeroblob(32),?,?)",
            params![i64::try_from(padme(body)?)?, i64::try_from(body)?],
        )?;
        db.execute(
            "INSERT INTO PackEntries VALUES(1,16,1),(1,?,4)",
            [i64::try_from(16 + encoded)?],
        )?;
        if self.second_location {
            let len = StreamLength::from_plain(self.attribute_chunk_len())?.sealed();
            db.execute(
                "INSERT INTO Encodings VALUES(3,3,1,1,0,?,zeroblob(32))",
                [i64::try_from(len)?],
            )?;
            db.execute(
                "INSERT INTO Packs VALUES(2,zeroblob(32),?,?)",
                params![i64::try_from(padme(16 + len)?)?, i64::try_from(16 + len)?],
            )?;
            db.execute("INSERT INTO PackEntries VALUES(2,16,3)", [])?;
        }
        db.execute_batch("COMMIT")?;
        Ok(())
    }

    fn attribute_content(&self, db: &Connection) -> Test {
        if self.attribute_multi {
            db.execute(
                "INSERT INTO Contents VALUES(4,2,?,NULL,?,2,1)",
                params![[10_u8; 32].as_slice(), i64::try_from(self.attribute_len)?],
            )?;
            db.execute(
                "INSERT INTO ContentChunks VALUES(4,0,1,0),(4,1,3,?)",
                [i64::try_from(self.small)?],
            )?;
        } else {
            db.execute(
                "INSERT INTO Contents VALUES(4,1,NULL,3,?,1,1)",
                [i64::try_from(self.attribute_len)?],
            )?;
        }
        for (id, size) in [
            (1_u8, self.small),
            (2, self.missing_size),
            (3, self.attribute_chunk_len()),
        ] {
            db.execute(
                "INSERT INTO Chunks VALUES(?,?,?)",
                params![id, [id; 32].as_slice(), i64::try_from(size)?],
            )?;
        }
        let (form, identity) = if self.attribute_multi {
            (2, [10; 32])
        } else {
            (1, [3; 32])
        };
        let digest = blake3::Hasher::new()
            .update(&self.attribute_data)
            .update(&[0, 0, 0, 0, form])
            .update(&identity)
            .finalize();
        db.execute(
            "INSERT INTO AttributeSets VALUES(1,?,?)",
            params![digest.as_bytes().as_slice(), self.attribute_data],
        )?;
        db.execute("INSERT INTO AttributeContents VALUES(1,0,4)", [])?;
        Ok(())
    }

    fn expected_chunks(&self, content: i64) -> Vec<Chunk> {
        let ids: &[u8] = match content {
            2 => &[1],
            3 => &[1, 2],
            4 if self.attribute_multi => &[1, 3],
            4 => &[3],
            _ => &[],
        };
        let mut offset = 0;
        ids.iter()
            .enumerate()
            .map(|(sequence, &id)| {
                let size = match id {
                    1 => self.small,
                    2 => self.missing_size,
                    _ => self.attribute_chunk_len(),
                };
                let chunk = Chunk {
                    sequence: sequence as u64,
                    offset,
                    id: i64::from(id),
                    hash: [id; 32],
                    size,
                    accepted_at: if id == 2 { self.accepted_at } else { None },
                };
                offset += size;
                chunk
            })
            .collect()
    }

    fn expected_locations(&self, chunk: i64) -> Test<Vec<Location>> {
        let (id, sequence, pack, plain) = match chunk {
            1 => (1, 0, 1, self.small),
            3 if self.second_location => (3, 1, 2, self.attribute_chunk_len()),
            _ => return Ok(Vec::new()),
        };
        let encoding_len = StreamLength::from_plain(plain)?.sealed();
        let padding = if pack == 1 { 19 } else { 0 };
        Ok(vec![Location {
            encoding_id: id,
            key_id: 1,
            key_ident: [0; 16],
            session_id: 1,
            session_ident: [0; 16],
            sequence,
            codec: 0,
            encoding_len,
            encoding_hash: [0; 32],
            pack_id: pack,
            pack_hash: [0; 32],
            pack_len: padme(16 + encoding_len + padding)?,
            offset: 16,
        }])
    }

    fn compare(&self, pair: &ImagePair) -> Test {
        let actual = pair
            .names()
            .versions()?
            .rows()
            .collect::<Result<Vec<_>>>()?;
        let expected: Vec<_> = std::iter::once(2)
            .chain(self.kept.iter().copied())
            .map(|id| self.version(id))
            .collect();
        assert_eq!(actual, expected);
        for version in 1..=self.kept.last().copied().ok_or("last version")? {
            if !self.kept.contains(&version) {
                refused(
                    pair.names().entries(version),
                    "Versions",
                    "kept completed version",
                );
                continue;
            }
            let actual = pair
                .names()
                .entries(version)?
                .rows()
                .collect::<Result<Vec<_>>>()?;
            let expected: Vec<_> = self
                .records
                .iter()
                .filter(|r| self.kept.contains(&version) && r.selects(version))
                .map(|r| Entry {
                    id: r.entry,
                    path: format!("/model/{}", r.name()).into(),
                    name: r.name().into(),
                    kind: "file".into(),
                    content_id: Some(r.content),
                    size: Some(self.size(r.content)),
                    target: None,
                    rdev_major: None,
                    rdev_minor: None,
                    mode: 420,
                    uid: 1000,
                    gid: 1000,
                    user_name: None,
                    group_name: None,
                    mtime: (-1, 0),
                    btime: None,
                    flags: None,
                    state: r.state,
                    link_group: None,
                    attrs_id: r.attrs(),
                    attrs_state: u8::from(r.attrs().is_some()),
                    acl_state: 0,
                    flags_state: 4,
                    system: "linux".into(),
                })
                .collect();
            assert_eq!(actual, expected, "version {version}");
        }
        self.compare_content(pair)
    }

    fn compare_content(&self, pair: &ImagePair) -> Test {
        let attribute = if self.attribute_multi {
            Content::Multiple {
                profile: 1,
                size: self.attribute_len,
                chunks: 2,
                hash: [10; 32],
            }
        } else {
            Content::Single {
                profile: 1,
                size: self.attribute_len,
                chunk_id: 3,
            }
        };
        for (id, content) in [
            (1, Some(Content::Empty { profile: 1 })),
            (
                2,
                Some(Content::Single {
                    profile: 1,
                    size: self.small,
                    chunk_id: 1,
                }),
            ),
            (
                3,
                Some(Content::Multiple {
                    profile: 1,
                    size: self.size(3),
                    chunks: 2,
                    hash: [8; 32],
                }),
            ),
            (4, Some(attribute)),
            (5, None),
        ] {
            assert_eq!(pair.content(id)?, content);
            if id == 5 {
                refused(pair.chunks(id), "Contents", "live content ID");
            } else {
                assert_eq!(
                    pair.chunks(id)?.rows().collect::<Result<Vec<_>>>()?,
                    self.expected_chunks(id)
                );
            }
        }
        for id in 1..=3 {
            assert_eq!(
                pair.locations(id)?.rows().collect::<Result<Vec<_>>>()?,
                self.expected_locations(id)?
            );
        }
        refused(pair.locations(4), "Chunks", "live chunk ID");
        assert_eq!(
            pair.indirect_attributes(1)?
                .rows()
                .collect::<Result<Vec<_>>>()?,
            [(0, 4)]
        );
        let data = pair.attribute_data(1)?.ok_or("attribute data")?;
        assert_eq!(data, self.attribute_data);
        let items = AttributeItems::new(&data)?.collect::<Result<Vec<_>>>()?;
        assert_eq!(
            items
                .iter()
                .map(|i| (i.name, i.value_len))
                .collect::<Vec<_>>(),
            [
                (b"user.large".as_slice(), self.attribute_len),
                (b"user.small".as_slice(), 1)
            ]
        );
        assert!(
            items
                .iter()
                .all(|item| item.issue("linux", false, None).is_none())
        );
        Ok(())
    }
}

#[test]
fn random_pairs_match_oracle_including_acceptance_of_counters_and_expired_references() -> Test {
    use super::oracle::{MutationTarget, Snapshot, mutate};

    let mut rng = StdRng::seed_from_u64(0x65_07_50_a1);
    let mut remaining = None;
    let mut accepted = 0;
    let mut refused = 0;
    let mut stored = 0;
    let mut accepted_counter = false;
    let mut accepted_expired_reference = false;
    for attempt in 0..144 {
        let model = Model::random(&mut rng);
        let files = Files::new()?;
        model.names(&files)?;
        model.content(&files)?;
        let pair = files.pair()?;
        model.compare(&pair)?;
        drop(pair);
        populate_other_tables(&files)?;
        let names = Connection::open(&files.names)?;
        let content = Connection::open(&files.content)?;
        let before = Snapshot::read(&names, &content)?;
        before.compare(&files.pair()?)?;
        let target = if attempt < 128 {
            let tables =
                remaining.get_or_insert_with(|| Snapshot::tables().collect::<BTreeSet<_>>());
            let candidates: Vec<_> = before
                .nonempty_tables()
                .filter(|key| tables.is_empty() || tables.contains(key))
                .collect();
            let candidate = *candidates
                .get(rng.random_range(0..candidates.len()))
                .ok_or("candidate")?;
            tables.remove(&candidate);
            MutationTarget::Any(candidate)
        } else if attempt % 2 == 0 {
            MutationTarget::ReportCounter
        } else {
            MutationTarget::ExpiredEntryReference
        };
        let mutation = mutate(&before, &names, &content, target, &mut rng)?;
        stored += usize::from(mutation.stored);
        let admitted = files.pair();
        if let Some(expected) = mutation.acceptance {
            assert_eq!(
                admitted.is_ok(),
                expected,
                "{}: {:?}",
                mutation.description,
                admitted.as_ref().err()
            );
            if mutation.stored && expected {
                accepted_counter |= matches!(target, MutationTarget::ReportCounter);
                accepted_expired_reference |=
                    matches!(target, MutationTarget::ExpiredEntryReference);
            }
        }
        if let Ok(pair) = admitted {
            accepted += usize::from(mutation.stored);
            Snapshot::read(&names, &content)?
                .compare(&pair)
                .map_err(|error| format!("{}: {error}", mutation.description))?;
        } else {
            refused += usize::from(mutation.stored);
        }
    }
    assert!(remaining.is_some_and(|tables| tables.is_empty()));
    assert!(stored > 0 && accepted > 0 && refused > 0);
    assert!(accepted_counter && accepted_expired_reference);
    Ok(())
}

fn populate_other_tables(files: &Files) -> Test {
    files.execute(
        "names",
        "
        INSERT INTO Names VALUES(1,'user',x'61'),(2,'group',x'62');
        UPDATE Meta SET value=2 WHERE name='highwater/Names';
        UPDATE Entries SET user_name_id=1,group_name_id=2 WHERE entry_id=2;
        INSERT INTO UnreadRoots VALUES(2,x'2f',1,1,NULL);
        INSERT INTO LinkGroups VALUES(1,3);
        UPDATE Meta SET value=1 WHERE name='highwater/LinkGroups';
        UPDATE Entries SET link_group=1 WHERE entry_id=2;
        INSERT INTO MountPoints VALUES(3,x'2f',-1,1,NULL);
        INSERT INTO Publications VALUES(1,CAST(printf('%032d',1) AS BLOB),zeroblob(32),0,0,1,1);
    ",
    )?;
    files.execute("content", "
        INSERT OR IGNORE INTO LostChunks VALUES(2,0,1);
        INSERT INTO Sources VALUES(1,'dir',x'2f',1,1,0);
        INSERT INTO Excludes VALUES(x'2a',0);
        INSERT INTO Destinations VALUES(1,'filesystem','/model',zeroblob(16),0,0,NULL,NULL,NULL,0,0,NULL);
        UPDATE Meta SET value=1 WHERE name IN ('highwater/Destinations','highwater/Sources');
        INSERT INTO PackCopies VALUES(1,1,'verified',1,NULL);
        INSERT INTO PackReads VALUES(1,1,0);
        INSERT INTO HeldVersions VALUES(3,1,0,1);
        INSERT INTO CatalogObjects VALUES(1,'manifest',zeroblob(32),114,1,1),
            (1,'piece',zeroblob(32),128,1,2);
    ")?;
    Ok(())
}

fn scale_names(files: &Files) -> Test {
    let db = create_empty(&files.names, ImageKind::Names)?;
    db.execute_batch("
        PRAGMA cache_size=-8192;
        BEGIN;
        WITH RECURSIVE numbers(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM numbers WHERE n<400)
        INSERT INTO Versions SELECT n,n,n,n,NULL,NULL,0,'linux',
            CASE WHEN n=1 THEN 1000000 ELSE 0 END,0,0,0,
            CASE WHEN n=1 THEN 1000000 ELSE 900000 END FROM numbers;
        WITH RECURSIVE numbers(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM numbers WHERE n<10000)
        INSERT INTO Paths SELECT n,CAST(printf('/bounded/%08d',n) AS BLOB) FROM numbers;
        WITH RECURSIVE numbers(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM numbers WHERE n<1000000)
        INSERT INTO Entries SELECT n,(n-1)/100+1,CAST(printf('file-%08d',n) AS BLOB),
            'file',n,1024,NULL,NULL,NULL,1,420,1000,1000,NULL,NULL,0,0,NULL,NULL,NULL,0,NULL,NULL,0,0,4 FROM numbers;
        INSERT INTO Ends SELECT 1,entry_id FROM Entries WHERE entry_id%10=0;
        DELETE FROM Versions WHERE version_id=1;
    ")?;
    meta(
        &db,
        &files.pinned,
        &[
            ("Entries", 1_000_000),
            ("LinkGroups", 0),
            ("Names", 0),
            ("Paths", 10_000),
            ("Versions", 400),
        ],
    )?;
    db.execute("INSERT INTO Meta VALUES('oldest_expired_at',2)", [])?;
    db.execute_batch("COMMIT")?;
    Ok(())
}

fn scale_content(files: &Files) -> Test {
    let db = create_empty(&files.content, ImageKind::Content)?;
    db.execute_batch("PRAGMA cache_size=-8192; BEGIN;")?;
    meta(
        &db,
        &files.pinned,
        &[
            ("AttributeSets", 0),
            ("Chunks", 1_000_000),
            ("Contents", 1_000_000),
            ("Destinations", 0),
            ("Encodings", 1_000_000),
            ("Keys", 1000),
            ("Packs", 1000),
            ("Recipients", 0),
            ("Sessions", 1),
            ("Sources", 0),
        ],
    )?;
    db.execute(
        "INSERT INTO Recipients VALUES(0,1,?,0,NULL,0,'active',NULL)",
        [bindings()?.0.as_bytes()],
    )?;
    db.execute_batch("
        INSERT INTO Sessions VALUES(1,zeroblob(16),0,1,1);
        INSERT INTO SessionWraps VALUES(1,0,zeroblob(1120),zeroblob(48));
        WITH RECURSIVE numbers(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM numbers WHERE n<1000)
        INSERT INTO Keys SELECT n,CAST(printf('%016x',n) AS BLOB),1 FROM numbers;
        WITH RECURSIVE numbers(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM numbers WHERE n<1000000)
        INSERT INTO Chunks SELECT n,CAST(printf('%032x',n) AS BLOB),1024 FROM numbers;
        INSERT INTO Contents SELECT chunk_id,1,NULL,chunk_id,1024,1,1 FROM Chunks;
        INSERT INTO Encodings SELECT chunk_id,chunk_id,(chunk_id-1)/1000+1,(chunk_id-1)%1000,0,1040,hash FROM Chunks;
        INSERT INTO PackEntries SELECT key_id,16+seq*1040,enc_id FROM Encodings;
    ")?;
    db.execute(
        "INSERT INTO Packs SELECT key_id,CAST(printf('%032x',key_id) AS BLOB),?,? FROM Keys",
        params![i64::try_from(padme(1_040_016)?)?, 1_040_016],
    )?;
    db.execute_batch("COMMIT")?;
    Ok(())
}

#[test]
#[ignore = "release scale measurement with one million entries and encodings"]
fn bounded_history_million() -> Test {
    let files = Files::new()?;
    scale_names(&files)?;
    scale_content(&files)?;
    let names = authenticated(&files.names)?;
    let content = authenticated(&files.content)?;
    let binding = HeadBinding {
        generation: 1,
        version: 400,
        parent: [0; 32],
        commitment: [1; 32],
    };
    let (founder, _) = bindings()?;
    let start = Instant::now();
    let names = NamesImage::open(names, files.dir.path(), files.pinned, &binding)?;
    let names_elapsed = start.elapsed();
    let pair = names.with_content(content, &founder, &[])?;
    let elapsed = start.elapsed();
    eprintln!("Names {names_elapsed:.3?}, pair {elapsed:.3?}");
    if let Ok(status) = std::fs::read_to_string("/proc/self/status")
        && let Some(line) = status.lines().find(|line| line.starts_with("VmHWM:"))
    {
        eprintln!("{line}");
        let peak: u64 = line.split_whitespace().nth(1).ok_or("RSS value")?.parse()?;
        assert!(peak < 256 * 1024, "{peak} KiB");
    }
    assert!(elapsed.as_secs_f64() < 10.0, "{elapsed:.3?}");
    assert_eq!(pair.names().entries(2)?.rows().count(), 900_000);
    assert_eq!(pair.locations(1)?.rows().count(), 1);
    super::refused(pair.locations(10), "Chunks", "live chunk ID");
    Ok(())
}
