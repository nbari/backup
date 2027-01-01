use std::{fs, os::unix::fs::symlink, path::Path, time::Duration};

use rusqlite::{Connection, limits::Limit, params};

use super::{
    super::{AdmissionOptions, ImageKind, NamesImage, Refusal, create_empty},
    Files, Test, authenticated, bindings, fixture, head, refused, sqlite,
};

type Change = (&'static str, &'static str, &'static str);

#[test]
fn empty_image_layout_and_writer_settings() -> Test {
    let files = Files::new()?;
    for (kind, path, count) in [
        (ImageKind::Names, &files.names, 10),
        (ImageKind::Content, &files.content, 21),
    ] {
        let db = create_empty(path, kind)?;
        for (setting, expected) in [
            ("page_size", 4096),
            ("auto_vacuum", 0),
            ("secure_delete", 1),
        ] {
            let value: i64 = db.pragma_query_value(None, setting, |row| row.get(0))?;
            assert_eq!(value, expected, "{setting}");
        }
        let mode: String = db.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
        assert_eq!(mode, "delete");
        let encoding: String = db.pragma_query_value(None, "encoding", |row| row.get(0))?;
        assert_eq!(encoding, "UTF-8");
        let actual: i64 = db.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name<>'sqlite_sequence'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(actual, count);
        let journal = path.with_file_name(format!(
            "{}-journal",
            path.file_name()
                .and_then(std::ffi::OsStr::to_str)
                .ok_or("image name")?
        ));
        db.execute_batch("BEGIN IMMEDIATE; INSERT INTO Meta VALUES('scratch',0);")?;
        assert!(journal.is_file());
        db.execute_batch("COMMIT")?;
        assert!(!journal.exists());
        drop(db);
        assert_eq!(
            create_empty(path, kind).err(),
            Some(Refusal::Local {
                operation: "create image"
            })
        );
    }
    Ok(())
}

const NAMES: &[Change] = &[
    ("UPDATE Meta SET value='1' WHERE name='format'", "Meta", "format"),
    ("UPDATE Meta SET value=zeroblob(32) WHERE name='backup_id'", "Meta", "backup ID"),
    ("UPDATE Meta SET value='fixed' WHERE name='chunker'", "Meta", "chunker"),
    ("UPDATE Meta SET value=x'00' WHERE name='created_at'", "Meta", "creation timestamp"),
    ("UPDATE Meta SET value='0.06.0' WHERE name='minimum_release'", "Meta", "minimum release"),
    ("INSERT INTO Meta VALUES('oldest_expired_at','yesterday')", "Meta", "expiry timestamp"),
    ("UPDATE Meta SET name='profile/01' WHERE name='profile/1'", "Meta", "profile"),
    ("UPDATE Meta SET value=zeroblob(12) WHERE name='profile/1'", "Meta", "profile"),
    ("INSERT INTO Meta VALUES('unknown',0)", "Meta", "unknown key"),
    ("DELETE FROM Meta WHERE name='minimum_release'", "Meta", "required keys"),
    ("DELETE FROM Meta WHERE name='highwater/Paths'", "Meta", "high-water mark"),
    ("UPDATE Versions SET pinned=2", "Versions", "row bounds"),
    ("UPDATE Versions SET system='other'", "Versions", "row bounds"),
    ("UPDATE Versions SET files_torn=-1", "Versions", "row bounds"),
    ("UPDATE Versions SET scanned_at=NULL", "Versions", "completion requires scan"),
    ("UPDATE Versions SET label=CAST(x'ff' AS TEXT)", "Versions", "UTF-8 text"),
    ("INSERT INTO Versions SELECT 2,started_at,NULL,NULL,NULL,label,0,system,0,0,0,0,0 FROM Versions", "Versions", "unique labels"),
    ("UPDATE Paths SET path=x''", "Paths", "absolute byte path"),
    ("UPDATE Paths SET path=x'2f612f2e2e2f62'", "Paths", "absolute byte path"),
    ("UPDATE Paths SET path=x'2f612f'", "Paths", "absolute byte path"),
    ("INSERT INTO Paths SELECT 2,path FROM Paths; UPDATE Meta SET value=2 WHERE name='highwater/Paths';
      UPDATE Entries SET path_id=2 WHERE entry_id=2", "Paths", "unique paths"),
    ("INSERT INTO Names VALUES(1,'other',x'01'); UPDATE Meta SET value=1 WHERE name='highwater/Names'", "Names", "ID and kind"),
    ("INSERT INTO Names VALUES(1,'user',x'01'),(2,'user',x'01'); UPDATE Meta SET value=2 WHERE name='highwater/Names'", "Names", "unique names"),
    ("INSERT INTO Ends VALUES(0,1)", "Ends", "positive IDs"),
    ("INSERT INTO Ends VALUES(3,1),(4,1)", "Ends", "one end per entry"),
    ("INSERT INTO Ends VALUES(2,1)", "Ends", "end precedes start"),
    ("UPDATE Entries SET first_version=0 WHERE entry_id=1", "Entries", "ID bounds"),
    ("UPDATE Entries SET kind='unknown' WHERE entry_id=1", "Entries", "kind"),
    ("UPDATE Entries SET name=x'2e' WHERE entry_id=1", "Entries", "byte name component"),
    ("UPDATE Entries SET name=x'002f' WHERE entry_id=1", "Entries", "byte name component"),
    ("UPDATE Entries SET content_id=NULL WHERE entry_id=1", "Entries", "file fields"),
    ("UPDATE Entries SET target=x'2f' WHERE entry_id=1", "Entries", "symlink target"),
    ("UPDATE Entries SET rdev_major=1 WHERE entry_id=1", "Entries", "device numbers"),
    ("UPDATE Entries SET uid=4294967296 WHERE entry_id=1", "Entries", "mode and owners"),
    ("UPDATE Entries SET mtime_nsec=1000000000 WHERE entry_id=1", "Entries", "timestamps"),
    ("UPDATE Entries SET btime_nsec=5 WHERE entry_id=1", "Entries", "timestamps"),
    ("UPDATE Entries SET state=4 WHERE entry_id=1", "Entries", "read state"),
    ("UPDATE Entries SET acl_state=5 WHERE entry_id=1", "Entries", "metadata states"),
    ("UPDATE Entries SET flags_state=1 WHERE entry_id=1", "Entries", "metadata references"),
    ("UPDATE Entries SET attrs_id=1 WHERE entry_id=1", "Entries", "metadata references"),
    ("UPDATE Entries SET attrs_state=1 WHERE entry_id=1", "Entries", "metadata references"),
    ("UPDATE Entries SET acl_state=1 WHERE entry_id=1", "Entries", "metadata references"),
    ("UPDATE Entries SET path_id=999 WHERE entry_id=1", "Entries", "live path reference"),
    ("UPDATE Entries SET user_name_id=1 WHERE entry_id=1", "Entries", "live owner name reference"),
    ("UPDATE Entries SET link_group=1 WHERE entry_id=1", "Entries", "live link group reference"),
    ("UPDATE Entries SET name=(SELECT name FROM Entries WHERE entry_id=2) WHERE entry_id=1", "Entries", "overlapping live path"),
    ("INSERT INTO Paths VALUES(2,x'2f666978747572652f656d707479'); UPDATE Meta SET value=2 WHERE name='highwater/Paths';
      UPDATE Entries SET name=x'',path_id=2,kind='dir',content_id=NULL,size=NULL WHERE entry_id=2", "Entries", "overlapping live path"),
    ("INSERT INTO UnreadRoots VALUES(3,x'2f61',2,0,NULL)", "UnreadRoots", "version and subtree"),
    ("INSERT INTO UnreadRoots VALUES(8,x'2f61',1,0,NULL)", "UnreadRoots", "version and subtree"),
    ("INSERT INTO LinkGroups VALUES(1,4); UPDATE Meta SET value=1 WHERE name='highwater/LinkGroups';
      UPDATE Meta SET value=4 WHERE name='highwater/Versions';
      UPDATE Entries SET link_group=1 WHERE entry_id=1", "Entries", "live link group reference"),
    ("INSERT INTO LinkGroups VALUES(1,4); UPDATE Meta SET value=1 WHERE name='highwater/LinkGroups'",
      "LinkGroups", "version number"),
    ("INSERT INTO Publications VALUES(1,randomblob(32),zeroblob(32),4,0,1,1)", "Publications", "version number"),
    ("INSERT INTO LinkGroups VALUES(1,0); UPDATE Meta SET value=1 WHERE name='highwater/LinkGroups'", "LinkGroups", "positive IDs"),
    ("INSERT INTO MountPoints VALUES(8,x'2f61',-1,-1,NULL)", "MountPoints", "version reference"),
    ("INSERT INTO Publications VALUES(0,randomblob(32),zeroblob(32),0,0,1,1)", "Publications", "row bounds"),
    ("INSERT INTO Publications VALUES(1,randomblob(32),zeroblob(32),0,0,1,1);
      INSERT INTO Publications SELECT 2,image_commitment,image_commitment,0,0,1,1 FROM Publications", "Publications", "unique commitments"),
];

const CONTENT: &[Change] = &[
    ("UPDATE Meta SET value=0 WHERE name='created_at'", "Meta", "shared keys and values"),
    ("INSERT INTO Sources VALUES(1,'dir',x'61',0,1,0); UPDATE Meta SET value=1 WHERE name='highwater/Sources'", "Sources", "absolute byte path"),
    ("INSERT INTO Sources VALUES(1,'other',x'2f61',0,1,0); UPDATE Meta SET value=1 WHERE name='highwater/Sources'", "Sources", "row bounds"),
    ("INSERT INTO Sources VALUES(1,'dir',x'2f61',0,9,0); UPDATE Meta SET value=1 WHERE name='highwater/Sources'", "Sources", "profile reference"),
    ("INSERT INTO Excludes VALUES(x'',0)", "Excludes", "nonempty pattern"),
    ("UPDATE Recipients SET suite=2 WHERE recipient_id=1", "Recipients", "recipient fields"),
    ("UPDATE Recipients SET public_key=zeroblob(1216) WHERE recipient_id=1", "Recipients", "public key"),
    ("UPDATE Recipients SET public_key=(SELECT public_key FROM Recipients WHERE recipient_id=0) WHERE recipient_id=1", "Recipients", "unique public keys"),
    ("DELETE FROM Recipients WHERE recipient_id=0", "Recipients", "founder row"),
    ("UPDATE Recipients SET slot=x'' WHERE recipient_id=1", "Recipients", "recipient state"),
    ("UPDATE Sessions SET term=0", "Sessions", "row bounds"),
    ("INSERT INTO Sessions SELECT 2,ident,created_at,term,epoch FROM Sessions; UPDATE Meta SET value=2 WHERE name='highwater/Sessions'", "Sessions", "unique session idents"),
    ("UPDATE SessionWraps SET wrapped=x'' WHERE recipient_id=1", "SessionWraps", "row bounds"),
    ("UPDATE SessionWraps SET recipient_id=99 WHERE recipient_id=1", "SessionWraps", "session and recipient references"),
    ("DELETE FROM SessionWraps WHERE recipient_id=1", "SessionWraps", "active recipient missing wrap"),
    ("UPDATE Keys SET ident=x''", "Keys", "row bounds"),
    ("UPDATE Keys SET session_id=9", "Keys", "session reference"),
    ("INSERT INTO Keys SELECT 2,ident,session_id FROM Keys; UPDATE Meta SET value=2 WHERE name='highwater/Keys'", "Keys", "unique key idents per session"),
    ("DELETE FROM Keys", "Sessions", "keys per session"),
    ("UPDATE Contents SET profile=0 WHERE content_id=1", "Contents", "row bounds"),
    ("UPDATE Contents SET hash=zeroblob(32) WHERE content_id=2", "Contents", "content form"),
    ("UPDATE Contents SET profile=9 WHERE content_id=2", "Contents", "live profile reference"),
    ("UPDATE Contents SET chunk_id=2 WHERE content_id=2", "Contents", "single chunk size"),
    ("UPDATE ContentChunks SET seq=-1 WHERE seq=0", "ContentChunks", "row bounds"),
    ("UPDATE ContentChunks SET chunk_id=99 WHERE seq=0", "ContentChunks", "live chunk reference"),
    ("INSERT INTO ContentChunks VALUES(2,0,1,0)", "ContentChunks", "only form 2 has a chunk map"),
    ("UPDATE ContentChunks SET seq=2 WHERE seq=1", "ContentChunks", "sequence"),
    ("UPDATE ContentChunks SET offset=2 WHERE seq=1", "ContentChunks", "offset and extent"),
    ("DELETE FROM ContentChunks WHERE seq=1", "Contents", "chunk map count and size"),
    ("UPDATE Chunks SET hash=x'' WHERE chunk_id=1", "Chunks", "row bounds"),
    ("UPDATE Encodings SET seq=-1 WHERE enc_id=1", "Encodings", "row bounds"),
    ("UPDATE Encodings SET enc_len=16 WHERE enc_id=1", "Encodings", "framed length"),
    ("UPDATE Encodings SET key_id=99 WHERE enc_id=1", "Encodings", "live key reference"),
    ("UPDATE Encodings SET seq=0 WHERE enc_id=2", "Encodings", "unique live key and sequence"),
    ("UPDATE Encodings SET codec=0 WHERE enc_id=2", "Encodings", "live chunk extent"),
    ("INSERT INTO LostChunks VALUES(99,0,1)", "LostChunks", "live chunk reference"),
    ("UPDATE Packs SET hash=x''", "Packs", "row bounds"),
    ("UPDATE Packs SET len=body_len", "Packs", "extent and padding"),
    ("UPDATE PackEntries SET offset=15 WHERE offset=16", "PackEntries", "row bounds"),
    ("UPDATE PackEntries SET enc_id=99 WHERE offset=16", "PackEntries", "present pack encoding"),
    ("UPDATE PackEntries SET offset=36 WHERE offset=35", "PackEntries", "present pack coverage"),
    ("UPDATE Destinations SET ident=NULL", "Destinations", "row bounds"),
    ("UPDATE Destinations SET floor_gen=1", "Destinations", "floor"),
    ("UPDATE Destinations SET s3_retention_mode='GOVERNANCE'", "Destinations", "retention"),
    ("UPDATE Destinations SET kind='s3',s3_retention_mode='GOVERNANCE',s3_retention_days=366",
      "Destinations", "retention"),
    ("UPDATE Destinations SET s3_retention_mode='COMPLIANCE',s3_retention_days=1",
      "Destinations", "retention"),
    ("UPDATE Destinations SET target=''", "Destinations", "target"),
    ("UPDATE Destinations SET target='prefix'||char(0)||'suffix'", "Destinations", "target"),
    ("UPDATE Destinations SET kind='other'", "Destinations", "kind"),
    ("INSERT INTO Destinations SELECT 2,kind,target,ident,created_at,floor_gen,floor_head,s3_retention_mode,
      s3_retention_days,host_can_delete,term_seen,size_limit FROM Destinations;
      UPDATE Meta SET value=2 WHERE name='highwater/Destinations'", "Destinations", "unique idents"),
    ("UPDATE PackCopies SET state='deleted'", "PackCopies", "state and generations"),
    ("UPDATE PackCopies SET pack_id=99", "PackCopies", "pack and destination references"),
    ("INSERT INTO PackReads VALUES(1,99,0)", "PackReads", "pack and destination references"),
    ("UPDATE HeldVersions SET seal_gen=0", "HeldVersions", "generation"),
    ("UPDATE HeldVersions SET version_id=99", "HeldVersions", "kept version and destination references"),
    ("INSERT INTO CatalogObjects VALUES(1,'manifest',zeroblob(32),0,1,1)", "CatalogObjects", "object bounds"),
    ("INSERT INTO CatalogObjects VALUES(1,'manifest',zeroblob(32),114,1,2)", "CatalogObjects", "generation interval"),
    ("INSERT INTO CatalogObjects VALUES(99,'manifest',zeroblob(32),114,1,1)", "CatalogObjects", "destination reference"),
    ("INSERT INTO AttributeSets VALUES(1,x'',x''); UPDATE Meta SET value=1 WHERE name='highwater/AttributeSets'", "AttributeSets", "row bounds"),
    ("INSERT INTO AttributeSets VALUES(1,zeroblob(32),x'00000000'); UPDATE Meta SET value=1 WHERE name='highwater/AttributeSets'", "AttributeSets", "item framing"),
    ("INSERT INTO AttributeSets VALUES(1,zeroblob(32),x'0000000101000000000000000000000000ff');
      UPDATE Meta SET value=1 WHERE name='highwater/AttributeSets'", "AttributeSets", "item trailing bytes"),
    ("INSERT INTO AttributeSets VALUES(1,zeroblob(32),x'0000000201000000010000000000000000610100000001000000000000000061');
      UPDATE Meta SET value=1 WHERE name='highwater/AttributeSets'", "AttributeSets", "item order"),
    ("INSERT INTO AttributeSets VALUES(1,zeroblob(32),x''),(2,zeroblob(32),x'');
      UPDATE Meta SET value=2 WHERE name='highwater/AttributeSets'", "AttributeSets", "unique hashes"),
    ("INSERT INTO AttributeContents VALUES(1,-1,2)", "AttributeContents", "row bounds"),
    ("INSERT INTO AttributeContents VALUES(1,0,2)", "AttributeContents", "set reference"),
    ("INSERT INTO AttributeSets VALUES(1,zeroblob(32),x'000000010100000001000000000001000161');
      UPDATE Meta SET value=1 WHERE name='highwater/AttributeSets'", "AttributeContents", "indirect binding"),
    ("DELETE FROM Contents WHERE content_id=2", "Entries", "live content and size"),
];

#[test]
fn check_local_and_cross_row_rules() -> Test {
    let files = Files::fixture()?;
    let names = fixture(sqlite()?, "sqlite.names")?;
    let content = fixture(sqlite()?, "sqlite.content")?;
    for (side, changes) in [("names", NAMES), ("content", CONTENT)] {
        for &(script, table, rule) in changes {
            files.write(&names, &content)?;
            files.execute(side, script)?;
            let actual = if side == "names" {
                files.names().map(|_| ())
            } else {
                files.pair().map(|_| ())
            };
            assert_eq!(
                actual.err(),
                Some(Refusal::Invalid { table, rule }),
                "{script}"
            );
        }
    }
    files.write(&names, &content)?;
    files.execute(
        "names",
        "UPDATE Entries SET attrs_id=1,attrs_state=1 WHERE entry_id=1",
    )?;
    refused(files.pair(), "Entries", "live attribute set");
    Ok(())
}

#[test]
fn image_header_and_damaged_entry_page_are_checked() -> Test {
    let files = Files::fixture()?;
    let original = fixture(sqlite()?, "sqlite.names")?;
    for (offset, rule) in [
        (0, "header"),
        (18, "SQLite settings"),
        (44, "SQLite settings"),
        (56, "SQLite settings"),
        (28, "page count"),
        (36, "freelist"),
        (100, "schema extent"),
    ] {
        let mut bytes = original.clone();
        *bytes.get_mut(offset).ok_or("header offset")? ^= 1;
        fs::write(&files.names, bytes)?;
        refused(files.names(), "image", rule);
    }
    fs::write(
        &files.names,
        original.get(..original.len() - 1).ok_or("image extent")?,
    )?;
    refused(files.names(), "image", "input extent");
    let root: usize = {
        fs::write(&files.names, &original)?;
        Connection::open(&files.names)?.query_row(
            "SELECT rootpage FROM sqlite_schema WHERE name='Entries'",
            [],
            |r| r.get::<_, u32>(0),
        )? as usize
    };
    let mut bytes = original;
    *bytes.get_mut((root - 1) * 4096).ok_or("entry page")? = 0;
    fs::write(&files.names, bytes)?;
    refused(files.names(), "Entries", "byte name component");
    Ok(())
}

#[test]
fn page_count_requires_matching_change_counters() -> Test {
    let files = Files::fixture()?;
    let original = fs::read(&files.names)?;
    for offset in [27, 95] {
        let mut bytes = original.clone();
        *bytes.get_mut(offset).ok_or("change counter")? ^= 1;
        fs::write(&files.names, bytes)?;
        refused(files.names(), "image", "page count");
    }
    Ok(())
}

#[test]
fn auto_vacuum_and_incremental_vacuum_header_words_must_be_zero() -> Test {
    let files = Files::fixture()?;
    let original = fs::read(&files.names)?;
    for offset in [55, 67] {
        let mut bytes = original.clone();
        *bytes.get_mut(offset).ok_or("vacuum word")? = 1;
        fs::write(&files.names, bytes)?;
        refused(files.names(), "image", "SQLite settings");
    }
    Ok(())
}

#[test]
fn sqlite_settings_schema_and_storage_classes() -> Test {
    let files = Files::fixture()?;
    let names = fixture(sqlite()?, "sqlite.names")?;
    let content = fixture(sqlite()?, "sqlite.content")?;
    for script in [
        "CREATE INDEX private ON Paths(path)",
        "CREATE TRIGGER private AFTER UPDATE ON Paths BEGIN DELETE FROM Entries; END",
        "CREATE VIEW private AS SELECT path FROM Paths",
        "CREATE VIRTUAL TABLE private USING fts5(path)",
    ] {
        files.write(&names, &content)?;
        files.execute("names", script)?;
        refused(files.names(), "image", "schema extent");
    }
    files.write(&names, &content)?;
    files.execute(
        "names",
        "
        PRAGMA writable_schema=ON;
        UPDATE sqlite_schema SET sql=replace(sql,'path BLOB','path TEXT') WHERE name='Paths';
    ",
    )?;
    refused(files.names(), "image", "schema");

    files.write(&names, &content)?;
    let ddl: String = Connection::open(&files.names)?.query_row(
        "SELECT sql FROM sqlite_schema WHERE name='Paths'",
        [],
        |r| r.get(0),
    )?;
    files.execute(
        "names",
        "
        PRAGMA writable_schema=ON;
        UPDATE sqlite_schema SET sql=replace(sql,' STRICT','') WHERE name='Paths';
    ",
    )?;
    files.execute(
        "names",
        "UPDATE Paths SET path='text where a BLOB was required'",
    )?;
    let db = Connection::open(&files.names)?;
    db.execute_batch("PRAGMA writable_schema=ON;")?;
    db.execute("UPDATE sqlite_schema SET sql=? WHERE name='Paths'", [&ddl])?;
    drop(db);
    refused(files.names(), "image", "integrity check");

    files.write(&names, &content)?;
    files.execute("names", "
        PRAGMA writable_schema=ON;
        UPDATE sqlite_schema SET sql=replace(sql,'path_id INTEGER','path_id   INTEGER') WHERE name='Paths';
    ")?;
    files.names()?;
    files.execute(
        "names",
        "PRAGMA writable_schema=ON;
         UPDATE sqlite_schema SET sql=replace(sql,'path_id   INTEGER',
             'path_id'||printf('%20000s',' ')||'INTEGER') WHERE name='Paths';",
    )?;
    files.names()?;
    files.execute(
        "names",
        "PRAGMA writable_schema=ON;
         UPDATE sqlite_schema SET sql=replace(sql,'published_at',char(8195)||'published_at')
             WHERE name='Publications';",
    )?;
    refused(files.names(), "image", "schema");
    Ok(())
}

#[test]
fn stored_schema_sql_over_65536_bytes_is_refused_before_attachment() -> Test {
    let files = Files::fixture()?;
    let db = Connection::open(&files.names)?;
    let ddl: String = db.query_one(
        "SELECT sql FROM sqlite_schema WHERE name='Paths'",
        [],
        |row| row.get(0),
    )?;
    db.execute_batch("PRAGMA writable_schema=ON;")?;
    let padded = ddl.replacen(' ', &" ".repeat(65_537 - ddl.len()), 1);
    assert_eq!(padded.len(), 65_536);
    let update = "UPDATE sqlite_schema SET sql=? WHERE name='Paths'";
    db.execute(update, [&padded])?;
    files.names()?;
    db.execute(update, [padded + " "])?;
    refused(files.names(), "image", "schema SQL length");
    // An invalid statement above even the connection's SQL limit must fail
    // the same preflight, before the parser sees any of its overflow bytes.
    db.execute_batch(
        "UPDATE sqlite_schema SET sql='invalid'||printf('%20971520s',' ')
                      WHERE name='Paths';",
    )?;
    refused(files.names(), "image", "schema SQL length");
    Ok(())
}

#[test]
fn sqlite_limits_allow_admission_queries_and_bound_value_and_sql_sizes() -> Test {
    let files = Files::fixture()?;
    let names = files.names()?;
    assert_eq!(
        names.db.limit(Limit::SQLITE_LIMIT_LENGTH)?,
        16 * 1024 * 1024
    );
    assert_eq!(names.db.limit(Limit::SQLITE_LIMIT_SQL_LENGTH)?, 1024 * 1024);
    names.content_rows(&files.content)?;
    Ok(())
}

#[test]
fn stored_meta_lengths_are_checked_before_loading_values() -> Test {
    let files = Files::fixture()?;
    files.execute(
        "names",
        "UPDATE Meta SET value=zeroblob(20971520) WHERE name='backup_id'",
    )?;
    refused(files.names(), "Meta", "value length");
    Ok(())
}

#[test]
fn stored_owner_name_length_is_checked_before_loading_names() -> Test {
    let files = Files::fixture()?;
    files.execute(
        "names",
        "INSERT INTO Names VALUES(1,'user',zeroblob(65536));
                           UPDATE Meta SET value=1 WHERE name='highwater/Names';",
    )?;
    files.names()?;
    for bytes in [65_537, 20_971_520] {
        Connection::open(&files.names)?.execute("UPDATE Names SET name=zeroblob(?)", [bytes])?;
        refused(files.names(), "Names", "name length");
    }
    Ok(())
}

#[test]
fn readonly_snapshot_and_authenticated_bindings() -> Test {
    let files = Files::fixture()?;
    let names = authenticated(&files.names)?;
    let content = authenticated(&files.content)?;
    let (founder, [owner, reader]) = bindings()?;
    let mut binding = head("head.1")?;
    let open = |binding: &_| {
        NamesImage::open(
            super::super::ImageFile {
                path: names.path,
                digest: names.digest,
            },
            files.dir.path(),
            files.pinned,
            binding,
        )
    };
    let with_content = |base: NamesImage, slots: &[&[u8]]| {
        base.with_content(
            super::super::ImageFile {
                path: content.path,
                digest: content.digest,
            },
            &founder,
            slots,
        )
    };
    binding.parent = [23; 32];
    refused(open(&binding), "Publications", "head parent");
    binding = head("head.1")?;
    binding.generation = 0;
    refused(open(&binding), "Publications", "head generation");
    binding = head("head.1")?;
    refused(
        with_content(open(&binding)?, &[&reader, &owner]),
        "Recipients",
        "manifest slots",
    );
    refused(
        with_content(open(&binding)?, &[&owner]),
        "Recipients",
        "manifest slots",
    );
    let other = crate::format1::kem::RecipientKey::parse(&fixture(
        super::related()?,
        "reader.xwing_public",
    )?)?;
    refused(
        open(&binding)?.with_content(authenticated(&files.content)?, &other, &[&owner, &reader]),
        "Recipients",
        "marker founder key",
    );

    let admitted = open(&binding)?;
    let sidecar = files.dir.path().join("names-journal");
    fs::write(&sidecar, b"external journal")?;
    files.execute("names", "UPDATE Versions SET label='replacement'")?;
    fs::write(&sidecar, b"external journal")?;
    refused(open(&binding), "image", "manifest digest");
    assert_eq!(fs::read(&sidecar)?, b"external journal");
    let version = admitted.versions()?.rows().next().ok_or("version")??;
    assert_eq!(version.label.as_deref(), Some("test"));
    let pair = with_content(admitted, &[&owner, &reader])?;
    assert_eq!(pair.chunks(3)?.rows().count(), 2);
    Ok(())
}

#[test]
fn expired_bytes_and_unknown_errno_are_preserved() -> Test {
    let files = Files::fixture()?;
    let db = Connection::open(&files.names)?;
    db.execute(
        "UPDATE Entries SET name=? WHERE entry_id=1",
        params![b"raw-\xff".as_slice()],
    )?;
    db.execute_batch(
        "
        INSERT INTO UnreadRoots VALUES(3,x'2f',0,-999999,NULL);
        UPDATE Versions SET files_unread=1,as_of=-3;
        UPDATE Entries SET flags=-1,flags_state=1 WHERE entry_id=1;
        INSERT INTO Ends VALUES(2,99);
        INSERT INTO Paths SELECT 2,path FROM Paths;
        UPDATE Meta SET value=2 WHERE name='highwater/Paths';
    ",
    )?;
    drop(db);
    let names = files.names()?;
    let version = names.versions()?.rows().next().ok_or("version")??;
    assert_eq!(version.effective_time(), Some(-3));
    let entry = names.entries(3)?.rows().next().ok_or("entry")??;
    assert_eq!(
        entry.path.as_os_str().as_encoded_bytes(),
        b"/fixture/raw-\xff"
    );
    assert_eq!(entry.flags, Some(u64::MAX));
    refused(names.entries(2), "Versions", "kept completed version");
    Ok(())
}

#[test]
fn expired_paths_still_require_an_absolute_path() -> Test {
    let files = Files::fixture()?;
    files.execute(
        "names",
        "INSERT INTO Paths VALUES(2,x'2f61');
                           UPDATE Meta SET value=2 WHERE name='highwater/Paths';",
    )?;
    files.names()?;
    files.execute("names", "UPDATE Paths SET path=x'61' WHERE path_id=2")?;
    refused(files.names(), "Paths", "absolute byte path");
    Ok(())
}

#[test]
fn expired_contents_still_require_a_valid_form() -> Test {
    let files = Files::fixture()?;
    files.execute(
        "content",
        "INSERT INTO Contents VALUES(4,0,NULL,NULL,0,0,1);
                             UPDATE Meta SET value=4 WHERE name='highwater/Contents';",
    )?;
    files.pair()?;
    files.execute("content", "UPDATE Contents SET form=3 WHERE content_id=4")?;
    refused(files.pair(), "Contents", "content form");
    Ok(())
}

fn expired_chunk_map() -> Test<Files> {
    let files = Files::fixture()?;
    files.execute(
        "content",
        "INSERT INTO Contents VALUES(4,2,zeroblob(32),NULL,1003,2,1);
         INSERT INTO ContentChunks SELECT 4,seq,chunk_id,offset FROM ContentChunks WHERE content_id=3;
         UPDATE Meta SET value=4 WHERE name='highwater/Contents';",
    )?;
    Ok(files)
}

#[test]
fn expired_content_chunks_still_require_nonnegative_offsets() -> Test {
    let files = expired_chunk_map()?;
    files.pair()?;
    files.execute(
        "content",
        "UPDATE ContentChunks SET offset=-1 WHERE content_id=4 AND seq=1",
    )?;
    refused(files.pair(), "ContentChunks", "row bounds");
    Ok(())
}

#[test]
fn expired_form_two_content_accepts_a_gap_in_its_chunk_map() -> Test {
    let files = expired_chunk_map()?;
    files.execute(
        "content",
        "UPDATE ContentChunks SET seq=2 WHERE content_id=4 AND seq=1",
    )?;
    assert_eq!(files.pair()?.content(4)?, None);
    Ok(())
}

#[test]
fn expired_form_two_content_accepts_an_absent_chunk() -> Test {
    let files = expired_chunk_map()?;
    files.execute(
        "content",
        "UPDATE ContentChunks SET chunk_id=99 WHERE content_id=4 AND seq=1",
    )?;
    assert_eq!(files.pair()?.content(4)?, None);
    Ok(())
}

#[test]
fn expired_chunks_still_require_a_positive_size() -> Test {
    let files = Files::fixture()?;
    files.execute(
        "content",
        "INSERT INTO Chunks VALUES(3,zeroblob(32),1);
                             UPDATE Meta SET value=3 WHERE name='highwater/Chunks';",
    )?;
    files.pair()?;
    files.execute("content", "UPDATE Chunks SET size=0 WHERE chunk_id=3")?;
    refused(files.pair(), "Chunks", "row bounds");
    Ok(())
}

#[test]
fn expired_pack_entries_still_require_an_offset_after_the_pack_header() -> Test {
    let files = Files::fixture()?;
    files.execute("content", "INSERT INTO PackEntries VALUES(2,16,1)")?;
    files.pair()?;
    files.execute(
        "content",
        "UPDATE PackEntries SET offset=15 WHERE pack_id=2",
    )?;
    refused(files.pair(), "PackEntries", "row bounds");
    Ok(())
}

#[test]
fn expired_encodings_can_share_a_key_and_sequence() -> Test {
    let files = Files::fixture()?;
    files.execute(
        "content",
        "INSERT INTO Encodings VALUES(3,1,1,9,0,19,zeroblob(32)),
                                                             (4,1,1,9,0,19,zeroblob(32));
                             UPDATE Meta SET value=4 WHERE name='highwater/Encodings';",
    )?;
    assert_eq!(files.pair()?.locations(1)?.rows().count(), 1);
    Ok(())
}

#[test]
fn live_entries_require_their_group_name_to_exist() -> Test {
    let files = Files::fixture()?;
    files.execute(
        "names",
        "UPDATE Entries SET group_name_id=1 WHERE entry_id=1",
    )?;
    refused(files.names(), "Entries", "live owner name reference");
    Ok(())
}

#[test]
fn live_entries_require_owner_names_of_the_matching_kind() -> Test {
    let files = Files::fixture()?;
    files.execute(
        "names",
        "INSERT INTO Names VALUES(1,'user',x'61'),(2,'group',x'62');
                           UPDATE Meta SET value=2 WHERE name='highwater/Names';",
    )?;
    for (user, group) in [(2_i64, 2_i64), (1, 1)] {
        let db = Connection::open(&files.names)?;
        db.execute(
            "UPDATE Entries SET user_name_id=?,group_name_id=? WHERE entry_id=1",
            [user, group],
        )?;
        refused(files.names(), "Entries", "live owner name reference");
    }
    Ok(())
}

#[test]
fn immutable_input_with_special_scratch_path() -> Test {
    let files = Files::fixture()?;
    let scratch = files.dir.path().join("space %#? SQLite");
    fs::create_dir(&scratch)?;
    let admit = |path: &Path| -> Test<NamesImage> {
        Ok(NamesImage::open(
            authenticated(path)?,
            &scratch,
            files.pinned,
            &head("head.1")?,
        )?)
    };
    let names: NamesImage = admit(&files.names)?;
    assert_eq!(names.versions()?.rows().count(), 1);
    drop(names);
    assert!(fs::read_dir(&scratch)?.next().is_none());
    Ok(())
}

#[test]
fn predecessor_highwater_and_retained_head_coverage() -> Test {
    use super::super::{CatalogPiece, Result, RetainedHead};
    let files = Files::fixture()?;
    files.execute(
        "content",
        "
        INSERT INTO CatalogObjects VALUES(1,'manifest',zeroblob(32),114,4,4),
            (1,'piece',zeroblob(32),128,2,4),(1,'piece',zeroblob(32),128,6,7);
    ",
    )?;
    let pair = files.pair()?;
    let mut head = RetainedHead {
        destination: 1,
        generation: 4,
        manifest_hash: [0; 32],
        manifest_len: 114,
    };
    assert_eq!(
        pair.retained_pieces(&head)?
            .rows()
            .collect::<Result<Vec<_>>>()?,
        [CatalogPiece {
            hash: [0; 32],
            len: 128
        },]
    );
    head.manifest_len = 115;
    refused(
        pair.retained_pieces(&head),
        "CatalogObjects",
        "retained head coverage",
    );

    files.execute(
        "names",
        "UPDATE Meta SET value=4 WHERE name='highwater/Entries'",
    )?;
    let higher = files.pair()?;
    higher.check_highwater_since(&pair)?;
    refused(
        pair.check_highwater_since(&higher),
        "Meta",
        "high-water mark decreased",
    );
    files.execute(
        "content",
        "UPDATE Meta SET value=3 WHERE name='highwater/Packs'",
    )?;
    let later = files.pair()?;
    later.check_highwater_since(&higher)?;
    refused(
        higher.check_highwater_since(&later),
        "Meta",
        "high-water mark decreased",
    );
    Ok(())
}

#[test]
fn free_pages_and_live_hardlinks_with_accepted_loss() -> Test {
    let files = Files::fixture()?;
    files.execute(
        "names",
        "
        UPDATE Versions SET label=CAST(zeroblob(98304) AS TEXT);
        UPDATE Versions SET label='test';
        INSERT INTO LinkGroups VALUES(1,3);
        UPDATE Meta SET value=1 WHERE name='highwater/LinkGroups';
        UPDATE Entries SET link_group=1 WHERE entry_id IN (2,3);
        UPDATE Entries SET content_id=2,size=3 WHERE entry_id=3;
    ",
    )?;
    files.execute("content", "INSERT INTO LostChunks VALUES(1,0,1);")?;
    let pair = files.pair()?;
    let peers = pair
        .names()
        .entries(3)?
        .rows()
        .collect::<super::super::Result<Vec<_>>>()?;
    assert_eq!(
        peers
            .iter()
            .filter(|e| e.link_group == Some(1) && e.content_id == Some(2))
            .count(),
        2
    );
    assert_eq!(
        pair.accepted_losses()?
            .rows()
            .collect::<super::super::Result<Vec<_>>>()?,
        [(1, 0, 1)]
    );
    assert_eq!(pair.locations(1)?.rows().count(), 1);
    drop(pair);

    let mut bytes = fs::read(&files.names)?;
    let trunk = u32::from_be_bytes(bytes.get(32..36).ok_or("freelist trunk")?.try_into()?);
    assert!(trunk > 1);
    let offset = (trunk as usize - 1) * 4096;
    bytes
        .get_mut(offset..offset + 4)
        .ok_or("freelist pointer")?
        .copy_from_slice(&trunk.to_be_bytes());
    fs::write(&files.names, bytes)?;
    refused(files.names(), "image", "integrity check");
    Ok(())
}

#[test]
fn workspace_journal_is_disabled_during_writes() -> Test {
    let scratch = tempfile::tempdir()?;
    let db = super::super::database::scratch(scratch.path())?;
    db.execute_batch(
        "CREATE TABLE proof(name BLOB PRIMARY KEY) WITHOUT ROWID;
         BEGIN IMMEDIATE;
         INSERT INTO proof VALUES(zeroblob(262144));",
    )?;
    let mode: String = db.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    assert_eq!(mode, "off");
    assert!(!scratch.path().join("indexes.sqlite-journal").exists());
    db.execute_batch("COMMIT")?;
    Ok(())
}

#[test]
fn full_scratch_refuses_a_valid_image_as_a_local_failure() -> Test {
    use super::super::{database, names};

    let files = Files::fixture()?;
    files.execute(
        "names",
        "INSERT INTO Names VALUES(1,'group',zeroblob(65536));
         UPDATE Meta SET value=1 WHERE name='highwater/Names';",
    )?;
    files.names()?;

    let scratch = tempfile::tempdir_in(files.dir.path())?;
    let mut db = database::scratch(scratch.path())?;
    // Impose a disk page quota on the scratch database only. NameKeys runs
    // out of pages as it copies the valid 64 KiB name into its index.
    let quota: i64 = db.query_one("PRAGMA main.max_page_count=3", [], |row| row.get(0))?;
    assert_eq!(quota, 3);
    database::admit(
        &mut db,
        &files.names,
        None,
        scratch.path(),
        ImageKind::Names,
        &files.pinned,
        AdmissionOptions::default(),
    )?;
    assert_eq!(
        names::check(&db).err(),
        Some(Refusal::Local {
            operation: "unique names"
        })
    );
    Ok(())
}

#[test]
fn unavailable_scratch_directory_refuses_as_a_local_failure() -> Test {
    let files = Files::fixture()?;
    assert_eq!(
        NamesImage::open_rows(&files.names, &files.content, files.pinned).err(),
        Some(Refusal::Local {
            operation: "scratch directory"
        })
    );
    Ok(())
}

#[test]
fn create_below_symlinked_parent() -> Test {
    let dir = tempfile::tempdir()?;
    let real = dir.path().join("real");
    let alias = dir.path().join("alias");
    fs::create_dir(&real)?;
    symlink(&real, &alias)?;
    let path = alias.join("names");
    create_empty(&path, ImageKind::Names)?;
    assert!(real.join("names").is_file());
    assert_eq!(
        create_empty(&path, ImageKind::Names).err(),
        Some(Refusal::Local {
            operation: "create image"
        })
    );
    Ok(())
}

#[test]
fn limits_use_bytes_and_count_only_resolved_components() -> Test {
    let files = Files::fixture()?;
    let db = Connection::open(&files.names)?;
    let long_component = vec![b'a'; 65_535];
    db.execute("UPDATE Paths SET path=x'2f'", [])?;
    db.execute(
        "UPDATE Entries SET name=? WHERE entry_id=1",
        [&long_component],
    )?;
    db.execute("UPDATE Versions SET label=?", ["é".repeat(32_768)])?;
    assert_eq!(
        files
            .names()?
            .entries(3)?
            .rows()
            .next()
            .ok_or("entry")??
            .path
            .as_os_str()
            .as_encoded_bytes()
            .len(),
        65_536
    );
    db.execute("UPDATE Versions SET label=label||'a'", [])?;
    refused(files.names(), "Versions", "text length");
    db.execute("UPDATE Versions SET label='test'", [])?;
    db.execute("UPDATE Paths SET path=x'2f61'", [])?;
    refused(files.names(), "Entries", "resolved path length");

    let mut longest_path = vec![b'/'];
    longest_path.extend(&long_component);
    db.execute("UPDATE Paths SET path=?", [&longest_path])?;
    db.execute_batch(
        "
        DELETE FROM Entries WHERE entry_id>1;
        UPDATE Entries SET name=x'',kind='dir',size=NULL,content_id=NULL;
    ",
    )?;
    assert_eq!(
        files
            .names()?
            .entries(3)?
            .rows()
            .next()
            .ok_or("entry")??
            .path
            .as_os_str()
            .as_encoded_bytes(),
        longest_path
    );
    longest_path.push(b'a');
    db.execute("UPDATE Paths SET path=?", [&longest_path])?;
    refused(files.names(), "Paths", "path length");

    db.execute_batch(
        "
        UPDATE Paths SET path=x'2f61';
        UPDATE Entries SET name=x'62',kind='symlink',target=CAST(printf('%65536s','a') AS BLOB);
    ",
    )?;
    files.names()?;
    db.execute("UPDATE Entries SET target=CAST(target||'a' AS BLOB)", [])?;
    refused(files.names(), "Entries", "symlink target");

    files.execute("content", "INSERT INTO Excludes VALUES(zeroblob(65536),0)")?;
    db.execute("UPDATE Entries SET target=x'61'", [])?;
    files.pair()?;
    files.execute("content", "UPDATE Excludes SET pattern=zeroblob(65537)")?;
    refused(files.pair(), "Excludes", "pattern length");
    Ok(())
}

#[test]
fn expired_entry_names_use_the_stored_limit_without_a_resolved_path() -> Test {
    let files = Files::fixture()?;
    files.execute(
        "names",
        "UPDATE Entries SET first_version=2 WHERE entry_id=1;
                           INSERT INTO Ends VALUES(2,1);
                           UPDATE Entries SET name=CAST(printf('%65536s','a') AS BLOB)
                           WHERE entry_id=1;",
    )?;
    assert_eq!(files.names()?.entries(3)?.rows().count(), 2);
    files.execute(
        "names",
        "UPDATE Entries SET name=CAST(name||'a' AS BLOB) WHERE entry_id=1",
    )?;
    refused(files.names(), "Entries", "byte name component");
    Ok(())
}

#[test]
fn attribute_limit_preserves_unknown_items() -> Test {
    let files = Files::fixture()?;
    let db = Connection::open(&files.content)?;
    let width = 8_388_608_u32 - 17;
    let mut data = Vec::new();
    data.extend(1_u32.to_be_bytes());
    data.push(0xfe);
    data.extend(width.to_be_bytes());
    data.extend(0_u64.to_be_bytes());
    data.resize(8_388_608, b'x');
    let hash = blake3::hash(&data);
    db.execute_batch("UPDATE Meta SET value=1 WHERE name='highwater/AttributeSets';")?;
    db.execute(
        "INSERT INTO AttributeSets VALUES(1,?,?)",
        params![hash.as_bytes().as_slice(), data],
    )?;
    files.execute(
        "names",
        "UPDATE Entries SET attrs_id=1,attrs_state=1 WHERE entry_id=1",
    )?;
    let pair = files.pair()?;
    let actual = pair.attribute_data(1)?.ok_or("attribute set")?;
    assert_eq!(actual, data);
    assert_eq!(
        super::super::AttributeItems::new(&actual)?
            .next()
            .ok_or("item")??
            .issue("linux", false, None),
        Some(super::super::AttributeIssue::UnknownType)
    );
    db.execute("UPDATE AttributeSets SET data=zeroblob(8388609)", [])?;
    refused(files.pair(), "AttributeSets", "data length");
    Ok(())
}

#[test]
fn empty_backup_and_unselectable_ids() -> Test {
    let files = Files::fixture()?;
    files.execute(
        "names",
        "DELETE FROM Entries; DELETE FROM Versions; DELETE FROM Paths;
         INSERT INTO sqlite_sequence VALUES('Versions',-41),('Versions',x'ff'),('future',NULL);",
    )?;
    files.execute(
        "content",
        "DELETE FROM HeldVersions; DELETE FROM PackCopies; DELETE FROM PackEntries;
         DELETE FROM Packs; DELETE FROM SessionWraps; DELETE FROM Keys; DELETE FROM Sessions;
         DELETE FROM Recipients WHERE recipient_id<>0; DELETE FROM Encodings;
         DELETE FROM Chunks; DELETE FROM ContentChunks; DELETE FROM Contents;
         INSERT INTO Meta VALUES('oldest_expired_at',-1);",
    )?;
    let mut head = head("head.1")?;
    head.version = 0;
    let names = NamesImage::open(
        authenticated(&files.names)?,
        files.dir.path(),
        files.pinned,
        &head,
    )?;
    let pair = names.with_content(authenticated(&files.content)?, &bindings()?.0, &[])?;
    assert!(pair.names().versions()?.rows().next().is_none());
    refused(
        pair.names().entries(3),
        "Versions",
        "kept completed version",
    );
    refused(pair.chunks(1), "Contents", "live content ID");

    let fixture = Files::fixture()?;
    fixture.execute("names", "DELETE FROM Entries")?;
    let pair = fixture.pair()?;
    assert!(pair.names().entries(3)?.rows().next().is_none());
    refused(pair.chunks(1), "Contents", "live content ID");
    Ok(())
}

#[test]
fn locations_refuse_unknown_and_expired_chunks_but_accept_a_live_chunk_without_locations() -> Test {
    let files = Files::fixture()?;
    files.execute(
        "content",
        "INSERT INTO Chunks VALUES(3,zeroblob(32),1);
         UPDATE Meta SET value=3 WHERE name='highwater/Chunks';
         DELETE FROM PackCopies; DELETE FROM Packs;",
    )?;
    let pair = files.pair()?;
    assert!(pair.locations(1)?.rows().next().is_none());
    refused(pair.locations(3), "Chunks", "live chunk ID");
    refused(pair.locations(99), "Chunks", "live chunk ID");
    Ok(())
}

#[test]
fn indirect_attributes_refuse_unselected_and_unknown_sets_but_accept_an_inline_set() -> Test {
    let files = Files::fixture()?;
    let data = hex::decode("00000001fe000000000000000000000000")?;
    let digest = blake3::hash(&data);
    let db = Connection::open(&files.content)?;
    db.execute(
        "INSERT INTO AttributeSets VALUES(1,?,?)",
        params![digest.as_bytes().as_slice(), data],
    )?;
    db.execute(
        "UPDATE Meta SET value=1 WHERE name='highwater/AttributeSets'",
        [],
    )?;
    let pair = files.pair()?;
    refused(
        pair.indirect_attributes(1),
        "AttributeSets",
        "live attribute set ID",
    );
    refused(
        pair.indirect_attributes(99),
        "AttributeSets",
        "live attribute set ID",
    );
    files.execute(
        "names",
        "UPDATE Entries SET attrs_id=1,attrs_state=1 WHERE entry_id=1",
    )?;
    assert!(
        files
            .pair()?
            .indirect_attributes(1)?
            .rows()
            .next()
            .is_none()
    );
    Ok(())
}

#[test]
fn carried_directories_symlinks_and_links_keep_their_data() -> Test {
    let files = Files::fixture()?;
    files.execute(
        "names",
        "
        INSERT INTO LinkGroups VALUES(1,3);
        UPDATE Meta SET value=1 WHERE name='highwater/LinkGroups';
        UPDATE Entries SET link_group=1 WHERE entry_id IN (1,2);
        UPDATE Entries SET state=2 WHERE entry_id=1;
        INSERT INTO Entries
          SELECT 4,path_id,x'64','dir',NULL,NULL,NULL,NULL,NULL,3,mode,uid,gid,NULL,NULL,
            mtime_sec,mtime_nsec,NULL,NULL,NULL,2,NULL,NULL,0,0,4 FROM Entries WHERE entry_id=1;
        INSERT INTO Entries
          SELECT 5,path_id,x'73','symlink',NULL,NULL,x'2f78',NULL,NULL,3,mode,uid,gid,NULL,NULL,
            mtime_sec,mtime_nsec,NULL,NULL,NULL,2,NULL,NULL,0,0,4 FROM Entries WHERE entry_id=1;
        UPDATE Meta SET value=5 WHERE name='highwater/Entries';
        INSERT INTO Versions VALUES(2,10,NULL,NULL,NULL,NULL,0,'macos',7,8,9,10,11);
        INSERT INTO UnreadRoots VALUES(2,x'2f',1,0,NULL);
    ",
    )?;
    let pair = files.pair()?;
    let entries = pair
        .names()
        .entries(3)?
        .rows()
        .collect::<super::Result<Vec<_>>>()?;
    let given: Vec<_> = entries
        .iter()
        .filter(|entry| entry.link_group == Some(1))
        .map(|entry| (entry.content_id, entry.state))
        .collect();
    assert_eq!(given, [(Some(1), 2), (Some(2), 0)]);
    assert!(
        entries
            .iter()
            .any(|entry| entry.kind == "dir" && entry.state == 2)
    );
    assert!(entries.iter().any(|entry| entry.kind == "symlink"
        && entry.state == 2
        && entry.target.as_deref() == Some(Path::new("/x"))));
    refused(
        pair.names().entries(2),
        "Versions",
        "kept completed version",
    );
    Ok(())
}

#[test]
fn recipient_transitions_epochs_and_destinations() -> Test {
    let files = Files::fixture()?;
    files.execute("content", "
        UPDATE Recipients SET state='pending',slot=NULL WHERE recipient_id=1;
        UPDATE Recipients SET state='removing',slot=NULL WHERE recipient_id=2;
        DELETE FROM SessionWraps WHERE recipient_id=2;
        INSERT INTO Sessions VALUES(2,x'01000000000000000000000000000000',1,1,2),
            (3,x'02000000000000000000000000000000',2,2,3);
        UPDATE Meta SET value=3 WHERE name IN ('highwater/Sessions','highwater/Keys');
        INSERT INTO SessionWraps VALUES(2,0,zeroblob(1120),zeroblob(48)),
            (3,0,zeroblob(1120),zeroblob(48));
        INSERT INTO Keys VALUES(2,zeroblob(16),2),(3,zeroblob(16),3);
        INSERT INTO Destinations VALUES(2,'detached','opaque target',zeroblob(16),0,0,NULL,'COMPLIANCE',365,0,0,NULL),
            (3,'s3','future transport',NULL,0,0,NULL,NULL,NULL,0,0,NULL);
        UPDATE Meta SET value=3 WHERE name='highwater/Destinations';
    ")?;
    let names = files.names()?;
    names.with_content(authenticated(&files.content)?, &bindings()?.0, &[])?;
    Ok(())
}

#[test]
fn publication_history_binds_generation_and_commitment() -> Test {
    let files = Files::fixture()?;
    files.execute(
        "names",
        "
        INSERT INTO Publications VALUES(1,CAST(printf('%032d',1) AS BLOB),zeroblob(32),0,0,1,1),
            (2,CAST(printf('%032d',2) AS BLOB),CAST(printf('%032d',1) AS BLOB),0,0,1,2),
            (3,CAST(printf('%032d',3) AS BLOB),CAST(printf('%032d',1) AS BLOB),3,0,2,3);
    ",
    )?;
    let mut head = head("head.1")?;
    head.parent = *b"00000000000000000000000000000003";
    head.generation = 4;
    let file = authenticated(&files.names)?;
    let open = |head: &_| NamesImage::open(file, files.dir.path(), files.pinned, head);
    open(&head)?;
    let commitment = head.commitment;
    head.commitment = *b"00000000000000000000000000000001";
    refused(open(&head), "Publications", "head commitment");
    head.commitment = commitment;
    for generation in [2, 3] {
        head.generation = generation;
        refused(open(&head), "Publications", "head generation");
    }
    Ok(())
}

#[test]
fn integrity_timeout_can_be_retried_with_a_caller_budget() -> Test {
    let files = Files::fixture()?;
    let names = authenticated(&files.names)?;
    let content = authenticated(&files.content)?;
    let head = head("head.1")?;
    let (founder, [owner, reader]) = bindings()?;
    let expired = AdmissionOptions {
        integrity_timeout: Some(Duration::ZERO),
    };
    let generous = AdmissionOptions {
        integrity_timeout: Some(Duration::from_hours(24)),
    };
    let open = |options| {
        NamesImage::open_with_options(names, files.dir.path(), files.pinned, &head, options)
    };
    assert_eq!(open(expired).err(), Some(Refusal::IntegrityTimeout));
    assert_eq!(
        open(generous)?
            .with_content_options(content, &founder, &[&owner, &reader], expired)
            .err(),
        Some(Refusal::IntegrityTimeout)
    );
    open(generous)?.with_content_options(content, &founder, &[&owner, &reader], generous)?;
    Ok(())
}

#[test]
fn recipient_count_accepts_16_and_refuses_17() -> Test {
    use crate::format1::tree::KemSeed;

    let files = Files::fixture()?;
    let db = Connection::open(&files.content)?;
    for id in 3_u8..=16 {
        let key = KemSeed::from_bytes(&[id; 32]).public_key()?;
        db.execute(
            "INSERT INTO Recipients VALUES(?,1,?,2,NULL,0,'pending',NULL)",
            params![id, key.as_bytes()],
        )?;
        db.execute(
            "UPDATE Meta SET value=? WHERE name='highwater/Recipients'",
            [id],
        )?;
        if id == 15 {
            let (founder, [owner, reader]) = bindings()?;
            files.names()?.with_content(
                authenticated(&files.content)?,
                &founder,
                &[&owner, &reader],
            )?;
        }
    }
    refused(files.pair(), "Recipients", "recipient count");
    Ok(())
}

#[test]
fn keys_per_session_accepts_1024_and_refuses_1025() -> Test {
    let files = Files::fixture()?;
    files.execute(
        "content",
        "
        WITH RECURSIVE ids(n) AS (VALUES(2) UNION ALL SELECT n+1 FROM ids WHERE n<1024)
        INSERT INTO Keys SELECT n,CAST(printf('%016d',n) AS BLOB),1 FROM ids;
        UPDATE Meta SET value=1024 WHERE name='highwater/Keys';
    ",
    )?;
    files.pair()?;
    files.execute(
        "content",
        "
        INSERT INTO Keys VALUES(1025,CAST(printf('%016d',1025) AS BLOB),1);
        UPDATE Meta SET value=1025 WHERE name='highwater/Keys';
    ",
    )?;
    refused(files.pair(), "Sessions", "keys per session");
    Ok(())
}

#[test]
fn pack_coverage_accepts_65536_encodings_and_refuses_65537() -> Test {
    let files = Files::fixture()?;
    let count = 65_536_u64;
    let body = 16 + count * 17;
    let db = Connection::open(&files.content)?;
    db.execute(
        "INSERT INTO Packs VALUES(2,zeroblob(32),?,?)",
        params![
            i64::try_from(crate::format1::padding::padme(body)?)?,
            i64::try_from(body)?
        ],
    )?;
    db.execute_batch(
        "
        UPDATE Meta SET value=2 WHERE name='highwater/Packs';
        UPDATE Meta SET value=65538 WHERE name='highwater/Encodings';
        WITH RECURSIVE ids(n) AS (VALUES(0) UNION ALL SELECT n+1 FROM ids WHERE n<65535)
        INSERT INTO Encodings SELECT n+3,999,999,n,0,17,zeroblob(32) FROM ids;
        INSERT INTO PackEntries SELECT 2,16+seq*17,enc_id FROM Encodings WHERE enc_id>=3;
    ",
    )?;
    files.pair()?;
    let new_body = body + 17;
    db.execute(
        "UPDATE Packs SET len=?,body_len=? WHERE pack_id=2",
        params![
            i64::try_from(crate::format1::padding::padme(new_body)?)?,
            i64::try_from(new_body)?,
        ],
    )?;
    db.execute_batch(
        "
        INSERT INTO Encodings VALUES(65539,999,999,65536,0,17,zeroblob(32));
        UPDATE Meta SET value=65539 WHERE name='highwater/Encodings';
        INSERT INTO PackEntries VALUES(2,16+65536*17,65539);
    ",
    )?;
    refused(files.pair(), "PackEntries", "present pack coverage");
    Ok(())
}

#[test]
fn entries_sharing_long_paths_use_compact_scratch() -> Test {
    let files = Files::fixture()?;
    let db = Connection::open(&files.names)?;
    db.execute_batch(
        "
        UPDATE Paths SET path=CAST('/'||printf('%65000d',0) AS BLOB);
        WITH RECURSIVE ids(n) AS (VALUES(4) UNION ALL SELECT n+1 FROM ids WHERE n<=1024)
        INSERT INTO Entries
          SELECT n,1,CAST(printf('%04d',n) AS BLOB),'file',1,0,NULL,NULL,NULL,3,420,1000,1000,
                 NULL,NULL,0,0,NULL,NULL,NULL,0,NULL,NULL,0,0,4 FROM ids;
        UPDATE Meta SET value=1025 WHERE name='highwater/Entries';
    ",
    )?;
    let names = files.names()?;
    assert_eq!(names.entries(3)?.rows().count(), 1025);
    assert!(fs::metadata(names.scratch.path().join("indexes.sqlite"))?.len() < 1024 * 1024);
    Ok(())
}
