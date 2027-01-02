//! Adding and removing recipients end to end: through the catalog, the
//! runs that publish, and the destinations on disk.

use super::*;
use crate::{
    engine::{
        create::{CreateBackupRequest, created as create},
        recover::{Recovered, Recovery},
        restore::{RestoreOptions, restore, select},
        run::{IgnoreRules, RunBackupRequest, run},
        testing::{TempRoot, namespace_dir},
    },
    format1::{
        head::{self, Authority, Operation, SelectedHead},
        hpke::SessionWrap,
        manifest::Manifest,
        marker::Marker,
        sign::BackupId,
        text::{CatalogCode, KeyFile},
        tree::SessionIdent,
    },
};
use rusqlite::{Connection, params};
use std::{fs, path::PathBuf, sync::Arc};

mod after_recovery;
mod broken_heads;
mod removed_then_recovered;
mod writer_file;

/// The phrases of the recipients the tests add.
pub(crate) const PHRASE_B: &str = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title";
pub(crate) const PHRASE_C: &str = "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless";

pub(crate) struct Fixture {
    pub(crate) tmp: TempRoot,
    pub(crate) cfg: PathBuf,
    pub(crate) src: PathBuf,
    pub(crate) dests: Vec<PathBuf>,
    pub(crate) phrase: String,
}

fn key(phrase: &str) -> Result<RecipientKey> {
    Ok(Root::from_words(parse_phrase(phrase)?)?.recipient_key()?)
}

pub(crate) fn string_of(phrase: &str) -> Result<String> {
    Ok(key(phrase)?.to_recipient_text()?)
}

/// A phrase given as an answer.
pub(crate) fn given(phrase: &str) -> AskPhrase {
    let phrase = Zeroizing::new(phrase.to_string());
    Box::new(move || Ok(phrase))
}

impl Fixture {
    /// A backup `t` of a source with two files at two disks, run once.
    pub(crate) async fn new() -> Result<Self> {
        Self::with_disks(2).await
    }

    /// The same at `disks` disks.
    async fn with_disks(disks: usize) -> Result<Self> {
        let tmp = TempRoot::new()?;
        let (cfg, src) = (tmp.path().join("cfg"), tmp.path().join("src"));
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir_all(src.join("dir"))?;
        fs::write(src.join("a.txt"), b"the first file")?;
        let long: Vec<u8> = (0..200_000_u32).map(|n| (n % 251) as u8).collect();
        fs::write(src.join("dir").join("b.bin"), long)?;
        let dests: Vec<PathBuf> = (0..disks)
            .map(|i| tmp.path().join(format!("dest{i}")))
            .collect();
        let created = create(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: dests
                .iter()
                .map(|dest| dest.to_string_lossy().into_owned())
                .collect(),
        })?;
        let fx = Self {
            tmp,
            cfg,
            src,
            dests,
            phrase: created.recovery_phrase,
        };
        fx.run().await?;
        Ok(fx)
    }

    /// Run the backup with its certified writer.
    pub(crate) async fn run(&self) -> Result<()> {
        run_in(&self.cfg).await
    }

    pub(crate) fn dest(&self, index: usize) -> Result<&PathBuf> {
        self.dests
            .get(index)
            .ok_or_else(|| anyhow!("no destination {index}"))
    }

    /// The names in the temporary root beside the fixture's own: a command
    /// that stopped leaves its scratch directory, and one that finished does
    /// not.
    pub(crate) fn left(&self) -> Result<Vec<String>> {
        let mut names: Vec<String> = std::fs::read_dir(self.tmp.path())?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect::<Result<_>>()?;
        names.sort();
        names.retain(|name| !matches!(name.as_str(), "cfg" | "src" | "dest0" | "dest1"));
        Ok(names)
    }

    pub(crate) fn add(&self, phrase: &str, holder: &str) -> Result<Added> {
        add(
            (&self.cfg, "t"),
            &string_of(phrase)?,
            given(holder),
            &|_| {},
        )
    }

    pub(crate) fn catalog(&self) -> Result<SqliteCatalog> {
        SqliteCatalog::open_to_read(&self.cfg.join("t.db"))
    }

    pub(crate) fn raw(&self) -> Result<Connection> {
        let conn = Connection::open(self.cfg.join("t.db"))?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        Ok(conn)
    }

    /// The number of the recipient of `phrase`.
    pub(crate) fn recipient_id(&self, phrase: &str) -> Result<i64> {
        self.raw()?
            .query_one(
                "SELECT recipient_id FROM Recipients WHERE public_key=?1",
                [key(phrase)?.as_bytes()],
                |r| r.get(0),
            )
            .map_err(Into::into)
    }

    fn state(&self, phrase: &str) -> Result<Option<RecipientState>> {
        let key = key(phrase)?;
        Ok(self
            .catalog()?
            .people()?
            .into_iter()
            .find(|p| p.key.as_bytes() == key.as_bytes())
            .map(|p| p.state))
    }

    fn wraps(&self, id: i64) -> Result<(i64, i64)> {
        Ok(self.raw()?.query_one("SELECT (SELECT count(*) FROM Sessions s WHERE NOT EXISTS (SELECT 1 FROM SessionWraps w WHERE w.session_id=s.session_id AND w.recipient_id=?1)), (SELECT count(*) FROM SessionWraps WHERE recipient_id=?1)",[id],|r|Ok((r.get(0)?,r.get(1)?)))?)
    }

    fn more_keys(&self, count: usize) -> Result<()> {
        let file = KeyFile::load(&self.catalog()?.format1_key_path())?;
        let writer = file.current();
        let mut db = self.raw()?;
        let tx = db.transaction()?;
        for _ in 0..count {
            let session = writer.new_session()?;
            let wrap =
                writer.seal_session(writer.certificate().identity().recipient_key(), &session)?;
            let ident = session.ident().as_bytes();
            tx.execute("INSERT INTO SessionIdents VALUES(?1)", [ident])?;
            let id:i64 = tx.query_one("INSERT INTO Sessions(ident,created_at,term,epoch) SELECT ?1,0,term,epoch FROM Format1State RETURNING session_id",[ident], |r|r.get(0))?;
            tx.execute(
                "INSERT INTO Keys(ident,session_id) VALUES(zeroblob(16),?1)",
                [id],
            )?;
            let (enc, sealed) = wrap.as_bytes().split_at(1120);
            tx.execute(
                "INSERT INTO SessionWraps VALUES(?1,0,?2,?3)",
                params![id, enc, sealed],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    fn newest_head(&self, index: usize) -> Result<PathBuf> {
        let heads = namespace_dir(self.dest(index)?)?.join("heads");
        let mut newest = None;
        for term in fs::read_dir(heads)? {
            for item in fs::read_dir(term?.path())? {
                let path = item?.path();
                if newest.as_ref().is_none_or(|p| &path > p) {
                    newest = Some(path);
                }
            }
        }
        newest.context("no head")
    }

    /// Every pack object at destination `index`, by its name, with its
    /// bytes.
    pub(crate) fn packs(&self, index: usize) -> Result<Vec<(PathBuf, Vec<u8>)>> {
        let mut packs = Vec::new();
        let root = namespace_dir(self.dest(index)?)?.join("packs");
        for shard in fs::read_dir(&root)? {
            for pack in fs::read_dir(shard?.path())? {
                let path = pack?.path();
                packs.push((path.clone(), fs::read(&path)?));
            }
        }
        packs.sort();
        Ok(packs)
    }
}

pub(crate) async fn run_in(cfg: &Path) -> Result<()> {
    Box::pin(run(RunBackupRequest {
        label: None,
        name: "t".to_string(),
        config_dir: cfg.to_path_buf(),
        ignore_rules: IgnoreRules::backupignore_only(),
        dry_run: false,
        rehash: false,
        unchecked: crate::utils::stat::Unchecked::NONE,
        accept_unmounted: Vec::new(),
        carry_unmounted: None,
        allow_absent: false,
        temp_dir: None,
        progress: None,
        lock: CatalogLock::try_acquire(cfg, "t")?,
    }))
    .await?;
    Ok(())
}

/// The phrases a test sees asked for.
type Asked = std::sync::Arc<std::sync::Mutex<Vec<String>>>;

/// Open the manifest whose digest and extent are signed by this head.
fn manifest_at(
    path: &Path,
    reference: &str,
    visit: impl FnOnce(&Manifest<'_, '_>, &Marker, &Path) -> Result<bool>,
) -> Result<bool> {
    let namespace = path.ancestors().nth(3).context("no namespace")?;
    let relative = path
        .strip_prefix(namespace)?
        .to_str()
        .context("bad head name")?;
    let marker = Marker::parse(
        &fs::read(namespace.join("destination"))?,
        &BackupId::from_reference_text(reference)?,
    )?;
    let bytes = fs::read(path)?;
    let head = head::inspect(
        &bytes,
        relative,
        &marker,
        Authority::Public,
        Operation::ReadOnly,
    )
    .admission?
    .require_clean()?;
    let code = CatalogCode::new(
        head.binding().generation,
        head.publication().commitment.as_bytes(),
    )?;
    let object = namespace.join(head.manifest_extent().name().to_string());
    let selected = SelectedHead::select_by_exact_code(head, &code)?;
    let wire = fs::read(&object)?;
    let manifest = Manifest::parse(&wire, &selected)?;
    visit(&manifest, &marker, &object)
}

fn has_slot_for(path: &Path, phrase: &str, reference: &str) -> Result<bool> {
    let root = Root::from_words(parse_phrase(phrase)?)?;
    manifest_at(path, reference, |m, marker, _| {
        Ok(m.open_member(marker, &root).is_ok())
    })
}

fn refused<T: std::fmt::Debug>(result: Result<T>, told: &str) -> Result<()> {
    let err = result.err().context("it was taken")?;
    assert!(format!("{err:#}").contains(told), "{err:#}");
    Ok(())
}

/// A recovery of `t` into `cfg` from `from`, with the phrase of `phrase`
/// (and the reference when `reference` is given), recording the phrase that
/// was asked for in `asked`.
async fn recover_as(
    cfg: &Path,
    from: &Path,
    reference: Option<&str>,
    phrase: &str,
    asked: &Asked,
) -> Result<Recovered> {
    let given = Zeroizing::new(phrase.to_string());
    let asked = Arc::clone(asked);
    let told = phrase.to_string();
    let tell = move || {
        asked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(told);
        Ok(given)
    };
    let recovery = Recovery::begin(cfg, "t")?;
    match reference {
        Some(reference) => {
            Box::pin(recovery.recover_recipient(
                &from.to_string_lossy(),
                reference,
                None,
                tell,
                crate::engine::recover::CONFIRMED,
            ))
            .await
        }
        None => {
            Box::pin(recovery.recover(
                &from.to_string_lossy(),
                None,
                tell,
                crate::engine::recover::CONFIRMED,
            ))
            .await
        }
    }
}

/// The files of `version` (the latest without one) restored into `out`, as
/// their bytes, with the phrase `phrase`.
async fn restored(
    fx: &Fixture,
    cfg: &Path,
    out: &Path,
    version: Option<i64>,
    phrase: &str,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let selection = select(cfg, "t", None, version)?.ok_or_else(|| anyhow!("no version"))?;
    let words = parse_phrase(phrase)?;
    let report = Box::pin(restore(
        selection,
        words,
        &RestoreOptions {
            temp_dir: None,
            into: out.to_path_buf(),
            overwrite: false,
            wider_modes: false,
        },
    ))
    .await?;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    let at = out.join(fx.src.strip_prefix("/")?);
    Ok((
        fs::read(at.join("a.txt"))?,
        fs::read(at.join("dir").join("b.bin"))?,
    ))
}

/// A recipient restores with their own phrase and the reference, and
/// nothing of the founder's: each phrase is asked for once, in its own
/// recovery, and the bytes restored are the source's.
#[tokio::test]
async fn each_recipient_restores_with_its_own_phrase_alone() -> Result<()> {
    let fx = Fixture::new().await?;
    let added = fx.add(PHRASE_B, &fx.phrase)?;
    fx.run().await?;
    let first = fs::read(fx.src.join("a.txt"))?;
    let second = fs::read(fx.src.join("dir").join("b.bin"))?;
    let asked: Asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));

    let for_a = fx.tmp.path().join("host-a");
    let for_b = fx.tmp.path().join("host-b");
    crate::engine::create::make_config_dir(&for_a)?;
    crate::engine::create::make_config_dir(&for_b)?;
    recover_as(&for_a, fx.dest(0)?, None, &fx.phrase, &asked).await?;
    recover_as(
        &for_b,
        fx.dest(1)?,
        Some(&added.reference),
        PHRASE_B,
        &asked,
    )
    .await?;

    assert!(
        asked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(String::as_str)
            .eq([fx.phrase.as_str(), PHRASE_B])
    );
    // Each restores from its own catalog and its own writer file, and the
    // bytes are the source's.
    for (cfg, out, phrase) in [
        (&for_a, fx.tmp.path().join("out-a"), fx.phrase.as_str()),
        (&for_b, fx.tmp.path().join("out-b"), PHRASE_B),
    ] {
        let (a, b) = restored(&fx, cfg, &out, None, phrase).await?;
        assert_eq!((a, b), (first.clone(), second.clone()));
        assert!(wkey::writer_path(cfg, "t").is_file());
    }
    Ok(())
}

#[tokio::test]
async fn a_recipient_recovers_the_exact_catalog_with_a_reference() -> Result<()> {
    let fx = Fixture::new().await?;
    let added = fx.add(PHRASE_B, &fx.phrase)?;
    fx.run().await?;
    let report = crate::engine::verify::verify(&fx.cfg, "t", None).await?;
    let code = report
        .heads
        .first()
        .and_then(|head| head.catalog_code.as_deref())
        .context("no confirmed code")?;
    fx.run().await?;

    let cfg = fx.tmp.path().join("recipient-exact");
    crate::engine::create::make_config_dir(&cfg)?;
    let recovery = Recovery::begin(&cfg, "t")?.with_people(|description| {
        assert!(description.contains(&key(PHRASE_B)?.fingerprint().to_string()));
        Ok(true)
    });
    let recovered = Box::pin(recovery.recover_recipient(
        &fx.dest(0)?.to_string_lossy(),
        &added.reference,
        crate::engine::recover::Selection {
            exactly: Some(CatalogCode::parse(code)?),
            ..Default::default()
        },
        || Ok(Zeroizing::new(PHRASE_B.to_string())),
        |trusted| {
            assert!(!trusted.ask);
            assert!(matches!(trusted.witnesses.as_slice(), [witness]
                if matches!(witness.seen, crate::engine::recover::Witnessed::Newer(4))));
            Ok(true)
        },
    ))
    .await?;
    // The add published generation 2, each run one more.
    assert_eq!(
        (
            recovered.generation,
            recovered.newer.map(|at| at.generation)
        ),
        (3, Some(4))
    );
    Ok(())
}

/// A recipient recovers from one destination alone, with their phrase and
/// the reference: the source, the other destination and the configuration
/// are gone.
#[tokio::test]
async fn a_recipient_recovers_from_one_destination_alone() -> Result<()> {
    let fx = Fixture::new().await?;
    let added = fx.add(PHRASE_B, &fx.phrase)?;
    fx.run().await?;
    let first = fs::read(fx.src.join("a.txt"))?;
    let second = fs::read(fx.src.join("dir").join("b.bin"))?;
    fs::remove_dir_all(&fx.src)?;
    fs::remove_dir_all(fx.dest(0)?)?;
    fs::remove_dir_all(&fx.cfg)?;

    let cfg = fx.tmp.path().join("host-b");
    crate::engine::create::make_config_dir(&cfg)?;
    let recovered = recover_as(
        &cfg,
        fx.dest(1)?,
        Some(&added.reference),
        PHRASE_B,
        &std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
    )
    .await?;
    assert_eq!((recovered.version, recovered.generation), (2, 3));
    let (a, b) = restored(&fx, &cfg, &fx.tmp.path().join("out"), None, PHRASE_B).await?;
    assert_eq!((a, b), (first, second));
    Ok(())
}

/// The refusals of a recovery as a recipient, each with its message: a
/// destination without this backup, a head with no slot the phrase opens,
/// and one whose keys do not match the reference.
#[tokio::test]
async fn a_recipient_recovery_refuses_what_is_not_the_backup() -> Result<()> {
    let fx = Fixture::new().await?;
    let added = fx.add(PHRASE_B, &fx.phrase)?;
    fx.run().await?;
    let cfg = fx.tmp.path().join("host-b");
    crate::engine::create::make_config_dir(&cfg)?;
    let other = fx.tmp.path().join("nowhere");
    fs::create_dir_all(&other)?;
    let asked: Asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let recover = |cfg: &Path, from: &Path, reference: &str, phrase: &str| {
        let (cfg, from, reference, phrase, asked) = (
            cfg.to_path_buf(),
            from.to_path_buf(),
            reference.to_string(),
            phrase.to_string(),
            Arc::clone(&asked),
        );
        async move { recover_as(&cfg, &from, Some(reference.as_str()), &phrase, &asked).await }
    };

    // A destination that holds none of this backup.
    refused(
        recover(&cfg, &other, &added.reference, PHRASE_B).await,
        "No backup of this reference is at",
    )?;
    // The phrase of a recipient of no backup here.
    let unrelated = UNRELATED;
    refused(
        recover(&cfg, fx.dest(1)?, &added.reference, unrelated).await,
        "slot",
    )?;
    // A reference that commits to other keys than the destination offers:
    // a slot sealed to this phrase cannot make them match.
    let forged = FounderRoot::from_words(parse_phrase(UNRELATED)?)?
        .identity()?
        .backup()
        .to_reference_text()?;
    refused(
        recover(&cfg, fx.dest(1)?, &forged, PHRASE_B).await,
        "reference",
    )?;
    Ok(())
}

/// Adding needs the phrase of an active recipient: no phrase, a wrong one,
/// the new recipient's own, and that of a recipient still being added are
/// each refused with its message, with nothing written; another active
/// recipient's phrase is taken, as the founding one is.
#[tokio::test]
async fn adding_needs_the_phrase_of_an_active_recipient() -> Result<()> {
    let fx = Fixture::new().await?;
    let wrong = ["zoo"; 24].join(" ");
    let unrelated = UNRELATED;
    let rows = || -> Result<i64> {
        Ok(fx
            .raw()?
            .query_row("SELECT count(*) FROM Recipients", [], |row| row.get(0))?)
    };
    let no_phrase: AskPhrase = Box::new(|| Err(anyhow!("no terminal")));
    refused(
        add((&fx.cfg, "t"), &string_of(PHRASE_B)?, no_phrase, &|_| {}),
        "no terminal",
    )?;
    refused(
        fx.add(PHRASE_B, &wrong),
        "enter the complete phrase, all its words in order",
    )?;
    for phrase in [unrelated, PHRASE_B] {
        refused(
            fx.add(PHRASE_B, phrase),
            "These 24 recovery words do not match backup \"t\". Use an active recipient's phrase",
        )?;
    }
    assert_eq!(rows()?, 1);

    // B stopped while being added: its phrase adds nobody.
    STOP_AT.set(Some(Stop::Begun));
    refused(fx.add(PHRASE_B, &fx.phrase), "stopped at Begun")?;
    refused(fx.add(PHRASE_C, PHRASE_B), "is still being added")?;
    assert_eq!(rows()?, 2);

    // Once B is active, its phrase adds C.
    let added = fx.add(PHRASE_B, &fx.phrase)?;
    assert!(added.resumed);
    let added = fx.add(PHRASE_C, PHRASE_B)?;
    assert!(!added.resumed);
    assert_eq!(added.string, string_of(PHRASE_C)?);
    for phrase in [PHRASE_B, PHRASE_C] {
        assert_eq!(fx.wraps(fx.recipient_id(phrase)?)?.0, 0);
    }
    // The reference is the same whichever recipient's phrase gave it.
    assert_eq!(
        Some(added.reference),
        reference(&fx.cfg, "t", &fx.catalog()?)?
    );
    fx.catalog()?.check()?;
    Ok(())
}

/// The strings and the recipients a backup cannot take: each refusal of
/// the string itself is told before a phrase is asked for; the founding
/// recipient and one already on record after it.
#[tokio::test]
async fn adding_refuses_what_is_not_a_new_recipient() -> Result<()> {
    let fx = Fixture::new().await?;
    let not_asked = || -> AskPhrase { Box::new(|| Err(anyhow!("asked"))) };
    let reference = reference(&fx.cfg, "t", &fx.catalog()?)?.context("no public identity")?;
    refused(
        add((&fx.cfg, "t"), &reference, not_asked(), &|_| {}),
        "This is a backup reference, not a recipient string",
    )?;
    refused(
        add((&fx.cfg, "t"), "backup-recipient-00", not_asked(), &|_| {}),
        "was not made by `backup recipient`",
    )?;
    refused(
        fx.add(&fx.phrase, &fx.phrase),
        "This is the founding recipient of the backup",
    )?;
    fx.add(PHRASE_B, &fx.phrase)?;
    refused(
        fx.add(PHRASE_B, &fx.phrase),
        "This recipient is a recipient of the backup already",
    )?;
    Ok(())
}

/// A key spelled another way than X25519 writes it takes a wrap its phrase
/// could not open. Neither edit accepts that spelling.
#[tokio::test]
async fn a_recipient_whose_phrase_could_not_open_the_backup_is_not_added() -> Result<()> {
    let backup = Fixture::new().await?;
    let mut bytes = key(PHRASE_B)?.as_bytes().to_vec();
    *bytes.last_mut().context("empty public key")? |= 0x80;
    assert!(RecipientKey::parse(&bytes).is_err());
    // Make an otherwise valid recipient string for those bytes, including its checksum.
    let prefix = "backup-recipient-1";
    let mut payload = vec![1];
    payload.extend_from_slice(&bytes);
    let sum = blake3::hash(&[prefix.as_bytes(), &payload].concat());
    payload.extend_from_slice(&sum.as_bytes()[..4]);
    let mut string = prefix.to_owned();
    let mut bits = 0_u16;
    let mut count = 0;
    let digit = |value: u16| {
        b"abcdefghijklmnopqrstuvwxyz234567"
            .get(usize::from(value & 31))
            .copied()
            .map(char::from)
            .context("invalid base32 digit")
    };
    for byte in payload {
        bits = (bits << 8) | u16::from(byte);
        count += 8;
        while count >= 5 {
            count -= 5;
            string.push(digit(bits >> count)?);
        }
    }
    if count > 0 {
        string.push(digit(bits << (5 - count))?);
    }

    let not_asked: AskPhrase = Box::new(|| bail!("the phrase was asked for"));
    refused(
        add((&backup.cfg, "t"), &string, not_asked, &|_| {}),
        "was not made by `backup recipient`",
    )?;
    assert_eq!(backup.state(PHRASE_B)?, None);
    backup.add(PHRASE_B, &backup.phrase)?;
    refused(
        remove((&backup.cfg, "t"), &string, given(&backup.phrase)),
        "was not made by `backup recipient`",
    )?;
    let canonical = string_of(PHRASE_B)?;
    assert_eq!(
        remove((&backup.cfg, "t"), &canonical, given(&backup.phrase))?.string,
        canonical
    );
    Ok(())
}

/// An add stopped once its row is made, or after any page of keys, goes on
/// when it is given again: in the end every live key has exactly one wrap
/// for the recipient, and the pages never held more than [`PAGE`] keys.
#[tokio::test]
async fn an_add_stopped_at_each_point_resumes() -> Result<()> {
    let fx = Fixture::new().await?;
    fx.more_keys(3 * PAGE)?;
    let live: i64 = fx
        .raw()?
        .query_row("SELECT count(*) FROM Sessions", [], |row| row.get(0))?;
    for stop in [Stop::Begun, Stop::Pages(1), Stop::Pages(3), Stop::Wrapped] {
        STOP_AT.set(Some(stop));
        refused(
            fx.add(PHRASE_B, &fx.phrase),
            &format!("stopped at {stop:?}"),
        )?;
        let id = fx.recipient_id(PHRASE_B)?;
        let (missing, wrapped) = fx.wraps(id)?;
        assert_eq!(missing + wrapped, live, "{stop:?}");
        assert_eq!(fx.state(PHRASE_B)?, Some(RecipientState::Adding));
    }
    let seen = std::cell::RefCell::new(Vec::new());
    let added = add(
        (&fx.cfg, "t"),
        &string_of(PHRASE_B)?,
        given(&fx.phrase),
        &|wrapped| seen.borrow_mut().push(wrapped),
    )?;
    assert!(added.resumed);
    let id = fx.recipient_id(PHRASE_B)?;
    assert_eq!(fx.wraps(id)?, (0, live));
    let seen = seen.into_inner();
    let mut before = 0;
    for wrapped in seen {
        assert!(wrapped - before <= u64::try_from(PAGE)?, "{wrapped}");
        before = wrapped;
    }
    // Every key has a wrap for B that opens with B's key (under the key's
    // own identity, which the wrap binds), and none that opens with another.
    let catalog = fx.catalog()?;
    let b = unlock(&catalog, parse_phrase(PHRASE_B)?, "t")?;
    let c = Root::from_words(parse_phrase(PHRASE_C)?)?;
    let db = fx.raw()?;
    let mut stmt = db.prepare("SELECT s.ident,w.enc,w.wrapped FROM SessionWraps w JOIN Sessions s USING(session_id) WHERE w.recipient_id=?1")?;
    let mut rows = stmt.query([id])?;
    while let Some(row) = rows.next()? {
        let ident = SessionIdent::parse(row.get_ref(0)?.as_blob()?)?;
        let wrap =
            SessionWrap::parse(&[row.get_ref(1)?.as_blob()?, row.get_ref(2)?.as_blob()?].concat())?;
        b.backup_keys().open_session(&b.root, &ident, &wrap)?;
        assert!(b.backup_keys().open_session(&c, &ident, &wrap).is_err());
    }
    catalog.check()?;
    Ok(())
}

/// The rewrap holds one page of keys at a time, whatever their number: a
/// few thousand keys go through in pages of at most [`PAGE`].
#[tokio::test]
async fn the_rewrap_holds_one_page_at_a_time() -> Result<()> {
    let fx = Fixture::new().await?;
    fx.more_keys(2000)?;
    let seen = std::cell::RefCell::new(Vec::new());
    add(
        (&fx.cfg, "t"),
        &string_of(PHRASE_B)?,
        given(&fx.phrase),
        &|wrapped| seen.borrow_mut().push(wrapped),
    )?;
    let seen = seen.into_inner();
    assert!(seen.len() > 2000 / PAGE, "{}", seen.len());
    let mut before = 0;
    for wrapped in seen {
        assert!(wrapped - before <= u64::try_from(PAGE)?);
        before = wrapped;
    }
    assert!(before >= 2000);
    Ok(())
}

/// A run between a stopped add and the same add again wraps the keys it
/// makes to the recipient being added, and publishes nothing for it.
#[tokio::test]
async fn a_run_during_adding_wraps_new_keys_to_it() -> Result<()> {
    let fx = Fixture::new().await?;
    STOP_AT.set(Some(Stop::Begun));
    refused(fx.add(PHRASE_B, &fx.phrase), "stopped")?;
    let id = fx.recipient_id(PHRASE_B)?;
    let before: i64 = fx
        .raw()?
        .query_row("SELECT max(session_id) FROM Sessions", [], |row| row.get(0))?;
    fs::write(fx.src.join("new.txt"), b"written while B is being added")?;
    fx.run().await?;
    let (new_keys, wrapped_to_b): (i64, i64) = fx.raw()?.query_row(
        "SELECT count(*), count(w.session_id) FROM Sessions AS k
         LEFT JOIN SessionWraps AS w ON w.session_id = k.session_id AND w.recipient_id = ?2
         WHERE k.session_id > ?1",
        params![before, id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert!(new_keys > 0);
    assert_eq!(new_keys, wrapped_to_b);
    // The heads published meanwhile carry no slot for B.
    let reference = reference(&fx.cfg, "t", &fx.catalog()?)?.context("no public identity")?;
    assert!(!has_slot_for(&fx.newest_head(0)?, PHRASE_B, &reference)?);
    fx.add(PHRASE_B, &fx.phrase)?;
    assert_eq!(fx.wraps(id)?.0, 0);
    Ok(())
}

/// Another command at work on the backup holds an add off: it is busy.
#[tokio::test]
async fn an_add_while_the_backup_is_busy_is_refused() -> Result<()> {
    let fx = Fixture::new().await?;
    let _held = CatalogLock::try_acquire(&fx.cfg, "t")?;
    let err = fx
        .add(PHRASE_B, &fx.phrase)
        .err()
        .context("an add went on beside another command")?;
    assert!(err.is::<crate::engine::lock::CatalogBusy>(), "{err:#}");
    Ok(())
}

/// After an add, no pack object changes, the edit publishes at both
/// disks a head with the recipient's slot, which opens to the keys of the
/// reference, and catalog objects wrapped to both recipients.
#[tokio::test]
async fn an_add_is_published_with_the_slot_and_sends_no_pack_again() -> Result<()> {
    let fx = Fixture::new().await?;
    let packs = [fx.packs(0)?, fx.packs(1)?];
    let added = fx.add(PHRASE_B, &fx.phrase)?;
    assert_eq!(fx.packs(0)?, packs[0]);
    for (index, before) in packs.iter().enumerate() {
        assert_eq!(&fx.packs(index)?, before);
        let head = fx.newest_head(index)?;
        assert_eq!(fs::metadata(&head)?.len(), u64::try_from(head::HEAD_LEN)?);
        assert!(has_slot_for(&head, PHRASE_B, &added.reference)?);
        assert!(!has_slot_for(&head, PHRASE_C, &added.reference)?);
    }
    assert_eq!(fx.left()?, Vec::<String>::new());
    Ok(())
}

/// A removal takes effect at once, goes on after a stop, and publishes
/// without the recipient's slot. What is written afterwards cannot be
/// opened with the removed phrase; what was published before can, and the
/// message says so.
#[tokio::test]
async fn a_removal_stops_the_new_keys_and_is_not_revocation() -> Result<()> {
    let fx = Fixture::new().await?;
    let added = fx.add(PHRASE_B, &fx.phrase)?;
    fx.run().await?;
    let reference = added.reference.clone();
    let id = fx.recipient_id(PHRASE_B)?;
    let last_key: i64 = fx
        .raw()?
        .query_row("SELECT max(session_id) FROM Sessions", [], |row| row.get(0))?;
    assert!(has_slot_for(&fx.newest_head(1)?, PHRASE_B, &reference)?);

    // Stopped once its state is set: the next attempt finds it and goes on.
    STOP_AT.set(Some(Stop::Removing));
    refused(
        remove((&fx.cfg, "t"), &added.string, given(&fx.phrase)),
        "stopped at Removing",
    )?;
    assert_eq!(fx.state(PHRASE_B)?, Some(RecipientState::Removing));
    for index in 0..2 {
        assert!(has_slot_for(&fx.newest_head(index)?, PHRASE_B, &reference)?);
    }
    let removed = remove((&fx.cfg, "t"), &added.string, given(&fx.phrase))?;
    assert_eq!(removed.string, added.string);
    for index in 0..2 {
        assert!(!has_slot_for(
            &fx.newest_head(index)?,
            PHRASE_B,
            &reference
        )?);
    }
    // A run meanwhile wraps nothing new to it, and publishes without its
    // slot.
    fs::write(fx.src.join("later.txt"), b"written after B was removed")?;
    fx.run().await?;
    assert!(!has_slot_for(&fx.newest_head(1)?, PHRASE_B, &reference)?);
    let db = fx.raw()?;
    let (sessions,wraps):(i64,i64) = db.query_one("SELECT count(*),count(w.recipient_id) FROM Sessions s LEFT JOIN SessionWraps w ON w.session_id=s.session_id AND w.recipient_id=?2 WHERE s.session_id>?1",params![last_key,id], |r|Ok((r.get(0)?,r.get(1)?)))?;
    assert!(sessions > 0);
    assert_eq!(wraps, 0);
    // Only after every destination acknowledges the removal epoch is the row gone.
    assert_eq!(fx.state(PHRASE_B)?, None);
    assert_eq!(
        fx.raw()?.query_row(
            "SELECT count(*) FROM SessionWraps WHERE recipient_id = ?1",
            [id],
            |row| row.get::<_, i64>(0)
        )?,
        0
    );
    fx.catalog()?.check()?;

    // The founding recipient cannot be removed.
    refused(
        remove((&fx.cfg, "t"), &string_of(&fx.phrase)?, given(&fx.phrase)),
        "This is the founding recipient",
    )?;
    // One that is not a recipient at all.
    refused(
        remove((&fx.cfg, "t"), &string_of(PHRASE_C)?, given(&fx.phrase)),
        "is not a recipient of the backup",
    )?;
    Ok(())
}

/// A removed recipient keeps what it could read: an older head still carries
/// its slot and its old keys still open, and the command says removal is not
/// revocation.
#[tokio::test]
async fn a_removed_recipient_keeps_what_it_could_read() -> Result<()> {
    let fx = Fixture::new().await?;
    let added = fx.add(PHRASE_B, &fx.phrase)?;
    fx.run().await?;
    let before = fx.newest_head(1)?;
    assert!(has_slot_for(&before, PHRASE_B, &added.reference)?);
    let cfg = fx.tmp.path().join("co-owner");
    crate::engine::create::make_config_dir(&cfg)?;
    recover_as(
        &cfg,
        fx.dest(1)?,
        Some(&added.reference),
        PHRASE_B,
        &Asked::default(),
    )
    .await?;
    remove((&fx.cfg, "t"), &added.string, given(&fx.phrase))?;
    let error = run_in(&cfg)
        .await
        .err()
        .context("former co-owner could run")?;
    assert!(
        error.is::<crate::engine::format1::WriterBlocked>(),
        "{error:#}"
    );

    // What was published before stays readable with the removed phrase.
    assert!(has_slot_for(&before, PHRASE_B, &added.reference)?);
    let told = crate::engine::recipients::NOT_REVOCATION;
    assert!(told.contains("Removing is not revocation"), "{told}");
    assert!(
        told.contains("new phrase for a separate backup with different keys"),
        "{told}"
    );
    assert!(!told.contains("revoked"), "{told}");
    Ok(())
}

/// The phrase of a recipient of no backup here.
const UNRELATED: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

/// Repeating a committed co-owner removal never rotates the term twice. A
/// pending co-owner can be removed without finishing its interrupted grant.
#[tokio::test]
async fn a_removal_stopped_at_each_point_resumes() -> Result<()> {
    let fx = Fixture::new().await?;
    fx.more_keys(3 * PAGE)?;
    let added = fx.add(PHRASE_B, &fx.phrase)?;
    let id = fx.recipient_id(PHRASE_B)?;
    assert!(fx.wraps(id)?.1 > i64::try_from(PAGE)?);
    // A co-owner cannot issue a removal term, even with the local writer.
    refused(
        remove((&fx.cfg, "t"), &added.string, given(PHRASE_B)),
        "founding recovery phrase",
    )?;
    assert_eq!(fx.state(PHRASE_B)?, Some(RecipientState::Active));
    STOP_AT.set(Some(Stop::Removing));
    refused(
        remove((&fx.cfg, "t"), &added.string, given(&fx.phrase)),
        "stopped",
    )?;
    assert_eq!(fx.wraps(id)?.1, 0);
    let (term, _) = fx.catalog()?.certificate()?;
    remove((&fx.cfg, "t"), &added.string, given(&fx.phrase))?;
    assert_eq!(fx.catalog()?.certificate()?.0.term(), term.term());
    // An add stopped half-way, then removed: the row and its wraps go.
    STOP_AT.set(Some(Stop::Pages(1)));
    refused(fx.add(PHRASE_C, &fx.phrase), "stopped at Pages(1)")?;
    let c = fx.recipient_id(PHRASE_C)?;
    assert!(fx.wraps(c)?.1 > 0);
    remove((&fx.cfg, "t"), &string_of(PHRASE_C)?, given(&fx.phrase))?;
    // Both disks acknowledged the removal epoch, so the row is settled.
    assert_eq!(fx.state(PHRASE_C)?, None);
    assert_eq!(fx.wraps(c)?.1, 0);
    fx.catalog()?.check()?;
    Ok(())
}

/// A publication stopped once its bytes are kept, then an add: the
/// next run confirms the old heads are absent before giving up those
/// attempts, and publishes afresh with the new recipient’s slot everywhere.
#[tokio::test]
async fn an_add_gives_up_a_pending_publication() -> Result<()> {
    let fx = Fixture::new().await?;
    fs::write(fx.src.join("more.txt"), b"a change to publish")?;
    // Fail manifest PUT after its intent and pinned bytes exist, not during admission.
    let mut blocked = Vec::new();
    for index in 0..2 {
        let dir = namespace_dir(fx.dest(index)?)?.join("catalog-manifests");
        let keep = fx.tmp.path().join(format!("manifests{index}"));
        fs::rename(&dir, &keep)?;
        fs::write(&dir, b"not a directory")?;
        blocked.push((dir, keep));
    }
    let _reported = fx.run().await;
    let pending = || -> Result<i64> {
        Ok(fx.raw()?.query_one(
            "SELECT count(*) FROM Format1PublicationHeads WHERE state='pending'",
            [],
            |r| r.get(0),
        )?)
    };
    assert_eq!(pending()?, 2);
    let added = fx.add(PHRASE_B, &fx.phrase)?;
    for (dir, keep) in blocked {
        fs::remove_file(&dir)?;
        fs::rename(keep, dir)?;
    }
    fx.run().await?;
    assert_eq!(pending()?, 0);
    let cancelled: i64 = fx.raw()?.query_one(
        "SELECT count(*) FROM Format1PublicationHeads WHERE state='cancelled'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(cancelled, 2);
    for index in 0..2 {
        assert!(has_slot_for(
            &fx.newest_head(index)?,
            PHRASE_B,
            &added.reference
        )?);
    }
    Ok(())
}

/// A disk that is away while a recipient is added, and at the run after,
/// keeps its old heads; once it is back, the next run publishes there with
/// the recipient's slot, and the recipient recovers from it.
#[tokio::test]
async fn a_destination_away_gets_the_slot_when_it_is_back() -> Result<()> {
    let fx = Fixture::new().await?;
    let away = fx.tmp.path().join("away");
    fs::rename(fx.dest(1)?, &away)?;
    let added = fx.add(PHRASE_B, &fx.phrase)?;
    assert!(has_slot_for(
        &fx.newest_head(0)?,
        PHRASE_B,
        &added.reference
    )?);
    fs::rename(&away, fx.dest(1)?)?;
    assert!(!has_slot_for(
        &fx.newest_head(1)?,
        PHRASE_B,
        &added.reference
    )?);
    fx.run().await?;
    assert!(has_slot_for(
        &fx.newest_head(1)?,
        PHRASE_B,
        &added.reference
    )?);
    let cfg = fx.tmp.path().join("host-b");
    crate::engine::create::make_config_dir(&cfg)?;
    let asked: Asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    recover_as(&cfg, fx.dest(1)?, Some(&added.reference), PHRASE_B, &asked).await?;
    Ok(())
}

#[tokio::test]
async fn a_removal_retries_the_returning_disk_without_rotating_again() -> Result<()> {
    let fx = Fixture::new().await?;
    let added = fx.add(PHRASE_B, &fx.phrase)?;
    let away = fx.tmp.path().join("away");
    fs::rename(fx.dest(1)?, &away)?;
    remove((&fx.cfg, "t"), &added.string, given(&fx.phrase))?;
    assert!(!has_slot_for(
        &fx.newest_head(0)?,
        PHRASE_B,
        &added.reference
    )?);
    let (cert, epoch) = fx.catalog()?.certificate()?;
    assert_eq!(fx.state(PHRASE_B)?, Some(RecipientState::Removing));
    fs::rename(away, fx.dest(1)?)?;
    assert!(has_slot_for(
        &fx.newest_head(1)?,
        PHRASE_B,
        &added.reference
    )?);
    remove(
        (&fx.cfg, "t"),
        &added.string,
        Box::new(|| bail!("asked again")),
    )?;
    assert_eq!(fx.catalog()?.certificate()?.0.term(), cert.term());
    assert_eq!(fx.catalog()?.certificate()?.1, epoch);
    assert_eq!(fx.state(PHRASE_B)?, None);
    for index in 0..2 {
        let head = fx.newest_head(index)?;
        assert!(!has_slot_for(&head, PHRASE_B, &added.reference)?);
        assert!(manifest_at(&head, &added.reference, |m, _, _| Ok(m
            .slots()
            .is_empty()))?);
    }
    Ok(())
}

#[tokio::test]
async fn a_recipient_edit_reports_the_disk_that_refused_and_the_disk_that_published() -> Result<()>
{
    let fx = Fixture::new().await?;
    let added = fx.add(PHRASE_B, &fx.phrase)?;
    let second = namespace_dir(fx.dest(1)?)?.join("destination");
    fs::copy(namespace_dir(fx.dest(0)?)?.join("destination"), &second)?;
    let error = remove((&fx.cfg, "t"), &added.string, given(&fx.phrase))
        .err()
        .context("a refused publication passed")?;
    let text = format!("{error:#}");
    assert!(
        text.contains("dest0") && text.contains("published generation"),
        "{text}"
    );
    assert!(text.contains("dest1") && text.contains("refused"), "{text}");
    assert!(!has_slot_for(
        &fx.newest_head(0)?,
        PHRASE_B,
        &added.reference
    )?);
    assert_eq!(fx.state(PHRASE_B)?, Some(RecipientState::Removing));
    Ok(())
}

/// An altered slot changes the digest of the manifest named by the signed
/// head. Recovery refuses it before installation and accepts the original.
#[tokio::test]
async fn a_slot_tampered_with_at_the_destination_is_refused() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let fx = Fixture::new().await?;
    let added = fx.add(PHRASE_B, &fx.phrase)?;
    fx.run().await?;
    let head = fx.newest_head(1)?;
    let mut object = PathBuf::new();
    let mut slot = Vec::new();
    manifest_at(&head, &added.reference, |m, _, path| {
        object = path.to_owned();
        slot = m.slots().first().context("missing slot")?.to_vec();
        Ok(true)
    })?;
    let bytes = fs::read(&object)?;
    let offset = bytes
        .windows(slot.len())
        .position(|w| w == slot)
        .context("slot not in manifest")?;
    fs::set_permissions(&object, fs::Permissions::from_mode(0o600))?;
    let mut damaged = bytes.clone();
    *damaged.get_mut(offset).context("short manifest")? ^= 1;
    fs::write(&object, &damaged)?;
    let cfg = fx.tmp.path().join("host-b");
    crate::engine::create::make_config_dir(&cfg)?;
    let asked: Asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    assert!(
        recover_as(&cfg, fx.dest(1)?, Some(&added.reference), PHRASE_B, &asked)
            .await
            .is_err()
    );
    assert!(!cfg.join("t.db").exists());

    fs::write(&object, &bytes)?;
    recover_as(&cfg, fx.dest(1)?, Some(&added.reference), PHRASE_B, &asked).await?;
    Ok(())
}

/// The founding phrase recovers with the reference as it does without one;
/// a reference altered to commit to other keys is refused for it too.
#[tokio::test]
async fn the_founding_phrase_recovers_with_the_reference() -> Result<()> {
    let fx = Fixture::new().await?;
    let added = fx.add(PHRASE_B, &fx.phrase)?;
    fx.run().await?;
    let asked: Asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let altered = FounderRoot::from_words(parse_phrase(UNRELATED)?)?
        .identity()?
        .backup()
        .to_reference_text()?;
    let cfg = fx.tmp.path().join("host-a");
    crate::engine::create::make_config_dir(&cfg)?;
    refused(
        recover_as(&cfg, fx.dest(0)?, Some(&altered), &fx.phrase, &asked).await,
        "reference",
    )?;
    let recovered = recover_as(
        &cfg,
        fx.dest(0)?,
        Some(&added.reference),
        &fx.phrase,
        &asked,
    )
    .await?;
    assert_eq!(recovered.generation, 3);
    let (a, _) = restored(&fx, &cfg, &fx.tmp.path().join("out"), None, &fx.phrase).await?;
    assert_eq!(a, fs::read(fx.src.join("a.txt"))?);
    Ok(())
}

/// The writer file is made again with the phrase of an active co-owner, and
/// holds the certified keys. The phrase of no recipient, and
/// that of one being added or removed, is refused with its state named, by
/// writer-file recovery as by a restore, and nothing is written.
#[tokio::test]
async fn a_recipient_phrase_reinstalls_the_writer_file() -> Result<()> {
    let fx = Fixture::new().await?;
    let added = fx.add(PHRASE_B, &fx.phrase)?;
    let catalog = fx.catalog()?;
    let path = catalog.format1_key_path();
    let original = KeyFile::load(&path)?.into_current();
    STOP_AT.set(Some(Stop::Begun));
    refused(fx.add(PHRASE_C, &fx.phrase), "stopped")?;
    fs::remove_file(&path)?;
    let out = fx.tmp.path().join("out");
    for (phrase, told) in [
        (UNRELATED, "These 24 recovery words do not match"),
        (PHRASE_C, "still being added"),
    ] {
        let lock = CatalogLock::try_acquire(&fx.cfg, "t")?;
        refused(
            wkey::ensure_writer(&catalog, &lock, "t", given(phrase)).map(drop),
            told,
        )?;
        drop(lock);
        refused(restored(&fx, &fx.cfg, &out, None, phrase).await, told)?;
    }
    assert!(!path.exists() && !out.exists());
    {
        let writable = SqliteCatalog::open(&fx.cfg.join("t.db"))?;
        let lock = CatalogLock::try_acquire(&fx.cfg, "t")?;
        let writer = wkey::ensure_writer(&writable, &lock, "t", given(PHRASE_B))?;
        assert!(
            writer
                .credential()?
                .to_text()?
                .expose()
                .eq(original.to_text()?.expose())
        );
    }
    STOP_AT.set(Some(Stop::Removing));
    refused(
        remove((&fx.cfg, "t"), &added.string, given(&fx.phrase)),
        "stopped",
    )?;
    fs::remove_file(&path)?;
    let lock = CatalogLock::try_acquire(&fx.cfg, "t")?;
    refused(
        wkey::ensure_writer(&catalog, &lock, "t", given(PHRASE_B)).map(drop),
        "being removed",
    )?;
    Ok(())
}
